//! A queue of packet batches with a fixed limit on the memory that its packets hold.
//!
//! In Go each queue on the way in has a fixed number of slots, and the reader of a socket or of a
//! DERP connection waits while they are taken (v1.106.8: `wgengine/wgcfg/mem_notios.go:34-41`,
//! wireguard-go `device/peer.go:443`; `derpRecvCh`, `wgengine/magicsock/derp.go:629-639`). Go's
//! slots have buffers of one size. Here each packet has its own allocation, and one that came over
//! DERP can be large, so the limit counts bytes. Each packet counts as at least [`MIN_PACKET_COST`], which limits the number of packets too.
//!
//! The sender chooses what happens when the queue is full. A reader of a network connection waits
//! ([`Sender::send`]). A task that must go on, because others wait for it, drops the packets
//! ([`Sender::try_send`]).

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll, ready},
};

use tokio::sync::{
    Notify,
    mpsc::{
        self,
        error::{SendError, TryRecvError},
    },
};
use ts_packet::PacketMut;
use ts_transport::{Path, PeerId};

/// What the smallest packet counts for, in bytes: a queue with a limit of `n` bytes holds at most
/// `n / MIN_PACKET_COST` packets.
pub const MIN_PACKET_COST: usize = 512;

/// Packets that go through a queue together.
pub trait Batch: Sized {
    /// The packets.
    fn packets(&self) -> &[PacketMut];

    /// Keep the first `at` packets and return the others, as [`Vec::split_off`] does.
    fn split_off(&mut self, at: usize) -> Self;
}

impl Batch for Vec<PacketMut> {
    fn packets(&self) -> &[PacketMut] {
        self
    }

    fn split_off(&mut self, at: usize) -> Self {
        Vec::split_off(self, at)
    }
}

impl Batch for (PeerId, Path, Vec<PacketMut>) {
    fn packets(&self) -> &[PacketMut] {
        &self.2
    }

    fn split_off(&mut self, at: usize) -> Self {
        (self.0, self.1, self.2.split_off(at))
    }
}

/// Make a queue whose packets hold at most `limit` bytes.
///
/// A single packet over the limit still passes, alone in the queue.
pub fn channel<T: Batch>(limit: usize) -> (Sender<T>, Receiver<T>) {
    let limit = limit.max(MIN_PACKET_COST);
    let (tx, rx) = mpsc::unbounded_channel();
    let room = Arc::new(Room {
        limit,
        free: AtomicUsize::new(limit),
        waiting: AtomicUsize::new(0),
        turn: tokio::sync::Mutex::new(()),
        freed: Notify::new(),
    });
    let sender = Sender {
        tx,
        room: room.clone(),
    };
    (sender, Receiver { rx, room })
}

/// The room of a queue. A sender takes room before it queues a batch, and the receiver gives it back.
///
/// Neither side takes a lock for that, because it happens for every batch.
#[derive(Debug)]
struct Room {
    limit: usize,
    /// The bytes that are free.
    free: AtomicUsize,
    /// How many senders wait for room.
    ///
    /// A sender counts itself here and then looks at `free`. The receiver adds to `free` and then
    /// looks here. Both are `SeqCst`, so at least one of them sees the other, and no wakeup is lost.
    waiting: AtomicUsize,
    /// Senders that wait stand in line here. Only the first one waits for `freed`.
    turn: tokio::sync::Mutex<()>,
    /// Told when a batch leaves the queue while a sender waits, and when the receiver goes away. It
    /// keeps that until the first sender looks, so nothing is missed.
    freed: Notify,
}

impl Room {
    fn give_back(&self, bytes: usize) {
        self.free.fetch_add(bytes, SeqCst);
        if self.waiting.load(SeqCst) > 0 {
            self.freed.notify_one();
        }
    }
}

/// The sending end of a queue. The queue closes when the last clone is gone.
#[derive(Debug)]
pub struct Sender<T> {
    /// Each batch with the room that it takes.
    tx: mpsc::UnboundedSender<(T, usize)>,
    room: Arc<Room>,
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            room: self.room.clone(),
        }
    }
}

/// Counts a sender that waits, for as long as it does.
struct Waiting<'a>(&'a Room);

impl<'a> Waiting<'a> {
    fn new(room: &'a Room) -> Self {
        room.waiting.fetch_add(1, SeqCst);
        Self(room)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, SeqCst);
    }
}

impl<T: Batch> Sender<T> {
    /// Queue `batch`, and wait while there is no room for it. Senders that wait take turns.
    ///
    /// If the future is dropped before it is ready, the packets that are not queued yet are lost.
    /// Fails if the receiver is gone, also while this waits.
    pub async fn send(&self, batch: T) -> Result<(), SendError<T>> {
        let Some(mut rest) = self.send_what_fits(batch)? else {
            return Ok(());
        };
        let _waiting = Waiting::new(&self.room);
        let _turn = self.room.turn.lock().await;
        loop {
            match self.push(rest, true)? {
                Some(more) => rest = more,
                None => return Ok(()),
            }
            self.room.freed.notified().await;
        }
    }

    /// Queue the packets of `batch` that there is room for now, from the front, and return the others.
    /// Never waits, and does not overtake a sender that waits. Fails if the receiver is gone.
    pub fn send_what_fits(&self, batch: T) -> Result<Option<T>, SendError<T>> {
        self.push(batch, false)
    }

    /// Queue the packets of `batch` that there is room for now, from the front, and drop the others.
    /// Returns how many it dropped. Never waits. Fails if the receiver is gone.
    pub fn try_send(&self, batch: T) -> Result<usize, SendError<T>> {
        let rest = self.send_what_fits(batch)?;
        Ok(rest.map_or(0, |rest| rest.packets().len()))
    }

    /// Queue what fits of `batch` and return the rest. Only the sender whose turn it is gets room
    /// while others wait.
    fn push(&self, mut batch: T, my_turn: bool) -> Result<Option<T>, SendError<T>> {
        if self.tx.is_closed() {
            return Err(SendError(batch));
        }
        if !my_turn && self.room.waiting.load(SeqCst) > 0 {
            return Ok(Some(batch));
        }
        let mut free = self.room.free.load(SeqCst);
        let (count, total) = loop {
            let Some((count, total)) = self.fits(&batch, free) else {
                return Ok(Some(batch));
            };
            // Another sender can take room between the two steps, and then this looks again.
            let taken = self
                .room
                .free
                .compare_exchange_weak(free, free - total, SeqCst, SeqCst);
            match taken {
                Ok(_) => break (count, total),
                Err(now) => free = now,
            }
        };
        let rest = (count < batch.packets().len()).then(|| batch.split_off(count));
        // The receiver can go away at any moment. Nobody needs the room then.
        let sent = self.tx.send((batch, total));
        sent.map_err(|SendError((batch, _))| SendError(batch))?;
        Ok(rest)
    }

    /// How many packets from the front of `batch` fit into `free` bytes, and the room that they take.
    fn fits(&self, batch: &T, free: usize) -> Option<(usize, usize)> {
        let packets = batch.packets();
        if packets.is_empty() {
            // A batch without packets takes room too, so that the number of batches has a limit.
            return (free >= MIN_PACKET_COST).then_some((0, MIN_PACKET_COST));
        }
        let (mut count, mut total) = (0, 0);
        for packet in packets {
            // The allocation counts, not the length: a packet that was cut to a small part of what
            // arrived still holds all of it.
            let cost = packet.capacity().max(MIN_PACKET_COST).min(self.room.limit);
            if total + cost > free {
                break;
            }
            total += cost;
            count += 1;
        }
        (count > 0).then_some((count, total))
    }
}

impl<T> Sender<T> {
    /// Whether the receiver is gone.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// The bytes that are free now.
    #[cfg(test)]
    pub(crate) fn room(&self) -> usize {
        self.room.free.load(SeqCst)
    }
}

/// The receiving end of a queue. Dropping it drops what is queued, and every sender that waits
/// fails at once.
#[derive(Debug)]
pub struct Receiver<T> {
    rx: mpsc::UnboundedReceiver<(T, usize)>,
    room: Arc<Room>,
}

impl<T> Receiver<T> {
    /// The oldest batch, or `None` when every sender is gone and nothing is queued. Cancel-safe.
    pub async fn recv(&mut self) -> Option<T> {
        std::future::poll_fn(|cx| self.poll_recv(cx)).await
    }

    /// [`recv`](Self::recv) as a poll function.
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<T>> {
        let received = ready!(self.rx.poll_recv(cx));
        Poll::Ready(received.map(|(batch, bytes)| {
            self.room.give_back(bytes);
            batch
        }))
    }

    /// The oldest batch if there is one now.
    pub fn try_recv(&mut self) -> Result<T, TryRecvError> {
        let (batch, bytes) = self.rx.try_recv()?;
        self.room.give_back(bytes);
        Ok(batch)
    }

    /// Refuse new batches. Those that are queued can still be received.
    pub fn close(&mut self) {
        self.rx.close();
        // The first sender in line sees it and leaves, and then the next one.
        self.room.freed.notify_one();
    }

    /// Whether every sender is gone or [`close`](Self::close) was called.
    pub fn is_closed(&self) -> bool {
        self.rx.is_closed()
    }

    /// How many batches are queued.
    pub fn len(&self) -> usize {
        self.rx.len()
    }

    /// Whether no batch is queued.
    pub fn is_empty(&self) -> bool {
        self.rx.is_empty()
    }
}

impl<T> Drop for Receiver<T> {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use std::{future::Future, pin::pin, task::Waker, time::Duration};

    use super::*;

    fn packet(len: usize) -> PacketMut {
        PacketMut::from(vec![0u8; len])
    }

    fn poll<F: Future>(future: std::pin::Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(Waker::noop()))
    }

    /// The bytes that the packets in the queue hold.
    fn held(rx: &mut Receiver<Vec<PacketMut>>) -> (usize, usize) {
        let mut packets = 0;
        let mut bytes = 0;
        while let Ok(batch) = rx.try_recv() {
            packets += batch.len();
            bytes += batch.iter().map(PacketMut::capacity).sum::<usize>();
        }
        (packets, bytes)
    }

    /// Without a reader the queue stops at its limit in bytes, and at the number of packets that
    /// this allows when they are small. A batch is cut where the room ends. All the room comes back
    /// when the reader takes the packets.
    #[test]
    fn what_a_queue_holds_has_a_limit() {
        const LIMIT: usize = 64 * 1024;
        for len in [0, 1, MIN_PACKET_COST, 1500, 40_000, LIMIT] {
            let (tx, mut rx) = channel(LIMIT);
            for round in 0..2 {
                let mut dropped = 0;
                for _ in 0..100 {
                    dropped += tx.try_send((0..3).map(|_| packet(len)).collect()).unwrap();
                }
                let (packets, bytes) = held(&mut rx);
                assert_eq!(packets, LIMIT / len.max(MIN_PACKET_COST), "{len}, {round}");
                assert!(bytes <= LIMIT, "{len}, {round}: {bytes}");
                assert_eq!(dropped, 300 - packets, "{len}, {round}");
                assert_eq!(tx.room(), LIMIT, "{len}, {round}");
            }
        }
    }

    /// The allocation counts, not the length of what is left in it.
    #[test]
    fn a_packet_counts_for_all_that_it_holds() {
        let (tx, mut rx) = channel(10_000);
        let mut cut = packet(6000);
        cut.truncate(1);
        assert_eq!(
            tx.try_send(vec![cut.clone(), cut]).unwrap(),
            0,
            "a clone is cut to size"
        );
        let mut cut = packet(6000);
        cut.truncate(1);
        assert_eq!(tx.try_send(vec![cut]).unwrap(), 1);
        assert_eq!(rx.try_recv().unwrap().len(), 2);
    }

    /// Batches without packets take room too, so their number has a limit as well.
    #[test]
    fn empty_batches_have_a_limit() {
        let (tx, rx) = channel::<Vec<PacketMut>>(4 * MIN_PACKET_COST);
        for _ in 0..100 {
            assert_eq!(tx.try_send(vec![]).unwrap(), 0);
        }
        assert_eq!(rx.len(), 4);
    }

    /// A packet over the limit passes when the queue is empty, and a batch over the limit goes in
    /// parts that keep their order.
    #[tokio::test]
    async fn more_than_the_limit_passes_in_parts() {
        let (tx, mut rx) = channel(4096);
        tx.send(vec![packet(100_000)]).await.unwrap();
        assert_eq!(
            tx.try_send(vec![packet(1)]).unwrap(),
            1,
            "it fills the queue"
        );
        assert_eq!(rx.recv().await.unwrap()[0].len(), 100_000);

        let sizes: Vec<usize> = (1..=40).map(|n| n * 100).collect();
        let batch = sizes.iter().map(|&n| packet(n)).collect::<Vec<_>>();
        let sender = tx.clone();
        let sending = tokio::spawn(async move { sender.send(batch).await.is_ok() });
        let mut got = vec![];
        while got.len() < sizes.len() {
            got.extend(rx.recv().await.unwrap().iter().map(|p| p.len()));
        }
        assert_eq!(got, sizes);
        assert!(sending.await.unwrap());
        assert_eq!(tx.room(), 4096);
    }

    /// Senders that wait get room in the order in which they came, and one that only tries does not
    /// overtake them.
    #[tokio::test]
    async fn waiting_senders_take_turns() {
        let (tx, mut rx) = channel(2 * MIN_PACKET_COST);
        tx.send(vec![packet(2 * MIN_PACKET_COST)]).await.unwrap();
        let mut large = pin!(tx.send(vec![packet(2 * MIN_PACKET_COST)]));
        let mut small = pin!(tx.send(vec![packet(1)]));
        assert!(poll(large.as_mut()).is_pending());
        assert!(poll(small.as_mut()).is_pending());

        rx.recv().await.unwrap();
        assert_eq!(tx.try_send(vec![packet(2)]).unwrap(), 1);
        let rest = tx.send_what_fits(vec![packet(3)]).unwrap().unwrap();
        assert_eq!(rest[0].len(), 3);
        assert!(poll(small.as_mut()).is_pending(), "the large one is first");
        assert!(poll(large.as_mut()).is_ready());
        rx.recv().await.unwrap();
        assert!(poll(small.as_mut()).is_ready());
    }

    /// A sender that stops waiting gives back what it was promised.
    #[tokio::test]
    async fn a_cancelled_wait_takes_no_room() {
        let (tx, mut rx) = channel(2 * MIN_PACKET_COST);
        tx.send(vec![packet(1)]).await.unwrap();
        {
            let mut wait = pin!(tx.send(vec![packet(2 * MIN_PACKET_COST)]));
            assert!(poll(wait.as_mut()).is_pending());
        }
        assert_eq!(tx.try_send(vec![packet(1)]).unwrap(), 0);
        for _ in 0..2 {
            rx.recv().await.unwrap();
        }
        assert_eq!(tx.room(), 2 * MIN_PACKET_COST);
    }

    /// A sender that waits fails when the receiver goes away or closes. What was queued before a
    /// close still arrives.
    #[tokio::test]
    async fn a_waiting_sender_ends_with_the_receiver() {
        for close in [true, false] {
            let (tx, mut rx) = channel(MIN_PACKET_COST);
            tx.send(vec![packet(1)]).await.unwrap();
            let sender = tx.clone();
            let waiting = tokio::spawn(async move { sender.send(vec![packet(2)]).await });
            tokio::task::yield_now().await;
            assert!(!waiting.is_finished());
            if close {
                rx.close();
                assert_eq!(rx.recv().await.unwrap()[0].len(), 1);
                assert!(rx.recv().await.is_none());
            } else {
                drop(rx);
            }
            let ended = tokio::time::timeout(Duration::from_secs(5), waiting).await;
            assert!(ended.expect("the sender still waits").unwrap().is_err());
            assert!(tx.is_closed());
            assert!(tx.try_send(vec![packet(1)]).is_err());
            assert!(tx.send(vec![packet(1)]).await.is_err());
        }
    }

    /// No wakeup is lost between senders that wait and the reader: every packet arrives, in the order
    /// of its sender. With one sender, nobody else can wake it later.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_waiting_packet_arrives() {
        for (senders, packets) in [(1, 100_000), (4, 5000)] {
            let (tx, mut rx) = channel(MIN_PACKET_COST);
            for sender in 0..senders {
                let tx = tx.clone();
                tokio::spawn(async move {
                    for n in 0..packets {
                        let bytes = [sender, n].map(u32::to_be_bytes).concat();
                        tx.send(vec![PacketMut::from(bytes)]).await.unwrap();
                    }
                });
            }
            drop(tx);
            let mut next = vec![0u32; senders as usize];
            loop {
                let batch = tokio::time::timeout(Duration::from_secs(20), rx.recv()).await;
                let Some(batch) = batch.expect("a lost wakeup") else {
                    break;
                };
                for packet in batch {
                    let (sender, n) = packet.as_ref().split_at(4);
                    let next = &mut next[u32::from_be_bytes(sender.try_into().unwrap()) as usize];
                    assert_eq!(u32::from_be_bytes(n.try_into().unwrap()), *next);
                    *next += 1;
                }
            }
            assert_eq!(next, vec![packets; senders as usize]);
        }
    }
}

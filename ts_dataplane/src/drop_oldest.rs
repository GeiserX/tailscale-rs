//! A queue of packet batches that is bounded by dropping the oldest packets.
//!
//! Go's per-region DERP write queue (`derpWriteChanForRegion`,
//! `wgengine/magicsock/derp.go:329,363,428`; `sendAddr`, `magicsock.go:1772-1792`): while its reader
//! is busy, dialing or backing off, a sender never waits and the newest packets are the ones kept.
//! Each batch carries a [`Stamp`] of when it was queued, so the reader can tell what is too old to
//! send and what was queued before an event.

use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{sync::Notify, time::Instant};

/// When something happened, in one order for every queue: of two stamps taken one after the other,
/// the later one is greater, also when the clock did not move in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp {
    /// Compared first.
    turn: u64,
    /// The time it was taken.
    pub at: Instant,
}

impl Stamp {
    /// The stamp of what happens now.
    pub fn now() -> Self {
        static TURN: AtomicU64 = AtomicU64::new(0);
        Self {
            turn: TURN.fetch_add(1, Ordering::Relaxed),
            at: Instant::now(),
        }
    }
}

/// Make a queue that keeps at most `limit` packets, plus what is needed to keep the newest batch
/// whole: a batch is what one step produced, and cutting it would lose packets although the reader
/// is keeping up.
pub fn channel<K, P>(limit: usize) -> (Sender<K, P>, Receiver<K, P>) {
    let shared = Arc::new(Shared {
        limit,
        state: Mutex::new(State {
            batches: VecDeque::new(),
            packets: 0,
            sender_gone: false,
            receiver_gone: false,
        }),
        changed: Notify::new(),
    });
    (Sender(shared.clone()), Receiver(shared))
}

/// The sending end. Dropping it closes the queue once it is empty.
#[derive(Debug)]
pub struct Sender<K, P>(Arc<Shared<K, P>>);

/// The receiving end. Dropping it drops what is queued and makes every later send fail.
#[derive(Debug)]
pub struct Receiver<K, P>(Arc<Shared<K, P>>);

#[derive(Debug)]
struct Shared<K, P> {
    limit: usize,
    state: Mutex<State<K, P>>,
    /// Wakes the one receiver. `notify_one` keeps a permit when it is not waiting.
    changed: Notify,
}

#[derive(Debug)]
struct State<K, P> {
    /// When each batch was queued, for whom, and its packets. Oldest first.
    batches: VecDeque<(Stamp, K, Vec<P>)>,
    /// The packets in `batches`.
    packets: usize,
    sender_gone: bool,
    receiver_gone: bool,
}

impl<K, P> Shared<K, P> {
    fn lock(&self) -> MutexGuard<'_, State<K, P>> {
        // Every update leaves the state consistent, so a poisoned lock is safe to keep using.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<K, P> State<K, P> {
    fn pop(&mut self) -> Option<(Stamp, (K, Vec<P>))> {
        let (at, to, packets) = self.batches.pop_front()?;
        self.packets -= packets.len();
        Some((at, (to, packets)))
    }
}

impl<K, P> Sender<K, P> {
    /// Queue `packets` for `to`, dropping the oldest ones past the limit. Returns how many were
    /// dropped, or gives the batch back if the receiver is gone. An empty batch is not queued.
    pub fn send(&self, (to, packets): (K, Vec<P>)) -> Result<usize, (K, Vec<P>)> {
        let mut state = self.0.lock();
        if state.receiver_gone {
            return Err((to, packets));
        }
        // It would take up room the limit does not count.
        if packets.is_empty() {
            return Ok(0);
        }
        let limit = self.0.limit.max(packets.len());
        state.packets += packets.len();
        state.batches.push_back((Stamp::now(), to, packets));
        let excess = state.packets.saturating_sub(limit);
        let mut left = excess;
        while left > 0 {
            let oldest = &mut state.batches[0].2;
            if oldest.len() <= left {
                left -= oldest.len();
                state.batches.pop_front();
            } else {
                oldest.drain(..left);
                left = 0;
            }
        }
        state.packets -= excess;
        drop(state);
        self.0.changed.notify_one();
        Ok(excess)
    }
}

impl<K, P> Drop for Sender<K, P> {
    fn drop(&mut self) {
        self.0.lock().sender_gone = true;
        self.0.changed.notify_one();
    }
}

impl<K, P> Receiver<K, P> {
    /// The oldest batch, or `None` once the sender is gone and nothing is queued. Cancel-safe.
    pub async fn recv(&mut self) -> Option<(K, Vec<P>)> {
        Some(self.recv_queued().await?.1)
    }

    /// [`recv`](Self::recv), with when the batch was queued.
    pub async fn recv_queued(&mut self) -> Option<(Stamp, (K, Vec<P>))> {
        loop {
            {
                let mut state = self.0.lock();
                if let Some(batch) = state.pop() {
                    return Some(batch);
                }
                if state.sender_gone {
                    return None;
                }
            }
            self.0.changed.notified().await;
        }
    }

    /// Whether the sender is gone.
    pub fn is_closed(&self) -> bool {
        self.0.lock().sender_gone
    }

    /// When the newest batch waiting here was queued.
    pub fn newest(&self) -> Option<Stamp> {
        self.0.lock().batches.back().map(|(at, ..)| *at)
    }

    /// Wait until a batch queued after `after` (any, if `None`) is waiting here, and leave it
    /// there. Returns `false` instead once the sender is gone. Cancel-safe.
    pub async fn queued_after(&mut self, after: Option<Stamp>) -> bool {
        loop {
            {
                let state = self.0.lock();
                if state
                    .batches
                    .back()
                    .is_some_and(|(at, ..)| Some(*at) > after)
                {
                    return true;
                }
                if state.sender_gone {
                    return false;
                }
            }
            self.0.changed.notified().await;
        }
    }

    /// Drop the batches queued before `event`, and return how many there were.
    pub fn discard_before(&mut self, event: Stamp) -> usize {
        self.discard_while(|(queued, ..)| *queued < event)
    }

    /// Drop the batches that have waited for `age` or longer, and return how many there were.
    pub fn discard_older(&mut self, age: Duration) -> usize {
        self.discard_while(|(queued, ..)| queued.at.elapsed() >= age)
    }

    /// Drop every batch queued now, and return how many there were.
    pub fn discard_all(&mut self) -> usize {
        self.discard_while(|_| true)
    }

    fn discard_while(&mut self, discard: impl Fn(&(Stamp, K, Vec<P>)) -> bool) -> usize {
        let mut state = self.0.lock();
        let mut batches = 0;
        while state.batches.front().is_some_and(&discard) {
            state.pop();
            batches += 1;
        }
        batches
    }

    /// Call `f` on every batch queued now and when it was queued, oldest first. Senders wait for it.
    pub fn for_each_queued(&self, mut f: impl FnMut(Stamp, &K, &[P])) {
        for (at, to, packets) in &self.0.lock().batches {
            f(*at, to, packets);
        }
    }
}

impl<K, P> Drop for Receiver<K, P> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.receiver_gone = true;
        state.batches.clear();
        state.packets = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything queued, as (peer, packet).
    fn queued(rx: &Receiver<u8, u32>) -> Vec<(u8, u32)> {
        let mut all = Vec::new();
        rx.for_each_queued(|_, to, packets| all.extend(packets.iter().map(|p| (*to, *p))));
        all
    }

    #[tokio::test]
    async fn the_oldest_packets_are_dropped_past_the_limit() {
        let (tx, mut rx) = channel(4);
        assert_eq!(tx.send((1, vec![10, 11, 12])), Ok(0));
        assert_eq!(tx.send((2, vec![20, 21])), Ok(1));
        assert_eq!(queued(&rx), [(1, 11), (1, 12), (2, 20), (2, 21)]);
        assert_eq!(tx.send((3, vec![30, 31, 32])), Ok(3));
        assert_eq!(queued(&rx), [(2, 21), (3, 30), (3, 31), (3, 32)]);
        // A batch over the limit replaces everything and stays whole.
        assert_eq!(tx.send((4, (0..9).collect())), Ok(4));
        assert_eq!(rx.recv().await, Some((4, (0..9).collect())));
        assert_eq!(tx.send((5, vec![50])), Ok(0), "the count is back to zero");
        drop(tx);
        assert!(rx.is_closed());
        assert_eq!(rx.recv().await, Some((5, vec![50])), "what was queued");
        assert_eq!(rx.recv().await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_batch_keeps_the_time_it_was_queued() {
        let (tx, mut rx) = channel(4);
        let start = Instant::now();
        let five = Duration::from_secs(5);
        tx.send((1, vec![10])).unwrap();
        tokio::time::advance(five).await;
        tx.send((2, vec![20])).unwrap();
        tokio::time::advance(five).await;
        let newest = rx.newest().unwrap();
        assert_eq!(newest.at, start + five);
        assert!(rx.queued_after(None).await);
        assert_eq!(rx.discard_older(five * 2), 1);
        assert_eq!(rx.recv_queued().await, Some((newest, (2, vec![20]))));

        // Nothing newer: it waits, and a send wakes it.
        let wait = tokio::spawn(async move {
            assert!(rx.queued_after(Some(newest)).await);
            rx
        });
        tokio::task::yield_now().await;
        assert!(!wait.is_finished());
        tx.send((3, vec![30])).unwrap();
        let mut rx = wait.await.unwrap();
        assert_eq!(rx.discard_all(), 1);
        drop(rx);
        assert_eq!(tx.send((4, vec![40])), Err((4, vec![40])));
    }

    /// The clock does not move here, so only the order tells the batches apart.
    #[tokio::test(start_paused = true)]
    async fn an_event_separates_batches_queued_at_the_same_time() {
        let (tx, mut rx) = channel(4);
        tx.send((1, vec![10])).unwrap();
        let event = Stamp::now();
        assert_eq!(rx.discard_before(event), 1);
        tx.send((2, vec![20])).unwrap();
        assert!(rx.queued_after(Some(event)).await);
        assert_eq!(rx.discard_before(event), 0);
        assert_eq!(rx.recv().await, Some((2, vec![20])));
        drop(tx);
        assert!(!rx.queued_after(None).await, "the sender is gone");
    }

    #[tokio::test]
    async fn an_empty_batch_is_not_queued() {
        let (tx, rx) = channel::<u8, u32>(4);
        assert_eq!(tx.send((1, vec![])), Ok(0));
        assert_eq!(rx.newest(), None);
        drop(rx);
        assert_eq!(tx.send((1, vec![])), Err((1, vec![])));
    }
}

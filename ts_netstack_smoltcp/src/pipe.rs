use alloc::sync::Arc;
use core::{
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll},
};

use bytes::{Bytes, BytesMut};
use futures_util::task::AtomicWaker;
use netcore::{
    Pipe, flume, smoltcp,
    smoltcp::{
        phy::{ChecksumCapabilities, DeviceCapabilities, Medium},
        time::Instant,
    },
};

/// Bidirectional pipe carrying byte buffer payloads.
///
/// This is like [`netcore::Pipe`], except that it also implements
/// [`AsyncWakeDevice`][netcore::AsyncWakeDevice], which needs a bit of fiddling to adapt.
pub struct WakingPipe {
    /// The receive side of the pipe.
    pub rx: WakingPipeReceiver,
    /// The transmit side of the pipe.
    pub tx: WakingPipeSender,
}

/// A [`flume::Receiver`] wrapped to support [`AsyncWakeDevice`][netcore::AsyncWakeDevice].
///
/// It wakes the remote [`WakingPipeSender`] when a message is received.
pub struct WakingPipeReceiver {
    rx: flume::Receiver<Bytes>,
    /// [`flume::Receiver`] doesn't expose a way to poll until a value is ready without
    /// consuming it. This holds the consumed value.
    buffered_rx: Option<Bytes>,

    /// The waker that this end of the pipe polls on in `poll_rx`.
    ///
    /// It is woken by the remote (tx) end of the pipe when a packet is sent, i.e. the
    /// readiness state of `poll_rx` changes.
    self_waker: Arc<AtomicWaker>,

    /// The waker for the remote (tx) end of the pipe.
    ///
    /// We wake this when we receive a packet (i.e. make room in the pipe). That only
    /// matters if `rx` is a bounded channel.
    remote_waker: Arc<AtomicWaker>,

    /// The byte budget of this direction of the pipe, if it has one. Every packet taken out of
    /// `rx` gives its length back to it.
    budget: Option<Arc<ByteBudget>>,

    /// The drop count of a lossy direction (see [`WakingPipe::ingress_bounded_lossy_egress`]),
    /// shared with its sender.
    drops: Option<Arc<EgressDrops>>,
}

/// A [`flume::Sender`] that wakes a remote [`WakingPipeReceiver`] when a message is sent.
#[derive(Clone)]
pub struct WakingPipeSender {
    tx: flume::Sender<Bytes>,
    bounded: bool,

    /// The waker this end of the pipe polls on in `poll_tx`.
    ///
    /// It is woken by the remote (rx) end of the pipe when a packet is received, i.e. the
    /// readiness state of `poll_tx` changes.
    ///
    /// This only matters if `self.tx` is a bounded channel, otherwise in the unbounded case
    /// we're always ready to send.
    self_waker: Arc<AtomicWaker>,

    /// The waker for the remote (rx) end of the pipe.
    ///
    /// We wake this when we send a packet.
    remote_waker: Arc<AtomicWaker>,

    /// The byte budget of this direction of the pipe, if it has one. Every packet put into `tx`
    /// charges its length to it.
    budget: Option<Arc<ByteBudget>>,

    /// On lossy egress, every send path drops and counts packets that do not fit.
    lossy: Option<Arc<EgressDrops>>,
    observe_drop: Option<DropObserver>,
}

type DropObserver = Arc<dyn Fn(&[u8]) + Send + Sync>;

impl crate::Netstack<WakingPipeDev> {
    /// Inspect each packet refused by a full lossy output queue. The observer runs
    /// synchronously on the stack task, so it must be cheap and must not block.
    pub fn observe_egress_drops(&mut self, observer: impl Fn(&[u8]) + Send + Sync + 'static) {
        self.dev.pipe.tx.observe_drop = Some(Arc::new(observer));
    }
}

/// Limits for the device-to-caller (egress) direction of
/// [`WakingPipe::ingress_bounded_lossy_egress`].
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct LossyEgress {
    /// The most packets the egress queue holds.
    pub max_packets: usize,
    /// The most bytes the egress queue holds.
    pub max_bytes: usize,
    /// Called once for every packet dropped because the queue was full, as it is dropped. It
    /// runs inside the netstack's poll loop, so it must be cheap and must not block.
    pub on_drop: Option<fn()>,
}

impl LossyEgress {
    /// Limit the queue by both packet count and payload bytes. Set [`on_drop`](Self::on_drop)
    /// to report drops in addition to the per-pipe count.
    pub const fn new(max_packets: usize, max_bytes: usize) -> Self {
        Self {
            max_packets,
            max_bytes,
            on_drop: None,
        }
    }
}

/// The packets dropped by one lossy egress direction.
#[derive(Debug)]
struct EgressDrops {
    count: AtomicUsize,
    on_drop: Option<fn()>,
}

impl EgressDrops {
    fn record(&self) {
        self.count.fetch_add(1, Ordering::Relaxed);
        if let Some(on_drop) = self.on_drop {
            on_drop();
        }
    }
}

/// A cap on the bytes queued in one direction of a [`WakingPipe`], shared by the sender and the
/// receiver of that direction.
///
/// A packet-count bound alone does not cap memory: a packet's buffer is as long as the packet, and
/// what arrives from a peer is not limited to the stack's MTU (a DERP frame carries up to 64 KiB).
#[derive(Debug)]
struct ByteBudget {
    queued: AtomicUsize,
    max: usize,
}

impl ByteBudget {
    /// Charge `len` bytes if that keeps the queue within `max`; report whether it did.
    fn try_charge(&self, len: usize) -> bool {
        self.queued
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |queued| {
                queued.checked_add(len).filter(|&n| n <= self.max)
            })
            .is_ok()
    }

    /// Charge `len` bytes whether or not that exceeds `max`, for the blocking senders, which are
    /// already bounded by the channel's packet count.
    fn charge(&self, len: usize) {
        self.queued.fetch_add(len, Ordering::AcqRel);
    }

    /// Give back `len` bytes previously charged.
    fn release(&self, len: usize) {
        self.queued.fetch_sub(len, Ordering::AcqRel);
    }
}

fn charge(budget: &Option<Arc<ByteBudget>>, len: usize) {
    if let Some(budget) = budget {
        budget.charge(len);
    }
}

fn release(budget: &Option<Arc<ByteBudget>>, len: usize) {
    if let Some(budget) = budget {
        budget.release(len);
    }
}

impl WakingPipe {
    /// Construct a new pipe with the given optional capacity `limit`.
    pub fn new(limit: Option<usize>) -> (Self, Self) {
        if let Some(limit) = limit {
            Self::bounded(limit)
        } else {
            Self::unbounded()
        }
    }

    /// Construct a new unbounded pipe.
    pub fn unbounded() -> (Self, Self) {
        let (pipe1, pipe2) = Pipe::unbounded();

        Self::_new(pipe1, pipe2)
    }

    /// Construct a new pipe that can carry at most `limit` packets.
    pub fn bounded(limit: usize) -> (Self, Self) {
        let (pipe1, pipe2) = Pipe::bounded(limit);

        Self::_new(pipe1, pipe2)
    }

    /// Construct a pipe for a netstack device whose *ingress* is bounded and whose *egress* is not.
    ///
    /// The first end is the device's, the second the caller's. The caller-to-device direction holds
    /// at most `max_packets` packets and `max_bytes` bytes, and
    /// [`try_send`](WakingPipeSender::try_send) refuses a packet that would exceed either — the
    /// shape of a NIC rx ring, which drops when full. The device-to-caller direction stays
    /// unbounded: smoltcp emits through [`TxToken::consume`](smoltcp::phy::TxToken::consume),
    /// which is synchronous and cannot wait, so a full egress queue would stall the stack's poll
    /// loop rather than shed load. [`ingress_bounded_lossy_egress`](Self::ingress_bounded_lossy_egress)
    /// bounds egress by dropping instead.
    pub fn ingress_bounded(max_packets: usize, max_bytes: usize) -> (Self, Self) {
        let (device_tx, from_device) = flume::unbounded();
        Self::with_bounded_ingress(max_packets, max_bytes, device_tx, from_device)
    }

    /// Build a pipe whose caller-to-device direction is bounded as [`ingress_bounded`] describes,
    /// around the given device-to-caller channel.
    ///
    /// [`ingress_bounded`]: Self::ingress_bounded
    fn with_bounded_ingress(
        max_packets: usize,
        max_bytes: usize,
        device_tx: flume::Sender<Bytes>,
        from_device: flume::Receiver<Bytes>,
    ) -> (Self, Self) {
        let (to_device, device_rx) = flume::bounded(max_packets);

        let budget = Arc::new(ByteBudget {
            queued: AtomicUsize::new(0),
            max: max_bytes,
        });

        let (mut device, mut caller) = Self::_new(
            Pipe {
                tx: device_tx,
                rx: device_rx,
            },
            Pipe {
                tx: to_device,
                rx: from_device,
            },
        );
        device.rx.budget = Some(budget.clone());
        caller.tx.budget = Some(budget);

        (device, caller)
    }

    /// Like [`ingress_bounded`](Self::ingress_bounded), but the device-to-caller direction is
    /// bounded too, and it sheds load instead of waiting.
    ///
    /// The egress queue holds at most `egress.max_packets` packets and `egress.max_bytes` bytes.
    /// Both [`TxToken`](smoltcp::phy::TxToken) and direct sends on the device end drop and
    /// count a packet that would exceed either limit (see [`WakingPipeReceiver::dropped_full`]).
    /// Queued packets stay in order. The device stays ready to transmit while connected,
    /// so a full egress queue never stops the netstack from receiving.
    ///
    /// This is Go's `linkEndpoint` outbound queue: `queue.Write` drops the new packet with
    /// `ErrNoBufferSpace` rather than wait, because the reader that drains the queue can be the
    /// one producing the reply (wgengine/netstack/link_endpoint.go:67-85), and `WritePackets`
    /// counts each such drop (link_endpoint.go:408-419).
    pub fn ingress_bounded_lossy_egress(
        max_packets: usize,
        max_bytes: usize,
        egress: LossyEgress,
    ) -> (Self, Self) {
        let (device_tx, from_device) = flume::bounded(egress.max_packets);
        let (mut device, mut caller) =
            Self::with_bounded_ingress(max_packets, max_bytes, device_tx, from_device);

        let budget = Arc::new(ByteBudget {
            queued: AtomicUsize::new(0),
            max: egress.max_bytes,
        });
        let drops = Arc::new(EgressDrops {
            count: AtomicUsize::new(0),
            on_drop: egress.on_drop,
        });
        device.tx.budget = Some(budget.clone());
        device.tx.lossy = Some(drops.clone());
        caller.rx.budget = Some(budget);
        caller.rx.drops = Some(drops);

        (device, caller)
    }

    fn _new(pipe1: Pipe, pipe2: Pipe) -> (Self, Self) {
        let pipe1_rx_waker = Arc::new(AtomicWaker::new());
        let pipe2_rx_waker = Arc::new(AtomicWaker::new());

        let pipe1_tx_waker = Arc::new(AtomicWaker::new());
        let pipe2_tx_waker = Arc::new(AtomicWaker::new());

        (
            Self {
                rx: WakingPipeReceiver {
                    rx: pipe1.rx,
                    buffered_rx: None,
                    self_waker: pipe1_rx_waker.clone(),
                    remote_waker: pipe2_tx_waker.clone(),
                    budget: None,
                    drops: None,
                },
                tx: WakingPipeSender {
                    bounded: pipe1.tx.capacity().is_some(),
                    tx: pipe1.tx,
                    remote_waker: pipe2_rx_waker.clone(),
                    self_waker: pipe1_tx_waker.clone(),
                    budget: None,
                    lossy: None,
                    observe_drop: None,
                },
            },
            Self {
                rx: WakingPipeReceiver {
                    rx: pipe2.rx,
                    buffered_rx: None,
                    self_waker: pipe2_rx_waker,
                    remote_waker: pipe1_tx_waker,
                    budget: None,
                    drops: None,
                },
                tx: WakingPipeSender {
                    bounded: pipe2.tx.capacity().is_some(),
                    tx: pipe2.tx,
                    remote_waker: pipe1_rx_waker,
                    self_waker: pipe2_tx_waker,
                    budget: None,
                    lossy: None,
                    observe_drop: None,
                },
            },
        )
    }
}

impl WakingPipeReceiver {
    /// Receive a packet.
    pub fn recv(&mut self) -> Option<Bytes> {
        if let Some(buf) = self.buffered_rx.take() {
            return Some(buf);
        }

        let ret = self.rx.recv().ok();
        self.taken(ret.as_ref());

        ret
    }

    /// Receive a packet asynchronously.
    pub async fn recv_async(&mut self) -> Option<Bytes> {
        if let Some(buf) = self.buffered_rx.take() {
            return Some(buf);
        }

        let ret = self.rx.recv_async().await.ok();
        self.taken(ret.as_ref());

        ret
    }

    /// Receive a packet if it's possible to do so without blocking.
    pub fn try_recv(&mut self) -> Option<Bytes> {
        if let Some(buf) = self.buffered_rx.take() {
            return Some(buf);
        }

        let ret = self.rx.try_recv().ok();
        self.taken(ret.as_ref());

        ret
    }

    /// How many packets the sender dropped because this direction was full.
    ///
    /// Only a pipe built by [`WakingPipe::ingress_bounded_lossy_egress`] drops packets, on its
    /// egress direction; for every other direction this is always zero. A packet sent after the
    /// receiver is gone is not counted. The count wraps at the native word size.
    pub fn dropped_full(&self) -> u64 {
        self.drops
            .as_ref()
            .map_or(0, |drops| drops.count.load(Ordering::Relaxed) as u64)
    }

    /// Report whether there is a packet ready to be received.
    pub fn rx_ready(&self) -> bool {
        self.buffered_rx.is_some() || !self.rx.is_empty()
    }

    /// Account for a packet just taken out of the channel: give its bytes back to the budget and
    /// wake the sender, which may now have room.
    fn taken(&self, buf: Option<&Bytes>) {
        if let Some(buf) = buf {
            release(&self.budget, buf.len());
        }
        self.remote_waker.wake();
    }
}

impl WakingPipeSender {
    /// Send a packet, blocking until complete.
    /// On lossy egress this drops and counts a packet that does not fit without waiting.
    pub fn send(&self, buf: &[u8]) {
        if self.lossy.is_some() {
            self.try_send(buf);
            return;
        }

        charge(&self.budget, buf.len());
        if let Err(_e) = self.tx.send(Bytes::copy_from_slice(buf)) {
            release(&self.budget, buf.len());
            tracing::warn!("send dropped: remote end of pipe is gone");
            return;
        }

        self.remote_waker.wake();
    }

    /// Send a packet asynchronously.
    /// On lossy egress this drops and counts a packet that does not fit without waiting.
    pub async fn send_async(&self, buf: &[u8]) {
        if self.lossy.is_some() {
            self.try_send(buf);
            return;
        }

        charge(&self.budget, buf.len());
        if let Err(_e) = self.tx.send_async(Bytes::copy_from_slice(buf)).await {
            release(&self.budget, buf.len());
            tracing::warn!("send dropped: remote end of pipe is gone");
            return;
        }

        self.remote_waker.wake();
    }

    /// Send a packet if it's possible to do so without blocking.
    ///
    /// Returns false if the packet would exceed the packet or byte limit. On lossy egress
    /// this also counts the drop. A disconnected receiver is treated as ignoring the packet.
    pub fn try_send(&self, buf: &[u8]) -> bool {
        self.try_send_inner(buf, Bytes::copy_from_slice, true)
    }

    /// Admit a packet without waking the device. Call `notify_receive` before yielding,
    /// returning or waiting, including when some of the batch's packets were refused.
    pub fn try_send_deferred(&self, buf: &[u8]) -> bool {
        self.try_send_inner(buf, Bytes::copy_from_slice, false)
    }

    /// Whether the remote end of the pipe is gone. The `try_send` methods report success then, as
    /// there is nothing to retry, but nobody gets the packet.
    pub fn is_closed(&self) -> bool {
        self.tx.is_disconnected()
    }

    /// Publish receive readiness after synchronous batch admission.
    pub fn notify_receive(&self) {
        self.remote_waker.wake();
    }

    // Defer copying borrowed input until the byte check passes. TX tokens already own
    // their buffer and can freeze it directly. Only a successful enqueue transfers the
    // charge to the receiver.
    fn try_send_inner<B: AsRef<[u8]>>(
        &self,
        packet: B,
        into_bytes: impl FnOnce(B) -> Bytes,
        wake: bool,
    ) -> bool {
        let len = packet.as_ref().len();
        if let Some(budget) = &self.budget
            && !budget.try_charge(len)
        {
            if let Some(drops) = &self.lossy {
                // No channel operation on this path to distinguish shutdown from overflow.
                if self.tx.is_disconnected() {
                    return true;
                }
                if let Some(observe) = &self.observe_drop {
                    observe(packet.as_ref());
                }
                drops.record();
            }
            return false;
        }

        match self.tx.try_send(into_bytes(packet)) {
            Ok(()) => {
                if wake {
                    self.remote_waker.wake();
                }
                true
            }
            Err(flume::TrySendError::Full(packet)) => {
                release(&self.budget, len);
                if let Some(drops) = &self.lossy {
                    if let Some(observe) = &self.observe_drop {
                        observe(&packet);
                    }
                    drops.record();
                }
                false
            }
            Err(flume::TrySendError::Disconnected(..)) => {
                release(&self.budget, len);
                tracing::warn!("send dropped: remote end of pipe is gone");
                true
            }
        }
    }

    /// Report whether we can currently transmit.
    ///
    /// The async driver receives only when it can also transmit. A connected lossy
    /// sender stays ready even at capacity so that a full queue cannot stall input.
    pub fn tx_ready(&self) -> bool {
        if self.lossy.is_some() {
            return !self.tx.is_disconnected();
        }
        !self.bounded || !self.tx.is_full()
    }
}

impl netcore::AsyncWakeDevice for WakingPipeDev {
    #[tracing::instrument(name = "WakingPipeDev::poll_tx", skip_all, level = "trace", ret)]
    fn poll_tx<'cx>(self: Pin<&mut Self>, cx: &mut Context<'cx>) -> Poll<()> {
        self.pipe.tx.self_waker.register(cx.waker());

        if self.pipe.tx.tx_ready() {
            return Poll::Ready(());
        }

        Poll::Pending
    }

    #[tracing::instrument(name = "WakingPipeDev::poll_rx", skip_all, level = "trace", ret)]
    fn poll_rx<'cx>(mut self: Pin<&mut Self>, cx: &mut Context<'cx>) -> Poll<()> {
        self.pipe.rx.self_waker.register(cx.waker());

        if self.pipe.rx.rx_ready() {
            // Check tx readiness so that we return Poll::Ready when Device::receive is actually
            // ready, which only occurs when both TxToken and RxToken can be constructed.
            core::task::ready!(self.as_mut().poll_tx(cx));

            return Poll::Ready(());
        }

        Poll::Pending
    }
}

impl smoltcp::phy::TxToken for &mut WakingPipeSender {
    #[tracing::instrument(
        name = "WakingPipeSender::consume",
        skip_all,
        fields(len),
        level = "trace"
    )]
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut b = BytesMut::zeroed(len);

        let ret = f(&mut b);
        if self.lossy.is_some() {
            self.try_send_inner(b, BytesMut::freeze, true);
            return ret;
        }

        charge(&self.budget, len);
        if self.tx.send(b.freeze()).is_err() {
            release(&self.budget, len);
            tracing::warn!("remote end of dropped on send");
        }

        self.remote_waker.wake();

        ret
    }
}

// Preserve the existing by-value TxToken API while the device borrows its sender.
impl smoltcp::phy::TxToken for WakingPipeSender {
    fn consume<R, F>(mut self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        smoltcp::phy::TxToken::consume(&mut self, len, f)
    }
}

pub struct RxToken(Bytes);

impl smoltcp::phy::RxToken for RxToken {
    #[tracing::instrument(name = "WakingPipeRx::consume", skip_all, level = "trace")]
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

/// Wrapper around [`WakingPipe`] to implement [`smoltcp::phy::Device`].
///
/// Like [`netcore::PipeDev`] except that it implements
/// [`AsyncWakeDevice`][netcore::AsyncWakeDevice].
pub struct WakingPipeDev {
    /// End of a pipe that will be directly connected to the netstack, receiving packets
    /// to be sent and supplying packets to be received.
    pub pipe: WakingPipe,

    /// The type of network frame the pipe will carry.
    ///
    /// For our purposes, this will typically be [`Medium::Ip`].
    pub medium: Medium,
    /// The maximum packet size to be transmitted through the pipe.
    ///
    /// The implementation does not check or limit the actual size of packets flowing
    /// through it, this field is just informational for
    /// [`smoltcp::phy::Device::capabilities`].
    pub mtu: usize,
}

impl smoltcp::phy::Device for WakingPipeDev {
    type RxToken<'a>
        = RxToken
    where
        Self: 'a;

    type TxToken<'a>
        = &'a mut WakingPipeSender
    where
        Self: 'a;

    #[tracing::instrument(skip(self), level = "trace")]
    fn receive(&mut self, timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let _ = timestamp;
        if self.pipe.tx.tx.is_disconnected() {
            return None;
        }

        let b = if let Some(buf) = self.pipe.rx.buffered_rx.take() {
            buf
        } else {
            let buf = self.pipe.rx.rx.try_recv().ok()?;
            release(&self.pipe.rx.budget, buf.len());
            buf
        };

        Some((RxToken(b), &mut self.pipe.tx))
    }

    #[tracing::instrument(skip(self), level = "trace")]
    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if self.pipe.tx.tx.is_disconnected() {
            return None;
        }

        Some(&mut self.pipe.tx)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();

        caps.max_transmission_unit = self.mtu;
        caps.medium = self.medium;
        caps.checksum = ChecksumCapabilities::ignored();

        caps
    }
}

#[cfg(test)]
mod tests {
    /// `try_recv` on an empty pipe returns `None` instead of blocking.
    #[test]
    fn try_recv_does_not_block_on_empty_pipe() {
        let (mut a, b) = WakingPipe::unbounded();
        assert!(a.rx.try_recv().is_none());
        b.tx.send(b"x");
        assert_eq!(a.rx.try_recv().as_deref(), Some(&b"x"[..]));
        assert!(a.rx.try_recv().is_none());
    }

    use netcore::{
        AsyncWakeDevice,
        smoltcp::phy::{Device, RxToken as _, TxToken as _},
    };

    use super::*;

    fn device(pipe: WakingPipe) -> WakingPipeDev {
        WakingPipeDev {
            pipe,
            medium: Medium::Ip,
            mtu: 1280,
        }
    }

    /// Hand the device one packet and report its length, as the netstack's poll loop would.
    fn device_takes(dev: &mut WakingPipeDev) -> Option<usize> {
        let (rx, _tx) = dev.receive(Instant::from_millis(0))?;
        Some(rx.consume(|buf| buf.len()))
    }

    #[test]
    fn observer_sees_only_packets_refused_by_byte_or_packet_limit() {
        let (mut device, caller) =
            WakingPipe::ingress_bounded_lossy_egress(1, 64, LossyEgress::new(1, 4));
        let seen = Arc::new(AtomicUsize::new(0));
        let count = seen.clone();
        device.tx.observe_drop = Some(Arc::new(move |frame| {
            match count.fetch_add(1, Ordering::Relaxed) {
                0 => assert_eq!(frame, b"large"),
                1 => assert_eq!(frame, b"new"),
                _ => panic!("unexpected drop"),
            }
        }));
        assert!(!device.tx.try_send(b"large"));
        assert!(device.tx.try_send(b"x"));
        assert!(!device.tx.try_send(b"new"));
        drop(caller);
        assert!(device.tx.try_send(b"closed"));
        assert_eq!(seen.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn disconnected_egress_refunds_a_charged_token() {
        let (device, caller) =
            WakingPipe::ingress_bounded_lossy_egress(1, 64, LossyEgress::new(1, 64));
        let budget = device.tx.budget.as_ref().unwrap();
        let token = device.tx.clone();
        drop(caller);
        assert_eq!(token.consume(64, |_| 7), 7);
        assert_eq!(budget.queued.load(Ordering::Relaxed), 0);
        assert_eq!(device.tx.lossy.unwrap().count.load(Ordering::Relaxed), 0);
    }

    /// The ingress direction refuses past its packet count, and taking a packet makes room again.
    #[test]
    fn ingress_refuses_past_packet_count() {
        let (dev, caller) = WakingPipe::ingress_bounded(2, usize::MAX);
        let mut dev = device(dev);

        assert!(caller.tx.try_send(&[1]));
        assert!(caller.tx.try_send(&[2]));
        assert!(
            !caller.tx.try_send(&[3]),
            "a third packet overflows the ring"
        );

        assert!(!caller.tx.tx_ready());
        assert_eq!(device_takes(&mut dev), Some(1));
        assert!(caller.tx.tx_ready());
        assert!(caller.tx.try_send(&[4]), "taking a packet frees its slot");
    }

    /// The ingress direction refuses a packet that would exceed its byte budget, even with free
    /// slots, and the device taking a packet gives its bytes back.
    #[test]
    fn ingress_refuses_past_byte_budget() {
        let (dev, caller) = WakingPipe::ingress_bounded(100, 3000);
        let mut dev = device(dev);

        assert!(caller.tx.try_send(&[0; 1000]));
        assert!(caller.tx.try_send(&[0; 1000]));
        assert!(
            !caller.tx.try_send(&[0; 1001]),
            "would be 3001 bytes queued"
        );
        assert!(caller.tx.try_send(&[0; 1000]), "exactly at the budget fits");
        assert!(!caller.tx.try_send(&[0; 1]));

        assert_eq!(device_takes(&mut dev), Some(1000));
        assert!(
            caller.tx.try_send(&[0; 1000]),
            "taking a packet frees its bytes"
        );
        assert!(!caller.tx.try_send(&[0; 1]));
    }

    /// A refused packet charges nothing: refusals on a full ring must not leak budget, or the queue
    /// would eventually refuse everything.
    #[test]
    fn refused_packet_does_not_consume_budget() {
        let (dev, caller) = WakingPipe::ingress_bounded(1, 1000);
        let mut dev = device(dev);

        assert!(caller.tx.try_send(&[0; 10]));
        for _ in 0..1000 {
            assert!(!caller.tx.try_send(&[0; 10]), "the one slot is taken");
        }

        assert_eq!(device_takes(&mut dev), Some(10));
        assert!(
            caller.tx.try_send(&[0; 1000]),
            "the whole budget is free again"
        );
    }

    #[test]
    fn deferred_ingress_wakes_once_and_preserves_queue_limits() {
        struct Count(AtomicUsize);
        impl std::task::Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let (dev, caller) = WakingPipe::ingress_bounded(2, 3);
        let mut dev = device(dev);
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut dev).poll_rx(&mut cx).is_pending());
        assert!(caller.tx.try_send_deferred(&[1]));
        assert!(caller.tx.try_send_deferred(&[2, 3]));
        assert!(!caller.tx.try_send_deferred(&[4]));
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
        caller.tx.notify_receive();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert_eq!(dev.pipe.rx.try_recv().unwrap().as_ref(), &[1]);
        assert_eq!(dev.pipe.rx.try_recv().unwrap().as_ref(), &[2, 3]);
        assert!(caller.tx.try_send_deferred(&[0; 3]), "all budget returned");
        caller.tx.notify_receive();
    }

    /// The egress direction stays unbounded: smoltcp's `TxToken::consume` cannot wait, so a bounded
    /// egress would block the stack's poll loop. Emitting far past the ingress limits must neither
    /// block nor drop.
    #[test]
    fn egress_is_not_bounded() {
        let (dev, mut caller) = WakingPipe::ingress_bounded(2, 100);
        let mut dev = device(dev);

        for i in 0..1000u32 {
            let tx = dev
                .transmit(Instant::from_millis(0))
                .expect("egress is always ready");
            tx.consume(1280, |buf| buf[..4].copy_from_slice(&i.to_be_bytes()));
        }

        assert!(dev.pipe.tx.tx_ready(), "unbounded egress is always ready");
        for i in 0..1000u32 {
            let buf = caller.rx.recv().expect("every emitted packet is delivered");
            assert_eq!(buf.len(), 1280);
            assert_eq!(buf[..4], i.to_be_bytes());
        }
    }
}

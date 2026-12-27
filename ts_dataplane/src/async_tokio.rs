//! The packet processing dataplane, as a tokio task.

use std::{
    collections::HashMap,
    convert::Infallible,
    net::IpAddr,
    ops::DerefMut,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::sync::{Mutex, mpsc, oneshot};
use ts_packet::PacketMut;
use ts_transport::{OverlayTransportId, Path, PeerId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

use crate::{EventResult, InboundResult, OutboundResult, drop_oldest, packet_queue};

/// Depth of the bounded overlay-to-dataplane input queue: one queued batch, matching Go's
/// single-slot injection queue (`net/tstun/wrap.go:313`).
pub const BOUNDED_OVERLAY_INPUT_CAPACITY: usize = 1;

/// The most memory, in bytes, that packets from the underlay transports hold while they wait for the
/// data plane. All transports share it.
///
/// The data plane waits for no consumer, so this holds only what arrives while it is busy: about 2800
/// packets of 1500 bytes. What does not fit waits in the kernel's socket buffer or at the DERP server,
/// as in Go. The number is ours. Go v1.106.8 counts batches of packets: `min(1024, GOMAXPROCS * 4)` in
/// one queue for all peers and as many in one for each peer (`wgengine/wgcfg/mem_notios.go:34-41`,
/// wireguard-go `device/device.go:565`, `device/peer.go:331`).
pub const UNDERLAY_INPUT_BYTES: usize = 4 << 20;

/// The most memory, in bytes, that decrypted packets hold while one overlay transport does not take
/// them. Every transport has its own share.
///
/// The number is ours, and so is the drop. In Go v1.106.8 a slow TUN device fills the queue of the peer
/// that sends. Then the routine that reads that receive path waits (wireguard-go `device/peer.go:443`),
/// and with it every peer whose packets arrive on the same path. The kernel holds up to
/// `socketBufferSize` = 7 MiB (`wgengine/magicsock/magicsock.go:90`). This is no less than that.
pub const OVERLAY_OUTPUT_BYTES: usize = 8 << 20;

/// Queue for packets leaving the data plane "up" into an overlay transport.
pub type DataplaneToOverlay = mpsc::UnboundedSender<Vec<PacketMut>>;

/// Bounded queue for packets entering the data plane "down" from a runtime overlay transport.
pub type BoundedDataplaneToOverlay = mpsc::Sender<Vec<PacketMut>>;

/// Queue for packets entering the data plane "down" from an overlay transport.
///
/// It holds at most [`OVERLAY_OUTPUT_BYTES`]. The data plane does not wait for the reader. It drops
/// what does not fit, because the other transports, the handshakes and the timers need it too.
pub type DataplaneFromOverlay = packet_queue::Receiver<Vec<PacketMut>>;

/// Queue for packets leaving the data plane "down" into an underlay transport.
pub type DataplaneToUnderlay = mpsc::UnboundedSender<(PeerId, Vec<PacketMut>)>;

/// Queue for packets entering the data plane "up" from an underlay transport.
pub type DataplaneFromUnderlay = mpsc::UnboundedReceiver<(PeerId, Vec<PacketMut>)>;

/// Bounded queue for cookie replies to UDP paths ([`DataPlane::install_cookie_reply_sink`]).
pub type CookieReplySink = mpsc::Sender<(Path, PacketMut)>;

/// Key binding an in-flight TSMP ping waiter to its authenticated peer, both endpoints, and
/// token.
type TsmpWaiterKey = (PeerId, IpAddr, IpAddr, [u8; 8]);
type TsmpWaiterMap =
    std::sync::Mutex<HashMap<TsmpWaiterKey, (u64, oneshot::Sender<ts_packet::tsmp::TsmpPong>)>>;
/// Key binding an in-flight ICMP echo ping waiter to its authenticated peer, both endpoints,
/// `(id, seq)`, and random payload token.
type IcmpWaiterKey = (PeerId, IpAddr, IpAddr, u16, u16, [u8; 8]);
type IcmpWaiterMap = std::sync::Mutex<HashMap<IcmpWaiterKey, (u64, oneshot::Sender<()>)>>;

/// Waiter for an in-flight TSMP ping ([`DataPlane::register_tsmp_ping`]).
///
/// Holds a [`Weak`] reference to the dataplane's waiter table so dropping [`DataPlane`]
/// immediately drops all pending senders and wakes every waiter. Dropping this handle
/// removes only its own registration token, so a later registration under the same key is never
/// evicted.
pub struct TsmpPingWaiter {
    waiters: Weak<TsmpWaiterMap>,
    count: Weak<AtomicUsize>,
    key: TsmpWaiterKey,
    token: u64,
    rx: oneshot::Receiver<ts_packet::tsmp::TsmpPong>,
}

impl TsmpPingWaiter {
    /// Await the matching TSMP pong, bounded by `timeout`.
    pub async fn wait(mut self, timeout: Duration) -> Option<ts_packet::tsmp::TsmpPong> {
        match tokio::time::timeout(timeout, &mut self.rx).await {
            Ok(Ok(pong)) => Some(pong),
            _ => None,
        }
    }
}

impl Drop for TsmpPingWaiter {
    fn drop(&mut self) {
        if let Some(waiters) = self.waiters.upgrade()
            && let Ok(mut map) = waiters.lock()
        {
            let removed = matches!(map.get(&self.key), Some((t, _)) if *t == self.token)
                && map.remove(&self.key).is_some();
            drop(map);
            if removed && let Some(count) = self.count.upgrade() {
                count.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

/// Waiter for an in-flight ICMPv4/ICMPv6 echo ping ([`DataPlane::register_icmp_ping`]).
///
/// Holds a [`Weak`] reference to the dataplane's waiter table so dropping [`DataPlane`]
/// immediately drops all pending senders and wakes every waiter. Dropping this handle
/// removes only its own registration token.
pub struct IcmpPingWaiter {
    waiters: Weak<IcmpWaiterMap>,
    count: Weak<AtomicUsize>,
    key: IcmpWaiterKey,
    token: u64,
    rx: oneshot::Receiver<()>,
}

impl IcmpPingWaiter {
    /// Await the matching ICMP echo reply, bounded by `timeout`. Returns `true` if the reply
    /// arrived before `timeout`.
    pub async fn wait(mut self, timeout: Duration) -> bool {
        matches!(
            tokio::time::timeout(timeout, &mut self.rx).await,
            Ok(Ok(()))
        )
    }
}

impl Drop for IcmpPingWaiter {
    fn drop(&mut self) {
        if let Some(waiters) = self.waiters.upgrade()
            && let Ok(mut map) = waiters.lock()
        {
            let removed = matches!(map.get(&self.key), Some((t, _)) if *t == self.token)
                && map.remove(&self.key).is_some();
            drop(map);
            if removed && let Some(count) = self.count.upgrade() {
                count.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

/// A disco key a peer advertised over TSMP, paired with the WireGuard peer that sent it. See
/// [`crate::InboundResult::learned_disco_keys`].
pub type LearnedDiscoKey = (PeerId, ts_packet::tsmp::DiscoKeyAdvertisement);

/// Sink the data plane writes TSMP-learned peer disco keys to, installed by the embedder with
/// [`DataPlane::install_disco_key_sink`]. Go's `tstun.Wrapper` publishes the equivalent event on
/// its event bus for `wgengine` to consume.
pub type DataplaneToDiscoKeySink = mpsc::UnboundedSender<LearnedDiscoKey>;

/// Read end of a [`DataplaneToDiscoKeySink`].
pub type DiscoKeysFromDataplane = mpsc::UnboundedReceiver<LearnedDiscoKey>;

// TODO: wire in overlay/underlay transport traits

/// Packets that an underlay transport received from a peer, and the way they came.
pub type ReceivedFromPeer = (PeerId, Path, Vec<PacketMut>);

/// A function that takes the disco keys that peers advertise ([`DataPlane::install_disco_key_hook`]).
pub type DiscoKeyHook = Arc<dyn Fn(LearnedDiscoKey) + Send + Sync>;

/// The queue for packets that one underlay transport received. All transports share its room
/// ([`UNDERLAY_INPUT_BYTES`]).
///
/// A transport that reads a network connection uses [`send_when_room`](Self::send_when_room) and
/// reads on when it returns. Then the kernel or the DERP server holds what does not fit, as in Go.
#[derive(Debug, Clone)]
pub struct UnderlaySender {
    tx: packet_queue::Sender<ReceivedFromPeer>,
    transport: UnderlayTransportId,
}

impl UnderlaySender {
    /// Queue packets from `peer`. The transport itself authenticates the peer, as DERP does.
    ///
    /// This does not wait: it drops the packets that there is no room for, and counts them in the
    /// metric `dataplane_underlay_queue_full_dropped_packets`.
    pub fn send(
        &self,
        (peer, packets): (PeerId, Vec<PacketMut>),
    ) -> Result<(), mpsc::error::SendError<ReceivedFromPeer>> {
        self.send_with_path(peer, None, packets)
    }

    /// Queue packets from `peer` that took `path`. `None` is for a transport that authenticates the
    /// peer itself ([`Self::send`]). This does not wait, as [`Self::send`].
    pub fn send_with_path(
        &self,
        peer: PeerId,
        path: Option<Path>,
        packets: Vec<PacketMut>,
    ) -> Result<(), mpsc::error::SendError<ReceivedFromPeer>> {
        let path = path.unwrap_or(Path::Authenticated(self.transport));
        let dropped = self.tx.try_send((peer, path, packets))?;
        if dropped > 0 {
            metric_underlay_queue_full_dropped().add(dropped as i64);
            tracing::trace!(%peer, dropped, "data plane input full, dropped packets");
        }
        Ok(())
    }

    /// Queue the packets from `peer` that there is room for now, and return the others, to give to
    /// [`send_when_room`](Self::send_when_room). Does not wait. Fails if the data plane has gone away.
    pub fn send_what_fits(
        &self,
        peer: PeerId,
        path: Option<Path>,
        packets: Vec<PacketMut>,
    ) -> Result<Vec<PacketMut>, mpsc::error::SendError<ReceivedFromPeer>> {
        let path = path.unwrap_or(Path::Authenticated(self.transport));
        let rest = self.tx.send_what_fits((peer, path, packets))?;
        Ok(rest.map_or_else(Vec::new, |(_, _, rest)| rest))
    }

    /// Queue packets from `peer` that took `path`, and wait while there is no room for them. Senders
    /// that wait take turns. Fails if the data plane has gone away, also while this waits.
    ///
    /// Poll the future until it is ready, and hold no lock that the data plane needs meanwhile: the
    /// other transports wait behind this one. If it is dropped before, the packets can be lost.
    pub async fn send_when_room(
        &self,
        peer: PeerId,
        path: Option<Path>,
        packets: Vec<PacketMut>,
    ) -> Result<(), mpsc::error::SendError<ReceivedFromPeer>> {
        let path = path.unwrap_or(Path::Authenticated(self.transport));
        self.tx.send((peer, path, packets)).await
    }

    /// Whether the data plane has gone away.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// A sender with its receiver, for a test of what sends.
    #[doc(hidden)]
    pub fn for_test() -> (Self, packet_queue::Receiver<ReceivedFromPeer>) {
        let (tx, rx) = packet_queue::channel(UNDERLAY_INPUT_BYTES);
        let transport = UnderlayTransportId(0);
        (Self { tx, transport }, rx)
    }
}

/// Packets from underlay transports that [`UnderlaySender::send`] dropped because there was no room.
fn metric_underlay_queue_full_dropped() -> &'static ts_metrics::Metric {
    static M: OnceLock<&'static ts_metrics::Metric> = OnceLock::new();
    M.get_or_init(|| {
        ts_metrics::Metric::new_counter("dataplane_underlay_queue_full_dropped_packets")
    })
}

/// Decrypted packets dropped because their overlay transport did not take the ones before them.
fn metric_overlay_queue_full_dropped() -> &'static ts_metrics::Metric {
    static M: OnceLock<&'static ts_metrics::Metric> = OnceLock::new();
    M.get_or_init(|| {
        ts_metrics::Metric::new_counter("dataplane_overlay_queue_full_dropped_packets")
    })
}

/// Transforms packets to make tailscale happen.
pub struct DataPlane {
    core_state: Mutex<CoreState>,
    poll_state: Mutex<PollState>,

    transports_changed: tokio::sync::Notify,

    underlay_down: packet_queue::Sender<ReceivedFromPeer>,
    overlay_up: DataplaneToOverlay,
    bounded_overlay_up: BoundedDataplaneToOverlay,

    next_underlay_transport: AtomicU32,
    next_overlay_transport: AtomicU32,

    /// Waiters for in-flight TSMP pings, keyed by `(peer_id, expected_src, expected_dst, data)`.
    tsmp_waiters: Arc<TsmpWaiterMap>,
    tsmp_waiter_count: Arc<AtomicUsize>,
    /// Waiters for in-flight ICMPv4/ICMPv6 echo pings, keyed by
    /// `(peer_id, expected_src, expected_dst, id, seq, payload_token)`.
    icmp_waiters: Arc<IcmpWaiterMap>,
    icmp_waiter_count: Arc<AtomicUsize>,
    next_waiter_token: AtomicU64,
}

/// The queue towards one underlay transport.
enum UnderlayQueue {
    Unbounded(DataplaneToUnderlay),
    DropOldest(drop_oldest::Sender<PeerId, PacketMut>),
}

impl UnderlayQueue {
    /// Queue a batch. Returns whether the transport is still there.
    fn send(&self, batch: (PeerId, Vec<PacketMut>)) -> bool {
        match self {
            Self::Unbounded(tx) => tx.send(batch).is_ok(),
            Self::DropOldest(tx) => match tx.send(batch) {
                Ok(dropped) => {
                    if dropped > 0 {
                        tracing::trace!(dropped, "underlay queue full, dropped its oldest packets");
                    }
                    true
                }
                Err(_) => false,
            },
        }
    }
}

struct CoreState {
    /// The synchronous core of the data plane.
    sync: crate::DataPlane,

    /// Queues to write packets to overlay transports.
    overlay_transports: HashMap<OverlayTransportId, packet_queue::Sender<Vec<PacketMut>>>,
    /// Queues to write packets to underlay transports.
    underlay_transports: HashMap<UnderlayTransportId, UnderlayQueue>,

    /// Where TSMP-learned peer disco keys go, if anyone is listening. `None` (the default) simply
    /// discards them: parsing still happens and the advertisement packets are still dropped, so an
    /// embedder that does not wire a sink is not left delivering TSMP control messages to its
    /// local stack.
    disco_key_sink: Option<DiscoKeyHook>,

    /// Where the cookie replies for UDP paths go. `None` drops them.
    cookie_reply_sink: Option<CookieReplySink>,
}

/// State that must be held during async polling.
struct PollState {
    /// Queue for packets entering the data plane ("coming down") from overlay transports.
    from_overlay: mpsc::UnboundedReceiver<Vec<PacketMut>>,
    /// Bounded queue for packets entering the data plane from runtime overlay transports.
    from_overlay_bounded: mpsc::Receiver<Vec<PacketMut>>,
    /// Queue for packets entering the data plane ("coming up") from underlay transports.
    from_underlay: packet_queue::Receiver<ReceivedFromPeer>,
}

impl DataPlane {
    /// Create a new data plane for a wireguard node key.
    ///
    /// The caller must configure overlay/underlay output queues for the data plane to be useful,
    /// otherwise all it can do is drop packets.
    pub fn new(my_key: NodeKeyPair) -> Self {
        let (overlay_up, overlay_down) = mpsc::unbounded_channel();
        let (bounded_overlay_up, bounded_overlay_down) =
            mpsc::channel(BOUNDED_OVERLAY_INPUT_CAPACITY);
        let (underlay_down, underlay_up) = packet_queue::channel(UNDERLAY_INPUT_BYTES);
        // Register before the first packet so zero is visible and drops never lock the registry.
        metric_underlay_queue_full_dropped();
        metric_overlay_queue_full_dropped();

        let mut sync = crate::DataPlane::new(my_key);
        let tsmp_waiters: Arc<TsmpWaiterMap> = Default::default();
        let tsmp_waiter_count = Arc::new(AtomicUsize::new(0));
        let tsmp_hook_waiters = Arc::downgrade(&tsmp_waiters);
        let tsmp_hook_count = Arc::clone(&tsmp_waiter_count);
        sync.tsmp_pong_hook = Some(Arc::new(move |peer_id, pong| {
            if tsmp_hook_count.load(Ordering::Relaxed) == 0 {
                return;
            }
            if let Some(waiters) = tsmp_hook_waiters.upgrade()
                && let Ok(mut map) = waiters.lock()
                && let Some((_, tx)) = map.remove(&(peer_id, pong.src, pong.dst, pong.data))
            {
                tsmp_hook_count.fetch_sub(1, Ordering::Relaxed);
                let _ = tx.send(pong);
            }
        }));

        let icmp_waiters: Arc<IcmpWaiterMap> = Default::default();
        let icmp_waiter_count = Arc::new(AtomicUsize::new(0));
        let icmp_hook_waiters = Arc::downgrade(&icmp_waiters);
        let icmp_hook_count = Arc::clone(&icmp_waiter_count);
        sync.icmp_waiter_count = Some(Arc::clone(&icmp_waiter_count));
        sync.icmp_echo_response_hook =
            Some(Arc::new(move |peer_id, src, dst, id, seq, payload| {
                if icmp_hook_count.load(Ordering::Relaxed) == 0 {
                    return false;
                }
                let Ok(token): Result<[u8; 8], _> = payload.try_into() else {
                    return false;
                };
                if let Some(waiters) = icmp_hook_waiters.upgrade()
                    && let Ok(mut map) = waiters.lock()
                    && let Some((_, tx)) = map.remove(&(peer_id, src, dst, id, seq, token))
                {
                    icmp_hook_count.fetch_sub(1, Ordering::Relaxed);
                    let _ = tx.send(());
                    return true;
                }
                false
            }));

        Self {
            underlay_down,
            overlay_up,
            bounded_overlay_up,

            next_overlay_transport: Default::default(),
            next_underlay_transport: Default::default(),

            transports_changed: tokio::sync::Notify::new(),

            tsmp_waiters,
            tsmp_waiter_count,
            icmp_waiters,
            icmp_waiter_count,
            next_waiter_token: AtomicU64::new(1),

            core_state: Mutex::new(CoreState {
                sync,
                overlay_transports: Default::default(),
                underlay_transports: Default::default(),
                disco_key_sink: None,
                cookie_reply_sink: None,
            }),

            poll_state: Mutex::new(PollState {
                from_overlay: overlay_down,
                from_overlay_bounded: bounded_overlay_down,
                from_underlay: underlay_up,
            }),
        }
    }

    /// Allocate a new underlay transport.
    pub async fn new_underlay_transport(
        &self,
    ) -> (UnderlayTransportId, DataplaneFromUnderlay, UnderlaySender) {
        let (tx, rx) = mpsc::unbounded_channel();
        let id = self
            .register_underlay_transport(UnderlayQueue::Unbounded(tx))
            .await;
        (id, rx, self.underlay_sender(id))
    }

    /// Allocate a new underlay transport whose queue keeps only the newest `limit` packets while
    /// the transport is not taking them. For a transport that can be unable to send for a long
    /// time, such as a DERP region that is being dialed.
    pub async fn new_drop_oldest_underlay_transport(
        &self,
        limit: usize,
    ) -> (
        UnderlayTransportId,
        drop_oldest::Receiver<PeerId, PacketMut>,
        UnderlaySender,
    ) {
        let (tx, rx) = drop_oldest::channel(limit);
        let id = self
            .register_underlay_transport(UnderlayQueue::DropOldest(tx))
            .await;
        (id, rx, self.underlay_sender(id))
    }

    fn underlay_sender(&self, transport: UnderlayTransportId) -> UnderlaySender {
        UnderlaySender {
            tx: self.underlay_down.clone(),
            transport,
        }
    }

    async fn register_underlay_transport(&self, queue: UnderlayQueue) -> UnderlayTransportId {
        let id = self
            .next_underlay_transport
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();
        self.core_state
            .lock()
            .await
            .underlay_transports
            .insert(id, queue);
        self.transports_changed.notify_waiters();
        id
    }

    async fn register_overlay_transport(&self) -> (OverlayTransportId, DataplaneFromOverlay) {
        let id = self
            .next_overlay_transport
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        let (tx, rx) = packet_queue::channel(OVERLAY_OUTPUT_BYTES);

        {
            let mut rest = self.core_state.lock().await;
            rest.overlay_transports.insert(id, tx);
        }

        self.transports_changed.notify_waiters();

        (id, rx)
    }

    /// Allocate a new overlay transport.
    pub async fn new_overlay_transport(
        &self,
    ) -> (OverlayTransportId, DataplaneToOverlay, DataplaneFromOverlay) {
        let (id, rx) = self.register_overlay_transport().await;
        (id, self.overlay_up.clone(), rx)
    }

    /// Allocate a new overlay transport whose outbound queue into the data plane is bounded.
    ///
    /// Existing embedders that call [`new_overlay_transport`](Self::new_overlay_transport) keep
    /// their unbounded sender. The runtime uses this bounded input so a stalled dataplane applies
    /// backpressure instead of absorbing overlay batches without limit
    /// (Go `net/tstun/wrap.go:313,494-523`).
    pub async fn new_bounded_overlay_transport(
        &self,
    ) -> (
        OverlayTransportId,
        BoundedDataplaneToOverlay,
        DataplaneFromOverlay,
    ) {
        let (id, rx) = self.register_overlay_transport().await;
        (id, self.bounded_overlay_up.clone(), rx)
    }

    /// Install (`Some`) or clear (`None`) the sink that receives peer disco keys learned from TSMP
    /// disco-key advertisements (Go `packet.TSMPDiscoKeyAdvertisement`).
    ///
    /// Install this before [`run`](Self::run) starts: an advertisement arrives immediately after a
    /// WireGuard session is established, so a sink installed later can miss the first one.
    ///
    /// Drain this unbounded sink promptly or use [`install_disco_key_hook`](Self::install_disco_key_hook).
    pub async fn install_disco_key_sink(&self, sink: Option<DataplaneToDiscoKeySink>) {
        let hook = sink.map(|sink| -> DiscoKeyHook {
            Arc::new(move |learned| {
                // A closed sink means the consumer is gone (runtime shutting down); the key is
                // simply not learned, which is the same position we were in before this existed.
                if sink.send(learned).is_err() {
                    tracing::debug!("disco key sink closed; dropping TSMP disco-key advertisement");
                }
            })
        });
        self.install_disco_key_hook(hook).await;
    }

    /// Install (`Some`) or clear (`None`) a function that gets each peer disco key learned from a TSMP
    /// disco-key advertisement. It replaces a sink from
    /// [`install_disco_key_sink`](Self::install_disco_key_sink), and the reverse.
    ///
    /// The data plane calls it between packets, so it must not block. When coalescing advertisements,
    /// keep the last two distinct keys per peer to distinguish a rotation from a duplicate.
    pub async fn install_disco_key_hook(&self, hook: Option<DiscoKeyHook>) {
        self.core_state.lock().await.disco_key_sink = hook;
    }

    /// Install (`Some`) or clear (`None`) the sink for cookie replies to a handshake message that came
    /// on a [`Path::Direct`] or [`Path::PeerRelay`]. Whoever reads it sends each reply to the address
    /// in its path and nowhere else.
    ///
    /// Replies for a [`Path::Authenticated`] go to that transport and need no sink.
    pub async fn install_cookie_reply_sink(&self, sink: Option<CookieReplySink>) {
        self.core_state.lock().await.cookie_reply_sink = sink;
    }

    /// Run the data plane forever, moving packets from the input queues to output queues.
    pub async fn run(&self) -> Infallible {
        loop {
            self.step().await;
        }
    }

    /// Run the data plane for a single step.
    #[tracing::instrument(level = "trace", skip_all)]
    pub async fn step(&self) {
        enum SelectResult {
            OverlayDown(Vec<PacketMut>),
            UnderlayUp((PeerId, Path), Vec<PacketMut>),
            TransportsChanged,
            Event,
        }

        // process in two phases:
        //
        // - SELECT: wait for underlying i/o or timer to make progress: don't lock the
        //      user-modifiable (core) state. self.transports_changed is used to break out of this
        //      state if the caller changes the underlying transports
        // - UPDATE: lock the user-modifiable state and actually write out the packets produced
        //      in the SELECT phase (if any)
        //
        // designed this way to ensure that users can add and remove transports at any time without
        // having to wait for the network or a timer to make progress (which may never happen)

        let select_result = {
            let next_event = {
                let state = self.core_state.lock().await;
                state.sync.next_event()
            };

            let mut poll_state = self.poll_state.lock().await;

            let PollState {
                from_overlay: overlay_down,
                from_overlay_bounded: overlay_down_bounded,
                from_underlay: underlay_up,
            } = &mut *poll_state;

            tokio::select! {
                overlay_pkts = overlay_down.recv() => {
                    let overlay_pkts = overlay_pkts.unwrap();
                    tracing::trace!(n_overlay_pkts = overlay_pkts.len());

                    SelectResult::OverlayDown(overlay_pkts)
                }

                overlay_pkts = overlay_down_bounded.recv() => {
                    let overlay_pkts = overlay_pkts.unwrap();
                    tracing::trace!(n_overlay_pkts = overlay_pkts.len());

                    SelectResult::OverlayDown(overlay_pkts)
                }

                underlay_pkts = underlay_up.recv() => {
                    let (peer_id, path, underlay_pkts) = underlay_pkts.unwrap();
                    tracing::trace!(%peer_id, n_underlay_pkts = underlay_pkts.len());

                    SelectResult::UnderlayUp((peer_id, path), underlay_pkts)
                }

                _ = self.transports_changed.notified() => {
                    tracing::trace!("transports changed");

                    SelectResult::TransportsChanged
                }

                _ = sleep_until_event(next_event.map(Into::into)) => {
                    tracing::trace!("event");

                    SelectResult::Event
                }
            }
        };

        let mut core = self.core_state.lock().await;

        let mut learned_disco_keys = Vec::new();
        let mut cookie_replies = Vec::new();

        let (to_peers, to_local) = match select_result {
            SelectResult::OverlayDown(overlay_down) => {
                let OutboundResult { to_peers, loopback } =
                    core.sync.process_outbound(overlay_down);

                (Some(to_peers), Some(loopback))
            }
            SelectResult::UnderlayUp(from, underlay_up) => {
                let InboundResult {
                    to_local,
                    to_peers,
                    cookie_replies: replies,
                    learned_disco_keys: learned,
                    // Peers' TSMP rejected-connection messages are logged (at `debug!` — the
                    // record is peer-supplied and unmatched, so it must not be able to drive an
                    // operator's default-level log) and dropped by the filter step that parses
                    // them; nothing in this task has a flow table to match them against, so there
                    // is no second consumer here yet.
                    rejected_flows: _,
                } = core.sync.process_inbound_from(Some(from), underlay_up);

                learned_disco_keys = learned;
                cookie_replies = replies;

                (Some(to_peers), Some(to_local))
            }
            SelectResult::Event => {
                let EventResult { to_peers } = core.sync.process_events();
                (Some(to_peers), None)
            }
            SelectResult::TransportsChanged => (None, None),
        };

        dispatch(&core, to_peers, to_local, learned_disco_keys).await;
        send_cookie_replies(&core, cookie_replies).await;
    }

    /// Register a waiter for a TSMP pong authenticated from `peer_id` with `pong.src == expected_src`,
    /// `pong.dst == expected_dst`, and `pong.data == data`.
    ///
    /// Register before calling [`inject_outbound`](Self::inject_outbound) so a fast pong cannot
    /// race ahead of registration. Dropping the returned [`TsmpPingWaiter`] frees only its own
    /// registration token, and dropping this [`DataPlane`] immediately wakes the waiter.
    #[doc(hidden)]
    pub fn register_tsmp_ping(
        &self,
        peer_id: PeerId,
        expected_src: IpAddr,
        expected_dst: IpAddr,
        data: [u8; 8],
    ) -> TsmpPingWaiter {
        let (tx, rx) = oneshot::channel();
        let key = (peer_id, expected_src, expected_dst, data);
        let token = self.next_waiter_token.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.tsmp_waiters.lock()
            && map.insert(key, (token, tx)).is_none()
        {
            self.tsmp_waiter_count.fetch_add(1, Ordering::Relaxed);
        }
        TsmpPingWaiter {
            waiters: Arc::downgrade(&self.tsmp_waiters),
            count: Arc::downgrade(&self.tsmp_waiter_count),
            key,
            token,
            rx,
        }
    }

    /// Whether the TSMP ping waiter registry is empty. Test-observability only.
    #[doc(hidden)]
    pub fn tsmp_waiters_is_empty(&self) -> bool {
        self.tsmp_waiters
            .lock()
            .map(|m| m.is_empty())
            .unwrap_or(true)
    }

    /// Install a callback invoked when the dataplane automatically injects an outbound TSMP pong
    /// (Go `net/tstun/wrap.go:1154`).
    #[doc(hidden)]
    pub async fn set_activity_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        self.core_state.lock().await.sync.set_activity_hook(hook);
    }

    /// Register a waiter for an ICMPv4/ICMPv6 echo reply authenticated from `peer_id` matching
    /// `(expected_src, expected_dst, id, seq, payload_token)`.
    ///
    /// Register before calling [`inject_outbound`](Self::inject_outbound). Dropping the returned
    /// [`IcmpPingWaiter`] removes only its own token, and dropping this [`DataPlane`] immediately
    /// wakes the waiter.
    #[doc(hidden)]
    pub fn register_icmp_ping(
        &self,
        peer_id: PeerId,
        expected_src: IpAddr,
        expected_dst: IpAddr,
        id: u16,
        seq: u16,
        payload_token: [u8; 8],
    ) -> IcmpPingWaiter {
        let (tx, rx) = oneshot::channel();
        let key = (peer_id, expected_src, expected_dst, id, seq, payload_token);
        let token = self.next_waiter_token.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.icmp_waiters.lock()
            && map.insert(key, (token, tx)).is_none()
        {
            self.icmp_waiter_count.fetch_add(1, Ordering::Relaxed);
        }
        IcmpPingWaiter {
            waiters: Arc::downgrade(&self.icmp_waiters),
            count: Arc::downgrade(&self.icmp_waiter_count),
            key,
            token,
            rx,
        }
    }

    /// Whether the ICMP ping waiter registry is empty. Test-observability only.
    #[doc(hidden)]
    pub fn icmp_waiters_is_empty(&self) -> bool {
        self.icmp_waiters
            .lock()
            .map(|m| m.is_empty())
            .unwrap_or(true)
    }

    /// Inject an engine-generated outbound IP packet (such as a TSMP ping or ICMP echo request)
    /// directly into WireGuard routing (Go `tstun.Wrapper.InjectOutbound`).
    #[doc(hidden)]
    pub async fn inject_outbound(&self, packet: PacketMut) {
        let mut core = self.core_state.lock().await;
        let OutboundResult { to_peers, loopback } = core.sync.inject_outbound(packet);
        dispatch(&core, Some(to_peers), Some(loopback), Vec::new()).await;
        drop(core);
        self.transports_changed.notify_one();
    }

    /// Process WireGuard packets an underlay received from a source it could not attribute to
    /// any peer, deliver what they produce like any other inbound batch, and return the peers
    /// whose packets authenticated ([`crate::DataPlane::process_unattributed`]).
    pub async fn process_unattributed(&self, packets: Vec<PacketMut>) -> Vec<PeerId> {
        let mut core = self.core_state.lock().await;
        let (
            InboundResult {
                to_local,
                to_peers,
                // A source that nobody knows gets no cookie.
                cookie_replies: _,
                learned_disco_keys,
                rejected_flows: _,
            },
            authenticated,
        ) = core.sync.process_unattributed(packets);
        dispatch(&core, Some(to_peers), Some(to_local), learned_disco_keys).await;
        drop(core);
        // The tunnel may have scheduled a timer earlier than the one the run loop sleeps on. Wake it
        // with a stored permit: the loop reads its deadline before it waits on this notification,
        // so a `notify_waiters` landing in between would be lost until the old deadline.
        self.transports_changed.notify_one();
        authenticated
    }

    /// Send already encrypted packets to `peer` over its DERP transport
    /// ([`crate::DataPlane::derp_routes`]). Returns whether the peer has one.
    ///
    /// For packets another transport accepted but could not send because the peer's trusted path
    /// lapsed between the route decision and the send: Go chooses DERP for that very send
    /// (`wgengine/magicsock/endpoint.go:635-652`). A retried handshake that was copied to DERP when
    /// it was routed is not sent again.
    pub async fn send_via_derp(&self, peer: PeerId, mut packets: Vec<PacketMut>) -> bool {
        let core = self.core_state.lock().await;
        let Some(&derp) = core.sync.derp_routes.get(&peer) else {
            return false;
        };
        let copied = core.sync.copied_retries.get(&peer);
        packets.retain(|p| !copied.is_some_and(|c| c.contains(p)));
        if !packets.is_empty() {
            write_to_underlay(&core, [((derp, peer), packets)]).await;
        }
        true
    }

    /// Get a mutable reference to the inner [`crate::DataPlane`].
    ///
    /// Primarily intended for mutating the routing tables.
    ///
    /// The returned value is a mutex guard, so limit how long it's held.
    pub async fn inner(&self) -> impl DerefMut<Target = crate::DataPlane> {
        let core = self.core_state.lock().await;
        tokio::sync::MutexGuard::map(core, |x| &mut x.sync)
    }
}

/// Write one step's results to the transports and the disco-key sink.
async fn dispatch(
    core: &CoreState,
    to_peers: Option<HashMap<(UnderlayTransportId, PeerId), Vec<PacketMut>>>,
    to_local: Option<HashMap<OverlayTransportId, Vec<PacketMut>>>,
    learned_disco_keys: Vec<LearnedDiscoKey>,
) {
    if let Some(to_peers) = to_peers {
        write_to_underlay(core, to_peers).await;
    }

    if let Some(to_local) = to_local {
        write_to_overlay(core, to_local).await;
    }

    if let Some(hook) = &core.disco_key_sink {
        learned_disco_keys
            .into_iter()
            .for_each(|learned| hook(learned));
    }
}

/// Send each cookie reply back on the path of the message that it answers, and on no other.
async fn send_cookie_replies(core: &CoreState, replies: Vec<(PeerId, Path, PacketMut)>) {
    for (peer, path, reply) in replies {
        match (path, &core.cookie_reply_sink) {
            (Path::Authenticated(transport), _) => {
                write_to_underlay(core, [((transport, peer), vec![reply])]).await;
            }
            (Path::Direct(_) | Path::PeerRelay { .. }, Some(sink)) => {
                // The packet pump does not wait for the reader. The peer asks again.
                if sink.try_send((path, reply)).is_err() {
                    tracing::debug!(%peer, "cookie reply queue full or closed, dropping the reply");
                }
            }
            (Path::Direct(_) | Path::PeerRelay { .. }, None) => {
                tracing::debug!(%peer, "nothing sends cookie replies over UDP, dropping the reply");
            }
        }
    }
}

async fn write_to_overlay(slf: &CoreState, packets: HashMap<OverlayTransportId, Vec<PacketMut>>) {
    for (id, packets) in packets {
        if let Some(queue) = slf.overlay_transports.get(&id) {
            tracing::trace!(overlay_id = ?id, n_packets = packets.len());
            // As in `write_to_underlay`: a transport whose receiver is gone (its task ended, e.g. a
            // netstack at shutdown) loses only its own batch, and the pump keeps running. The pump
            // does not wait for a slow reader either: it also does the handshakes, the timers and the
            // packets of the other transports, and it holds the lock of the routing tables.
            match queue.try_send(packets) {
                Ok(0) => {}
                Ok(dropped) => {
                    metric_overlay_queue_full_dropped().add(dropped as i64);
                    tracing::trace!(overlay_id = ?id, dropped, "overlay queue full, dropped packets");
                }
                Err(_) => {
                    tracing::debug!(overlay_id = ?id, "overlay transport closed, dropping its batch");
                }
            }
        }
    }
}

async fn write_to_underlay(
    slf: &CoreState,
    packets: impl IntoIterator<Item = ((UnderlayTransportId, PeerId), Vec<PacketMut>)>,
) {
    for ((tid, peer_id), packets) in packets {
        tracing::trace!(underlay_id = ?tid, %peer_id, n_packets = packets.len());

        // A transport whose receiver is gone (its task ended, e.g. a DERP region at shutdown) loses
        // only its own batch; the other destinations still get theirs. A retried handshake copied
        // to DERP and its routed original are independent sends.
        if let Some(queue) = slf.underlay_transports.get(&tid)
            && !queue.send((peer_id, packets))
        {
            tracing::debug!(underlay_id = ?tid, %peer_id, "underlay transport closed, dropping its batch");
        }
    }
}

/// Recheck WireGuard at least this often when it has no scheduled event. Packet
/// I/O can wake the driver sooner. A wakeup by itself sends nothing and does
/// not extend the lifetime of a session key.
///
/// With a real deadline, including an optional persistent keepalive, sleep
/// right up to that deadline so the timer needs only one wakeup.
const MAX_IDLE_SLEEP: core::time::Duration = core::time::Duration::from_secs(5);

/// Sleep until the next scheduled event deadline; if none is scheduled, sleep at most
/// [`MAX_IDLE_SLEEP`] rather than blocking forever.
///
/// When `deadline` is `Some`, this wakes exactly on it (a finite instant, so it can never block
/// forever and never wakes later than the deadline). When `deadline` is `None` (no event scheduled)
/// it sleeps for [`MAX_IDLE_SLEEP`] so the dataplane periodically re-services the wireguard state
/// machine even with zero traffic and zero scheduled events.
async fn sleep_until_event(deadline: Option<tokio::time::Instant>) {
    let until = next_wakeup(deadline, tokio::time::Instant::now(), MAX_IDLE_SLEEP);
    tokio::time::sleep_until(until).await;
}

/// Compute the next wakeup instant.
///
/// - `Some(deadline)`: wake exactly on the next scheduled event. Real timers (persistent keepalive /
///   rekey / expiry) are always reported as events, and `next_event` already returns the *soonest*
///   one, so honoring it directly means an idle tunnel with a keepalive due in 25s sleeps ~25s and
///   wakes *once*. We deliberately do **not** clamp the deadline down to an idle floor — that would
///   wake ~25× more often for no benefit, since nothing is due before the deadline. The deadline is
///   itself a finite instant, so this can never block forever, and we never wake *later* than it.
/// - `None` (nothing scheduled): collapse to the bounded floor `now + max_idle_sleep` so the result
///   is *always* a finite instant — the dataplane can never sleep forever even with no events.
///
/// Pure so the cadence (and the "never block forever" guarantee) is unit-testable without a runtime.
fn next_wakeup<I: core::ops::Add<core::time::Duration, Output = I> + Copy>(
    deadline: Option<I>,
    now: I,
    max_idle_sleep: core::time::Duration,
) -> I {
    match deadline {
        Some(deadline) => deadline,
        None => now + max_idle_sleep,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wedge fix, distilled: with no event scheduled, the dataplane must still wake within the
    /// bounded floor instead of `future::pending()` (block forever). This is what guarantees an idle
    /// endpoint's timers (persistent keepalive / rekey / expiry) keep getting serviced.
    #[test]
    fn no_scheduled_event_still_wakes_within_floor() {
        let now = std::time::Instant::now();
        let woke = next_wakeup(None, now, MAX_IDLE_SLEEP);
        assert_eq!(
            woke,
            now + MAX_IDLE_SLEEP,
            "a None deadline must collapse to the bounded floor, never block forever"
        );
    }

    /// A soon scheduled event is honored exactly: the idle floor only applies when *no* event is
    /// scheduled, it never delays (or hurries) a due event.
    #[test]
    fn near_event_is_honored_exactly() {
        let now = std::time::Instant::now();
        let soon = now + core::time::Duration::from_millis(50);
        assert_eq!(
            next_wakeup(Some(soon), now, MAX_IDLE_SLEEP),
            soon,
            "an event sooner than the floor must wake exactly on its deadline"
        );
    }

    /// A far-future scheduled event is honored exactly, *not* clamped down to the idle floor: the
    /// floor exists only to bound the no-event wedge. `next_event` already reports the soonest timer,
    /// so nothing is due before the deadline — clamping it would just burn ~floor-cadence wakeups on
    /// an idle tunnel (the battery regression this fix removes). Sleeping to a far real deadline is
    /// safe precisely because it is finite (never `pending()`).
    #[test]
    fn far_event_is_honored_not_clamped() {
        let now = std::time::Instant::now();
        let far = now + core::time::Duration::from_secs(3600);
        assert_eq!(
            next_wakeup(Some(far), now, MAX_IDLE_SLEEP),
            far,
            "a far-off scheduled event must be honored exactly, not clamped to the idle floor"
        );
    }

    /// An idle tunnel with a persistent keepalive due in ~25s must sleep ~25s and wake *once*, not
    /// once per [`MAX_IDLE_SLEEP`] — this is the battery/wakeup regression the fix targets.
    #[test]
    fn keepalive_in_25s_sleeps_to_the_deadline_not_the_floor() {
        let now = std::time::Instant::now();
        let keepalive_due = now + core::time::Duration::from_secs(25);
        let woke = next_wakeup(Some(keepalive_due), now, MAX_IDLE_SLEEP);
        assert_eq!(
            woke, keepalive_due,
            "a 25s keepalive deadline must be slept to directly (one wakeup), not capped at the idle floor"
        );
        assert!(
            woke > now + MAX_IDLE_SLEEP,
            "the wakeup must be well past the idle floor: the floor must not shorten a real deadline"
        );
    }

    /// The anti-busy-spin invariant of the wedge fix, stated as a bound: a fully-idle dataplane (no
    /// scheduled event) must always wake **strictly in the future**, on the coarse floor — never at
    /// `now` or earlier (which would make `sleep_until` return instantly and turn `step()` into a
    /// tight, CPU-burning sub-millisecond loop) and never `future::pending()` (the original
    /// block-forever wedge). Swept over several base instants against the *real* `MAX_IDLE_SLEEP` so
    /// the production idle cadence itself is what's pinned, not a toy value.
    ///
    /// Scope note: this is the deepest layer testable without a runtime. A full `#[tokio::test]`
    /// driving [`DataPlane::step`] under `tokio::time::pause()` / `advance()` would require tokio's
    /// `test-util` feature, which `ts_dataplane` does not enable (turning it on is a non-test
    /// dependency change, out of scope here). [`sleep_until_event`] is a thin wrapper that feeds this
    /// exact instant straight to `tokio::time::sleep_until`, so the integration-level idle cadence —
    /// wake every `MAX_IDLE_SLEEP`, never sooner, never never — is fully determined by (and thus
    /// covered through) this helper's boundedness.
    #[test]
    fn idle_wakeup_is_coarse_and_never_busy_spins() {
        // A zero floor would let an idle step() spin; the production cadence must be positive.
        assert!(
            MAX_IDLE_SLEEP > core::time::Duration::ZERO,
            "the idle floor must be a positive cadence, else step() would busy-spin"
        );

        let base = std::time::Instant::now();
        for offset_ms in [0u64, 1, 250, 5_000, 60_000] {
            let now = base + core::time::Duration::from_millis(offset_ms);
            let woke = next_wakeup(None, now, MAX_IDLE_SLEEP);

            // Strictly after `now`: an idle wakeup at or before `now` would busy-spin step().
            assert!(
                woke > now,
                "idle wakeup must be strictly after now (no busy-spin); got {woke:?} <= {now:?}"
            );
            // Bounded to exactly the coarse floor: never sooner (tight loop), always finite
            // (never the old `future::pending()` block-forever).
            assert_eq!(
                woke,
                now + MAX_IDLE_SLEEP,
                "idle wakeup must land on the bounded coarse floor, never sooner and never never"
            );
        }
    }

    /// A transport whose receiver is gone loses only its own batch: the queue writer still hands the
    /// other destination its batch, whichever is visited first and whichever of the two is closed.
    /// A retried handshake copied to DERP must not be lost with a dead direct leg, nor the reverse.
    #[test]
    fn a_closed_underlay_queue_loses_only_its_own_batch() {
        let (direct, derp, peer) = (UnderlayTransportId(0), UnderlayTransportId(1), PeerId(1));
        let batch = || vec![PacketMut::from(&[1, 0, 0, 0x80][..])];
        for closed in [direct, derp] {
            for order in [[direct, derp], [derp, direct]] {
                let (tx_direct, rx_direct) = mpsc::unbounded_channel();
                let (tx_derp, rx_derp) = mpsc::unbounded_channel();
                let core = CoreState {
                    sync: crate::DataPlane::new(NodeKeyPair::new()),
                    overlay_transports: Default::default(),
                    underlay_transports: HashMap::from([
                        (direct, UnderlayQueue::Unbounded(tx_direct)),
                        (derp, UnderlayQueue::Unbounded(tx_derp)),
                    ]),
                    disco_key_sink: None,
                    cookie_reply_sink: None,
                };
                let mut receivers = HashMap::from([(direct, rx_direct), (derp, rx_derp)]);
                drop(receivers.remove(&closed));

                let write = write_to_underlay(&core, order.map(|tid| ((tid, peer), batch())));
                let mut write = std::pin::pin!(write);
                let polled = write
                    .as_mut()
                    .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
                assert!(polled.is_ready(), "closed {closed:?}, order {order:?}");

                for (tid, mut rx) in receivers {
                    assert_eq!(
                        rx.try_recv().ok(),
                        Some((peer, batch())),
                        "closed {closed:?}, order {order:?}: {tid:?} gets its batch"
                    );
                }
            }
        }
    }

    /// A transport with a drop-oldest queue that does not take its packets, such as a DERP region
    /// that cannot be dialed, holds the newest ones only.
    #[tokio::test]
    async fn a_stalled_drop_oldest_transport_keeps_the_newest_packets() {
        let dp = DataPlane::new(NodeKeyPair::new());
        let (derp, mut rx, _down) = dp.new_drop_oldest_underlay_transport(32).await;
        let peer = PeerId(1);
        dp.inner().await.derp_routes.insert(peer, derp);
        for n in 0..1000u32 {
            let packet = PacketMut::from(&n.to_be_bytes()[..]);
            assert!(dp.send_via_derp(peer, vec![packet]).await);
        }
        drop(dp);
        for n in 1000 - 32..1000u32 {
            let packet = PacketMut::from(&n.to_be_bytes()[..]);
            assert_eq!(rx.recv().await, Some((peer, vec![packet])));
        }
        assert_eq!(rx.recv().await, None);
    }

    /// What a transport receives keeps its path. Without one, the transport itself is the path, so two
    /// DERP regions are two.
    #[tokio::test]
    async fn received_packets_keep_their_path() {
        let dp = DataPlane::new(NodeKeyPair::new());
        let (first, _rx, first_up) = dp.new_underlay_transport().await;
        let (second, _rx, second_up) = dp.new_drop_oldest_underlay_transport(32).await;
        assert_ne!(first, second);
        let direct = Path::Direct(([192, 0, 2, 1], 41641).into());
        let peer = PeerId(1);
        first_up.send((peer, vec![])).unwrap();
        second_up.send((peer, vec![])).unwrap();
        second_up
            .send_with_path(peer, Some(direct), vec![])
            .unwrap();
        let received = &mut dp.poll_state.lock().await.from_underlay;
        for path in [
            Path::Authenticated(first),
            Path::Authenticated(second),
            direct,
        ] {
            assert_eq!(received.recv().await, Some((peer, path, vec![])));
        }
    }

    /// A cookie reply goes to the transport of the message that it answers, also when the peer's route
    /// is another one, or to the sink with its UDP path. Without a sink, or with a full one, it is
    /// dropped.
    #[tokio::test]
    async fn a_cookie_reply_leaves_on_its_own_path() {
        let keys = NodeKeyPair::new();
        let peer = PeerId(1);
        let direct = Path::Direct(([192, 0, 2, 1], 41641).into());
        let relayed = Path::PeerRelay {
            relay: ([192, 0, 2, 9], 7777).into(),
            vni: 4,
        };
        let dp = DataPlane::new(keys.clone());
        let (route, mut route_rx, route_up) = dp.new_underlay_transport().await;
        let (other, mut other_rx, other_up) = dp.new_underlay_transport().await;
        {
            let mut core = dp.inner().await;
            core.ur_out.table.insert(peer, route);
            core.derp_routes.insert(peer, route);
        }
        let flood = crate::tests::flood(ts_tunnel::PeerConfig {
            key: keys.public,
            psk: [0u8; 32].into(),
            persistent_keepalive_interval: None,
            hybrid: false,
        });
        let is_reply = |p: &PacketMut| p.len() == 64 && p[0] == 3;

        // No sink yet: nothing takes the replies for a UDP path.
        route_up
            .send_with_path(peer, Some(direct), flood.clone())
            .unwrap();
        dp.step().await;
        assert!(route_rx.try_recv().is_err() && other_rx.try_recv().is_err());

        let (sink, mut sink_rx) = mpsc::channel(flood.len());
        dp.install_cookie_reply_sink(Some(sink)).await;
        for path in [direct, relayed] {
            route_up
                .send_with_path(peer, Some(path), flood.clone())
                .unwrap();
            dp.step().await;
            let mut n = 0;
            while let Ok((to, reply)) = sink_rx.try_recv() {
                assert_eq!(to, path);
                assert!(is_reply(&reply));
                n += 1;
            }
            assert!(n > 0, "{path:?}");
            assert!(route_rx.try_recv().is_err() && other_rx.try_recv().is_err());
        }

        other_up.send((peer, flood.clone())).unwrap();
        dp.step().await;
        let mut n = 0;
        while let Ok((to, replies)) = other_rx.try_recv() {
            assert_eq!((to, replies.len()), (peer, 1));
            assert!(is_reply(&replies[0]));
            n += 1;
        }
        assert!(n > 0);
        assert!(route_rx.try_recv().is_err() && sink_rx.try_recv().is_err());

        // A transport that is gone, and a full sink.
        let gone = Path::Authenticated(UnderlayTransportId(other.0 + 7));
        let (sink, mut sink_rx) = mpsc::channel(1);
        dp.install_cookie_reply_sink(Some(sink)).await;
        for path in [gone, direct] {
            route_up
                .send_with_path(peer, Some(path), flood.clone())
                .unwrap();
            dp.step().await;
        }
        assert_eq!(sink_rx.try_recv().unwrap().0, direct);
        assert!(sink_rx.try_recv().is_err());
        assert!(route_rx.try_recv().is_err() && other_rx.try_recv().is_err());
    }

    /// A retried handshake handed back by the direct transport goes over DERP once: not again when
    /// it was copied there as it was routed, but it does go when the peer got its DERP transport
    /// only after that (Go picks the DERP address for the send itself, `endpoint.go:635-652`).
    #[tokio::test]
    async fn a_handed_back_retry_reaches_derp_once() {
        let dp = DataPlane::new(NodeKeyPair::new());
        let (direct, _direct_up, _direct_down) = dp.new_underlay_transport().await;
        let (derp, mut derp_rx, _derp_down) = dp.new_underlay_transport().await;
        let peer = PeerId(1);
        let retry = |n: u8| PacketMut::from(&[1u8, 0, 0, 0x80, n][..]);
        let data = PacketMut::from(&[4u8, 0, 0, 0][..]);
        let route = async |packet: PacketMut| {
            let mut core = dp.inner().await;
            core.ur_out.table.insert(peer, direct);
            core.route_mirroring_retries([(peer, vec![packet])])
        };

        // Routed before the peer has a DERP transport: nothing copied it.
        assert_eq!(route(retry(1)).await.len(), 1);
        dp.inner().await.derp_routes.insert(peer, derp);
        assert!(dp.send_via_derp(peer, vec![retry(1), data.clone()]).await);
        assert_eq!(
            derp_rx.try_recv().unwrap(),
            (peer, vec![retry(1), data.clone()])
        );

        // Routed after: the copy is made there, so only the data still has to go.
        assert_eq!(route(retry(2)).await.len(), 2, "routed and copied");
        assert!(dp.send_via_derp(peer, vec![retry(2), data.clone()]).await);
        assert_eq!(derp_rx.try_recv().unwrap(), (peer, vec![data]));
        assert!(dp.send_via_derp(peer, vec![retry(2)]).await);
        assert!(derp_rx.try_recv().is_err(), "an empty batch is not sent");

        // Two on the way before the first comes back.
        for n in 3..=4 {
            assert_eq!(route(retry(n)).await.len(), 2);
        }
        for n in 3..=4 {
            assert!(dp.send_via_derp(peer, vec![retry(n)]).await);
        }
        assert!(derp_rx.try_recv().is_err(), "both were copied");
        for n in 5..20 {
            route(retry(n)).await;
        }
        let kept = dp.inner().await.copied_retries[&peer].len();
        assert_eq!(kept, crate::COPIED_RETRIES);
    }

    /// The dataplane keeps the last copied retry of a peer only while that peer has a DERP
    /// transport: not when the peer is removed, and none when the tunnel is withdrawn.
    #[tokio::test]
    async fn a_copied_retry_goes_with_its_peer() {
        let dp = DataPlane::new(NodeKeyPair::new());
        let (direct, _direct_up, _direct_down) = dp.new_underlay_transport().await;
        let (derp, _derp_rx, _derp_down) = dp.new_underlay_transport().await;
        let mut core = dp.inner().await;
        let peers = [PeerId(1), PeerId(2)];
        core.set_derp_routes(peers.map(|p| (p, derp)).into());
        for peer in peers {
            core.ur_out.table.insert(peer, direct);
            let retry = PacketMut::from(&[1u8, 0, 0, 0x80][..]);
            core.route_mirroring_retries([(peer, vec![retry])]);
        }
        assert_eq!(core.copied_retries.len(), 2);

        core.set_derp_routes([(PeerId(2), derp)].into());
        assert!(core.copied_retries.keys().eq([&PeerId(2)]));
        core.set_derp_routes(HashMap::new());
        assert!(core.copied_retries.is_empty());
    }

    /// The same holds towards the overlay: an overlay transport whose receiver is gone (a netstack or
    /// forwarder task that ended first, e.g. at shutdown) loses only its own batch, and the packet
    /// pump keeps delivering to the others instead of panicking.
    #[test]
    fn a_closed_overlay_queue_loses_only_its_own_batch() {
        let (a, b) = (OverlayTransportId(0), OverlayTransportId(1));
        let batch = || vec![PacketMut::from(&[0x45, 0, 0, 20][..])];
        for closed in [a, b] {
            let (tx_a, rx_a) = packet_queue::channel(OVERLAY_OUTPUT_BYTES);
            let (tx_b, rx_b) = packet_queue::channel(OVERLAY_OUTPUT_BYTES);
            let core = CoreState {
                sync: crate::DataPlane::new(NodeKeyPair::new()),
                overlay_transports: HashMap::from([(a, tx_a), (b, tx_b)]),
                underlay_transports: Default::default(),
                disco_key_sink: None,
                cookie_reply_sink: None,
            };
            let mut receivers = HashMap::from([(a, rx_a), (b, rx_b)]);
            drop(receivers.remove(&closed));

            let write = write_to_overlay(&core, HashMap::from([(a, batch()), (b, batch())]));
            let mut write = std::pin::pin!(write);
            let polled = write
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
            assert!(polled.is_ready(), "closed {closed:?}");

            for (id, mut rx) in receivers {
                assert_eq!(
                    rx.try_recv().ok(),
                    Some(batch()),
                    "closed {closed:?}: {id:?} gets its batch"
                );
            }
        }
    }

    /// Two overlay transports of a node that a peer sends to, and what the peer needs for that.
    struct Pair {
        peer: crate::DataPlane,
        node: DataPlane,
        /// What the node sends to the peer.
        to_peer: DataplaneFromUnderlay,
        from_peer: UnderlaySender,
        /// The address behind each transport, and what the transport gets.
        overlays: [(IpAddr, DataplaneFromOverlay); 2],
    }

    impl Pair {
        async fn new() -> Self {
            use ts_bart::RoutingTable as _;
            use ts_overlay_router as or;
            let (mut peer, mut sync, first) = crate::tests::mirrored_pair(false);
            let second = IpAddr::from([192, 0, 2, 3]);
            let node = DataPlane::new(NodeKeyPair::new());
            let (first_id, _, first_rx) = node.new_overlay_transport().await;
            let (second_id, _, second_rx) = node.new_overlay_transport().await;
            // The two that `mirrored_pair` routes to: direct and DERP.
            let (_, to_peer, from_peer) = node.new_underlay_transport().await;
            let mut outbound = ts_bart::Table::default();
            let mut inbound = ts_bart::Table::default();
            for (addr, id) in [(first, first_id), (second, second_id)] {
                let to_node = or::outbound::RouteAction::Wireguard(PeerId(1));
                outbound.insert(addr.into(), to_node);
                inbound.insert(addr.into(), or::inbound::RouteAction::ToOverlay(id));
            }
            peer.or_out.swap(outbound);
            sync.or_in.swap(inbound);
            {
                let mut core = node.core_state.lock().await;
                core.sync = sync;
                core.sync.packet_filter = Arc::new(crate::tests::AllowAll);
            }
            Self {
                peer,
                node,
                to_peer,
                from_peer,
                overlays: [(first, first_rx), (second, second_rx)],
            }
        }

        /// A datagram from the peer to the address behind overlay `to`.
        fn datagram(&self, to: usize, payload: &[u8]) -> PacketMut {
            PacketMut::from(crate::tests::v4_udp_packet(
                ([192, 0, 2, 1], 4242).into(),
                (self.overlays[to].0, 4343).into(),
                payload,
            ))
        }

        /// What the peer sends for a datagram, with a session.
        fn encrypted(&mut self) -> Vec<PacketMut> {
            let datagram = self.datagram(0, b"data");
            let sent = self.peer.process_outbound(vec![datagram]).to_peers;
            let sent: Vec<_> = sent.into_values().flatten().collect();
            assert!(!sent.is_empty());
            sent
        }

        /// `packets` arrive from `from`, and the node takes all that waits. Then all room is free.
        async fn take(&mut self, from: PeerId, packets: Vec<PacketMut>) {
            self.from_peer.send((from, packets)).unwrap();
            assert!(self.from_peer.tx.room() < UNDERLAY_INPUT_BYTES);
            while !self.node.poll_state.lock().await.from_underlay.is_empty() {
                tokio::time::timeout(Duration::from_secs(1), self.node.step())
                    .await
                    .expect("the data plane goes on");
            }
            assert_eq!(self.from_peer.tx.room(), UNDERLAY_INPUT_BYTES);
        }

        /// The peer sends `packets`, and the node takes what comes. Then the peer takes the answers.
        async fn send(&mut self, packets: Vec<PacketMut>) {
            let mut out = self.peer.process_outbound(packets).to_peers;
            while !out.is_empty() {
                for packets in out.into_values() {
                    self.from_peer.send((PeerId(1), packets)).unwrap();
                    // The clock is paused, so this ends only if the step cannot go on.
                    tokio::time::timeout(Duration::from_secs(1), self.node.step())
                        .await
                        .expect("the data plane goes on");
                }
                let mut answers = vec![];
                while let Ok((_, packets)) = self.to_peer.try_recv() {
                    answers.extend(packets);
                }
                out = self.peer.process_inbound(answers).to_peers;
            }
        }
    }

    /// An overlay transport that takes nothing holds a limited number of bytes. Meanwhile the data
    /// plane does a handshake with a peer and delivers to the other transport. When the first one
    /// takes packets again, it gets the oldest and then what comes next.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_overlay_transport_holds_up_nobody() {
        let mut pair = Pair::new().await;
        let filler = || vec![PacketMut::from(vec![0u8; 64 * 1024])];
        {
            let core = pair.node.core_state.lock().await;
            for _ in 0..OVERLAY_OUTPUT_BYTES / (64 * 1024) + 100 {
                let packets = HashMap::from([(OverlayTransportId(0), filler())]);
                let written = write_to_overlay(&core, packets);
                let written = tokio::time::timeout(Duration::from_secs(1), written).await;
                written.expect("the data plane does not wait");
            }
        }

        // The first packet of the peer makes a handshake.
        let packets = vec![pair.datagram(0, b"no room"), pair.datagram(1, b"room")];
        pair.send(packets).await;
        let (_, live) = &mut pair.overlays[1];
        assert!(live.try_recv().unwrap()[0].as_ref().ends_with(b"room"));

        let (_, stalled) = &mut pair.overlays[0];
        let mut held = 0;
        while let Ok(batch) = stalled.try_recv() {
            assert_eq!(batch, filler());
            held += batch[0].capacity();
        }
        assert_eq!(held, OVERLAY_OUTPUT_BYTES);

        let packet = pair.datagram(0, b"room again");
        pair.send(vec![packet]).await;
        let (_, stalled) = &mut pair.overlays[0];
        assert!(
            stalled.try_recv().unwrap()[0]
                .as_ref()
                .ends_with(b"room again")
        );
    }

    /// Packets of a peer that the stalled transport has no room for are counted, and those of small
    /// size have a limit in number.
    #[tokio::test(start_paused = true)]
    async fn small_packets_to_a_stalled_overlay_transport_have_a_limit() {
        let mut pair = Pair::new().await;
        let first = pair.datagram(0, b"handshake");
        pair.send(vec![first]).await;
        let before = metric_overlay_queue_full_dropped().value();
        let limit = OVERLAY_OUTPUT_BYTES / packet_queue::MIN_PACKET_COST;
        for _ in 0..limit / 64 + 10 {
            let packets = (0..64).map(|_| pair.datagram(0, b"x")).collect();
            pair.send(packets).await;
        }
        let (_, stalled) = &mut pair.overlays[0];
        let mut held = 0;
        while let Ok(batch) = stalled.try_recv() {
            held += batch.len();
        }
        assert_eq!(held, limit);
        let dropped = metric_overlay_queue_full_dropped().value() - before;
        assert!(dropped >= 640, "{dropped}");
    }

    /// While the data plane does not run, a transport that waits holds its place, one that does not
    /// wait loses what does not fit, and nobody holds more than the limit. Both go on afterwards.
    #[tokio::test]
    async fn the_underlay_input_has_a_limit() {
        let dp = DataPlane::new(NodeKeyPair::new());
        let (_, _rx, waits) = dp.new_underlay_transport().await;
        let (_, _rx, drops) = dp.new_underlay_transport().await;
        let peer = PeerId(1);
        let packet = || vec![PacketMut::from(vec![0u8; 1024])];
        let before = metric_underlay_queue_full_dropped().value();
        for _ in 0..UNDERLAY_INPUT_BYTES / 1024 + 50 {
            drops.send((peer, packet())).unwrap();
        }
        let dropped = metric_underlay_queue_full_dropped().value() - before;
        assert!(dropped >= 50, "{dropped}");

        let mut waiting = std::pin::pin!(waits.send_when_room(peer, None, packet()));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        dp.step().await;
        drops.send((peer, packet())).unwrap();
        assert!(waiting.as_mut().poll(&mut cx).is_ready(), "it was first");
        assert_eq!(dp.poll_state.lock().await.from_underlay.len(), 4096);

        // With room again, the one that does not wait loses nothing.
        while !dp.poll_state.lock().await.from_underlay.is_empty() {
            dp.step().await;
        }
        let before = metric_underlay_queue_full_dropped().value();
        drops.send((peer, packet())).unwrap();
        assert_eq!(metric_underlay_queue_full_dropped().value(), before);
        assert_eq!(dp.poll_state.lock().await.from_underlay.len(), 1);
    }

    /// A packet gives its room back when the data plane takes it from the queue, whatever comes of it
    /// then. A packet that kept its room would, in the end, stop all transports for good.
    #[tokio::test(start_paused = true)]
    async fn every_packet_gives_the_underlay_room_back() {
        let mut pair = Pair::new().await;
        let first = pair.datagram(0, b"handshake");
        pair.send(vec![first]).await;
        assert!(pair.overlays[0].1.try_recv().is_ok());

        let (peer, stranger) = (PeerId(1), PeerId(99));
        let garbage = |len| vec![PacketMut::from(vec![0xff; len])];
        pair.take(peer, garbage(1024)).await;
        // More than the limit in total, one after the other.
        for _ in 0..UNDERLAY_INPUT_BYTES / (64 * 1024) + 2 {
            pair.take(peer, garbage(64 * 1024)).await;
        }
        let mut forged = pair.encrypted();
        let last = forged[0].as_ref().len() - 1;
        forged[0].as_mut()[last] ^= 1;
        pair.take(peer, forged).await;
        pair.take(stranger, garbage(1024)).await;
        {
            let mut core = pair.node.core_state.lock().await;
            assert!(core.sync.wireguard.remove_peer(ts_tunnel::PeerId(1)));
        }
        let late = pair.encrypted();
        pair.take(peer, late).await;
        let delivered = pair.overlays[0].1.try_recv();
        assert!(delivered.is_err(), "none of them is valid: {delivered:?}");

        // A transport that is stopped while it waits for room.
        let full = garbage(UNDERLAY_INPUT_BYTES);
        pair.from_peer.send((peer, full.clone())).unwrap();
        let transport = pair.from_peer.clone();
        let waits =
            tokio::spawn(async move { transport.send_when_room(peer, None, full).await.is_ok() });
        tokio::task::yield_now().await;
        assert!(!waits.is_finished());
        waits.abort();
        assert!(waits.await.unwrap_err().is_cancelled());
        pair.take(peer, vec![]).await;
    }

    /// A transport that waits for room ends when the data plane goes away.
    #[tokio::test]
    async fn a_waiting_transport_ends_with_the_data_plane() {
        let dp = DataPlane::new(NodeKeyPair::new());
        let (_, _rx, up) = dp.new_underlay_transport().await;
        let large = || vec![PacketMut::from(vec![0u8; UNDERLAY_INPUT_BYTES])];
        up.send_when_room(PeerId(1), None, large()).await.unwrap();
        let waiting =
            tokio::spawn(async move { up.send_when_room(PeerId(1), None, large()).await.is_err() });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        drop(dp);
        assert!(waiting.await.unwrap());
    }

    /// The bounded runtime overlay input stops admitting batches past its one-slot bound while
    /// preserving the public unbounded transport API for existing embedders.
    #[test]
    fn bounded_overlay_transport_bounds_input_while_unbounded_stays_open() {
        let dp = DataPlane::new(NodeKeyPair::new());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());

        let (bounded_id, bounded_tx, _bounded_rx) = {
            let fut = std::pin::pin!(dp.new_bounded_overlay_transport());
            match fut.poll(&mut cx) {
                std::task::Poll::Ready(t) => t,
                std::task::Poll::Pending => panic!("uncontended lock must resolve immediately"),
            }
        };
        let (unbounded_id, unbounded_tx, _unbounded_rx) = {
            let fut = std::pin::pin!(dp.new_overlay_transport());
            match fut.poll(&mut cx) {
                std::task::Poll::Ready(t) => t,
                std::task::Poll::Pending => panic!("uncontended lock must resolve immediately"),
            }
        };
        assert_ne!(bounded_id, unbounded_id);

        let batch = || vec![PacketMut::from(&[0x45, 0, 0, 20][..])];
        for _ in 0..BOUNDED_OVERLAY_INPUT_CAPACITY {
            assert!(bounded_tx.try_send(batch()).is_ok());
        }
        assert!(
            matches!(
                bounded_tx.try_send(batch()),
                Err(mpsc::error::TrySendError::Full(_))
            ),
            "bounded overlay input must refuse batches past its capacity"
        );

        // The public unbounded transport API remains unbounded.
        for _ in 0..4 {
            assert!(unbounded_tx.send(batch()).is_ok());
        }
    }

    #[tokio::test]
    async fn tsmp_waiter_timeout_cancel_duplicate_and_drop_owner() {
        let dp = DataPlane::new(NodeKeyPair::new());
        let src: IpAddr = "100.64.0.1".parse().unwrap();
        let dst: IpAddr = "100.64.0.2".parse().unwrap();

        let w1 = dp.register_tsmp_ping(PeerId(1), dst, src, *b"timeout1");
        assert!(!dp.tsmp_waiters_is_empty());
        assert!(w1.wait(Duration::from_millis(15)).await.is_none());
        assert!(dp.tsmp_waiters_is_empty());

        let w2 = dp.register_tsmp_ping(PeerId(1), dst, src, *b"cancel02");
        assert!(!dp.tsmp_waiters_is_empty());
        drop(w2);
        assert!(dp.tsmp_waiters_is_empty());

        // Duplicate key registration followed by dropping the first guard must NOT evict the
        // second waiter.
        let first = dp.register_tsmp_ping(PeerId(1), dst, src, *b"dupkey01");
        let second = dp.register_tsmp_ping(PeerId(1), dst, src, *b"dupkey01");
        drop(first);
        assert!(
            !dp.tsmp_waiters_is_empty(),
            "dropping older guard must not remove newer registration"
        );
        drop(second);
        assert!(dp.tsmp_waiters_is_empty());

        let iw1 = dp.register_icmp_ping(PeerId(1), dst, src, 1, 2, *b"icmptok1");
        assert!(!dp.icmp_waiters_is_empty());
        assert!(!iw1.wait(Duration::from_millis(15)).await);
        assert!(dp.icmp_waiters_is_empty());

        let iw_first = dp.register_icmp_ping(PeerId(1), dst, src, 3, 4, *b"icmptok2");
        let iw_second = dp.register_icmp_ping(PeerId(1), dst, src, 3, 4, *b"icmptok2");
        drop(iw_first);
        assert!(!dp.icmp_waiters_is_empty());
        drop(iw_second);
        assert!(dp.icmp_waiters_is_empty());

        // Dropping DataPlane immediately wakes pending TSMP and ICMP waiters.
        let pending_tsmp = dp.register_tsmp_ping(PeerId(1), dst, src, *b"dropownr");
        let pending_icmp = dp.register_icmp_ping(PeerId(1), dst, src, 5, 6, *b"dropicmp");
        drop(dp);
        let res_tsmp = tokio::time::timeout(
            Duration::from_millis(200),
            pending_tsmp.wait(Duration::from_secs(60)),
        )
        .await
        .expect("TSMP waiter must wake promptly when DataPlane is dropped");
        assert!(res_tsmp.is_none());
        let res_icmp = tokio::time::timeout(
            Duration::from_millis(200),
            pending_icmp.wait(Duration::from_secs(60)),
        )
        .await
        .expect("ICMP waiter must wake promptly when DataPlane is dropped");
        assert!(!res_icmp);
    }
}

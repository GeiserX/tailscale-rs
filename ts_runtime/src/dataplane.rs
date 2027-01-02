use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use tokio::{sync::mpsc, task::JoinSet};
use ts_capabilityversion::CapabilityVersion;
use ts_dataplane::{
    AdvertisementTarget, DiscoAdvertisementState,
    async_tokio::{DiscoKeyHook, UnderlaySender},
    drop_oldest::{self, Stamp},
    packet_queue,
};
use ts_packet::PacketMut;
use ts_transport::{OverlayTransportId, Path, PeerId, UnderlayTransportId};

use crate::{
    Error,
    env::Env,
    latest,
    packetfilter::PacketFilterState,
    peer_state::PeerStates,
    peer_tracker::PeerState,
    route_updater::{PeerRouteUpdate, PeerRoutesInner, SelfRouteUpdate},
    src_filter::{SourceFilterState, SourceOwners},
    tun_endpoints::TunEndpoints,
};

/// How long ago the application datapath last sent a packet towards the tailnet — the fork's
/// `tstun.Wrapper.IdleDuration`, the activity signal Go `wgengine/userspace.go` wires into
/// magicsock as `Conn.idleFunc`.
///
/// Go measures idleness at its single TUN device, which every path — the OS stack in TUN mode, the
/// userspace netstack in netstack mode, and forwarded exit/subnet flows — passes through. This tree
/// has no single device, but it does have a single *seam*: every overlay transport writes to the
/// dataplane through [`OverlayToDataplane::send_async`] or [`OverlayToDataplane::try_send`], and
/// that is where the timestamp is taken, once the batch is admitted. So the application netstack,
/// the TUN pump and the forwarder netstack all feed one clock, exactly as they would all feed one
/// `tstun.Wrapper` upstream.
///
/// Only the **send** direction is recorded, which is what the consumer needs: the periodic STUN
/// sweep exists to keep this node's NAT mapping open so peers can reach *us*, and it is our own
/// outbound traffic that both proves someone here still wants that mapping and refreshes it.
/// Inbound-only traffic keeps arriving over an already-working path.
///
/// The clock is monotonic and lock-free: an origin [`Instant`](std::time::Instant) fixed at
/// construction plus an [`AtomicU64`](std::sync::atomic::AtomicU64) of milliseconds since it. Before
/// the first send the counter is `0`, so [`idle_duration`](Self::idle_duration) reads as "idle since
/// the runtime started" — which is also how Go reads its zero `mono.Time`.
#[derive(Debug, Clone)]
pub struct DatapathActivity(Arc<DatapathActivityInner>);

#[derive(Debug)]
struct DatapathActivityInner {
    /// Fixed at construction; every recorded send is stored as a millisecond offset from it, so the
    /// whole clock fits in one atomic and can never go backwards.
    origin: std::time::Instant,
    /// Milliseconds from `origin` to the last datapath send, or `0` when there has been none.
    last_send_millis: std::sync::atomic::AtomicU64,
}

impl DatapathActivity {
    /// A clock with no send recorded yet, whose origin is now.
    pub fn new() -> Self {
        Self(Arc::new(DatapathActivityInner {
            origin: std::time::Instant::now(),
            last_send_millis: std::sync::atomic::AtomicU64::new(0),
        }))
    }

    /// Record that the datapath just sent towards the tailnet (Go `tstun.Wrapper.noteActivity`).
    ///
    /// `Relaxed` is the right ordering: the value is a coarse timestamp read by an unrelated task on
    /// a ~23s cadence, it is never used to publish other state, and a monotonic store is still
    /// monotonic without a fence.
    fn note_send(&self) {
        let millis = u64::try_from(self.0.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.0
            .last_send_millis
            .store(millis, std::sync::atomic::Ordering::Relaxed);
    }

    /// How long since the last datapath send, or since this clock's origin when there has been none.
    pub fn idle_duration(&self) -> std::time::Duration {
        let last = std::time::Duration::from_millis(
            self.0
                .last_send_millis
                .load(std::sync::atomic::Ordering::Relaxed),
        );
        // `saturating_sub`: a send recorded concurrently with this read can carry an offset a hair
        // past the `elapsed()` sampled just above, and "slightly negative idle" must read as zero,
        // not wrap.
        self.0.origin.elapsed().saturating_sub(last)
    }

    /// A clock that already reads as idle for `idle` — the backdated-origin equivalent of letting
    /// `idle` of wall-clock elapse, so the idle stop condition can be exercised without a sleep.
    /// [`note_send`](Self::note_send) still resets it, which is what makes the "traffic resumes"
    /// assertion go through the production path.
    #[cfg(test)]
    pub(crate) fn idle_for(idle: std::time::Duration) -> Self {
        let now = std::time::Instant::now();
        Self(Arc::new(DatapathActivityInner {
            origin: now.checked_sub(idle).unwrap_or(now),
            last_send_millis: std::sync::atomic::AtomicU64::new(0),
        }))
    }
}

impl Default for DatapathActivity {
    fn default() -> Self {
        Self::new()
    }
}

/// Queue for packets sent from the overlay to the dataplane.
///
/// A newtype around the raw channel rather than an alias for it, because this is the one seam every
/// overlay transport's outbound packets cross: wrapping it makes recording datapath activity
/// (see [`DatapathActivity`]) structural — a future overlay transport gets it by construction rather
/// than by remembering to call something.
#[derive(Clone)]
pub struct OverlayToDataplane {
    tx: ts_dataplane::async_tokio::BoundedDataplaneToOverlay,
    activity: DatapathActivity,
}

impl OverlayToDataplane {
    /// Hand a batch of packets to the dataplane, waiting for room in the bounded queue.
    ///
    /// The netstack and forwarder egress pumps and the TUN uplink pump await admission (Go
    /// `wgengine/netstack/netstack.go:1088-1111`, `net/tstun/wrap.go:313,494-523`). Activity is
    /// recorded only after the batch is admitted into the queue, never on shutdown or cancellation
    /// while waiting.
    pub async fn send_async(
        &self,
        packets: Vec<PacketMut>,
    ) -> Result<(), mpsc::error::SendError<Vec<PacketMut>>> {
        let sent = self.tx.send(packets).await;
        if sent.is_ok() {
            self.activity.note_send();
        }
        sent
    }

    /// Try to hand a batch of packets to the dataplane without waiting.
    ///
    /// For best-effort replies made while handling packets (inline TCP and IPv6 rejections), which
    /// must not wait behind the queue's reader. Distinguishes a full queue (`TrySendError::Full`)
    /// from a closed dataplane (`TrySendError::Closed`), matching Go's `TryInjectOutbound`
    /// (`net/tstun/wrap.go:1524-1538,535-547`). Activity is recorded only on `Ok(())`.
    pub fn try_send(
        &self,
        packets: Vec<PacketMut>,
    ) -> Result<(), mpsc::error::TrySendError<Vec<PacketMut>>> {
        let sent = self.tx.try_send(packets);
        if sent.is_ok() {
            self.activity.note_send();
        }
        sent
    }

    /// Remaining free batch slots in the bounded queue, for test assertions without sleeps.
    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.tx.capacity()
    }

    /// A send half feeding `activity`, paired with its bounded receiver, so a test can drive the
    /// real send/backpressure path (and thus the real activity recording) without standing up the
    /// dataplane actor.
    #[cfg(test)]
    pub(crate) fn for_test(activity: DatapathActivity) -> (Self, mpsc::Receiver<Vec<PacketMut>>) {
        let (tx, rx) = mpsc::channel(ts_dataplane::async_tokio::BOUNDED_OVERLAY_INPUT_CAPACITY);
        (Self { tx, activity }, rx)
    }
}

/// Queue for packets entering the overlay from the dataplane.
pub type OverlayFromDataplane = packet_queue::Receiver<Vec<PacketMut>>;

/// A queue as the one from the dataplane to an overlay transport, with the same limit.
#[cfg(any(test, feature = "tun"))]
pub(crate) fn overlay_queue() -> (packet_queue::Sender<Vec<PacketMut>>, OverlayFromDataplane) {
    packet_queue::channel(ts_dataplane::async_tokio::OVERLAY_OUTPUT_BYTES)
}

/// Which peers have had WireGuard traffic lately — the input to Go magicsock's per-endpoint
/// `lastSendExt`, which `endpoint.send` stamps for every packet WireGuard hands it.
///
/// Recorded where every underlay crosses the dataplane: [`UnderlayFromDataplane::recv`] for
/// packets leaving towards a peer and [`Intake::push`] for packets arriving from one,
/// over DERP or a direct path alike. Upstream only stamps sends, but wireguard-go answers received
/// data with data or a keepalive of its own, so in Go received data keeps a session active too.
/// This tree's tunnel does not always answer, so received data is counted directly.
///
/// Received data is counted before WireGuard has accepted it, so it can keep paths alive but must
/// not make a peer look active: [`sent_within`](Self::sent_within) looks at sends only.
///
/// Only transport data with a payload counts. Go stamps `lastSendExt` for every packet
/// WireGuard sends, handshakes included (wgengine/magicsock/endpoint.go:1026,1134, v1.106.0).
/// Like Go v1.106.0 (wgengine/wgcfg/config.go:28-39), the engine leaves persistent
/// keepalives off by default. When an embedder opts in, counting empty packets or
/// the handshakes they cause would repeatedly restart discovery on idle sessions.
/// A packet counts before it is routed, and one that waits for a session also at each retry of the
/// handshake. So discovery starts as early as in Go and needs no relay. An answered handshake starts
/// one round without making the peer active ([`next_answered`](Self::next_answered)).
///
/// The direct manager takes the peers with new traffic ([`next`](Self::next)) and marks them
/// active on the magicsock, which starts discovery for a peer that was idle. A peer is reported at
/// most once per [`PEER_ACTIVITY_REPORT_INTERVAL`], which bounds the hot-path cost to short
/// locks and map lookups per batch; the activity window it feeds is 45s.
#[derive(Debug, Clone, Default)]
pub struct PeerActivity(Arc<PeerActivityInner>);

#[derive(Debug, Default)]
struct PeerActivityInner {
    state: std::sync::Mutex<PeerActivityState>,
    /// Wakes [`PeerActivity::next`]. `notify_one` stores a permit when nobody is waiting, so a
    /// report made between the consumer's check and its wait is not lost.
    notify: tokio::sync::Notify,
    /// The same for [`PeerActivity::next_answered`].
    notify_answered: tokio::sync::Notify,
}

#[derive(Debug, Default)]
struct PeerActivityState {
    /// When each peer's traffic was last reported.
    reported: HashMap<PeerId, tokio::time::Instant>,
    /// When a WireGuard packet of any kind last left for each peer (Go `endpoint.lastSendExt`).
    sent: HashMap<PeerId, tokio::time::Instant>,
    /// Peers reported but not yet taken by [`PeerActivity::next`].
    pending: Vec<PeerId>,
    /// When an answer to a handshake of each peer was last reported.
    reported_answers: HashMap<PeerId, tokio::time::Instant>,
    /// Peers whose handshake got an answer, not yet taken by [`PeerActivity::next_answered`].
    answered: Vec<PeerId>,
}

/// The least time between two reports of the same peer's traffic.
const PEER_ACTIVITY_REPORT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Whether the last report of `peer` in `reported` is long enough ago. Then `now` is the new last one.
fn is_due(
    reported: &mut HashMap<PeerId, tokio::time::Instant>,
    peer: PeerId,
    now: tokio::time::Instant,
) -> bool {
    let last = reported.get(&peer);
    let due =
        last.is_none_or(|t| now.saturating_duration_since(*t) >= PEER_ACTIVITY_REPORT_INTERVAL);
    if due {
        reported.insert(peer, now);
    }
    due
}

impl PeerActivity {
    /// Record WireGuard traffic with `peer`. Ignored unless `packets` holds transport data with a
    /// payload: keepalives and handshakes are not traffic.
    pub fn note(&self, peer: PeerId, packets: &[PacketMut]) {
        if packets.iter().any(|p| is_wireguard_data(p.as_ref())) {
            self.note_data(peer);
        }
    }

    /// Record WireGuard packets that leave for `peer`. Go stamps `lastSendExt` for each of them,
    /// handshakes and keepalives included (`endpoint.send`, `wgengine/magicsock/endpoint.go:1134`).
    fn note_sent(&self, peer: PeerId, packets: &[PacketMut]) {
        self.lock().sent.insert(peer, tokio::time::Instant::now());
        self.note(peer, packets);
    }

    /// Record WireGuard data with `peer` that the caller already knows carried a payload.
    pub(crate) fn note_data(&self, peer: PeerId) {
        let now = tokio::time::Instant::now();
        {
            let mut state = self.lock();
            if !is_due(&mut state.reported, peer, now) {
                return;
            }
            if !state.pending.contains(&peer) {
                state.pending.push(peer);
            }
        }
        self.0.notify.notify_one();
    }

    /// Wait for traffic, then take every peer reported since the last call.
    pub async fn next(&self) -> Vec<PeerId> {
        loop {
            {
                let mut state = self.lock();
                if !state.pending.is_empty() {
                    return core::mem::take(&mut state.pending);
                }
            }
            self.0.notify.notified().await;
        }
    }

    /// Record that a valid handshake of `peer` got an answer. The answer needs a path, but it does
    /// not make the peer active: the handshake can come from a keepalive alone. Reported at most once
    /// per [`PEER_ACTIVITY_REPORT_INTERVAL`] too, since the peer chooses how often it sends one.
    pub(crate) fn note_answer(&self, peer: PeerId) {
        let now = tokio::time::Instant::now();
        {
            let mut state = self.lock();
            if !is_due(&mut state.reported_answers, peer, now) {
                return;
            }
            if !state.answered.contains(&peer) {
                state.answered.push(peer);
            }
        }
        self.0.notify_answered.notify_one();
    }

    /// Wait for an answered handshake, then take every peer with one since the last call.
    pub(crate) async fn next_answered(&self) -> Vec<PeerId> {
        loop {
            {
                let mut state = self.lock();
                if !state.answered.is_empty() {
                    return core::mem::take(&mut state.answered);
                }
            }
            self.0.notify_answered.notified().await;
        }
    }

    /// The peers that this node sent a WireGuard packet to less than `window` ago, for
    /// `ipnstate.PeerStatus.Active` (Go `wgengine/magicsock/endpoint.go:2272`).
    pub fn sent_within(&self, window: std::time::Duration) -> HashSet<PeerId> {
        let now = tokio::time::Instant::now();
        self.lock()
            .sent
            .iter()
            .filter(|(_, at)| now.saturating_duration_since(**at) < window)
            .map(|(peer, _)| *peer)
            .collect()
    }

    /// Forget peers for which `live` is false, so a departed peer's entry does not linger.
    pub fn retain(&self, live: impl Fn(PeerId) -> bool) {
        let mut state = self.lock();
        state.reported.retain(|peer, _| live(*peer));
        state.sent.retain(|peer, _| live(*peer));
        state.pending.retain(|peer| live(*peer));
        state.reported_answers.retain(|peer, _| live(*peer));
        state.answered.retain(|peer| live(*peer));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PeerActivityState> {
        // The state is independent collections with no invariant a panicking writer could
        // break, so a poisoned lock is safe to keep using.
        self.0
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Whether `packet` is WireGuard transport data with a payload: a transport-data message (type 4)
/// longer than a keepalive, which is its 16-byte header plus the 16-byte AEAD tag around an empty
/// payload (WireGuard §5.4.6 and §6.5). Handshake messages (types 1-3) are not data.
pub(crate) fn is_wireguard_data(packet: &[u8]) -> bool {
    packet.len() > 32 && packet[0] == 4
}

/// Queue for packets leaving the underlay to the dataplane.
///
/// A newtype around the raw channel, like [`OverlayToDataplane`], so recording per-peer traffic
/// ([`PeerActivity`]) is structural: every underlay transport records it by construction.
#[derive(Debug, Clone)]
pub struct UnderlayToDataplane {
    tx: UnderlaySender,
    activity: PeerActivity,
}

impl UnderlayToDataplane {
    /// Hand packets received from `peer` to the dataplane, noting the peer's traffic. What there is
    /// no room for is dropped, so what reads a network connection uses an [`Intake`].
    #[cfg(test)]
    pub fn send(
        &self,
        (peer, packets): (PeerId, Vec<PacketMut>),
    ) -> Result<(), mpsc::error::SendError<ts_dataplane::async_tokio::ReceivedFromPeer>> {
        if !self.tx.is_closed() {
            self.activity.note(peer, &packets);
        }
        self.tx.send((peer, packets))
    }

    /// Whether the dataplane end has gone away.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// A send half recording into `activity`, paired with its receiver, for tests.
    #[cfg(test)]
    pub(crate) fn for_test(
        activity: PeerActivity,
    ) -> (
        Self,
        packet_queue::Receiver<ts_dataplane::async_tokio::ReceivedFromPeer>,
    ) {
        let (tx, rx) = UnderlaySender::for_test();
        (Self { tx, activity }, rx)
    }
}

/// Packets that a transport read, all from one peer. A transport that authenticates the peer, as DERP
/// does, gives no path.
pub(crate) type Read = (PeerId, Option<Path>, Vec<PacketMut>);

/// Gives the packets that one network connection receives to the dataplane, in order.
///
/// While the dataplane has no room, the connection is not read further ([`read`](Self::read)).
/// The kernel or the DERP server then holds what comes, as when Go's reader waits for wireguard-go
/// (`runDerpReader`, `wgengine/magicsock/derp.go:629-639`). What the connection sends can go on.
///
/// A task of its own waits for the room. The transports get it in turn, and a loop that is stuck in a
/// write to a dead connection would keep the others from it. Dropping this ends the task.
pub(crate) struct Intake {
    to_dataplane: UnderlayToDataplane,
    /// Waits for room for the first packets that did not fit.
    waiting: JoinSet<bool>,
    /// What the connection had read already when they did not fit.
    behind: Vec<Read>,
}

impl Intake {
    pub(crate) fn new(to_dataplane: UnderlayToDataplane) -> Self {
        Self {
            to_dataplane,
            waiting: JoinSet::new(),
            behind: vec![],
        }
    }

    /// Whether packets wait for room.
    pub(crate) fn is_waiting(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// Hand over what was read. What does not fit waits. Returns whether the dataplane is there.
    pub(crate) fn push(&mut self, (peer, path, packets): Read) -> bool {
        // As with `OverlayToDataplane::send_async`, nothing is noted when the dataplane has gone away.
        if self.to_dataplane.is_closed() {
            return false;
        }
        // This comes first: the packets wake the dataplane, which then notes what it sends.
        self.to_dataplane.activity.note(peer, &packets);
        if self.is_waiting() {
            self.behind.push((peer, path, packets));
        } else {
            match self.to_dataplane.tx.send_what_fits(peer, path, packets) {
                Ok(rest) if rest.is_empty() => {}
                Ok(rest) => self.wait(vec![(peer, path, rest)]),
                Err(_) => return false,
            }
        }
        true
    }

    fn wait(&mut self, reads: Vec<Read>) {
        let to_dataplane = self.to_dataplane.tx.clone();
        self.waiting.spawn(async move {
            for (peer, path, packets) in reads {
                let sent = to_dataplane.send_when_room(peer, path, packets);
                if sent.await.is_err() {
                    return false;
                }
            }
            true
        });
    }

    /// Wait until the dataplane has taken what was read before, then `read`. Returns `None` if the
    /// dataplane has gone away. As cancel-safe as `read`.
    ///
    /// Both are one branch of the `select!` of a transport. `select!` starts at a random branch, so
    /// a branch of its own for the wait would give the branch after it more turns, and the connection
    /// would send more often before it receives.
    pub(crate) async fn read<T>(&mut self, read: impl Future<Output = T>) -> Option<T> {
        if self.is_waiting() && !self.room().await {
            return None;
        }
        Some(read.await)
    }

    /// Wait until the dataplane has taken what [`push`](Self::push) left. Returns whether it is still
    /// there. Never ends while nothing waits. Cancel-safe.
    pub(crate) async fn room(&mut self) -> bool {
        loop {
            match self.waiting.join_next().await {
                Some(Ok(true)) if !self.behind.is_empty() => {
                    let behind = std::mem::take(&mut self.behind);
                    self.wait(behind);
                }
                Some(open) => return open.unwrap_or(false),
                None => std::future::pending().await,
            }
        }
    }
}

/// The two ends of an underlay transport of a dataplane without its actor.
#[cfg(test)]
pub(crate) fn underlay_for_test(
    rx: ts_dataplane::async_tokio::DataplaneFromUnderlay,
    tx: UnderlaySender,
) -> (UnderlayFromDataplane, UnderlayToDataplane) {
    let activity = PeerActivity::default();
    let up = UnderlayFromDataplane {
        rx: UnderlayQueue::Unbounded(rx),
        activity: activity.clone(),
    };
    (up, UnderlayToDataplane { tx, activity })
}

/// Queue for packets entering an underlay from the dataplane, noting per-peer traffic as each
/// batch is taken (see [`PeerActivity`]).
#[derive(Debug)]
pub struct UnderlayFromDataplane {
    rx: UnderlayQueue,
    activity: PeerActivity,
}

#[derive(Debug)]
enum UnderlayQueue {
    Unbounded(mpsc::UnboundedReceiver<(PeerId, Vec<PacketMut>)>),
    DropOldest(drop_oldest::Receiver<PeerId, PacketMut>),
}

impl UnderlayFromDataplane {
    /// The next batch of packets to send to a peer, or `None` once the dataplane has gone away.
    /// Cancel-safe, like the channel it wraps.
    pub async fn recv(&mut self) -> Option<(PeerId, Vec<PacketMut>)> {
        let (_, (peer, packets)) = self.recv_queued().await?;
        self.note_sent(peer, &packets);
        Some((peer, packets))
    }

    /// [`recv`](Self::recv), with the time the batch was queued. An unbounded queue does not keep
    /// it and gives the present. The batch is not noted as sent: the caller may still drop it, and calls
    /// [`note_sent`](Self::note_sent) if it does not. The tunnel has reported its packets already.
    pub(crate) async fn recv_queued(&mut self) -> Option<(Stamp, (PeerId, Vec<PacketMut>))> {
        match &mut self.rx {
            UnderlayQueue::Unbounded(rx) => {
                let batch = rx.recv().await?;
                Some((Stamp::now(), batch))
            }
            UnderlayQueue::DropOldest(rx) => rx.recv_queued().await,
        }
    }

    /// Note a batch from [`recv_queued`](Self::recv_queued) as traffic to `peer`.
    pub(crate) fn note_sent(&self, peer: PeerId, packets: &[PacketMut]) {
        self.activity.note_sent(peer, packets);
    }

    /// Whether the dataplane end has gone away.
    pub fn is_closed(&self) -> bool {
        match &self.rx {
            UnderlayQueue::Unbounded(rx) => rx.is_closed(),
            UnderlayQueue::DropOldest(rx) => rx.is_closed(),
        }
    }

    /// Drop the batches queued now without sending them, and return how many there were. They are
    /// not noted as sent. Bounded by the queue's length when called, so a
    /// producer that keeps the queue busy cannot hold the caller here.
    pub(crate) fn discard_queued(&mut self) -> usize {
        match &mut self.rx {
            UnderlayQueue::Unbounded(rx) => {
                let backlog = rx.len();
                let mut batches = 0;
                while batches < backlog && rx.try_recv().is_ok() {
                    batches += 1;
                }
                batches
            }
            UnderlayQueue::DropOldest(rx) => rx.discard_all(),
        }
    }

    /// When the newest batch waiting here was queued; `None` if there is none, or for an unbounded
    /// queue, which does not know.
    pub(crate) fn newest_queued(&self) -> Option<Stamp> {
        match &self.rx {
            UnderlayQueue::Unbounded(_) => None,
            UnderlayQueue::DropOldest(rx) => rx.newest(),
        }
    }

    /// Drop the batches queued before `event`, not noted as sent. An unbounded queue does not
    /// know them and keeps them.
    pub(crate) fn discard_queued_before(&mut self, event: Stamp) {
        if let UnderlayQueue::DropOldest(rx) = &mut self.rx {
            rx.discard_before(event);
        }
    }

    /// Drop the batches that have waited for `age` or longer, not noted as sent. An unbounded
    /// queue does not know them and keeps them.
    pub(crate) fn discard_queued_older(&mut self, age: std::time::Duration) {
        if let UnderlayQueue::DropOldest(rx) = &mut self.rx {
            rx.discard_older(age);
        }
    }

    /// Wait until a batch queued after `after` (any, if `None`) is waiting here, and leave it
    /// there, or until the dataplane is gone. Never ends for an unbounded queue. Cancel-safe.
    pub(crate) async fn queued_after(&mut self, after: Option<Stamp>) {
        match &mut self.rx {
            UnderlayQueue::Unbounded(_) => std::future::pending().await,
            UnderlayQueue::DropOldest(rx) => {
                rx.queued_after(after).await;
            }
        }
    }

    /// Note what was queued after `after` (all, if `None`) as traffic before it is taken: a peer
    /// that is being sent to is active also while the transport cannot send.
    pub(crate) fn note_queued(&self, after: Option<Stamp>) {
        if let UnderlayQueue::DropOldest(rx) = &self.rx {
            rx.for_each_queued(|at, peer, packets| {
                if after.is_none_or(|after| at > after) {
                    self.activity.note_sent(*peer, packets);
                }
            });
        }
    }

    /// A receiver recording into `activity`, paired with its send half, for tests.
    #[cfg(test)]
    pub(crate) fn for_test(
        activity: PeerActivity,
    ) -> (Self, mpsc::UnboundedSender<(PeerId, Vec<PacketMut>)>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let rx = UnderlayQueue::Unbounded(rx);
        (Self { rx, activity }, tx)
    }

    /// [`for_test`](Self::for_test) with the queue a DERP region has.
    #[cfg(test)]
    pub(crate) fn derp_for_test(
        activity: PeerActivity,
    ) -> (Self, drop_oldest::Sender<PeerId, PacketMut>) {
        let (tx, rx) = drop_oldest::channel(DERP_QUEUE_PACKETS);
        let rx = UnderlayQueue::DropOldest(rx);
        (Self { rx, activity }, tx)
    }
}

/// The packets a DERP region keeps queued while it cannot send (Go `derpWriteQueueDepth`,
/// `wgengine/magicsock/derp.go:329`).
const DERP_QUEUE_PACKETS: usize = 32;

/// A peer's disco public key, learned from a TSMP disco-key advertisement it sent us inside the
/// WireGuard tunnel (Go `packet.TSMPDiscoKeyAdvertisement`, upstream capability version 144).
///
/// Published on the bus by [`DataplaneActor`] and consumed by the peer tracker, which applies it to
/// the peer. This is the Rust shape of Go's `events.PeerDiscoKeyUpdate`, which `wgengine` turns
/// into a `magicsock.Conn.HandleDiscoKeyAdvertisement` call.
///
/// `peer` is the WireGuard peer whose session decrypted the advertisement — the dataplane's source
/// filter has already bound that peer's source addresses — so a peer can only ever advertise a key
/// for itself. Go arrives at the same peer by looking the advertisement's source IP up in the
/// netmap (`wgengine.userspaceEngine.peerForIP`).
#[derive(Debug, Clone, Copy)]
pub struct PeerDiscoKeyAdvertisement {
    /// The peer that advertised the key.
    pub peer: PeerId,
    /// The disco public key it advertised. Never the zero key: the dataplane drops those, as Go
    /// does, before they get this far.
    pub key: ts_keys::DiscoPublicKey,
}

pub struct DataplaneActor {
    dataplane: Arc<ts_dataplane::async_tokio::DataPlane>,
    task: tokio::task::JoinHandle<()>,
    /// Forwards TSMP-learned peer disco keys from the dataplane onto the bus.
    disco_key_task: tokio::task::JoinHandle<()>,
    /// Persistent-keepalive interval applied to every upserted peer (or `None` to disable). Snapshot
    /// of [`Env::persistent_keepalive_interval`] taken at actor start. See the peer-upsert handler.
    persistent_keepalive_interval: Option<std::time::Duration>,
    /// Live peers left without a tunnel peer, each claiming again on a later snapshot: the
    /// contested ones and the refused ones. See [`apply_peer_state`].
    withheld: Withheld,
    /// What the dataplane keeps while the control runner has blocked the tunnel, and the routes it
    /// would install once the tunnel recovers ([`apply_snapshot`]).
    kept: Withdrawal,
    /// Control's clock minus ours, written by the peer tracker ([`Env::clock_offset`]).
    clock_offset: Arc<tokio::sync::watch::Sender<chrono::TimeDelta>>,
    /// The same cell as [`Env::installed_routes`].
    installed_routes: Arc<tokio::sync::watch::Sender<crate::env::InstalledRoutes>>,
    /// The same cell as [`Env::source_filter_of`].
    source_filter_of: Arc<tokio::sync::watch::Sender<u64>>,
    /// The same cell as [`Env::source_owners`].
    source_owners: SourceOwners,
    /// Working copy of the netmap state the dataplane needs to send a TSMP disco-key advertisement
    /// when a WireGuard session comes up (Go capability version 144). Two independent sources feed
    /// it — the self node (our own tailnet addresses) and the peer set (each peer's destination
    /// address) — so it is assembled here and pushed into the dataplane whole on every change.
    disco_advertisement: DiscoAdvertisementState,
    /// The shared datapath-idleness clock (the same handle as `Env::datapath_activity`), stamped
    /// into every [`OverlayToDataplane`] this actor hands out so each overlay transport's sends feed
    /// it. Read by the direct manager's periodic STUN gate.
    datapath_activity: DatapathActivity,
    /// The shared per-peer traffic record (the same handle as `Env::peer_activity`), stamped into
    /// every underlay channel this actor hands out. Read by the direct manager.
    peer_activity: PeerActivity,
    /// The WireGuard session state of each peer (the same handle as `Env::peer_states`), fed by the
    /// tunnel's hook.
    peer_states: PeerStates,
    /// What the netstack takes in TUN mode. See [`DataplaneActor::share_with_netstack`].
    tun_endpoints: Option<TunEndpoints>,
}

impl Drop for DataplaneActor {
    fn drop(&mut self) {
        self.task.abort();
        self.disco_key_task.abort();
    }
}

#[kameo::messages]
impl DataplaneActor {
    /// Stop packet processing independently of this actor's mailbox or core-state lock.
    #[message]
    pub async fn packet_pump_abort_handle(&self) -> tokio::task::AbortHandle {
        self.task.abort_handle()
    }

    #[message]
    pub async fn new_overlay_transport(
        &self,
    ) -> (OverlayTransportId, OverlayToDataplane, OverlayFromDataplane) {
        let (id, tx, rx) = self.dataplane.new_bounded_overlay_transport().await;
        (
            id,
            OverlayToDataplane {
                tx,
                activity: self.datapath_activity.clone(),
            },
            rx,
        )
    }

    #[message]
    pub async fn new_underlay_transport(
        &self,
    ) -> (
        UnderlayTransportId,
        UnderlayFromDataplane,
        UnderlayToDataplane,
    ) {
        let (id, rx, tx) = self.dataplane.new_underlay_transport().await;
        (
            id,
            UnderlayFromDataplane {
                rx: UnderlayQueue::Unbounded(rx),
                activity: self.peer_activity.clone(),
            },
            UnderlayToDataplane {
                tx,
                activity: self.peer_activity.clone(),
            },
        )
    }

    /// Like [`new_underlay_transport`](Self::new_underlay_transport), for a DERP region: while the
    /// region cannot send, its queue keeps the newest [`DERP_QUEUE_PACKETS`] packets.
    #[message]
    pub async fn new_derp_transport(
        &self,
    ) -> (
        UnderlayTransportId,
        UnderlayFromDataplane,
        UnderlayToDataplane,
    ) {
        let (id, rx, tx) = self
            .dataplane
            .new_drop_oldest_underlay_transport(DERP_QUEUE_PACKETS)
            .await;
        (
            id,
            UnderlayFromDataplane {
                rx: UnderlayQueue::DropOldest(rx),
                activity: self.peer_activity.clone(),
            },
            UnderlayToDataplane {
                tx,
                activity: self.peer_activity.clone(),
            },
        )
    }

    /// Switch the tunnel to `keys` (the tunnel step of a node-key handoff, Go
    /// `Device.SetPrivateKey`). The change runs under the dataplane guard; the retired initiations
    /// are wiped after it is released.
    #[message]
    pub async fn set_private_key(&mut self, keys: Arc<ts_keys::NodeKeyPair>) {
        let changed = self
            .dataplane
            .inner()
            .await
            .wireguard
            .set_private_key(keys.private.clone());
        tracing::info!(
            removed_peer = ?changed.removed_peer(),
            retired_initiations = changed.retired_initiations(),
            "the tunnel switched to a new node key"
        );
        drop(changed);
        // A withdrawn tunnel that waited for this key recovers now.
        if let Some(held) = self.kept.snapshot.clone()
            && !held.withdrawn
        {
            self.apply(held).await;
        }
    }

    /// The byte counts and last handshake of every active tunnel peer
    /// ([`ts_tunnel::Endpoint::peer_stats`]).
    #[message]
    pub async fn engine_peers(&self) -> crate::status::EngineTraffic {
        let dp = self.dataplane.inner().await;
        dp.wireguard
            .peer_stats()
            .map(|(id, key, stats)| (PeerId(id.0), (key, stats.into())))
            .collect()
    }

    /// Decrypt WireGuard data that arrived from a source no peer owns, deliver what it produces,
    /// and return the peers it authenticated as (Go `lazyEndpoint`,
    /// [`ts_dataplane::DataPlane::process_unattributed`]).
    #[message]
    pub async fn unattributed_inbound(&self, packets: Vec<PacketMut>) -> Vec<PeerId> {
        self.dataplane.process_unattributed(packets).await
    }

    /// Set where the cookie replies for UDP paths go; see
    /// [`ts_dataplane::async_tokio::DataPlane::install_cookie_reply_sink`].
    #[message]
    pub async fn install_cookie_reply_sink(
        &self,
        sink: ts_dataplane::async_tokio::CookieReplySink,
    ) {
        self.dataplane.install_cookie_reply_sink(Some(sink)).await;
    }

    /// Send already encrypted packets to `peer` over its DERP transport; see
    /// [`ts_dataplane::async_tokio::DataPlane::send_via_derp`]. Returns whether it had one.
    #[message]
    pub async fn send_via_derp(&self, peer: PeerId, packets: Vec<PacketMut>) -> bool {
        self.dataplane.send_via_derp(peer, packets).await
    }

    /// Register a waiter for a TSMP pong authenticated from `peer_id` with `pong.src == expected_src`,
    /// `pong.dst == expected_dst`, and `pong.data == data` (Go `setTSMPPongCallback`,
    /// `wgengine/userspace.go:1426-1436`). Dropping the returned waiter frees the entry.
    #[message]
    pub fn register_tsmp_ping(
        &self,
        peer_id: PeerId,
        expected_src: core::net::IpAddr,
        expected_dst: core::net::IpAddr,
        data: [u8; 8],
    ) -> (ts_dataplane::async_tokio::TsmpPingWaiter,) {
        (self
            .dataplane
            .register_tsmp_ping(peer_id, expected_src, expected_dst, data),)
    }

    /// Register a waiter for an ICMPv4/ICMPv6 echo reply authenticated from `peer_id` matching
    /// `(expected_src, expected_dst, id, seq, payload_token)` (Go `setICMPEchoResponseCallback`,
    /// `wgengine/userspace.go:1438-1446`). Dropping the returned waiter frees the entry.
    #[message]
    pub fn register_icmp_ping(
        &self,
        peer_id: PeerId,
        expected_src: core::net::IpAddr,
        expected_dst: core::net::IpAddr,
        id: u16,
        seq: u16,
        payload_token: [u8; 8],
    ) -> (ts_dataplane::async_tokio::IcmpPingWaiter,) {
        (self.dataplane.register_icmp_ping(
            peer_id,
            expected_src,
            expected_dst,
            id,
            seq,
            payload_token,
        ),)
    }

    /// Inject an engine-generated outbound IP packet directly into WireGuard routing (Go
    /// `tstun.Wrapper.InjectOutbound`, `net/tstun/wrap.go:1512-1520`), counting it as datapath
    /// activity (Go `net/tstun/wrap.go:1144`).
    #[message]
    pub async fn inject_outbound(&self, packet: PacketMut) {
        self.datapath_activity.note_send();
        self.dataplane.inject_outbound(packet).await;
    }

    /// Look up the WireGuard peer that currently routes outbound packets to `ip`, if any
    /// (Go `routeMgr.Outbound().LookupPrefixLPM`, used by `LocalBackend.PeerForIP`,
    /// `ipn/ipnlocal/resolve.go:183-196`).
    #[message]
    pub async fn outbound_peer_for_ip(&self, ip: core::net::IpAddr) -> Option<PeerId> {
        self.dataplane.inner().await.or_out.lookup_peer(ip)
    }

    /// In TUN mode, before the first map: `endpoints` picks the packets for the netstack.
    #[message]
    pub(crate) fn share_with_netstack(&mut self, endpoints: TunEndpoints) {
        self.tun_endpoints = Some(endpoints);
    }

    /// Install (`Some`) or clear (`None`) the debug packet-capture hook on the running dataplane.
    /// `Some(hook)` begins teeing every plaintext packet crossing the datapath to `hook`; `None`
    /// stops capture. Mirrors Go `tstun.Wrapper.InstallCaptureHook` / `ClearCaptureSink`.
    #[message]
    pub async fn install_capture(&self, hook: Option<ts_dataplane::CaptureHook>) {
        let dp = &mut *self.dataplane.inner().await;
        dp.capture = hook;
    }
}

impl kameo::Actor for DataplaneActor {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let dataplane = Arc::new(ts_dataplane::async_tokio::DataPlane::new(
            // `.clone()`: `node_keys` is no longer `Copy` and `env` is a shared `Arc`.
            env.keys.node_keys.clone(),
        ));

        let persistent_keepalive_interval = env.persistent_keepalive_interval;
        let datapath_activity = env.datapath_activity.clone();
        let peer_activity = env.peer_activity.clone();

        // Go `tstun.Wrapper.noteActivity` (`net/tstun/wrap.go:1154`): an automatic TSMP pong
        // counts as datapath activity.
        {
            let act = datapath_activity.clone();
            dataplane
                .set_activity_hook(Arc::new(move || act.note_send()))
                .await;
        }

        // Go `tstun.Wrapper.PeerAPIPort`. The dataplane reads it for two things: to let in a peer
        // outside tailnet lock, and because an inbound SYN to the peerAPI port that the ACL drops
        // must not be answered with a TSMP rejected-connection message: upstream's peerAPI
        // carve-out has already admitted it by that point. It
        // is fixed for the life of the node (`Config::peerapi_port`), so it is set once here rather
        // than refreshed from the netmap.
        {
            let mut dp = dataplane.inner().await;
            dp.peerapi_port = env.peerapi_port;
            dp.peerapi_only_sources = env.peerapi_only_sources.clone();
            dp.wireguard.set_mtu(env.overlay_mtu);
            // This filter does not depend on control, so it does not wait for the first one from there.
            if env.block_incoming {
                dp.packet_filter = PacketFilterState::shields_up().0;
            }
        }

        // Before the first peer, so no transition is missed (Go sets it early in `NewLocalBackend`,
        // `ipn/ipnlocal/local.go:660`).
        let peer_states = env.peer_states.clone();
        let states = peer_states.clone();
        let hook = move |peer: ts_tunnel::PeerId, info| states.note(PeerId(peer.0), info);
        dataplane
            .inner()
            .await
            .wireguard
            .set_session_state_hook(hook);

        // While the relay does not work, a packet may reach no transport that reports it, and before
        // the first session only handshakes leave. So the packet itself starts the search for a path.
        let activity = peer_activity.clone();
        let hook = move |peer: ts_tunnel::PeerId, why| match why {
            ts_tunnel::PathWanted::Data => activity.note_data(PeerId(peer.0)),
            ts_tunnel::PathWanted::HandshakeAnswer => activity.note_answer(PeerId(peer.0)),
        };
        dataplane.inner().await.wireguard.set_path_wanted_hook(hook);

        // Peers advertise their disco key over TSMP immediately after an eligible WireGuard
        // session is established, so the sink must be installed before the dataplane starts
        // running or the first advertisement is lost.
        let (hook, disco_key_rx) = disco_advert_channel();
        dataplane.install_disco_key_hook(Some(hook)).await;

        let disco_key_task =
            tokio::task::spawn(forward_disco_key_adverts(disco_key_rx, env.clone()));

        env.subscribe::<PeerRouteUpdate>(&slf).await?;
        env.subscribe::<SelfRouteUpdate>(&slf).await?;
        env.subscribe::<PacketFilterState>(&slf).await?;
        env.subscribe::<SourceFilterState>(&slf).await?;
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        // The self node, for the source address of our own TSMP disco-key advertisements. Peers
        // arrive via `PeerState`; this is the other half of `disco_advertisement`.
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;

        let task_dataplane = dataplane.clone();

        let task = tokio::task::spawn(async move {
            task_dataplane.run().await;
        });

        tracing::trace!("dataplane running");

        Ok(Self {
            dataplane,
            task,
            disco_key_task,
            persistent_keepalive_interval,
            withheld: Withheld::default(),
            kept: Withdrawal::default(),
            clock_offset: env.clock_offset.clone(),
            installed_routes: env.installed_routes.clone(),
            source_filter_of: env.source_filter_of.clone(),
            source_owners: env.source_owners.clone(),
            datapath_activity,
            peer_activity,
            peer_states,
            tun_endpoints: None,
            // Our disco key is generated once per run and never rotates (unlike the node key), so
            // it is snapshotted here rather than re-read per advertisement. Go reads it per call
            // (`Conn.DiscoPublicKey()`) because its disco key *can* be regenerated on rebind.
            disco_advertisement: DiscoAdvertisementState {
                disco_key: env.keys.disco_keys.public.to_bytes(),
                ..Default::default()
            },
        })
    }
}

impl Message<PeerRouteUpdate> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: PeerRouteUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::trace!("applying peer route update");

        self.kept.routes = Some(msg.inner.clone());
        if self.kept.snapshot.is_none() {
            install_peer_routes(&mut *self.dataplane.inner().await, &msg.inner);
        }
        self.report_installed_routes();
    }
}

/// Replace the dataplane's outbound routes with `routes`: the overlay table, the underlay table,
/// each peer's DERP transport and the untrusted-path copies.
fn install_peer_routes(dp: &mut ts_dataplane::DataPlane, routes: &PeerRoutesInner) {
    dp.or_out.swap(routes.overlay_out_routes.clone());
    dp.ur_out.table = routes.underlay_routes.clone();
    dp.set_derp_routes(routes.derp_routes.clone());
    dp.udp_mirror_routes = routes.udp_mirror_routes.clone();
}

impl Message<SelfRouteUpdate> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: SelfRouteUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.or_in.swap(msg.overlay_in_routes.as_ref().clone());
            dp.self_addrs = msg.self_addrs;
        }

        tracing::trace!("applied self route update");
    }
}

impl Message<PacketFilterState> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: PacketFilterState, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.packet_filter = msg.0;
        }

        tracing::trace!("applied new packet filter");
    }
}

impl Message<SourceFilterState> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: SourceFilterState, _ctx: &mut Context<Self, Self::Reply>) {
        let snapshot = msg.1.snapshot();
        let old = {
            // Both under this lock: no packet passes the new filter before the forwarder knows its
            // sender.
            let dp = &mut *self.dataplane.inner().await;
            dp.src_filter_in = msg.0.clone();
            self.source_owners.replace(msg)
        };
        drop(old);
        self.source_filter_of.send_replace(snapshot);

        tracing::trace!("applied new source filter");
    }
}

/// This node's own tailnet addresses, in the order Go's `self.Addresses()` presents them and
/// narrowed to the single-IP prefixes `magicsock.selfIPMatchingFamily` accepts.
///
/// Control lists a node's IPv4 address first, so that is the order kept here. The unspecified
/// placeholder [`ts_control::TailnetAddress`] synthesizes for a family the tailnet does not assign
/// (`0.0.0.0/32` / `::/128`) is not an address and is skipped — advertising it as our source would
/// name an address no peer can answer.
fn advertisement_self_addrs(node: &ts_control::Node) -> Vec<IpAddr> {
    let v4 = node.tailnet_address.ipv4.addr();
    let v6 = node.tailnet_address.ipv6.addr();

    let mut addrs = Vec::with_capacity(2);
    if !v4.is_unspecified() {
        addrs.push(IpAddr::from(v4));
    }
    if !v6.is_unspecified() {
        addrs.push(IpAddr::from(v6));
    }
    addrs
}

/// Where to send `node` a TSMP disco-key advertisement, or `None` if it has no usable tailnet
/// address at all.
///
/// The destination is Go's `endpoint.nodeAddr`, "the node's first tailscale address" — IPv4 on a
/// dual-stack tailnet, falling back to IPv6 for a tailnet that assigns no IPv4. `wireguard_only`
/// carries Go's `endpoint.isWireguardOnly` through to the refusal in
/// [`DiscoAdvertisementState::advertisement_for`].
fn advertisement_target(node: &ts_control::Node) -> Option<AdvertisementTarget> {
    let v4 = node.tailnet_address.ipv4.addr();
    let v6 = node.tailnet_address.ipv6.addr();

    let node_addr = if !v4.is_unspecified() {
        IpAddr::from(v4)
    } else if !v6.is_unspecified() {
        IpAddr::from(v6)
    } else {
        return None;
    };

    Some(AdvertisementTarget {
        node_addr,
        wireguard_only: node.is_wireguard_only,
    })
}

/// Rebuild the per-peer advertisement destinations from a peer snapshot.
///
/// Rebuilt wholesale rather than patched from the upsert/deletion sets: the snapshot is the
/// authoritative peer set, so a peer that left the netmap stops being advertised to without any
/// separate bookkeeping.
fn advertisement_targets(
    peers: &crate::peer_tracker::PeerDb,
) -> HashMap<PeerId, AdvertisementTarget> {
    peers
        .peers()
        .iter()
        .filter_map(|(&id, node)| Some((id, advertisement_target(node)?)))
        .collect()
}

impl Message<Arc<ts_control::StateUpdate>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        // Only a response that carried a self node says anything about our own addresses; a
        // keep-alive or a peers-only update leaves the previous snapshot in place.
        let Some(node) = msg.node.as_ref() else {
            return;
        };

        let self_addrs = advertisement_self_addrs(node);
        // Only where the peerAPI answers: a peer outside tailnet lock gets past the packet filter
        // there. In TUN mode the kernel gets what the netstack does not take, so the netstack takes
        // the address first.
        let peerapi_addrs = crate::netstack_actor::node_dial_sources(node, false);
        if let Some(endpoints) = &self.tun_endpoints {
            endpoints.add_addresses(peerapi_addrs.iter().copied());
        }
        let mut dp = self.dataplane.inner().await;
        dp.peerapi_addrs = peerapi_addrs;
        if self_addrs == self.disco_advertisement.self_addrs {
            return;
        }
        self.disco_advertisement.self_addrs = self_addrs;
        dp.disco_advertisement = Some(Arc::new(self.disco_advertisement.clone()));

        tracing::trace!("applied self addresses for TSMP disco-key advertisement");
    }
}

impl Message<Arc<PeerState>> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        self.disco_advertisement.peers = advertisement_targets(&msg.peers);
        self.apply(msg).await;
        tracing::trace!("applied new peer state");
    }
}

impl DataplaneActor {
    /// Apply `msg` under the dataplane guard ([`apply_snapshot`]).
    async fn apply(&mut self, msg: Arc<PeerState>) {
        let contested = if msg.withdrawn {
            HashSet::new()
        } else {
            contested_rows(&msg.peers)
        };
        // Under the guard that installs the peers, so that no peer is ever there without its mark.
        let jailed = rows_where(&msg.peers, |n| n.extra.is_jailed);
        let peerapi_only = rows_where(&msg.peers, |n| n.unsigned_peer_api_only);
        // Before the tunnel has the peers: a handshake can start as soon as it does.
        self.peer_states.name(&msg);
        let mut dp = self.dataplane.inner().await;
        dp.jailed_peers = jailed;
        dp.peerapi_only_peers = peerapi_only;
        dp.disco_advertisement = Some(Arc::new(self.disco_advertisement.clone()));
        let offset = self.clock_offset.clone();
        apply_snapshot(
            &mut dp,
            &mut self.kept,
            &msg,
            contested,
            self.persistent_keepalive_interval,
            &mut self.withheld,
            &|| crate::peer_tracker::local_now() + *offset.borrow(),
        );
        drop(dp);
        self.report_installed_routes();
    }

    /// Say which peer routes the dataplane has now ([`Env::installed_routes`]).
    fn report_installed_routes(&self) {
        let routes = match &self.kept {
            Withdrawal {
                snapshot: Some(_), ..
            } => Arc::default(),
            Withdrawal { routes, .. } => routes.clone().unwrap_or_default(),
        };
        self.installed_routes.send_replace(routes);
    }
}

/// What the dataplane keeps for a tunnel the control runner has blocked.
#[derive(Default)]
struct Withdrawal {
    /// The latest snapshot while withdrawn, `None` while up; held after the block lifts until the
    /// tunnel's key is the one the snapshot's map names.
    snapshot: Option<Arc<PeerState>>,
    /// The latest route update, installed unless the tunnel is withdrawn.
    routes: Option<Arc<PeerRoutesInner>>,
}

/// Apply one snapshot, or withdraw the tunnel for it.
///
/// A snapshot stamped `withdrawn` removes every tunnel peer and empties the outbound routes (once,
/// on entry); then nothing is installed and the latest snapshot and route update are kept. A
/// snapshot that lifts the block is kept until the tunnel's key is the map's self key
/// ([`DataplaneActor::set_private_key`]); recovery makes every live row a new claim
/// ([`apply_peer_state`]) and installs the kept routes.
fn apply_snapshot(
    dp: &mut ts_dataplane::DataPlane,
    kept: &mut Withdrawal,
    msg: &Arc<PeerState>,
    contested: HashSet<PeerId>,
    persistent_keepalive_interval: Option<std::time::Duration>,
    withheld: &mut Withheld,
    control_now: &dyn Fn() -> chrono::DateTime<chrono::Utc>,
) {
    if msg.withdrawn {
        if kept.snapshot.is_none() {
            let rows = msg.peers.peers().keys().chain(&msg.deletions);
            for id in rows {
                dp.wireguard.remove_peer(ts_tunnel::PeerId(id.0));
            }
            *withheld = Withheld::default();
            dp.or_out.swap(Default::default());
            dp.ur_out.table = Default::default();
            dp.set_derp_routes(Default::default());
            dp.udp_mirror_routes = Default::default();
            tracing::warn!(
                "the tunnel is withdrawn: this node logged out, its key expired or it was removed"
            );
        }
        kept.snapshot = Some(msg.clone());
        return;
    }
    let mut state = msg.clone();
    if kept.snapshot.is_some() {
        if msg.self_key != Some(dp.wireguard.public_key()) {
            kept.snapshot = Some(msg.clone());
            return;
        }
        kept.snapshot = None;
        state = Arc::new(PeerState {
            upserts: msg.peers.peers().keys().copied().collect(),
            ..PeerState::clone(msg)
        });
        if let Some(routes) = &kept.routes {
            install_peer_routes(dp, routes);
        }
        tracing::info!("the tunnel is restored");
    }
    apply_peer_state(
        &mut dp.wireguard,
        &state,
        contested,
        CapabilityVersion::CURRENT,
        persistent_keepalive_interval,
        withheld,
        control_now,
    );
}

/// Apply one peer snapshot to the tunnel, withdrawing every key claim the snapshot no longer
/// grants before the claim is made again, so the tunnel's `nodekey collision` assertion cannot
/// fire.
///
/// A key can move between rows in one snapshot: a device that re-registered as a new node keeps
/// its node key, and a fresh full map then deletes the old row and adds the new one. Deleted rows
/// leave first; then each row that claims a key takes it from whichever tunnel peer still holds
/// it, which is always a row the snapshot no longer gives that key (deleted, rotated away, or
/// gone). Expired rows claim nothing.
///
/// A key that several live rows of the snapshot hold goes to the row with the highest control
/// node ID, as in Go (see [`contested_rows`]). The other rows get no tunnel peer. They are kept in
/// `withheld`, and each claims its key on a later snapshot once it wins it, even if that snapshot
/// does not upsert it. The outbound routes and the inbound source filter make the same choice
/// through [`peer_routes`](crate::src_filter::peer_routes).
///
/// A new claim, a key the tunnel does not yet hold under the row's ID, is refused when the row's
/// `KeyExpiry` is at or before control's time, which `control_now` reads (at most once per call):
/// the snapshot may have waited behind a stalled actor or a clock correction since the tracker
/// judged the row. A row the tunnel already holds is kept, as Go keeps its peers until the expiry
/// timer runs; the timer's snapshot removes it.
///
/// `contested` is [`contested_rows`] of `msg.peers`, computed by the caller before it takes the
/// dataplane lock.
pub(crate) fn apply_peer_state(
    wg: &mut ts_tunnel::Endpoint,
    msg: &PeerState,
    contested: HashSet<PeerId>,
    self_cap: CapabilityVersion,
    persistent_keepalive_interval: Option<std::time::Duration>,
    withheld: &mut Withheld,
    control_now: &dyn Fn() -> chrono::DateTime<chrono::Utc>,
) {
    let mut now = None;
    let mut refused = HashSet::new();
    for &id in msg.deletions.iter().chain(&contested) {
        wg.remove_peer(ts_tunnel::PeerId(id.0));
    }

    let waiting = withheld.contested.union(&withheld.refused);
    let claimants = msg.upserts.iter().chain(waiting).copied();
    for id in claimants.collect::<HashSet<PeerId>>() {
        if msg.deletions.contains(&id) || contested.contains(&id) {
            continue;
        }
        let Some((_, node)) = msg.peers.get(&id) else {
            if msg.upserts.contains(&id) {
                tracing::error!(
                    upsert = ?id,
                    "dataplane: upsert id missing from peer snapshot; skipping"
                );
            }
            continue;
        };

        let tunnel_id = ts_tunnel::PeerId(id.0);
        if !node.expired
            && node.node_key_expiry.is_some()
            && wg.peer_id(node.node_key) != Some(tunnel_id)
        {
            // The predicate is the expiry manager's, at control's time and no offset of its own.
            let now = *now.get_or_insert_with(control_now);
            if ts_control::ExpiryManager::new().is_expired(node, now) {
                tracing::debug!(peer = ?id, "dataplane: refusing a claim whose key expired");
                refused.insert(id);
                continue;
            }
        }
        if !node.expired
            && let Some(holder) = wg.peer_id(node.node_key)
            && holder != tunnel_id
        {
            wg.remove_peer(holder);
        }
        apply_tunnel_peer(wg, id, node, self_cap, persistent_keepalive_interval);
    }

    // Log a conflict when it starts or changes, not again on every snapshot while it lasts.
    if !contested.is_empty() && contested != withheld.contested {
        tracing::error!(
            peers = ?contested,
            "dataplane: live peers share a node key; only the highest node ID gets a tunnel peer"
        );
    }
    // A refused row claims again with the next snapshot, whether or not it upserts the row.
    *withheld = Withheld { contested, refused };
}

/// The rows [`apply_peer_state`] left without a tunnel peer, kept for the next snapshot.
#[derive(Debug, Default)]
pub(crate) struct Withheld {
    contested: HashSet<PeerId>,
    refused: HashSet<PeerId>,
}

/// The rows of `peers` that control gives a mark.
fn rows_where(
    peers: &crate::peer_tracker::PeerDb,
    marked: fn(&ts_control::Node) -> bool,
) -> HashSet<PeerId> {
    let rows = peers.peers().iter().filter(|(_, node)| marked(node));
    rows.map(|(&id, _)| id).collect()
}

/// The live rows of `peers` that lose their node key to another live row: for each key that more
/// than one live row holds, every row but the one with the highest control node ID.
///
/// This is how Go builds its WireGuard config. `nm.Peers` is sorted by node ID
/// (`types/netmap/netmap.go:39`), `nodeByKey` is filled in that order, so the highest ID is
/// written last (`ipn/ipnlocal/node_backend.go:785-786`), and the WireGuard peer for the key
/// carries that node's addresses (`node_backend.go:278-297`).
pub(crate) fn contested_rows(peers: &crate::peer_tracker::PeerDb) -> HashSet<PeerId> {
    let mut winners =
        HashMap::<ts_keys::NodePublicKey, (ts_control::NodeId, PeerId)>::with_capacity(
            peers.peers().len(),
        );
    let mut contested = HashSet::new();
    for (&id, node) in peers.peers() {
        if node.expired {
            continue;
        }
        let candidate = (node.id, id);
        match winners.entry(node.node_key) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(candidate);
            }
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                let loser = if candidate > *slot.get() {
                    std::mem::replace(slot.get_mut(), candidate).1
                } else {
                    id
                };
                contested.insert(loser);
            }
        }
    }
    contested
}

/// Match Go's `peerUsesHybridHandshakes` (`ipn/ipnlocal/node_backend.go`). Only the peer's
/// `CapMap` carries the switch. Ignore our own node attributes and the legacy `Capabilities` list.
///
/// A mismatched handshake is dropped without fallback. A Go peer reads our advertised version
/// and uses classic below 152, so we must also gate hybrid on our own declaration.
fn peer_uses_hybrid_handshakes(self_cap: CapabilityVersion, peer: &ts_control::Node) -> bool {
    self_cap >= CapabilityVersion::V152
        && peer.cap >= CapabilityVersion::V152
        && !peer.has_node_attr(ts_control::NODE_ATTR_DISABLE_HYBRID_HANDSHAKES)
}

/// Keep expired peers in the control snapshot for status, but remove all tunnel authority.
///
/// A live row's handshake kind follows [`peer_uses_hybrid_handshakes`] each time it is applied.
/// The tunnel keeps live sessions when the kind changes, and the next handshake uses the new one.
fn apply_tunnel_peer(
    wg: &mut ts_tunnel::Endpoint,
    id: PeerId,
    node: &ts_control::Node,
    self_cap: CapabilityVersion,
    persistent_keepalive_interval: Option<std::time::Duration>,
) {
    let id = ts_tunnel::PeerId(id.0);
    if node.expired {
        wg.remove_peer(id);
        return;
    }
    wg.upsert_peer(
        id,
        ts_tunnel::PeerConfig {
            key: node.node_key,
            psk: [0u8; 32].into(),
            // Keep the peer's path warm; None is the embedder's opt-out.
            persistent_keepalive_interval,
            hybrid: peer_uses_hybrid_handshakes(self_cap, node),
        },
    );
}

/// The tracker ignores an unchanged TSMP key, even when the control key is active.
/// The last two distinct keys suffice to distinguish a rotation back from a duplicate.
#[derive(Clone, Copy)]
pub(crate) struct PendingAdvert {
    pub(crate) peer: PeerId,
    previous: Option<ts_keys::DiscoPublicKey>,
    latest: ts_keys::DiscoPublicKey,
}

impl PendingAdvert {
    pub(crate) fn new(peer: PeerId, latest: ts_keys::DiscoPublicKey) -> Self {
        Self {
            peer,
            previous: None,
            latest,
        }
    }

    fn merge(&mut self, new: Self) {
        if new.latest != self.latest {
            self.previous = Some(self.latest);
            self.latest = new.latest;
        }
    }
}

/// The packet pump hands off each advertisement without waiting for the bus.
pub(crate) fn disco_advert_channel() -> (DiscoKeyHook, latest::Receiver<PeerId, PendingAdvert>) {
    let (tx, rx) = latest::channel();
    let hook: DiscoKeyHook = Arc::new(move |(peer, advert)| {
        tx.send_with(
            peer,
            PendingAdvert::new(peer, advert.key.into()),
            PendingAdvert::merge,
        );
    });
    (hook, rx)
}

/// Publish pending TSMP advertisements in order under
/// [`Env::tracker_input_order`](crate::Env::tracker_input_order) so neither a map nor an
/// observation splits a rotation. Ends when the data plane drops its hook.
async fn forward_disco_key_adverts(mut adverts: latest::Receiver<PeerId, PendingAdvert>, env: Env) {
    while let Some(advert) = adverts.recv().await {
        let peer = advert.peer;
        let _order = env.tracker_input_order().await;
        for key in advert.previous.into_iter().chain([advert.latest]) {
            tracing::debug!(?peer, %key, "publishing TSMP-advertised peer disco key");
            if let Err(e) = env.publish(PeerDiscoKeyAdvertisement { peer, key }).await {
                tracing::error!(error = %e, "publishing TSMP disco-key advertisement");
            }
        }
    }
}

/// Test access to the TSMP advertisement forwarder ([`forward_disco_key_adverts`]), and what the
/// runner's handoff tests read off a live [`DataplaneActor`].
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Run the real forwarder until its channel closes.
    pub(crate) async fn forward_adverts(
        adverts: latest::Receiver<PeerId, PendingAdvert>,
        env: Env,
    ) {
        forward_disco_key_adverts(adverts, env).await;
    }

    /// Keeps the actor busy until the sender is dropped or used, so asks queue behind it.
    pub(crate) struct Park(pub(crate) tokio::sync::oneshot::Receiver<()>);

    impl Message<Park> for DataplaneActor {
        type Reply = ();

        async fn handle(&mut self, park: Park, _ctx: &mut Context<Self, Self::Reply>) {
            park.0.await.ok();
        }
    }

    /// What the tunnel and the outbound tables hold for `peer` and a destination address `dst`.
    pub(crate) struct Probe {
        pub(crate) peer: PeerId,
        pub(crate) dst: std::net::Ipv4Addr,
    }

    #[derive(Debug, PartialEq, Eq, kameo::Reply)]
    pub(crate) struct Probed {
        /// The node key the tunnel holds for the peer.
        pub(crate) key: Option<ts_keys::NodePublicKey>,
        /// The tunnel peer the overlay table sends `dst` to.
        pub(crate) overlay: Option<PeerId>,
        /// Whether the underlay table and the DERP table name the peer.
        pub(crate) underlay: bool,
        pub(crate) derp: bool,
    }

    impl Message<Probe> for DataplaneActor {
        type Reply = Probed;

        async fn handle(&mut self, probe: Probe, _ctx: &mut Context<Self, Self::Reply>) -> Probed {
            let dp = self.dataplane.inner().await;
            let mut packet = PacketMut::new(20);
            packet[0] = 0x45;
            packet[16..20].copy_from_slice(&probe.dst.octets());
            let routed = dp.or_out.route([packet]).to_wireguard;
            Probed {
                key: dp.wireguard.peer_key(ts_tunnel::PeerId(probe.peer.0)),
                overlay: routed.keys().next().copied(),
                underlay: dp.ur_out.table.contains_key(&probe.peer),
                derp: dp.derp_routes.contains_key(&probe.peer),
            }
        }
    }

    /// The dataplane itself, to keep it busy.
    pub(crate) struct Lock;

    impl Message<Lock> for DataplaneActor {
        type Reply = Arc<ts_dataplane::async_tokio::DataPlane>;

        async fn handle(&mut self, _: Lock, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
            self.dataplane.clone()
        }
    }

    /// Whether the dataplane tells the netstack of a TUN node which addresses to take.
    #[cfg(feature = "tun")]
    pub(crate) struct SharesWithNetstack;

    #[cfg(feature = "tun")]
    impl Message<SharesWithNetstack> for DataplaneActor {
        type Reply = bool;

        async fn handle(
            &mut self,
            _: SharesWithNetstack,
            _: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.tun_endpoints.is_some()
        }
    }

    /// Where a peer outside tailnet lock may open the peerAPI.
    pub(crate) struct PeerapiAddrs;

    impl Message<PeerapiAddrs> for DataplaneActor {
        type Reply = Vec<core::net::IpAddr>;

        async fn handle(
            &mut self,
            _: PeerapiAddrs,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.dataplane.inner().await.peerapi_addrs.clone()
        }
    }

    /// Send a packet to a peer through the tunnel; what it produces is dropped.
    pub(crate) struct TunnelSend(pub(crate) PeerId);

    impl Message<TunnelSend> for DataplaneActor {
        type Reply = ();

        async fn handle(&mut self, to: TunnelSend, _ctx: &mut Context<Self, Self::Reply>) {
            let mut dp = self.dataplane.inner().await;
            let packets = vec![PacketMut::new(20)];
            drop(dp.wireguard.send([(ts_tunnel::PeerId(to.0.0), packets)]));
        }
    }

    /// The MTU that limits the tunnel's padding.
    #[cfg(feature = "tun")]
    pub(crate) struct TunnelMtu;

    #[cfg(feature = "tun")]
    impl Message<TunnelMtu> for DataplaneActor {
        type Reply = usize;

        async fn handle(&mut self, _: TunnelMtu, _ctx: &mut Context<Self, usize>) -> usize {
            self.dataplane.inner().await.wireguard.mtu()
        }
    }

    /// The public half of the key the tunnel runs under.
    pub(crate) struct TunnelKey;

    impl Message<TunnelKey> for DataplaneActor {
        type Reply = Option<ts_keys::NodePublicKey>;

        async fn handle(
            &mut self,
            _: TunnelKey,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            Some(self.dataplane.inner().await.wireguard.public_key())
        }
    }
}

#[cfg(test)]
mod tests {
    use kameo::actor::Spawn as _;
    use ts_bart::RoutingTable as _;
    use ts_control::{Node, StableNodeId, TailnetAddress};

    use super::{
        test_support::{Lock, PeerapiAddrs},
        *,
    };
    use crate::peer_tracker::PeerDb;

    /// A timer the tunnel scheduled while unattributed data was processed is picked up even when
    /// the run loop was not yet waiting: the wake is kept for the loop's next wait rather than lost
    /// until its old deadline, up to the 5 s idle floor (wireguard-go services its timers off the
    /// receive path, `device/receive.go:559-563`).
    #[tokio::test(start_paused = true)]
    async fn unattributed_processing_wakes_a_run_loop_that_was_not_yet_waiting() {
        let dp = ts_dataplane::async_tokio::DataPlane::new(ts_tunnel::NodeKeyPair::new());
        assert!(dp.process_unattributed(Vec::new()).await.is_empty());
        tokio::time::timeout(std::time::Duration::from_secs(1), dp.step())
            .await
            .expect("the run loop rereads its deadline at once");
    }

    /// With `block_incoming`, the shields are up before control sends the first filter.
    #[tokio::test]
    async fn the_shields_are_up_from_the_start() {
        for block_incoming in [true, false] {
            let mut env = crate::peer_tracker::tka_tests::test_env();
            env.block_incoming = block_incoming;
            let dataplane = DataplaneActor::spawn(env).ask(Lock).await.unwrap();
            let shields_up = dataplane.inner().await.packet_filter.shields_up();
            assert_eq!(shields_up, block_incoming);
        }
    }

    /// A node with the given tailnet addresses. `ipv4`/`ipv6` are prefix strings so a test can hand
    /// in the unspecified placeholders `TailnetAddress` synthesizes for a family the tailnet does
    /// not assign.
    fn node(stable: &str, ipv4: &str, ipv6: &str, is_wireguard_only: bool) -> Node {
        Node {
            id: 1,
            stable_id: StableNodeId(stable.to_string()),
            hostname: stable.to_string(),
            user_id: 0,
            tailnet: None,
            tags: vec![],
            // Go's `Node.Addresses` is what control actually assigned, and the wire -> domain
            // `From` impl copies that list verbatim: the unspecified placeholder is synthesized
            // onto `tailnet_address` alone, for a family the tailnet does not assign. Keep the
            // same split here, or a fixture credits a node with an address it was never given.
            addresses: [ipv4.parse().unwrap(), ipv6.parse().unwrap()]
                .into_iter()
                .filter(|net: &ipnet::IpNet| !net.addr().is_unspecified())
                .collect(),
            tailnet_address: TailnetAddress {
                ipv4: ipv4.parse().unwrap(),
                ipv6: ipv6.parse().unwrap(),
            },
            node_key: [0u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            key_signature: vec![],
            machine_key: None,
            disco_key: None,
            accepted_routes: vec![],
            underlay_addresses: vec![],
            derp_region: None,
            cap: Default::default(),
            cap_map: Default::default(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only,
            exit_node_dns_resolvers: vec![],
            stable_tailnet_id: None,
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
            extra: Default::default(),
        }
    }

    /// Past the packet filter, a peer outside tailnet lock may only get to an address where the
    /// netstack takes the packet in TUN mode. Any other one would lead to a program of the host.
    #[tokio::test]
    async fn the_peerapi_is_only_open_where_the_netstack_has_it() {
        let env = crate::peer_tracker::tka_tests::test_env();
        let dataplane = <DataplaneActor as kameo::actor::Spawn>::spawn(env);
        let endpoints = TunEndpoints::default();
        dataplane
            .ask(ShareWithNetstack {
                endpoints: endpoints.clone(),
            })
            .await
            .unwrap();
        let mut taken: Vec<core::net::IpAddr> = Vec::new();
        for own in ["100.64.0.1", "100.64.0.2"] {
            let mut node = node("self", &format!("{own}/32"), "fd7a:115c:a1e0::1/128", false);
            for other in ["100.64.0.99/32", "fd7a:115c:a1e0::99/128"] {
                node.addresses.push(other.parse().unwrap());
            }
            let vip = vec!["100.64.0.98".parse().unwrap()];
            node.service_vips.insert("svc:web".into(), vip);
            let map = ts_control::FoldedMap {
                self_node: Some(Arc::new(node)),
                ..Default::default()
            };
            let map = crate::compat::LegacyProjection::default()
                .project(ts_control::SessionOpen::Fresh, &map);
            taken.push(own.parse().unwrap());
            // The dataplane is busy, so it cannot let anyone in yet. The netstack has the address
            // already. No other actor has seen the map.
            let lock = dataplane.ask(Lock).await.unwrap();
            let busy = lock.inner().await;
            dataplane.tell(Arc::new(map)).await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while endpoints.addresses() != taken {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the netstack takes the address before a peer gets in");
            drop(busy);
            assert_eq!(
                dataplane.ask(PeerapiAddrs).await.unwrap(),
                taken[taken.len() - 1..]
            );
        }
    }

    /// Data in either direction counts as traffic with a peer; a WireGuard keepalive does not,
    /// since this fork keeps one going to every peer with a session, and neither does a handshake,
    /// since those keepalives cause periodic rekeys. A peer is reported once per report interval
    /// however many batches it sends.
    #[tokio::test(start_paused = true)]
    async fn peer_activity_counts_data_but_not_keepalives_or_handshakes() {
        let activity = PeerActivity::default();
        let peer = PeerId(7);
        let packet = |len: usize| PacketMut::from([vec![4u8, 0, 0, 0], vec![0; len - 4]].concat());
        let reported = async |activity: &PeerActivity| {
            tokio::time::timeout(std::time::Duration::from_millis(10), activity.next())
                .await
                .ok()
        };

        activity.note(peer, &[packet(32)]);
        assert_eq!(
            reported(&activity).await,
            None,
            "a keepalive is not traffic"
        );

        activity.note(peer, &[PacketMut::from(vec![1u8; 148])]);
        assert_eq!(
            reported(&activity).await,
            None,
            "a handshake initiation is not traffic"
        );

        activity.note(peer, &[PacketMut::from(vec![2u8; 92])]);
        assert_eq!(
            reported(&activity).await,
            None,
            "a handshake response is not traffic"
        );

        activity.note(peer, &[packet(32), packet(48)]);
        assert_eq!(reported(&activity).await, Some(vec![peer]), "data is");

        activity.note(peer, &[packet(48)]);
        assert_eq!(
            reported(&activity).await,
            None,
            "reported at most once per interval"
        );

        tokio::time::advance(PEER_ACTIVITY_REPORT_INTERVAL).await;
        activity.note(peer, &[packet(48)]);
        assert_eq!(reported(&activity).await, Some(vec![peer]));
    }

    /// A peer is active for 45 s after the last WireGuard packet this node sent it, a handshake or
    /// keepalive too, and inactive after (Go `PeerStatus.Active`, from `lastSendExt`,
    /// `wgengine/magicsock/endpoint.go:1134,2272`). Data that arrived does not make it active:
    /// nothing has authenticated it yet. It still counts as traffic, which keeps paths alive.
    #[tokio::test(start_paused = true)]
    async fn a_peer_is_active_only_while_this_node_sends_to_it() {
        let window = ts_magicsock::SESSION_ACTIVE_TIMEOUT;
        let activity = PeerActivity::default();
        let (to_dataplane, _received) = UnderlayToDataplane::for_test(activity.clone());
        let (mut from_dataplane, to_underlay) = UnderlayFromDataplane::for_test(activity.clone());
        let (receives_from, sends_to, shakes_hands) = (PeerId(7), PeerId(8), PeerId(9));
        let data = || PacketMut::from([vec![4u8, 0, 0, 0], vec![0; 44]].concat());

        to_dataplane.send((receives_from, vec![data()])).unwrap();
        assert!(activity.sent_within(window).is_empty(), "nothing was sent");
        assert_eq!(activity.next().await, [receives_from], "paths are kept");

        // A receipt just before a send to the same peer does not hide the send.
        to_dataplane.send((sends_to, vec![data()])).unwrap();
        to_underlay.send((sends_to, vec![data()])).unwrap();
        let handshake = PacketMut::from(vec![1u8; 148]);
        to_underlay.send((shakes_hands, vec![handshake])).unwrap();
        for _ in 0..2 {
            from_dataplane.recv().await.unwrap();
        }
        let active = HashSet::from([sends_to, shakes_hands]);
        assert_eq!(activity.sent_within(window), active);
        assert_eq!(activity.next().await, [sends_to], "a handshake is no data");

        tokio::time::advance(window - std::time::Duration::from_millis(1)).await;
        to_dataplane.send((sends_to, vec![data()])).unwrap();
        assert_eq!(activity.sent_within(window), active);
        tokio::time::advance(std::time::Duration::from_millis(1)).await;
        assert!(activity.sent_within(window).is_empty(), "no send for 45 s");
    }

    /// A packet that waits for a DERP connection makes its peer active before it is taken, as Go
    /// stamps `lastSendExt` before the DERP queue. One noted before is not noted again.
    #[tokio::test(start_paused = true)]
    async fn a_packet_queued_for_derp_makes_its_peer_active() {
        let window = ts_magicsock::SESSION_ACTIVE_TIMEOUT;
        let activity = PeerActivity::default();
        let (from_dataplane, to_underlay) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let handshake = PacketMut::from(vec![1u8; 148]);
        to_underlay.send((PeerId(7), vec![handshake])).unwrap();
        assert!(activity.sent_within(window).is_empty(), "not noted yet");

        from_dataplane.note_queued(None);
        assert_eq!(activity.sent_within(window), HashSet::from([PeerId(7)]));

        tokio::time::advance(window).await;
        from_dataplane.note_queued(from_dataplane.newest_queued());
        assert!(activity.sent_within(window).is_empty(), "noted once");
    }

    /// A peer that left the netmap is forgotten.
    #[test]
    fn a_departed_peer_is_not_active() {
        let activity = PeerActivity::default();
        let packet = [PacketMut::from(vec![1u8; 148])];
        activity.note_sent(PeerId(1), &packet);
        activity.note_sent(PeerId(2), &packet);
        activity.retain(|peer| peer == PeerId(2));
        let window = ts_magicsock::SESSION_ACTIVE_TIMEOUT;
        assert_eq!(activity.sent_within(window), HashSet::from([PeerId(2)]));
    }

    #[test]
    fn expired_peer_update_removes_tunnel_and_recovery_recreates_it() {
        let mut peer = node("peer", "100.64.0.1/32", "fd7a::1/128", false);
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        let id = PeerId(1);
        let tunnel_id = ts_tunnel::PeerId(id.0);
        peer.node_key = ts_tunnel::NodeKeyPair::new().public;
        apply_tunnel_peer(&mut wg, id, &peer, CapabilityVersion::CURRENT, None);
        assert_eq!(wg.peer_key(tunnel_id), Some(peer.node_key));
        // Stage a handshake so expiry must also remove its queue, ID and retransmit timer.
        assert!(
            !wg.send([(tunnel_id, vec![PacketMut::from(&b"staged"[..])])])
                .to_peers
                .is_empty()
        );
        assert!(wg.next_event().is_some());
        peer.expired = true;
        apply_tunnel_peer(&mut wg, id, &peer, CapabilityVersion::CURRENT, None);
        assert_eq!(wg.peer_key(tunnel_id), None);
        assert!(wg.next_event().is_none());
        assert!(!wg.remove_peer(tunnel_id));
        // Repeated expired snapshot is idempotent.
        apply_tunnel_peer(&mut wg, id, &peer, CapabilityVersion::CURRENT, None);
        assert_eq!(wg.peer_key(tunnel_id), None);
        peer.expired = false;
        apply_tunnel_peer(&mut wg, id, &peer, CapabilityVersion::CURRENT, None);
        assert_eq!(wg.peer_key(tunnel_id), Some(peer.node_key));
        assert!(wg.next_event().is_none());
    }

    /// A live row under control ID `control_id` that holds the node key `[key; 32]`.
    fn keyed(stable: &str, control_id: u8, key: u8) -> Node {
        let mut n = node(
            stable,
            &format!("192.0.2.{control_id}/32"),
            &format!("2001:db8::{control_id}/128"),
            false,
        );
        n.id = control_id.into();
        n.node_key = [key; 32].into();
        n
    }

    /// One snapshot of `db`, upserting `upserts` and deleting `deletions`. Each call builds fresh
    /// sets, so each iterates in its own order.
    fn snapshot(db: &PeerDb, upserts: &[PeerId], deletions: &[PeerId]) -> PeerState {
        PeerState {
            upserts: upserts.iter().copied().collect(),
            withdrawn: false,
            self_key: None,
            deletions: deletions.iter().copied().collect(),
            peers: Arc::new(db.clone()),
            silent_disco: false,
            map: None,
        }
    }

    /// Apply `state` as the actor does.
    fn apply(wg: &mut ts_tunnel::Endpoint, state: &PeerState, withheld: &mut Withheld) {
        apply_peer_state(
            wg,
            state,
            contested_rows(&state.peers),
            CapabilityVersion::CURRENT,
            None,
            withheld,
            &crate::peer_tracker::local_now,
        );
    }

    fn tunnel_key(wg: &ts_tunnel::Endpoint, id: PeerId) -> Option<ts_keys::NodePublicKey> {
        wg.peer_key(ts_tunnel::PeerId(id.0))
    }

    fn key(byte: u8) -> ts_keys::NodePublicKey {
        [byte; 32].into()
    }

    /// Each multi-row case runs this many times, each on fresh sets in their own iteration order,
    /// so a result that depends on the order the snapshot's ids are visited shows up.
    const ORDERS: usize = 16;

    /// A node key leaves one row and lands on another in one snapshot: the device re-registered as
    /// a new node while this node was not watching, so a fresh full map has only the new row. The
    /// old row's key is withdrawn before the new row claims it.
    #[test]
    fn a_key_released_by_a_removed_row_is_claimed_in_the_same_snapshot() {
        let mut db = PeerDb::default();
        let old = db.upsert(&keyed("old", 1, 7));
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        apply(
            &mut wg,
            &snapshot(&db, &[old], &[]),
            &mut Withheld::default(),
        );
        assert_eq!(tunnel_key(&wg, old), Some(key(7)));

        db.remove(&StableNodeId("old".into()));
        let new = db.upsert(&keyed("new", 2, 7));
        apply(
            &mut wg,
            &snapshot(&db, &[new], &[old]),
            &mut Withheld::default(),
        );
        assert_eq!(tunnel_key(&wg, old), None);
        assert_eq!(tunnel_key(&wg, new), Some(key(7)));
    }

    /// One row moves to a new key while another takes its old one, and two rows swap keys: every
    /// row ends on its new key, whatever order the snapshot is visited in.
    #[test]
    fn key_handoffs_and_swaps_install_every_row_on_its_new_key() {
        for _ in 0..ORDERS {
            // a holds 1; then a moves to 2 (a new peer, a2) and b takes 1.
            let mut db = PeerDb::default();
            let a = db.upsert(&keyed("a", 1, 1));
            let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
            apply(&mut wg, &snapshot(&db, &[a], &[]), &mut Withheld::default());
            let a2 = db.upsert(&keyed("a", 1, 2));
            let b = db.upsert(&keyed("b", 2, 1));
            apply(
                &mut wg,
                &snapshot(&db, &[a2, b], &[a]),
                &mut Withheld::default(),
            );
            assert_eq!(
                (tunnel_key(&wg, a), tunnel_key(&wg, a2), tunnel_key(&wg, b)),
                (None, Some(key(2)), Some(key(1)))
            );

            // a2 and b swap keys, each as a new peer.
            let a3 = db.upsert(&keyed("a", 1, 1));
            let b2 = db.upsert(&keyed("b", 2, 2));
            apply(
                &mut wg,
                &snapshot(&db, &[a3, b2], &[a2, b]),
                &mut Withheld::default(),
            );
            assert_eq!(
                (tunnel_key(&wg, a3), tunnel_key(&wg, b2)),
                (Some(key(1)), Some(key(2)))
            );
            assert_eq!((tunnel_key(&wg, a2), tunnel_key(&wg, b)), (None, None));
        }
    }

    /// Two live rows share a node key. As in Go's WireGuard config, the row with the higher control
    /// node ID holds the key while both are live, whichever row arrived first. Once the winner
    /// leaves, the other row claims the key without being upserted again.
    #[test]
    fn a_key_two_live_rows_share_goes_to_the_higher_node_id() {
        for newcomer_id in [1, 3] {
            for winner_leaves_by_expiry in [false, true] {
                for _ in 0..ORDERS {
                    let mut withheld = Withheld::default();
                    let mut db = PeerDb::default();
                    let a = db.upsert(&keyed("a", 2, 7));
                    let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
                    apply(&mut wg, &snapshot(&db, &[a], &[]), &mut withheld);
                    assert_eq!(tunnel_key(&wg, a), Some(key(7)));

                    let b = db.upsert(&keyed("b", newcomer_id, 7));
                    let (winner, winner_stable, winner_id, loser) = if newcomer_id > 2 {
                        (b, "b", newcomer_id, a)
                    } else {
                        (a, "a", 2, b)
                    };
                    apply(&mut wg, &snapshot(&db, &[b], &[]), &mut withheld);
                    assert_eq!(
                        (tunnel_key(&wg, winner), tunnel_key(&wg, loser)),
                        (Some(key(7)), None)
                    );
                    // A snapshot that touches neither row keeps the winner on the key.
                    apply(&mut wg, &snapshot(&db, &[], &[]), &mut withheld);
                    assert_eq!(
                        (tunnel_key(&wg, winner), tunnel_key(&wg, loser)),
                        (Some(key(7)), None)
                    );
                    assert_eq!(withheld.contested, HashSet::from([loser]));

                    if winner_leaves_by_expiry {
                        let mut expired = keyed(winner_stable, winner_id, 7);
                        expired.expired = true;
                        db.upsert(&expired);
                        apply(&mut wg, &snapshot(&db, &[winner], &[]), &mut withheld);
                    } else {
                        db.remove(&StableNodeId(winner_stable.into()));
                        apply(&mut wg, &snapshot(&db, &[], &[winner]), &mut withheld);
                    }
                    assert_eq!(
                        (tunnel_key(&wg, winner), tunnel_key(&wg, loser)),
                        (None, Some(key(7)))
                    );
                    assert!(withheld.contested.is_empty() && withheld.refused.is_empty());
                }
            }
        }
    }

    /// An expired row keeps control's key in the snapshot (control flagged it) but claims nothing,
    /// so a live row with the same key claims it, whether or not the expired row held it before
    /// and in either visiting order.
    #[test]
    fn an_expired_row_never_blocks_a_live_row_on_the_same_key() {
        for incumbent_installed in [false, true] {
            for _ in 0..ORDERS {
                let mut db = PeerDb::default();
                let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
                let a = db.upsert(&keyed("a", 1, 7));
                if incumbent_installed {
                    apply(&mut wg, &snapshot(&db, &[a], &[]), &mut Withheld::default());
                }
                let mut expired = keyed("a", 1, 7);
                expired.expired = true;
                db.upsert(&expired);
                let c = db.upsert(&keyed("c", 3, 7));
                apply(
                    &mut wg,
                    &snapshot(&db, &[a, c], &[]),
                    &mut Withheld::default(),
                );
                assert_eq!(
                    (tunnel_key(&wg, a), tunnel_key(&wg, c)),
                    (None, Some(key(7)))
                );
            }
        }
    }

    /// The snapshot decides who holds a key: a tunnel peer the snapshot no longer has, even one it
    /// did not list as deleted, gives its key up to the row that claims it.
    #[test]
    fn a_claimed_key_is_taken_from_a_tunnel_peer_the_snapshot_dropped() {
        let mut db = PeerDb::default();
        let old = db.upsert(&keyed("old", 1, 7));
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        apply(
            &mut wg,
            &snapshot(&db, &[old], &[]),
            &mut Withheld::default(),
        );

        db.remove(&StableNodeId("old".into()));
        let new = db.upsert(&keyed("new", 2, 7));
        apply(
            &mut wg,
            &snapshot(&db, &[new], &[]),
            &mut Withheld::default(),
        );
        assert_eq!(
            (tunnel_key(&wg, old), tunnel_key(&wg, new)),
            (None, Some(key(7)))
        );
    }

    /// A row a snapshot both upserts and deletes leaves the tunnel, as before this ordering.
    #[test]
    fn a_row_both_upserted_and_deleted_is_removed() {
        let mut db = PeerDb::default();
        let a = db.upsert(&keyed("a", 1, 7));
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        apply(&mut wg, &snapshot(&db, &[a], &[]), &mut Withheld::default());
        apply(
            &mut wg,
            &snapshot(&db, &[a], &[a]),
            &mut Withheld::default(),
        );
        assert_eq!(tunnel_key(&wg, a), None);
    }

    /// A row that moves onto a key a higher node ID holds is a new peer, with a fresh `PeerId`, and
    /// gets no tunnel peer; the tunnel peer on its old key leaves with the old `PeerId`: the
    /// snapshot grants that key to no row.
    #[test]
    fn a_row_that_loses_a_shared_key_leaves_its_old_key() {
        let mut withheld = Withheld::default();
        let mut db = PeerDb::default();
        let a = db.upsert(&keyed("a", 1, 8));
        let b = db.upsert(&keyed("b", 2, 7));
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        apply(&mut wg, &snapshot(&db, &[a, b], &[]), &mut withheld);
        assert_eq!(
            (tunnel_key(&wg, a), tunnel_key(&wg, b)),
            (Some(key(8)), Some(key(7)))
        );

        let a2 = db.upsert(&keyed("a", 1, 7));
        apply(&mut wg, &snapshot(&db, &[a2], &[a]), &mut withheld);
        assert_eq!(
            (tunnel_key(&wg, a), tunnel_key(&wg, a2), tunnel_key(&wg, b)),
            (None, None, Some(key(7)))
        );
        assert_eq!(wg.peer_id(key(8)), None);
        assert_eq!(withheld.contested, HashSet::from([a2]));
    }

    /// Counts the error events sent to it while it is the thread's default subscriber.
    #[derive(Clone, Default)]
    struct ErrorCount(Arc<std::sync::atomic::AtomicUsize>);

    impl tracing::Subscriber for ErrorCount {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() == tracing::Level::ERROR
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, _: &tracing::Event<'_>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// A shared key is logged once when the conflict starts, not again on each snapshot while it
    /// lasts.
    #[test]
    fn a_shared_key_is_logged_once_while_it_lasts() {
        let errors = ErrorCount::default();
        // With one live dispatcher, tracing caches a callsite's interest from the registering
        // thread's subscriber alone, so a parallel test that reaches the log first would disable
        // it here. A second live dispatcher makes tracing ask every live one.
        let _second = tracing::Dispatch::new(ErrorCount::default());
        tracing::subscriber::with_default(errors.clone(), || {
            let mut withheld = Withheld::default();
            let mut db = PeerDb::default();
            let a = db.upsert(&keyed("a", 1, 7));
            let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
            apply(&mut wg, &snapshot(&db, &[a], &[]), &mut withheld);
            let b = db.upsert(&keyed("b", 2, 7));
            apply(&mut wg, &snapshot(&db, &[b], &[]), &mut withheld);
            apply(&mut wg, &snapshot(&db, &[], &[]), &mut withheld);
            apply(&mut wg, &snapshot(&db, &[a, b], &[]), &mut withheld);
        });
        assert_eq!(errors.0.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    /// This node's advertisement source addresses (Go `self.Addresses()` as
    /// `selfIPMatchingFamily` walks it): IPv4 first, IPv6 second, and the unspecified placeholder
    /// for a family the tailnet does not assign left out entirely.
    #[test]
    fn self_advertisement_addrs_skip_the_unassigned_family() {
        let dual = node("self", "100.64.0.1/32", "fd7a:115c:a1e0::1/128", false);
        assert_eq!(
            advertisement_self_addrs(&dual),
            vec![
                IpAddr::from([100, 64, 0, 1]),
                "fd7a:115c:a1e0::1".parse::<IpAddr>().unwrap(),
            ],
            "IPv4 comes first, the order control sends"
        );

        let v4_only = node("self", "100.64.0.1/32", "::/128", false);
        assert_eq!(
            advertisement_self_addrs(&v4_only),
            vec![IpAddr::from([100, 64, 0, 1])],
            "the unspecified IPv6 placeholder is not an address"
        );

        let v6_only = node("self", "0.0.0.0/32", "fd7a:115c:a1e0::1/128", false);
        assert_eq!(
            advertisement_self_addrs(&v6_only),
            vec!["fd7a:115c:a1e0::1".parse::<IpAddr>().unwrap()],
            "an IPv6-only tailnet still has a source address"
        );

        assert!(
            advertisement_self_addrs(&node("self", "0.0.0.0/32", "::/128", false)).is_empty(),
            "a node with no addresses at all advertises from nowhere"
        );
    }

    /// A placeholder for a family the tailnet does not assign belongs to `tailnet_address` alone,
    /// never to `Node::addresses` (Go `Node.Addresses`, control's assigned list, which the wire ->
    /// domain `From` impl copies verbatim). `Node::is_router` asks "does this node route anything
    /// besides its own addresses" of exactly that list, so a placeholder left in it answers "the
    /// unassigned family is mine" and swallows a genuinely routed prefix.
    #[test]
    fn placeholder_families_are_not_assigned_addresses() {
        let v4_only = node("self", "100.64.0.1/32", "::/128", false);

        // A route to the family the tailnet never assigned is a routed prefix, not one of this
        // node's own — the placeholder must not answer for it.
        let mut routes_the_unassigned_family = v4_only.clone();
        routes_the_unassigned_family.accepted_routes = vec!["::/128".parse().unwrap()];
        assert!(
            routes_the_unassigned_family.is_router(),
            "a prefix this node was never assigned is a route, whatever family it is in"
        );

        // The same prefixes `advertisement_self_addrs` is willing to speak from, and no others:
        // the two views of "what did control assign us" cannot disagree.
        assert_eq!(
            v4_only
                .addresses
                .iter()
                .map(|net| net.addr())
                .collect::<Vec<_>>(),
            advertisement_self_addrs(&v4_only),
            "the unspecified IPv6 placeholder is not an assigned prefix"
        );

        let dual = node("self", "100.64.0.1/32", "fd7a:115c:a1e0::1/128", false);
        assert_eq!(
            dual.addresses.len(),
            2,
            "a dual-stack node keeps both assigned prefixes"
        );
    }

    /// A peer's advertisement destination is Go's `endpoint.nodeAddr`, "the node's first tailscale
    /// address" — IPv4 where the tailnet assigns one — and it carries `IsWireGuardOnly` through to
    /// the refusal in the dataplane.
    #[test]
    fn peer_advertisement_target_is_the_nodes_first_address() {
        let dual = node("peer", "100.64.0.2/32", "fd7a:115c:a1e0::2/128", false);
        assert_eq!(
            advertisement_target(&dual),
            Some(AdvertisementTarget {
                node_addr: IpAddr::from([100, 64, 0, 2]),
                wireguard_only: false,
            }),
        );

        let v6_only = node("peer", "0.0.0.0/32", "fd7a:115c:a1e0::2/128", false);
        assert_eq!(
            advertisement_target(&v6_only),
            Some(AdvertisementTarget {
                node_addr: "fd7a:115c:a1e0::2".parse().unwrap(),
                wireguard_only: false,
            }),
            "a peer with no IPv4 is addressed over IPv6",
        );

        assert_eq!(
            advertisement_target(&node("peer", "100.64.0.3/32", "::/128", true)),
            Some(AdvertisementTarget {
                node_addr: IpAddr::from([100, 64, 0, 3]),
                wireguard_only: true,
            }),
            "IsWireGuardOnly is carried, not filtered out here",
        );

        assert_eq!(
            advertisement_target(&node("peer", "0.0.0.0/32", "::/128", false)),
            None,
            "a peer with no address at all cannot be advertised to",
        );
    }

    /// The per-peer map is rebuilt from the snapshot, so a peer that left the netmap stops being
    /// advertised to without any separate deletion bookkeeping.
    #[test]
    fn advertisement_targets_follow_the_peer_snapshot() {
        let mut db = crate::peer_tracker::PeerDb::default();
        let a = db.upsert(&node("a", "100.64.0.2/32", "::/128", false));
        let b = db.upsert(&Node {
            id: 2,
            ..node("b", "192.0.2.3/32", "::/128", false)
        });

        let targets = advertisement_targets(&db);
        assert_eq!(targets.len(), 2);
        assert_eq!(
            targets.get(&a).map(|t| t.node_addr),
            Some(IpAddr::from([100, 64, 0, 2]))
        );

        db.remove(&StableNodeId("b".to_string()));
        let targets = advertisement_targets(&db);
        assert_eq!(targets.len(), 1, "a departed peer is no longer a target");
        assert!(targets.contains_key(&a));
        assert!(!targets.contains_key(&b));
    }

    /// Packets handed back after a lapsed send go to the peer's DERP transport, and nowhere for a
    /// peer without one.
    #[tokio::test]
    async fn send_via_derp_uses_the_peer_derp_transport() {
        let dp = ts_dataplane::async_tokio::DataPlane::new(ts_tunnel::NodeKeyPair::new());
        let (direct, mut direct_rx, _) = dp.new_underlay_transport().await;
        let (derp, mut derp_rx, _) = dp.new_underlay_transport().await;
        {
            let mut inner = dp.inner().await;
            inner.ur_out.table.insert(PeerId(1), direct);
            inner.derp_routes.insert(PeerId(1), derp);
        }
        assert!(
            dp.send_via_derp(PeerId(1), vec![PacketMut::from(&b"x"[..])])
                .await
        );
        let (peer, pkts) = derp_rx.try_recv().expect("sent over DERP");
        assert_eq!((peer, pkts[0].as_ref()), (PeerId(1), &b"x"[..]));
        assert!(direct_rx.try_recv().is_err());
        assert!(
            !dp.send_via_derp(PeerId(2), vec![PacketMut::from(&b"y"[..])])
                .await
        );
    }

    /// A route update replaces both underlay tables: a DERP transport the new update no longer
    /// names is gone, and one it names is installed.
    #[test]
    fn install_peer_routes_replaces_both_maps() {
        let (direct, derp) = (UnderlayTransportId(0), UnderlayTransportId(1));
        let (kept, dropped) = (PeerId(1), PeerId(2));
        let mut dp = ts_dataplane::DataPlane::new(ts_tunnel::NodeKeyPair::new());
        dp.ur_out.table.insert(dropped, derp);
        dp.derp_routes.insert(dropped, derp);
        dp.udp_mirror_routes.insert(dropped, direct);

        install_peer_routes(
            &mut dp,
            &PeerRoutesInner {
                underlay_routes: HashMap::from([(kept, direct)]),
                derp_routes: HashMap::from([(kept, derp)]),
                udp_mirror_routes: HashMap::from([(kept, direct)]),
                overlay_out_routes: Default::default(),
            },
        );
        assert_eq!(dp.ur_out.table, HashMap::from([(kept, direct)]));
        assert_eq!(dp.derp_routes, HashMap::from([(kept, derp)]));
        assert_eq!(dp.udp_mirror_routes, HashMap::from([(kept, direct)]));
    }

    /// An instant `secs` after a base well above the expiry manager's clock floor.
    fn at(secs: i64) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap()
    }

    /// A live row under control ID `id` holding key `[key; 32]` that expires `secs` after [`at`]'s base.
    fn expiring(stable: &str, id: u8, key: u8, secs: i64) -> Node {
        let mut n = keyed(stable, id, key);
        n.node_key_expiry = Some(at(secs));
        n
    }

    /// [`apply`] with control's time at `now`.
    fn apply_at(
        wg: &mut ts_tunnel::Endpoint,
        state: &PeerState,
        withheld: &mut Withheld,
        now: chrono::DateTime<chrono::Utc>,
    ) {
        apply_peer_state(
            wg,
            state,
            contested_rows(&state.peers),
            CapabilityVersion::CURRENT,
            None,
            withheld,
            &|| now,
        );
    }

    /// A new claim whose deadline is at or before control's time when the snapshot is applied is
    /// refused, whatever the tracker judged when it built the snapshot; one after it is admitted.
    /// (Go reads the peer config under `wgLock` at apply time, with no queue.)
    #[test]
    fn a_new_claim_is_refused_once_its_deadline_has_passed() {
        for (secs, claimed) in [(99, false), (100, false), (101, true)] {
            let mut db = PeerDb::default();
            let b = db.upsert(&expiring("b", 2, 7, secs));
            let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
            apply_at(
                &mut wg,
                &snapshot(&db, &[b], &[]),
                &mut Withheld::default(),
                at(100),
            );
            assert_eq!(
                tunnel_key(&wg, b),
                claimed.then(|| key(7)),
                "expires at {secs}"
            );
        }
    }

    /// A key that never expires is no claim to judge, and the clock is not read for it.
    #[test]
    fn a_claim_with_no_expiry_reads_no_clock() {
        let mut db = PeerDb::default();
        let a = db.upsert(&keyed("a", 2, 7));
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        let state = snapshot(&db, &[a], &[]);
        apply_peer_state(
            &mut wg,
            &state,
            HashSet::new(),
            CapabilityVersion::CURRENT,
            None,
            &mut Withheld::default(),
            &|| panic!("no claim here has a deadline"),
        );
        assert_eq!(tunnel_key(&wg, a), Some(key(7)));
    }

    /// Control's time below the usable-clock floor refuses nothing (Go `flagExpiredPeers`
    /// `expiry.go:104-107`, a control time before the epoch is not trusted).
    #[test]
    fn below_the_clock_floor_a_claim_past_its_deadline_is_admitted() {
        let floor = ts_control::flag_expired_peers_epoch();
        let mut db = PeerDb::default();
        let mut row = keyed("b", 2, 7);
        row.node_key_expiry = Some(floor - chrono::TimeDelta::days(30));
        let b = db.upsert(&row);
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        let state = snapshot(&db, &[b], &[]);
        apply_at(
            &mut wg,
            &state,
            &mut Withheld::default(),
            floor - chrono::TimeDelta::days(1),
        );
        assert_eq!(tunnel_key(&wg, b), Some(key(7)), "below the floor");

        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        apply_at(
            &mut wg,
            &state,
            &mut Withheld::default(),
            floor + chrono::TimeDelta::days(1),
        );
        assert_eq!(tunnel_key(&wg, b), None, "above it");
    }

    /// A claim the tunnel already holds is not judged again, even past its deadline: Go keeps its
    /// peers until the expiry timer runs, and the timer's snapshot removes the row.
    #[test]
    fn a_claim_the_tunnel_already_holds_is_kept_past_its_deadline() {
        let mut db = PeerDb::default();
        let b = db.upsert(&expiring("b", 2, 7, 10));
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        apply_at(
            &mut wg,
            &snapshot(&db, &[b], &[]),
            &mut Withheld::default(),
            at(0),
        );
        assert_eq!(tunnel_key(&wg, b), Some(key(7)));

        // Restated after its deadline (a patch, a route change): still the same claim.
        apply_peer_state(
            &mut wg,
            &snapshot(&db, &[b], &[]),
            HashSet::new(),
            CapabilityVersion::CURRENT,
            None,
            &mut Withheld::default(),
            &|| panic!("an existing claim is not judged"),
        );
        assert_eq!(tunnel_key(&wg, b), Some(key(7)));
    }

    /// The clock is read once for a snapshot with several new claims.
    #[test]
    fn the_clock_is_read_once_for_all_the_claims_of_a_snapshot() {
        let mut db = PeerDb::default();
        let ids: Vec<_> = (2..6)
            .map(|n| db.upsert(&expiring(&format!("p{n}"), n, n, 500)))
            .collect();
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        let reads = std::cell::Cell::new(0);
        apply_peer_state(
            &mut wg,
            &snapshot(&db, &ids, &[]),
            HashSet::new(),
            CapabilityVersion::CURRENT,
            None,
            &mut Withheld::default(),
            &|| {
                reads.set(reads.get() + 1);
                at(0)
            },
        );
        assert_eq!(
            (
                reads.get(),
                ids.iter()
                    .filter(|id| tunnel_key(&wg, **id).is_some())
                    .count()
            ),
            (1, 4)
        );
    }

    /// A refused claim leaves the tunnel as it was for the holder of the key; the row's old key
    /// leaves with the row's deletion, as the tracker gives a rotated key a new row.
    #[test]
    fn a_refused_claim_takes_nothing_from_the_key_holder() {
        let mut db = PeerDb::default();
        let holder = db.upsert(&keyed("holder", 5, 7));
        let row = db.upsert(&keyed("row", 3, 8));
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        apply_at(
            &mut wg,
            &snapshot(&db, &[holder, row], &[]),
            &mut Withheld::default(),
            at(0),
        );

        // The row's next key is the holder's, with a deadline that has passed.
        let moved = db.upsert(&expiring("row", 3, 7, -1));
        apply_at(
            &mut wg,
            &snapshot(&db, &[moved], &[row]),
            &mut Withheld::default(),
            at(0),
        );
        assert_eq!(
            tunnel_key(&wg, holder),
            Some(key(7)),
            "the holder keeps its key"
        );
        assert_eq!((tunnel_key(&wg, moved), tunnel_key(&wg, row)), (None, None));
    }

    /// A refused claim claims again with the next snapshot, whether or not that upserts the row: a
    /// correction of control's clock backwards makes the key live before the tracker flagged it.
    #[test]
    fn a_refused_claim_claims_again_when_its_key_is_live() {
        let mut db = PeerDb::default();
        let b = db.upsert(&expiring("b", 2, 7, 99));
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        let mut withheld = Withheld::default();
        apply_at(&mut wg, &snapshot(&db, &[b], &[]), &mut withheld, at(100));
        assert_eq!(tunnel_key(&wg, b), None);
        apply_at(&mut wg, &snapshot(&db, &[], &[]), &mut withheld, at(100));
        assert_eq!(tunnel_key(&wg, b), None, "still past its deadline");
        apply_at(&mut wg, &snapshot(&db, &[], &[]), &mut withheld, at(50));
        assert_eq!(tunnel_key(&wg, b), Some(key(7)));
        assert!(withheld.contested.is_empty() && withheld.refused.is_empty());
    }

    /// A refused row that another live row then contests moves from the refused set to the
    /// contested one, so the conflict is new to the contested set and is reported.
    #[test]
    fn a_refused_row_that_becomes_contested_moves_sets() {
        let mut db = PeerDb::default();
        let b = db.upsert(&expiring("b", 2, 7, 99));
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        let mut withheld = Withheld::default();
        apply_at(&mut wg, &snapshot(&db, &[b], &[]), &mut withheld, at(100));
        assert_eq!(withheld.refused, HashSet::from([b]));
        let c = db.upsert(&expiring("c", 3, 7, 999));
        apply_at(&mut wg, &snapshot(&db, &[c], &[]), &mut withheld, at(100));
        assert_eq!(withheld.contested, HashSet::from([b]));
        assert!(withheld.refused.is_empty());
    }

    /// The tunnel for the withdrawal tests: the node's key is `own`, and a snapshot of `db`.
    fn plane(own: &ts_tunnel::NodeKeyPair) -> ts_dataplane::DataPlane {
        ts_dataplane::DataPlane::new(own.clone())
    }

    fn stamped(
        mut state: PeerState,
        withdrawn: bool,
        self_key: Option<ts_keys::NodePublicKey>,
    ) -> Arc<PeerState> {
        state.withdrawn = withdrawn;
        state.self_key = self_key;
        Arc::new(state)
    }

    /// One route update's tables: `peer` reached at `addr` over `underlay`.
    fn routes_to(peer: PeerId, addr: &str, underlay: u32) -> PeerRoutesInner {
        let mut overlay = ts_bart::Table::default();
        overlay.insert(
            addr.parse().unwrap(),
            ts_overlay_router::outbound::RouteAction::Wireguard(peer),
        );
        PeerRoutesInner {
            underlay_routes: HashMap::from([(peer, UnderlayTransportId(underlay))]),
            derp_routes: HashMap::from([(peer, UnderlayTransportId(underlay))]),
            udp_mirror_routes: HashMap::new(),
            overlay_out_routes: overlay,
        }
    }

    fn snap(
        dp: &mut ts_dataplane::DataPlane,
        kept: &mut Withdrawal,
        withheld: &mut Withheld,
        state: &Arc<PeerState>,
    ) {
        apply_snapshot(
            dp,
            kept,
            state,
            contested_rows(&state.peers),
            None,
            withheld,
            &|| at(0),
        );
    }

    fn held(dp: &ts_dataplane::DataPlane, id: PeerId) -> bool {
        dp.wireguard.peer_key(ts_tunnel::PeerId(id.0)).is_some()
    }

    fn routed(dp: &ts_dataplane::DataPlane, peer: PeerId) -> bool {
        dp.ur_out.table.contains_key(&peer) || dp.derp_routes.contains_key(&peer)
    }

    /// Entering a withdrawal removes the tunnel peer of every row and deletion of the snapshot,
    /// forgets the withheld rows and empties all three outbound tables (Go
    /// `TestEngineReconfigOnStateChange` `Expire`, `ipn/ipnlocal/state_test.go:1456`, expects the
    /// engine's config empty; the host's routes and DNS are not touched here).
    #[test]
    fn withdrawing_removes_every_peer_and_empties_the_outbound_tables() {
        let own = ts_tunnel::NodeKeyPair::new();
        let mut dp = plane(&own);
        let mut kept = Withdrawal::default();
        let mut withheld = Withheld::default();
        let mut db = PeerDb::default();
        let (a, b, loser) = (
            db.upsert(&keyed("a", 2, 1)),
            db.upsert(&keyed("b", 3, 2)),
            db.upsert(&keyed("loser", 1, 2)),
        );
        snap(
            &mut dp,
            &mut kept,
            &mut withheld,
            &stamped(snapshot(&db, &[a, b, loser], &[]), false, Some(own.public)),
        );
        install_peer_routes(&mut dp, &routes_to(a, "100.64.0.2/32", 1));
        assert!(held(&dp, a) && held(&dp, b) && routed(&dp, a));
        assert_eq!(withheld.contested, HashSet::from([loser]));

        // `gone` was deleted by this snapshot but is still in the tunnel from an earlier one.
        let gone = PeerId(99);
        dp.wireguard.upsert_peer(
            ts_tunnel::PeerId(gone.0),
            ts_tunnel::PeerConfig {
                key: key(9),
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        let down = stamped(snapshot(&db, &[], &[gone]), true, Some(own.public));
        snap(&mut dp, &mut kept, &mut withheld, &down);
        assert!(!held(&dp, a) && !held(&dp, b) && !held(&dp, gone));
        assert!(!routed(&dp, a));
        assert!(withheld.contested.is_empty() && withheld.refused.is_empty());
        assert!(kept.snapshot.is_some());
    }

    /// While withdrawn nothing is installed, whatever the snapshot says; the latest snapshot is kept.
    #[test]
    fn while_withdrawn_a_snapshot_installs_nothing_and_the_latest_is_kept() {
        let own = ts_tunnel::NodeKeyPair::new();
        let mut dp = plane(&own);
        let (mut kept, mut withheld) = (Withdrawal::default(), Withheld::default());
        let mut db = PeerDb::default();
        let a = db.upsert(&keyed("a", 2, 1));
        snap(
            &mut dp,
            &mut kept,
            &mut withheld,
            &stamped(snapshot(&db, &[], &[]), true, Some(own.public)),
        );
        let later = stamped(snapshot(&db, &[a], &[]), true, Some(own.public));
        snap(&mut dp, &mut kept, &mut withheld, &later);
        assert!(!held(&dp, a));
        assert!(Arc::ptr_eq(kept.snapshot.as_ref().unwrap(), &later));
    }

    /// The block lifts and the tunnel's key is the map's self key: every live row becomes a claim
    /// (not only the upserts), contested keys go to the higher node ID, and the kept routes are
    /// installed.
    #[test]
    fn recovery_resyncs_every_live_row_and_installs_the_kept_routes() {
        let own = ts_tunnel::NodeKeyPair::new();
        let mut dp = plane(&own);
        let (mut kept, mut withheld) = (Withdrawal::default(), Withheld::default());
        let mut db = PeerDb::default();
        let (a, winner, loser) = (
            db.upsert(&keyed("a", 2, 1)),
            db.upsert(&keyed("w", 5, 2)),
            db.upsert(&keyed("l", 4, 2)),
        );
        snap(
            &mut dp,
            &mut kept,
            &mut withheld,
            &stamped(
                snapshot(&db, &[a, winner, loser], &[]),
                true,
                Some(own.public),
            ),
        );
        kept.routes = Some(Arc::new(routes_to(a, "100.64.0.2/32", 1)));
        assert!(!routed(&dp, a), "nothing is installed while withdrawn");

        // The recovery snapshot upserts nothing: the rows are the resync's claims.
        snap(
            &mut dp,
            &mut kept,
            &mut withheld,
            &stamped(snapshot(&db, &[], &[]), false, Some(own.public)),
        );
        assert!(held(&dp, a) && held(&dp, winner) && !held(&dp, loser));
        assert_eq!(withheld.contested, HashSet::from([loser]));
        assert!(routed(&dp, a));
        assert!(kept.snapshot.is_none());
    }

    /// The key gate: a recovery snapshot waits for the tunnel's key to be the map's self key, and
    /// then the latest one is applied. A row that expired while it waited is refused.
    #[test]
    fn recovery_waits_for_the_tunnel_key_and_judges_the_claims_when_it_comes() {
        let own = ts_tunnel::NodeKeyPair::new();
        let next = ts_tunnel::NodeKeyPair::new();
        let mut dp = plane(&own);
        let (mut kept, mut withheld) = (Withdrawal::default(), Withheld::default());
        let mut db = PeerDb::default();
        let (a, b) = (
            db.upsert(&keyed("a", 2, 1)),
            db.upsert(&expiring("b", 3, 2, 50)),
        );
        snap(
            &mut dp,
            &mut kept,
            &mut withheld,
            &stamped(snapshot(&db, &[a, b], &[]), true, Some(own.public)),
        );

        // The map's self key is the next key; the tunnel still runs the old one.
        let lifted = stamped(snapshot(&db, &[a, b], &[]), false, Some(next.public));
        snap(&mut dp, &mut kept, &mut withheld, &lifted);
        assert!(!held(&dp, a) && !held(&dp, b), "no peer under the old key");
        assert!(Arc::ptr_eq(kept.snapshot.as_ref().unwrap(), &lifted));

        // A snapshot with no self key (after a logout) does not recover either.
        snap(
            &mut dp,
            &mut kept,
            &mut withheld,
            &stamped(snapshot(&db, &[], &[]), false, None),
        );
        assert!(!held(&dp, a));

        // The key handoff's tunnel step, then the held snapshot, with control's time past b's deadline.
        drop(dp.wireguard.set_private_key(next.private.clone()));
        let latest = stamped(snapshot(&db, &[a, b], &[]), false, Some(next.public));
        apply_snapshot(
            &mut dp,
            &mut kept,
            &latest,
            contested_rows(&latest.peers),
            None,
            &mut withheld,
            &|| at(60),
        );
        assert!(held(&dp, a));
        assert!(
            !held(&dp, b),
            "b's deadline passed while the tunnel waited for the key"
        );
    }

    /// The kept route update is the latest; recovery shows only the later set.
    #[test]
    fn recovery_installs_the_latest_route_update_not_an_earlier_one() {
        let own = ts_tunnel::NodeKeyPair::new();
        let mut dp = plane(&own);
        let (mut kept, mut withheld) = (Withdrawal::default(), Withheld::default());
        let mut db = PeerDb::default();
        let (a, b) = (db.upsert(&keyed("a", 2, 1)), db.upsert(&keyed("b", 3, 2)));
        snap(
            &mut dp,
            &mut kept,
            &mut withheld,
            &stamped(snapshot(&db, &[a, b], &[]), true, Some(own.public)),
        );
        kept.routes = Some(Arc::new(routes_to(a, "100.64.0.2/32", 1)));
        kept.routes = Some(Arc::new(routes_to(b, "100.64.0.3/32", 2)));
        snap(
            &mut dp,
            &mut kept,
            &mut withheld,
            &stamped(snapshot(&db, &[], &[]), false, Some(own.public)),
        );
        assert!(routed(&dp, b) && !routed(&dp, a));
    }

    /// The way of a packet that came over DERP.
    const DERP: Path = Path::Authenticated(UnderlayTransportId(0));

    /// Both ends of a tunnel as plain data planes, driven by hand: every datagram is carried (or
    /// held) by the test, and what a node delivers is read off its inbound result.
    struct Pair {
        a: ts_dataplane::DataPlane,
        b: ts_dataplane::DataPlane,
        /// B as A knows it, and A as B knows it.
        b_at_a: PeerId,
        a_at_b: PeerId,
    }

    type Datagrams = Vec<Vec<u8>>;

    fn datagrams(
        out: HashMap<(UnderlayTransportId, PeerId), Vec<ts_packet::PacketMut>>,
    ) -> Datagrams {
        out.into_values()
            .flatten()
            .map(|p| p.as_ref().to_vec())
            .collect()
    }

    /// The payloads of the packets a node delivered to its overlay (the tunnel pads to a block).
    fn payloads(result: &ts_dataplane::InboundResult) -> Vec<Vec<u8>> {
        result
            .to_local
            .values()
            .flatten()
            .map(|p| {
                let mut payload = p.as_ref()[28..].to_vec();
                while payload.last() == Some(&0) {
                    payload.pop();
                }
                payload
            })
            .collect()
    }

    fn peer_config(key: ts_keys::NodePublicKey) -> ts_tunnel::PeerConfig {
        ts_tunnel::PeerConfig {
            key,
            psk: [0u8; 32].into(),
            persistent_keepalive_interval: None,
            hybrid: false,
        }
    }

    impl Pair {
        /// Send `payload` from B to A.
        fn b_sends(&mut self, payload: &[u8]) -> Datagrams {
            let packet = crate::key_handoff::tests::udp([100, 64, 0, 2], [100, 64, 0, 1], payload);
            datagrams(self.b.process_outbound(vec![packet]).to_peers)
        }

        /// Hand `datagrams` to A as the transport would, attributed to B, and to B in answer, and so
        /// on until nothing is left to carry; returns what each node delivered.
        fn carry_to_a(&mut self, mut to_a: Datagrams) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
            let (mut at_a, mut at_b) = (vec![], vec![]);
            let mut to_b: Datagrams = vec![];
            while !to_a.is_empty() || !to_b.is_empty() {
                let packets = std::mem::take(&mut to_a).into_iter().map(Into::into);
                let result = self
                    .a
                    .process_inbound_from(Some((self.b_at_a, DERP)), packets);
                at_a.extend(payloads(&result));
                to_b.extend(datagrams(result.to_peers));
                let packets = std::mem::take(&mut to_b).into_iter().map(Into::into);
                let result = self
                    .b
                    .process_inbound_from(Some((self.a_at_b, DERP)), packets);
                at_b.extend(payloads(&result));
                to_a.extend(datagrams(result.to_peers));
            }
            (at_a, at_b)
        }

        /// What A's tunnel does with one datagram from B, before any routing: the underlay routes
        /// are empty while withdrawn, so a reply is only visible here.
        fn a_tunnel_receives(&mut self, datagram: &[u8]) -> ts_tunnel::RecvResult {
            let from = Some(ts_tunnel::Source {
                peer: ts_tunnel::PeerId(self.b_at_a.0),
                path: DERP,
            });
            self.a.wireguard.recv_from(from, [datagram.into()])
        }
    }

    /// Nothing decrypted, no session, no reply. (A cookie reply under load is allowed; there is none.)
    fn tunnel_did_nothing(result: &ts_tunnel::RecvResult) -> bool {
        result.to_local.is_empty()
            && result.to_peers.is_empty()
            && result.sessions_established.is_empty()
    }

    impl Pair {
        /// B holds A as a tunnel peer under `key`, with a fresh session state and a route to A.
        fn connect_b(&mut self, key: ts_keys::NodePublicKey) {
            let id = ts_tunnel::PeerId(self.a_at_b.0);
            self.b.wireguard.remove_peer(id);
            self.b.wireguard.upsert_peer(id, peer_config(key));
            install_peer_routes(&mut self.b, &routes_to(self.a_at_b, "100.64.0.1/32", 1));
        }
    }

    /// A tunnel pair in which A knows B (row, route and inbound side) and B knows A.
    fn tunnel_pair(
        ka: &ts_tunnel::NodeKeyPair,
        kb: &ts_tunnel::NodeKeyPair,
        db: &mut PeerDb,
    ) -> (Pair, PeerRoutesInner) {
        let mut row = keyed("b", 2, 0);
        row.node_key = kb.public;
        let b_at_a = db.upsert(&row);
        let mut pair = Pair {
            a: plane(ka),
            b: plane(kb),
            b_at_a,
            a_at_b: PeerId(1),
        };
        let (mut kept, mut withheld) = (Withdrawal::default(), Withheld::default());
        let live = stamped(snapshot(db, &[b_at_a], &[]), false, Some(ka.public));
        snap(&mut pair.a, &mut kept, &mut withheld, &live);
        let routes = routes_to(b_at_a, "100.64.0.2/32", 1);
        install_peer_routes(&mut pair.a, &routes);
        let (mut or_in, mut src) = (ts_bart::Table::default(), ts_bart::Table::default());
        or_in.insert(
            "100.64.0.1/32".parse().unwrap(),
            ts_overlay_router::inbound::RouteAction::ToOverlay(ts_transport::OverlayTransportId(7)),
        );
        src.insert("100.64.0.2/32".parse().unwrap(), b_at_a);
        pair.a.or_in.swap(or_in);
        pair.a.src_filter_in = Arc::new(src);
        pair.a.packet_filter = Arc::new(crate::key_handoff::tests::AllowAll);
        pair.connect_b(ka.public);
        (pair, routes)
    }

    /// While withdrawn the tunnel opens no session and decrypts nothing, and after the recovery
    /// under a new key what B sent or queued under the old one still fails; only an initiation to
    /// the recovered key is answered. Measured on the tunnel's own result, before any routing (the
    /// withdrawal empties the underlay routes, which would hide a reply). An initiation is opened
    /// with the retained key and dropped at the peer lookup.
    #[test]
    fn a_withdrawn_tunnel_decrypts_and_answers_nothing_and_the_old_key_stays_dead() {
        let (ka, kb, next) = (
            ts_tunnel::NodeKeyPair::new(),
            ts_tunnel::NodeKeyPair::new(),
            ts_tunnel::NodeKeyPair::new(),
        );
        let (mut kept, mut withheld) = (Withdrawal::default(), Withheld::default());
        let mut db = PeerDb::default();
        let (mut pair, a_routes) = tunnel_pair(&ka, &kb, &mut db);
        let b_at_a = pair.b_at_a;
        let live = |db: &PeerDb, key| stamped(snapshot(db, &[b_at_a], &[]), false, Some(key));

        // A live tunnel delivers.
        let first = pair.b_sends(b"one");
        let (at_a, _) = pair.carry_to_a(first);
        assert_eq!(at_a, vec![b"one".to_vec()], "a live tunnel delivers");

        // Two datagrams B has sent that A has not seen: transport data under the live session, and
        // an initiation from a fresh B, as a stalled network would hold them.
        let old_data = pair.b_sends(b"held");
        assert_eq!(old_data.len(), 1);
        pair.connect_b(ka.public);
        let old_initiation = pair.b_sends(b"queued");
        assert_eq!(old_initiation.len(), 1);

        let down = stamped(snapshot(&db, &[], &[]), true, Some(ka.public));
        snap(&mut pair.a, &mut kept, &mut withheld, &down);
        assert!(!held(&pair.a, b_at_a));
        for datagram in old_data.iter().chain(&old_initiation) {
            let result = pair.a_tunnel_receives(datagram);
            assert!(
                tunnel_did_nothing(&result),
                "withdrawn: no packet, session or reply"
            );
        }

        // Recovered under a new key (the tunnel's step first, then the snapshot).
        drop(pair.a.wireguard.set_private_key(next.private.clone()));
        kept.routes = Some(Arc::new(a_routes));
        snap(
            &mut pair.a,
            &mut kept,
            &mut withheld,
            &live(&db, next.public),
        );
        assert!(held(&pair.a, b_at_a) && routed(&pair.a, b_at_a));
        for datagram in old_data.iter().chain(&old_initiation) {
            let result = pair.a_tunnel_receives(datagram);
            assert!(tunnel_did_nothing(&result), "the old key stays dead");
        }

        // An initiation to the recovered key is answered, and its packet delivered.
        pair.connect_b(next.public);
        let fresh = pair.b_sends(b"after");
        let (at_a, _) = pair.carry_to_a(fresh);
        assert_eq!(at_a, vec![b"after".to_vec()]);
    }

    /// An initiation queued across a withdrawal is not answered while withdrawn, and processed
    /// after a recovery under the same key it is answered under the recovered authority, and the
    /// packet B queued behind it is delivered.
    #[test]
    fn a_queued_initiation_is_answered_only_under_the_recovered_authority() {
        let (ka, kb) = (ts_tunnel::NodeKeyPair::new(), ts_tunnel::NodeKeyPair::new());
        let (mut kept, mut withheld) = (Withdrawal::default(), Withheld::default());
        let mut db = PeerDb::default();
        let (mut pair, a_routes) = tunnel_pair(&ka, &kb, &mut db);
        let b_at_a = pair.b_at_a;

        let queued = pair.b_sends(b"queued");
        assert_eq!(queued.len(), 1);
        let down = stamped(snapshot(&db, &[], &[]), true, Some(ka.public));
        snap(&mut pair.a, &mut kept, &mut withheld, &down);
        let result = pair.a_tunnel_receives(&queued[0]);
        assert!(tunnel_did_nothing(&result), "no session while withdrawn");

        kept.routes = Some(Arc::new(a_routes));
        let up = stamped(snapshot(&db, &[b_at_a], &[]), false, Some(ka.public));
        snap(&mut pair.a, &mut kept, &mut withheld, &up);
        assert!(held(&pair.a, b_at_a) && routed(&pair.a, b_at_a));
        let result = pair.a_tunnel_receives(&queued[0]);
        assert!(!result.to_peers.is_empty(), "answered once recovered");
        // B takes the answer, completes the session and sends what it queued; A delivers it.
        let reply: Vec<_> = result.to_peers.into_values().flatten().collect();
        let from_b = pair
            .b
            .process_inbound_from(Some((pair.a_at_b, DERP)), reply);
        let (at_a, _) = pair.carry_to_a(datagrams(from_b.to_peers));
        assert_eq!(at_a, vec![b"queued".to_vec()]);
    }

    /// The per-peer handshake kind (Go `peerUsesHybridHandshakes`, `ipn/ipnlocal/node_backend.go`,
    /// `peer.Cap() >= 152 && !peer.HasCap(nodecap.DisableHybridHandshakes)`), as the tunnel is
    /// configured from a peer row.
    ///
    /// The wire sizes of fresh initiations distinguish hybrid (1348) from classic (148).
    mod hybrid {
        use std::time::{Duration, Instant};

        use ts_control::NODE_ATTR_DISABLE_HYBRID_HANDSHAKES as SWITCH;

        use super::*;

        const V152: CapabilityVersion = CapabilityVersion::V152;
        const HYBRID_INITIATION: usize = 1348;
        const CLASSIC_INITIATION: usize = 148;

        fn cap(version: u16) -> CapabilityVersion {
            if version == 0 {
                CapabilityVersion::ZERO
            } else {
                CapabilityVersion::new(version).expect("a defined version")
            }
        }

        /// A peer row with `Cap` `version` (0 for "control sent none"), the switch in its `CapMap`
        /// if `map_switch`, and in the legacy `Capabilities` list if `legacy_switch`.
        fn row(version: u16, map_switch: bool, legacy_switch: bool) -> Node {
            let mut n = node("p", "192.0.2.1/32", "2001:db8::1/128", false);
            n.cap = cap(version);
            if map_switch {
                n.cap_map.insert(SWITCH.to_string(), Vec::new());
            }
            if legacy_switch {
                n.extra.capabilities.push(SWITCH.to_string());
            }
            n
        }

        /// The initiation `ep` sends to a peer it has no session with.
        fn first_initiation_len(ep: &mut ts_tunnel::Endpoint, id: ts_tunnel::PeerId) -> usize {
            let mut sent = ep.send([(id, vec![PacketMut::from(&b"x"[..])])]).to_peers;
            let packets = sent.remove(&id).expect("an initiation");
            assert_eq!(packets.len(), 1);
            packets[0].as_ref().len()
        }

        /// The kind of handshake a fresh tunnel starts toward `peer` after `apply_tunnel_peer`.
        fn fresh_kind(self_cap: CapabilityVersion, peer: &Node) -> usize {
            let mut peer = peer.clone();
            peer.node_key = ts_tunnel::NodeKeyPair::new().public;
            let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
            apply_tunnel_peer(&mut wg, PeerId(1), &peer, self_cap, None);
            first_initiation_len(&mut wg, ts_tunnel::PeerId(1))
        }

        /// Go's predicate with this client's own declaration as a further term. `self_cap` is
        /// what a Go peer reads about us, and a peer at 152 or later goes hybrid toward us then.
        #[test]
        fn predicate_truth_table() {
            // (self_cap, peer Cap, switch in CapMap, switch only in the legacy list, hybrid)
            let table: &[(u16, u16, bool, bool, bool)] = &[
                // Cap below, at and above 152, and absent.
                (152, 151, false, false, false),
                (152, 152, false, false, true),
                (152, 153, false, false, true),
                (152, 160, false, false, true),
                (152, 0, false, false, false),
                // The switch on the peer's CapMap turns it off at and above 152.
                (152, 152, true, false, false),
                (152, 160, true, false, false),
                (152, 151, true, false, false),
                (152, 0, true, false, false),
                // The legacy list is not read: Go's `HasCap` looks at `CapMap` only.
                (152, 152, false, true, true),
                (152, 160, false, true, true),
                (152, 151, false, true, false),
                (152, 152, true, true, false),
                // Our own declaration is a term: below 152 nothing is hybrid.
                (125, 152, false, false, false),
                (125, 160, false, false, false),
                (151, 152, false, false, false),
                (151, 160, false, false, false),
                (153, 152, false, false, true),
                (160, 152, false, false, true),
            ];
            for &(own, theirs, map_switch, legacy_switch, expected) in table {
                assert_eq!(
                    peer_uses_hybrid_handshakes(cap(own), &row(theirs, map_switch, legacy_switch)),
                    expected,
                    "self {own}, peer Cap {theirs}, CapMap switch {map_switch}, legacy {legacy_switch}"
                );
            }
        }

        /// Use the same snapshot entry point as the actor. Neither endpoint sets a
        /// handshake mode or supplies its own capability version here.
        fn current_endpoint(
            own: &ts_tunnel::NodeKeyPair,
            other: &ts_tunnel::NodeKeyPair,
            mut peer: Node,
        ) -> (ts_tunnel::Endpoint, ts_tunnel::PeerId) {
            peer.node_key = other.public;
            let mut db = PeerDb::default();
            let id = db.upsert(&peer);
            let mut dp = plane(own);
            snap(
                &mut dp,
                &mut Withdrawal::default(),
                &mut Withheld::default(),
                &stamped(snapshot(&db, &[id], &[]), false, Some(own.public)),
            );
            (dp.wireguard, ts_tunnel::PeerId(id.0))
        }

        #[test]
        fn current_selects_the_handshake_from_the_peer_row() {
            let a = ts_tunnel::NodeKeyPair::new();
            let b = ts_tunnel::NodeKeyPair::new();
            for (cap, disabled, expected) in [
                (0, false, CLASSIC_INITIATION),
                (151, false, CLASSIC_INITIATION),
                (152, false, HYBRID_INITIATION),
                (160, false, HYBRID_INITIATION),
                (152, true, CLASSIC_INITIATION),
            ] {
                let (mut wg, id) = current_endpoint(&a, &b, row(cap, disabled, false));
                assert_eq!(
                    first_initiation_len(&mut wg, id),
                    expected,
                    "Cap {cap}, disabled {disabled}"
                );
            }
        }

        /// Two endpoints: `a` is configured from a row through `apply_peer_state`, as the
        /// dataplane does, and `b` is configured by hand with the kind `b_hybrid`.
        struct Pair {
            a: ts_tunnel::Endpoint,
            b: ts_tunnel::Endpoint,
            db: PeerDb,
            peer: Node,
            self_cap: CapabilityVersion,
            /// `b` as `a` knows it, and `a` as `b` knows it.
            on_a: PeerId,
            on_b: ts_tunnel::PeerId,
            withheld: Withheld,
        }

        impl Pair {
            fn new(self_cap: CapabilityVersion, mut peer: Node, b_hybrid: bool) -> Self {
                let (a_keys, b_keys) =
                    (ts_tunnel::NodeKeyPair::new(), ts_tunnel::NodeKeyPair::new());
                peer.node_key = b_keys.public;
                let on_b = ts_tunnel::PeerId(900);
                let mut b = ts_tunnel::Endpoint::new(b_keys);
                b.upsert_peer(
                    on_b,
                    ts_tunnel::PeerConfig {
                        key: a_keys.public,
                        psk: [0u8; 32].into(),
                        persistent_keepalive_interval: None,
                        hybrid: b_hybrid,
                    },
                );
                let mut pair = Self {
                    a: ts_tunnel::Endpoint::new(a_keys),
                    b,
                    db: PeerDb::default(),
                    on_a: PeerId(0),
                    peer,
                    self_cap,
                    on_b,
                    withheld: Withheld::default(),
                };
                pair.publish();
                pair
            }

            /// Upsert the current row and apply the snapshot, as the dataplane actor does.
            fn publish(&mut self) {
                self.on_a = self.db.upsert(&self.peer);
                let state = snapshot(&self.db, &[self.on_a], &[]);
                apply_peer_state(
                    &mut self.a,
                    &state,
                    contested_rows(&state.peers),
                    self.self_cap,
                    None,
                    &mut self.withheld,
                    &crate::peer_tracker::local_now,
                );
            }

            /// Control restates the row with `change` applied: same node, same key.
            fn change_row(&mut self, change: impl FnOnce(&mut Node)) {
                change(&mut self.peer);
                self.publish();
            }

            fn a_id(&self) -> ts_tunnel::PeerId {
                ts_tunnel::PeerId(self.on_a.0)
            }

            /// `a` sends `payload` and `b` delivers it, or not.
            fn a_to_b(&mut self, payload: &[u8]) -> Vec<Vec<u8>> {
                let id = self.a_id();
                let mut sent = self.a.send([(id, vec![PacketMut::from(payload)])]).to_peers;
                let mut delivered = self.b.recv(sent.remove(&id).unwrap_or_default()).to_local;
                delivered
                    .remove(&self.on_b)
                    .unwrap_or_default()
                    .iter()
                    .map(|p| p.as_ref().to_vec())
                    .collect()
            }

            /// Complete a handshake from `a`, whatever its kind, and check that data flows.
            fn establish(&mut self) {
                let (id, on_b) = (self.a_id(), self.on_b);
                let mut sent = self
                    .a
                    .send([(id, vec![PacketMut::from(&b"first"[..])])])
                    .to_peers;
                let init = sent.remove(&id).expect("an initiation");
                let mut reply = self.b.recv(init).to_peers;
                let resp = reply.remove(&on_b).expect("b answers the initiation");
                let mut data = self.a.recv(resp).to_peers;
                let data = data.remove(&id).expect("a sends the queued data");
                let mut delivered = self.b.recv(data).to_local;
                assert!(delivered.remove(&on_b).is_some_and(|d| !d.is_empty()));
            }

            /// Check that the live session still carries data from `a` to `b`, then let `a`'s
            /// new-handshake timer fire (it heard nothing back) and return the length of the
            /// fresh initiation it sends.
            fn session_kept_then_rekey_len(&mut self) -> usize {
                let delivered = self.a_to_b(b"still up");
                assert_eq!(delivered.len(), 1, "the session carries data");
                assert!(delivered[0].starts_with(b"still up"));
                let id = self.a_id();
                let mut fired = self
                    .a
                    .dispatch_events(Instant::now() + Duration::from_secs(16))
                    .to_peers;
                let packets = fired.remove(&id).expect("a starts a new handshake");
                assert_eq!(packets.len(), 1);
                packets[0].as_ref().len()
            }
        }

        /// A new row's kind follows Go's predicate: 152 and 160 hybrid (so neither `>` nor `==`
        /// stands in for `>=`), 151 and an absent `Cap` classic.
        #[test]
        fn a_new_row_starts_the_handshake_its_cap_selects() {
            for (version, expected) in [
                (152, HYBRID_INITIATION),
                (160, HYBRID_INITIATION),
                (151, CLASSIC_INITIATION),
                (0, CLASSIC_INITIATION),
            ] {
                assert_eq!(
                    fresh_kind(V152, &row(version, false, false)),
                    expected,
                    "Cap {version}"
                );
            }
        }

        /// A peer whose row goes from 151 to 152 keeps its session. The next handshake is hybrid.
        #[test]
        fn a_flip_up_to_152_changes_only_the_next_handshake() {
            let mut pair = Pair::new(V152, row(151, false, false), false);
            pair.establish();
            pair.change_row(|n| n.cap = V152);
            assert_eq!(pair.session_kept_then_rekey_len(), HYBRID_INITIATION);
        }

        /// A peer whose row goes from 152 to 151 keeps its session. The next handshake is
        /// classic.
        #[test]
        fn a_flip_down_to_151_changes_only_the_next_handshake() {
            let mut pair = Pair::new(V152, row(152, false, false), true);
            pair.establish();
            pair.change_row(|n| n.cap = cap(151));
            assert_eq!(pair.session_kept_then_rekey_len(), CLASSIC_INITIATION);
        }

        /// Adding the switch to a 152 row turns the next handshake classic, and removing it turns
        /// it hybrid again. The key is the full URL, with a null (empty) value as on the wire.
        #[test]
        fn the_switch_flips_only_the_next_handshake_either_way() {
            let mut pair = Pair::new(V152, row(152, false, false), true);
            pair.establish();
            pair.change_row(|n| {
                n.cap_map.insert(SWITCH.to_string(), Vec::new());
            });
            assert_eq!(pair.session_kept_then_rekey_len(), CLASSIC_INITIATION);

            let mut pair = Pair::new(V152, row(152, true, false), false);
            pair.establish();
            pair.change_row(|n| {
                n.cap_map.remove(SWITCH);
            });
            assert_eq!(pair.session_kept_then_rekey_len(), HYBRID_INITIATION);
        }

        /// Classic throughout: the switch toggled on a 151 row, 151 to 152 together with the switch,
        /// and a disabled 152 row going to a plain 151 row.
        #[test]
        fn the_switch_and_a_low_cap_keep_the_handshake_classic() {
            let mut pair = Pair::new(V152, row(151, false, false), false);
            pair.establish();
            pair.change_row(|n| {
                n.cap_map.insert(SWITCH.to_string(), Vec::new());
            });
            assert_eq!(pair.session_kept_then_rekey_len(), CLASSIC_INITIATION);

            let mut pair = Pair::new(V152, row(151, false, false), false);
            pair.establish();
            pair.change_row(|n| {
                n.cap = V152;
                n.cap_map.insert(SWITCH.to_string(), Vec::new());
            });
            assert_eq!(pair.session_kept_then_rekey_len(), CLASSIC_INITIATION);

            let mut pair = Pair::new(V152, row(152, true, false), false);
            pair.establish();
            pair.change_row(|n| {
                n.cap = cap(151);
                n.cap_map.remove(SWITCH);
            });
            assert_eq!(pair.session_kept_then_rekey_len(), CLASSIC_INITIATION);
        }

        /// Older declarations stay classic with a modern peer, including on rekey.
        #[test]
        fn a_152_row_is_classic_while_we_declare_less() {
            for own in [CapabilityVersion::V125, cap(151)] {
                assert_eq!(fresh_kind(own, &row(152, false, false)), CLASSIC_INITIATION);
                let mut pair = Pair::new(own, row(152, false, false), false);
                pair.establish();
                pair.change_row(|n| n.cap = cap(160));
                assert_eq!(pair.session_kept_then_rekey_len(), CLASSIC_INITIATION);
            }
        }

        /// A DERP-only row (no underlay endpoints) and a direct row, both at 152, are both hybrid:
        /// the kind does not depend on the path.
        #[test]
        fn derp_only_and_direct_rows_are_both_hybrid() {
            let mut derp_only = row(152, false, false);
            derp_only.underlay_addresses.clear();
            derp_only.derp_region = Some(ts_derp::RegionId(std::num::NonZeroU32::new(1).unwrap()));
            let mut direct = row(152, false, false);
            direct.underlay_addresses = vec!["192.0.2.7:41641".parse().unwrap()];
            direct.derp_region = None;
            for peer in [derp_only, direct] {
                assert_eq!(fresh_kind(V152, &peer), HYBRID_INITIATION);
            }
        }

        /// Each side sees the capability the other actually declares.
        #[test]
        fn current_rust_peers_complete_a_hybrid_handshake_by_default() {
            let a_keys = ts_tunnel::NodeKeyPair::new();
            let b_keys = ts_tunnel::NodeKeyPair::new();
            let peer = row(u16::from(CapabilityVersion::CURRENT), false, false);
            let (mut a, id) = current_endpoint(&a_keys, &b_keys, peer.clone());
            let (mut b, on_b) = current_endpoint(&b_keys, &a_keys, peer);
            let mut sent = a.send([(id, vec![PacketMut::from(&b"ping"[..])])]).to_peers;
            let init = sent.remove(&id).expect("an initiation");
            assert_eq!(init[0].as_ref().len(), HYBRID_INITIATION);
            let mut reply = b.recv(init).to_peers;
            let resp = reply.remove(&on_b).expect("b answers");
            assert_eq!(resp[0].as_ref().len(), 1196, "the hybrid response");
            let established = a.recv(resp);
            assert_eq!(established.sessions_established, [id]);
            let mut established = established.to_peers;
            let data = established.remove(&id).expect("queued data");
            let mut delivered = b.recv(data).to_local;
            assert!(
                delivered.remove(&on_b).unwrap()[0]
                    .as_ref()
                    .starts_with(b"ping")
            );
            // And back.
            let mut back = b
                .send([(on_b, vec![PacketMut::from(&b"pong"[..])])])
                .to_peers;
            let mut delivered = a.recv(back.remove(&on_b).unwrap()).to_local;
            assert!(
                delivered.remove(&id).unwrap()[0]
                    .as_ref()
                    .starts_with(b"pong")
            );
        }

        /// One side hybrid and the other classic is dropped, in both orientations: no response and
        /// no session, whichever side initiates.
        #[test]
        fn a_mismatch_is_dropped() {
            // `a` hybrid (152 row), `b` classic.
            let mut pair = Pair::new(V152, row(152, false, false), false);
            let id = pair.a_id();
            let mut sent = pair
                .a
                .send([(id, vec![PacketMut::from(&b"x"[..])])])
                .to_peers;
            let init = sent.remove(&id).expect("an initiation");
            assert_eq!(init[0].as_ref().len(), HYBRID_INITIATION);
            let reply = pair.b.recv(init);
            assert!(reply.to_peers.is_empty() && reply.sessions_established.is_empty());

            // `a` classic (151 row), `b` hybrid.
            let mut pair = Pair::new(V152, row(151, false, false), true);
            let (id, on_b) = (pair.a_id(), pair.on_b);
            let mut sent = pair
                .a
                .send([(id, vec![PacketMut::from(&b"x"[..])])])
                .to_peers;
            let init = sent.remove(&id).expect("an initiation");
            assert_eq!(init[0].as_ref().len(), CLASSIC_INITIATION);
            let reply = pair.b.recv(init);
            assert!(reply.to_peers.is_empty() && reply.sessions_established.is_empty());

            // `b` initiates in its own mode toward an `a` that is classic: `a` drops it too.
            let mut sent = pair
                .b
                .send([(on_b, vec![PacketMut::from(&b"y"[..])])])
                .to_peers;
            let init = sent.remove(&on_b).expect("an initiation");
            assert_eq!(init[0].as_ref().len(), HYBRID_INITIATION);
            let reply = pair.a.recv(init);
            assert!(reply.to_peers.is_empty() && reply.sessions_established.is_empty());
        }
    }
}

#[cfg(test)]
mod intake_tests {
    use super::*;

    /// A packet that takes half of the room, with a number.
    fn half(n: u8) -> Vec<PacketMut> {
        vec![PacketMut::from(vec![
            n;
            ts_dataplane::async_tokio::UNDERLAY_INPUT_BYTES
                / 2
        ])]
    }

    /// A connection whose loop does not run, because it is stuck in a write, does not keep the room
    /// that its packets were promised from the others. Nobody polls an `Intake` here.
    #[tokio::test(start_paused = true)]
    async fn a_stuck_connection_does_not_hold_up_the_others() {
        let (tx, mut rx) = UnderlayToDataplane::for_test(PeerActivity::default());
        let (mut stuck, mut other) = (Intake::new(tx.clone()), Intake::new(tx));
        let peers = [PeerId(1), PeerId(2)];
        for n in 0..4 {
            assert!(stuck.push((peers[0], None, half(n))));
        }
        assert!(stuck.is_waiting());
        assert!(other.push((peers[1], None, half(0))));
        assert!(other.is_waiting());
        // Both stand in line before there is room.
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;

        let mut got = vec![];
        for _ in 0..4 {
            let next = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv());
            let (peer, _, packets) = next.await.expect("room for the next").unwrap();
            got.push((peer, packets[0][0]));
        }
        assert_eq!(got[..3], [(peers[0], 0), (peers[0], 1), (peers[0], 2)]);
        assert_eq!(
            got[3],
            (peers[1], 0),
            "the other one waited behind one packet"
        );
        assert!(other.room().await);
        // What the stuck one had read after that goes when its loop runs again.
        assert!(rx.try_recv().is_err());
        tokio::spawn(async move { assert!(stuck.room().await) });
        assert_eq!(rx.recv().await.unwrap().2, half(3));
    }

    /// What waits ends with the connection, and a dataplane that goes away ends what waits.
    #[tokio::test(start_paused = true)]
    async fn waiting_packets_end_with_the_connection_or_the_dataplane() {
        let (tx, mut rx) = UnderlayToDataplane::for_test(PeerActivity::default());
        let mut intake = Intake::new(tx);
        for n in 0..3 {
            assert!(intake.push((PeerId(1), None, half(n))));
        }
        drop(intake);
        for n in 0..2 {
            assert_eq!(rx.recv().await.unwrap().2, half(n));
        }
        assert!(rx.recv().await.is_none());

        let (tx, rx) = UnderlayToDataplane::for_test(PeerActivity::default());
        let mut intake = Intake::new(tx);
        for n in 0..3 {
            assert!(intake.push((PeerId(1), None, half(n))));
        }
        drop(rx);
        assert!(!intake.push((PeerId(1), None, half(3))));
        assert!(!intake.room().await);
        assert!(!intake.is_waiting());
        assert!(!intake.push((PeerId(1), None, half(0))));
    }
}

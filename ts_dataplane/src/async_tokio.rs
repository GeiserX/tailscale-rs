//! The packet processing dataplane, as a tokio task.

use std::{collections::HashMap, convert::Infallible, ops::DerefMut, sync::atomic::AtomicU32};

use tokio::sync::{Mutex, mpsc};
use ts_packet::PacketMut;
use ts_transport::{OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

use crate::{EventResult, InboundResult, OutboundResult};

/// Depth of the bounded overlay-to-dataplane input queue: one queued batch, matching Go's
/// single-slot injection queue (`net/tstun/wrap.go:313`).
pub const BOUNDED_OVERLAY_INPUT_CAPACITY: usize = 1;

/// Queue for packets leaving the data plane "up" into an overlay transport.
pub type DataplaneToOverlay = mpsc::UnboundedSender<Vec<PacketMut>>;

/// Bounded queue for packets entering the data plane "down" from a runtime overlay transport.
pub type BoundedDataplaneToOverlay = mpsc::Sender<Vec<PacketMut>>;

/// Queue for packets entering the data plane "down" from an overlay transport.
pub type DataplaneFromOverlay = mpsc::UnboundedReceiver<Vec<PacketMut>>;

/// Queue for packets leaving the data plane "down" into an underlay transport.
pub type DataplaneToUnderlay = mpsc::UnboundedSender<(PeerId, Vec<PacketMut>)>;

/// Queue for packets entering the data plane "up" from an underlay transport.
pub type DataplaneFromUnderlay = mpsc::UnboundedReceiver<(PeerId, Vec<PacketMut>)>;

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

/// Transforms packets to make tailscale happen.
pub struct DataPlane {
    core_state: Mutex<CoreState>,
    poll_state: Mutex<PollState>,

    transports_changed: tokio::sync::Notify,

    underlay_down: DataplaneToUnderlay,
    overlay_up: DataplaneToOverlay,
    bounded_overlay_up: BoundedDataplaneToOverlay,

    next_underlay_transport: AtomicU32,
    next_overlay_transport: AtomicU32,
}

struct CoreState {
    /// The synchronous core of the data plane.
    sync: crate::DataPlane,

    /// Queues to write packets to overlay transports.
    overlay_transports: HashMap<OverlayTransportId, DataplaneToOverlay>,
    /// Queues to write packets to underlay transports.
    underlay_transports: HashMap<UnderlayTransportId, DataplaneToUnderlay>,

    /// Where TSMP-learned peer disco keys go, if anyone is listening. `None` (the default) simply
    /// discards them: parsing still happens and the advertisement packets are still dropped, so an
    /// embedder that does not wire a sink is not left delivering TSMP control messages to its
    /// local stack.
    disco_key_sink: Option<DataplaneToDiscoKeySink>,
}

/// State that must be held during async polling.
struct PollState {
    /// Queue for packets entering the data plane ("coming down") from overlay transports.
    from_overlay: DataplaneFromOverlay,
    /// Bounded queue for packets entering the data plane from runtime overlay transports.
    from_overlay_bounded: mpsc::Receiver<Vec<PacketMut>>,
    /// Queue for packets entering the data plane ("coming up") from underlay transports.
    from_underlay: DataplaneFromUnderlay,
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
        let (underlay_down, underlay_up) = mpsc::unbounded_channel();

        let sync = crate::DataPlane::new(my_key);

        Self {
            underlay_down,
            overlay_up,
            bounded_overlay_up,

            next_overlay_transport: Default::default(),
            next_underlay_transport: Default::default(),

            transports_changed: tokio::sync::Notify::new(),

            core_state: Mutex::new(CoreState {
                sync,
                overlay_transports: Default::default(),
                underlay_transports: Default::default(),
                disco_key_sink: None,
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
    ) -> (
        UnderlayTransportId,
        DataplaneFromUnderlay,
        DataplaneToUnderlay,
    ) {
        let id = self
            .next_underlay_transport
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        let (tx, rx) = mpsc::unbounded_channel();

        {
            let mut rest = self.core_state.lock().await;
            rest.underlay_transports.insert(id, tx);
        }

        self.transports_changed.notify_waiters();

        (id, rx, self.underlay_down.clone())
    }

    async fn register_overlay_transport(&self) -> (OverlayTransportId, DataplaneFromOverlay) {
        let id = self
            .next_overlay_transport
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        let (tx, rx) = mpsc::unbounded_channel();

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
    pub async fn install_disco_key_sink(&self, sink: Option<DataplaneToDiscoKeySink>) {
        self.core_state.lock().await.disco_key_sink = sink;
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
            UnderlayUp(PeerId, Vec<PacketMut>),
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
                    let (peer_id, underlay_pkts) = underlay_pkts.unwrap();
                    tracing::trace!(%peer_id, n_underlay_pkts = underlay_pkts.len());

                    SelectResult::UnderlayUp(peer_id, underlay_pkts)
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

        let (to_peers, to_local) = match select_result {
            SelectResult::OverlayDown(overlay_down) => {
                let OutboundResult { to_peers, loopback } =
                    core.sync.process_outbound(overlay_down);

                (Some(to_peers), Some(loopback))
            }
            SelectResult::UnderlayUp(peer_id, underlay_up) => {
                let InboundResult {
                    to_local,
                    to_peers,
                    learned_disco_keys: learned,
                    // Peers' TSMP rejected-connection messages are logged (at `debug!` — the
                    // record is peer-supplied and unmatched, so it must not be able to drive an
                    // operator's default-level log) and dropped by the filter step that parses
                    // them; nothing in this task has a flow table to match them against, so there
                    // is no second consumer here yet.
                    rejected_flows: _,
                } = core.sync.process_inbound_from(Some(peer_id), underlay_up);

                learned_disco_keys = learned;

                (Some(to_peers), Some(to_local))
            }
            SelectResult::Event => {
                let EventResult { to_peers } = core.sync.process_events();
                (Some(to_peers), None)
            }
            SelectResult::TransportsChanged => (None, None),
        };

        dispatch(&core, to_peers, to_local, learned_disco_keys).await;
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
    /// (`wgengine/magicsock/endpoint.go:635-652`).
    pub async fn send_via_derp(&self, peer: PeerId, packets: Vec<PacketMut>) -> bool {
        let core = self.core_state.lock().await;
        let Some(&derp) = core.sync.derp_routes.get(&peer) else {
            return false;
        };
        write_to_underlay(&core, [((derp, peer), packets)]).await;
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

    if !learned_disco_keys.is_empty()
        && let Some(sink) = &core.disco_key_sink
    {
        for learned in learned_disco_keys {
            // A closed sink means the consumer is gone (runtime shutting down); the key is
            // simply not learned, which is the same position we were in before this existed.
            if sink.send(learned).is_err() {
                tracing::debug!("disco key sink closed; dropping TSMP disco-key advertisement");
                break;
            }
        }
    }
}

async fn write_to_overlay(slf: &CoreState, packets: HashMap<OverlayTransportId, Vec<PacketMut>>) {
    for (id, packets) in packets {
        if let Some(queue) = slf.overlay_transports.get(&id) {
            tracing::trace!(overlay_id = ?id, n_packets = packets.len());
            // As in `write_to_underlay`: a transport whose receiver is gone (its task ended, e.g. a
            // netstack at shutdown) loses only its own batch, and the pump keeps running.
            if queue.send(packets).is_err() {
                tracing::debug!(overlay_id = ?id, "overlay transport closed, dropping its batch");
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
            && queue.send((peer_id, packets)).is_err()
        {
            tracing::debug!(underlay_id = ?tid, %peer_id, "underlay transport closed, dropping its batch");
        }
    }
}

/// The longest the dataplane will sleep waiting for a timer when *no* event is scheduled, before
/// re-checking the wireguard state machine.
///
/// The primary driver of timer progress is a real scheduled event: an endpoint with persistent
/// keepalive enabled (the default) always reports a next-event deadline via
/// [`crate::DataPlane::next_event`], so `step` wakes exactly on it and the keepalive / rekey / expiry
/// timers fire on schedule even on an otherwise idle, fully-relayed tunnel. When such a deadline
/// exists we sleep all the way to it (it is itself the coalesced *soonest* timer), so an idle tunnel
/// with a keepalive due in ~25s sleeps ~25s and wakes *once* — not once per second.
///
/// This bound is purely a defensive safety net for the *no-event* case: it guarantees the dataplane
/// can never block *forever* on I/O with nothing scheduled — the wedge where `next_event() == None`
/// turned the sleep into `future::pending()`, so an idle session aged past expiry with nothing to
/// refresh it. A spurious wakeup with no due event is harmless (the dispatch finds nothing and writes
/// nothing); a few-second bound keeps that idle-wakeup overhead negligible (≈17k wakeups/day vs the
/// old unconditional 1 Hz floor's ≈86k) while still bounding the wedge window.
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
                    underlay_transports: HashMap::from([(direct, tx_direct), (derp, tx_derp)]),
                    disco_key_sink: None,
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

    /// The same holds towards the overlay: an overlay transport whose receiver is gone (a netstack or
    /// forwarder task that ended first, e.g. at shutdown) loses only its own batch, and the packet
    /// pump keeps delivering to the others instead of panicking.
    #[test]
    fn a_closed_overlay_queue_loses_only_its_own_batch() {
        let (a, b) = (OverlayTransportId(0), OverlayTransportId(1));
        let batch = || vec![PacketMut::from(&[0x45, 0, 0, 20][..])];
        for closed in [a, b] {
            let (tx_a, rx_a) = mpsc::unbounded_channel();
            let (tx_b, rx_b) = mpsc::unbounded_channel();
            let core = CoreState {
                sync: crate::DataPlane::new(NodeKeyPair::new()),
                overlay_transports: HashMap::from([(a, tx_a), (b, tx_b)]),
                underlay_transports: Default::default(),
                disco_key_sink: None,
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
}

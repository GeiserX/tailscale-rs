//! Unified IPN notification bus: a single push-style stream that coalesces the device's
//! connection-[`DeviceState`] and netmap peer-set changes into one [`Notify`] feed, mirroring Go
//! `ipn` `LocalBackend.WatchNotifications` / the `WatchIPNBus` LocalAPI.
//!
//! Go delivers one `ipn.Notify` struct per event in which **only the changed fields are populated**
//! (a nil field means "unchanged"); an optional subscribe-time mask ([`NotifyWatchOpt`]) front-loads
//! an initial snapshot of the current state. [`Notify`] is the faithful Rust shape of that struct —
//! a struct of `Option`s, not a per-event enum.
//!
//! # Coalescing: initial snapshot vs. streamed events
//!
//! The struct-of-`Option`s shape lets one `Notify` carry several changed fields at once. This bus
//! exploits that **for the initial snapshot only**: the subscribe-time snapshot reads every source
//! cell synchronously and packs the masked fields into one `Notify`. Post-subscribe, the merge loop
//! is per-source — each source cell's change produces its own single-field `Notify` (a state change
//! yields `state: Some`, a peer change yields `net_map: Some`), because the cells are independent
//! `watch` channels with no cross-cell synchronization point to coalesce on. A consumer therefore
//! sees at most one coalesced snapshot followed by single-field deltas. (Go can pack several fields
//! into one streamed `Notify` because a single `MapResponse` updates several things together under
//! one lock; the fork has already split those into separate cells, so the equivalent streamed events
//! arrive separately here. The `Option` shape is still the right type — it keeps the snapshot
//! faithful and leaves room for a future single source to set multiple fields.)
//!
//! # Why these sources
//!
//! The fork already decomposes Go's single notification channel into separate, individually-correct
//! `watch` surfaces ([`Runtime::watch_state`](crate::Runtime::watch_state),
//! [`Runtime::watch_netmap`](crate::Runtime::watch_netmap)). This bus *composes* the same cells (one
//! source of truth — it cannot diverge from the narrow views) into the merged feed an embedder
//! porting from Go's `WatchIPNBus` expects. The cells it reads map onto Go `Notify` fields:
//!
//! - [`DeviceState`] → `Notify.State`, and the **registration-time** interactive-login URL carried
//!   by [`DeviceState::NeedsLogin`] (`Notify.browse_to_url`, derived from that state — control's
//!   `MachineNotAuthorized`).
//! - the running-node consent URL (`MapResponse.PopBrowserURL`) → `Notify.browse_to_url` as a
//!   mid-session event. Go also forwards this `BrowseToURL` for an already-`Running` node (re-auth /
//!   forced-re-login nudges). The fork's backing cell is **sticky** (the producer updates it only on
//!   a new non-empty URL, never resets it to `None` on an empty update — Go's `direct.go` guard
//!   `u != "" && u != sess.lastPopBrowserURL`), so a `watch` subscriber is not thrashed. It is
//!   streamed post-subscribe but **not** front-loaded into the initial snapshot — Go replays only the
//!   registration `b.authURL` (the `NeedsLogin`-derived URL above) on a new watcher, never the
//!   running-node `PopBrowserURL`; a consumer wanting the current pending URL at subscribe time reads
//!   the sticky `pop_browser_url` pull API.
//! - the peer set (`Vec<StatusNode>`) → `Notify.NetMap` (the embedder-facing peer view).
//! - the control runner's self-node cell → a `Notify.NetMap` tick carrying the current peer set.
//!   Go re-sends the netmap with `Notify.SelfChange` on every netmap update
//!   (`ipn/ipnlocal/local.go` `setControlClientStatusLocked`), so a watcher learns when only this
//!   node moved: a key-expiry extension, a MagicDNS rename, reassigned addresses. Such an update
//!   leaves the peer cell untouched, so without this source it would reach no watcher. The bus
//!   ticks when the self node differs from the last one this watcher saw; a repeat of the same
//!   node sends nothing. A consumer reads the new self node on that tick
//!   ([`Runtime::status`](crate::Runtime::status)).
//!
//! Go's `Notify` has no packet-filter cap-grant field (caps are an internal `WhoIs` input, not an
//! embedder notification), so the retained cap-grants cell is intentionally **not** surfaced here.
//!
//! # Slow watchers
//!
//! Source `watch` cells can coalesce intermediate values before the bus reads them. Once a
//! notification reaches the per-watcher queue, overflow ends that watch. As in Go's default
//! mode (`ipn/ipnlocal/local.go:4409-4429,4451-4459`), the producer never waits for space.
//! The consumer discards the backlog and receives
//! [`WatchError::Lagged`](crate::ipn_bus::WatchError::Lagged) once, then
//! [`WatchError::Closed`](crate::ipn_bus::WatchError::Closed). Subscribe again with an initial
//! snapshot to recover.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use tokio::sync::{mpsc, watch};

use crate::{device_state::DeviceState, status::StatusNode};

/// Per-watcher notification buffer depth (Go `ipn/ipnlocal/local.go:3972`).
pub const NOTIFY_BUFFER: usize = 128;

/// Selects which initial-state fields are front-loaded into the first [`Notify`] when a watcher
/// subscribes (Go `ipn.NotifyWatchOpt`). A bitfield; combine with `|`.
///
/// The numeric values match Go's `NotifyWatchOpt` literals exactly (`NotifyInitialState = 1 << 1`,
/// `NotifyInitialNetMap = 1 << 3`), so a mask built from Go's integer constants is wire-compatible.
/// Bits Go defines but this bus does not yet surface (initial prefs/health/etc.) are simply not
/// honored — passing them is harmless, exactly as an unrecognized bit is in Go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NotifyWatchOpt(u64);

impl NotifyWatchOpt {
    /// No initial snapshot: the watcher receives only changes that occur after it subscribes.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Front-load the current [`DeviceState`] (and, when it is [`DeviceState::NeedsLogin`], the
    /// auth URL as `browse_to_url`) into the first [`Notify`]. Go `NotifyInitialState` (`1 << 1`).
    pub const INITIAL_STATE: Self = Self(1 << 1);

    /// Front-load the current peer set (`net_map`) into the first [`Notify`]. Go
    /// `NotifyInitialNetMap` (`1 << 3`).
    pub const INITIAL_NETMAP: Self = Self(1 << 3);

    /// Whether all bits in `other` are set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl core::ops::BitOr for NotifyWatchOpt {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// A single notification from the [IPN bus](self), mirroring Go `ipn.Notify`: each field is `Some`
/// only when it changed in this event (a `None` field means "unchanged"). One event may populate
/// several fields at once (e.g. a netmap update that also moves the device state).
///
/// `#[non_exhaustive]` so future Go-parity fields (prefs, engine status, health) can be added
/// without breaking embedders that match on it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Notify {
    /// The new device connection-state, if it changed (Go `Notify.State`).
    pub state: Option<DeviceState>,
    /// The current peer set, when the netmap changed (Go `Notify.NetMap`, embedder-facing peer
    /// view). Set when the peer set moves and also when only this node's own entry moved (Go
    /// `Notify.SelfChange`); in the second case the peers are the unchanged current set.
    pub net_map: Option<Vec<StatusNode>>,
    /// An interactive-login / consent URL the embedder should open (Go `Notify.BrowseToURL`). Two
    /// sources feed it: the **registration-time** auth URL, derived from [`DeviceState::NeedsLogin`]
    /// and set alongside `state` when the device enters that state; and the **mid-session**
    /// `MapResponse.PopBrowserURL` (re-auth / consent on an already-running node), streamed on its own
    /// as a standalone event. See the module docs for which is front-loaded into the initial snapshot
    /// (only the registration URL) vs. streamed (both).
    pub browse_to_url: Option<url::Url>,
}

impl Notify {
    /// Whether this notification carries no populated field. An all-`None` `Notify` is never
    /// delivered (the bus skips it), so observing one from [`IpnBusWatcher::next`] is impossible;
    /// the predicate exists for the bus's own "is there anything to send?" check.
    fn is_empty(&self) -> bool {
        self.state.is_none() && self.net_map.is_none() && self.browse_to_url.is_none()
    }
}

/// Why an [`IpnBusWatcher`] stopped delivering notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WatchError {
    /// The runtime shut down, a source closed, or lag was already reported.
    #[error("IPN bus watch closed")]
    Closed,
    /// The queue overflowed. Re-subscribe with a fresh snapshot.
    // Go ipn/ipnlocal/local.go:3960,4454-4459.
    #[error("IPN bus consumer fell behind; closing watch")]
    Lagged,
}

impl WatchError {
    /// Whether this watch lost notifications because its queue overflowed.
    pub fn is_lagged(&self) -> bool {
        matches!(self, Self::Lagged)
    }
}

/// A handle to a live [IPN bus](self) subscription, mirroring Go's `IPNBusWatcher`.
/// Use [`recv`](Self::recv) to distinguish overflow from normal closure.
#[derive(Debug)]
pub struct IpnBusWatcher {
    rx: Option<mpsc::Receiver<Notify>>,
    lagged: Arc<AtomicBool>,
}

impl IpnBusWatcher {
    /// Receive the next notification. Overflow discards the backlog and returns
    /// [`WatchError::Lagged`] once. Every later call returns [`WatchError::Closed`].
    /// On normal shutdown, queued notifications remain available before closure.
    pub async fn recv(&mut self) -> Result<Notify, WatchError> {
        let frame = self.rx.as_mut().ok_or(WatchError::Closed)?.recv().await;
        // Check *after* waking: the queue can fill while this future is parked. The only
        // sender stops on overflow, so dropping the receiver discards the entire stale queue.
        if self.lagged.load(Ordering::Acquire) {
            self.rx = None;
            return Err(WatchError::Lagged);
        }
        frame.ok_or(WatchError::Closed)
    }

    /// Await the next [`Notify`]. Returns `None` on shutdown or lag.
    pub async fn next(&mut self) -> Option<Notify> {
        self.recv().await.ok()
    }
}

struct BusSender {
    tx: mpsc::Sender<Notify>,
    lagged: Arc<AtomicBool>,
}

fn bus_channel() -> (BusSender, IpnBusWatcher) {
    let (tx, rx) = mpsc::channel(NOTIFY_BUFFER);
    let lagged = Arc::new(AtomicBool::new(false));
    let sender = BusSender {
        tx,
        lagged: lagged.clone(),
    };
    (
        sender,
        IpnBusWatcher {
            rx: Some(rx),
            lagged,
        },
    )
}

impl BusSender {
    /// Return true to stop the bus task on disconnect or the first failed enqueue.
    fn deliver(&self, n: Notify) -> bool {
        match self.tx.try_send(n) {
            Ok(()) => false,
            Err(mpsc::error::TrySendError::Full(_)) => {
                // The queue has no room for a terminal error. Signal it out of band.
                self.lagged.store(true, Ordering::Release);
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => true,
        }
    }
}

/// Spawn one bus task per watcher. Shutdown, source closure, consumer drop or lag ends it.
pub(crate) fn spawn_watcher(
    mask: NotifyWatchOpt,
    state_rx: watch::Receiver<DeviceState>,
    peer_rx: watch::Receiver<Vec<StatusNode>>,
    browser_rx: watch::Receiver<Option<url::Url>>,
    self_rx: watch::Receiver<Option<ts_control::Node>>,
    shutdown_rx: watch::Receiver<bool>,
) -> IpnBusWatcher {
    let (sender, watcher) = bus_channel();
    tokio::spawn(run_bus(
        mask,
        state_rx,
        peer_rx,
        browser_rx,
        self_rx,
        shutdown_rx,
        sender,
    ));
    watcher
}

/// The interactive-login URL implied by a device state: `Some` only for [`DeviceState::NeedsLogin`].
/// The single derivation rule for `browse_to_url`, shared by the initial snapshot and the streaming
/// state arm so the two can never drift (see module docs on the registration-time URL).
fn browse_url_for(state: &DeviceState) -> Option<url::Url> {
    match state {
        DeviceState::NeedsLogin(u) => Some(u.clone()),
        _ => None,
    }
}

/// Build the `Notify` for a device-state transition: the state plus its derived `browse_to_url`.
fn state_notify(state: DeviceState) -> Notify {
    let browse_to_url = browse_url_for(&state);
    Notify {
        state: Some(state),
        net_map: None,
        browse_to_url,
    }
}

/// The bus loop, factored out of [`spawn_watcher`] so the (subtle) ordering — the masked initial
/// snapshot, the `borrow_and_update` that prevents an initial-value busy-loop, the shutdown arm, and
/// sender-drop termination — is unit-testable against plain `watch`/`mpsc` channels without standing
/// up a runtime (mirrors [`device_state::wait_for_running`](crate::device_state::wait_for_running)).
async fn run_bus(
    mask: NotifyWatchOpt,
    mut state_rx: watch::Receiver<DeviceState>,
    mut peer_rx: watch::Receiver<Vec<StatusNode>>,
    mut browser_rx: watch::Receiver<Option<url::Url>>,
    mut self_rx: watch::Receiver<Option<ts_control::Node>>,
    mut shutdown_rx: watch::Receiver<bool>,
    sender: BusSender,
) {
    // If the runtime is already shutting down, end before doing anything. This also marks the
    // shutdown cell's initial `false` as *seen* so the `select!` arm below doesn't fire spuriously
    // on the unobserved initial value (the classic `watch`-in-`select!` busy-loop).
    if *shutdown_rx.borrow_and_update() {
        return;
    }

    // Initial snapshot: ONE coalesced `Notify` carrying whichever masked fields are requested
    // (Go front-loads State+NetMap into a single `ini` struct). `borrow_and_update` reads the
    // current value AND marks it seen, so the streaming loop's first `changed()` waits for a real
    // transition instead of re-emitting the value we just snapshotted.
    let mut initial = Notify::default();
    {
        let state = state_rx.borrow_and_update();
        if mask.contains(NotifyWatchOpt::INITIAL_STATE) {
            initial.browse_to_url = browse_url_for(&state);
            initial.state = Some(state.clone());
        }
    }
    {
        let peers = peer_rx.borrow_and_update();
        if mask.contains(NotifyWatchOpt::INITIAL_NETMAP) {
            initial.net_map = Some(peers.clone());
        }
    }
    // Mark the running-node browser-URL cell's initial value seen so the streaming arm waits for a
    // real post-subscribe change (busy-loop prevention, same as the cells above). Its current value
    // is deliberately NOT front-loaded into the initial snapshot: Go replays only the
    // registration-time auth URL (the `NeedsLogin`-derived `browse_to_url` above), never the
    // running-node `MapResponse.PopBrowserURL`, on a new watcher's initial state. A consumer wanting
    // the current pending consent URL at subscribe time reads the sticky `pop_browser_url` pull API;
    // the bus streams future transitions.
    browser_rx.borrow_and_update();
    // The self node this watcher has already been told about. Marking the current value seen keeps
    // the streaming arm from ticking on the value present at subscribe time; comparing against it
    // keeps a repeated identical self node (control re-sending it unchanged) from ticking at all.
    let mut last_self = self_rx.borrow_and_update().clone();
    if !initial.is_empty() && sender.deliver(initial) {
        return;
    }

    // Stream subsequent changes. `biased` makes shutdown take priority over data so a teardown is
    // observed promptly. Each data arm re-reads with `borrow_and_update().clone()` into an owned
    // value and drops the borrow guard *before* the next await — never holding a `watch` read guard
    // across `.changed()` (which would deadlock). A sender-drop (`changed()` => `Err`) ends the
    // stream, exactly as `wait_for_running` treats it.
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => return,
            // The consumer dropped its `IpnBusWatcher`: reclaim the task immediately rather than
            // waiting for the next source change to surface a `Closed` on the next `deliver`. On an
            // idle (quiet) device that next change might be far off, so without this arm a dropped
            // watcher would leave the task parked until shutdown. `Sender::closed()` resolves once
            // every receiver is gone.
            _ = sender.tx.closed() => return,
            changed = state_rx.changed() => {
                if changed.is_err() {
                    return;
                }
                let state = state_rx.borrow_and_update().clone();
                if sender.deliver(state_notify(state)) {
                    return;
                }
            }
            changed = peer_rx.changed() => {
                if changed.is_err() {
                    return;
                }
                let peers = peer_rx.borrow_and_update().clone();
                let notify = Notify {
                    state: None,
                    net_map: Some(peers),
                    browse_to_url: None,
                };
                if sender.deliver(notify) {
                    return;
                }
            }
            changed = self_rx.changed() => {
                if changed.is_err() {
                    return;
                }
                // Go `Notify.SelfChange`: a netmap update that moved only this node (key-expiry
                // extension, rename, reassigned addresses) leaves the peer cell untouched, so tick
                // `net_map` with the current peer set. `borrow_and_update` on the peer cell folds a
                // peer change that is still pending into this frame instead of sending the same set
                // twice.
                let moved = {
                    let node = self_rx.borrow_and_update();
                    if *node == last_self {
                        false
                    } else {
                        last_self = node.clone();
                        true
                    }
                };
                if moved {
                    let peers = peer_rx.borrow_and_update().clone();
                    let notify = Notify {
                        state: None,
                        net_map: Some(peers),
                        browse_to_url: None,
                    };
                    if sender.deliver(notify) {
                        return;
                    }
                }
            }
            changed = browser_rx.changed() => {
                if changed.is_err() {
                    return;
                }
                // The running-node consent URL (`MapResponse.PopBrowserURL`). The producer cell is
                // de-thrashed (updated only on a new non-empty URL, never reset to `None`), so a
                // change here carries a fresh `Some(url)`; skip the defensive `None` case rather than
                // emit an empty `browse_to_url`.
                let url = browser_rx.borrow_and_update().clone();
                if let Some(url) = url {
                    let notify = Notify {
                        state: None,
                        net_map: None,
                        browse_to_url: Some(url),
                    };
                    if sender.deliver(notify) {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use tokio::sync::watch;

    use super::*;

    /// The hand-made channel senders (state, peer, browser-URL, shutdown, self-node) plus the
    /// consumer handle that [`harness`] returns — the source senders let a test drive `run_bus`,
    /// and the `IpnBusWatcher` observes what it emits.
    type Harness = (
        watch::Sender<DeviceState>,
        watch::Sender<Vec<StatusNode>>,
        watch::Sender<Option<url::Url>>,
        watch::Sender<bool>,
        watch::Sender<Option<ts_control::Node>>,
        IpnBusWatcher,
    );

    /// Drive `run_bus` on a task against hand-made channels, returning the senders (state, peer,
    /// browser-URL, shutdown, self-node) and the consumer handle. The self-node cell starts empty,
    /// as the control runner's does before the first netmap. Mirrors how `device_state` tests drive
    /// `wait_for_running` off a plain `watch`.
    fn harness(mask: NotifyWatchOpt, state: DeviceState, peers: Vec<StatusNode>) -> Harness {
        harness_with_self(mask, state, peers, None)
    }

    /// [`harness`] with the self-node cell already holding `self_node` at subscribe time.
    fn harness_with_self(
        mask: NotifyWatchOpt,
        state: DeviceState,
        peers: Vec<StatusNode>,
        self_node: Option<ts_control::Node>,
    ) -> Harness {
        let (state_tx, state_rx) = watch::channel(state);
        let (peer_tx, peer_rx) = watch::channel(peers);
        let (browser_tx, browser_rx) = watch::channel(None);
        let (self_tx, self_rx) = watch::channel(self_node);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let watcher = spawn_watcher(mask, state_rx, peer_rx, browser_rx, self_rx, shutdown_rx);
        (state_tx, peer_tx, browser_tx, shutdown_tx, self_tx, watcher)
    }

    /// How long a test waits for a frame it expects. A missing frame then fails the test instead of
    /// hanging it.
    const EXPECT_WITHIN: Duration = Duration::from_secs(5);

    /// The next frame, or a test failure naming `what` if none arrives within [`EXPECT_WITHIN`].
    async fn next_within(w: &mut IpnBusWatcher, what: &str) -> Notify {
        tokio::time::timeout(EXPECT_WITHIN, w.next())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for: {what}"))
            .unwrap_or_else(|| panic!("stream ended before: {what}"))
    }

    /// A self node as control sends it, named `name`. Two calls with different names differ the way
    /// a MagicDNS rename does; two with the same name are equal.
    fn self_node(name: &str) -> ts_control::Node {
        crate::peer_tracker::tka_tests::peer_node(name, [7; 32], Vec::new())
    }

    fn login_url() -> url::Url {
        "https://login.example/auth".parse().unwrap()
    }

    fn consent_url() -> url::Url {
        "https://login.example/consent".parse().unwrap()
    }

    /// A minimal non-empty peer, so a `net_map` payload assertion exercises a real value rather than
    /// the degenerate empty-vec round-trip.
    fn peer(id: &str) -> StatusNode {
        use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        StatusNode {
            stable_id: ts_control::StableNodeId(id.to_owned()),
            display_name: id.to_owned(),
            ipv4: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            ipv6: IpAddr::V6(Ipv6Addr::LOCALHOST),
            tailscale_ips: vec![
                IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            online: Some(true),
            last_seen: None,
            allowed_routes: Vec::new(),
            is_exit_node: false,
            cur_addr: None,
            peer_relay: None,
            relay: None,
            ssh_host_keys: Vec::new(),
            expired: false,
        }
    }

    /// A negative-assertion window: long enough that a real-but-slow event would still arrive within
    /// it on a loaded CI box (so "nothing arrived" is trustworthy, not just "nothing arrived *yet*").
    const QUIET_WINDOW: Duration = Duration::from_millis(250);

    /// `NotifyWatchOpt` is a faithful bitfield: Go's literal values, `contains`, and `|` compose.
    #[test]
    fn mask_bitfield_semantics() {
        assert!(NotifyWatchOpt::empty().contains(NotifyWatchOpt::empty()));
        assert!(!NotifyWatchOpt::empty().contains(NotifyWatchOpt::INITIAL_STATE));
        let both = NotifyWatchOpt::INITIAL_STATE | NotifyWatchOpt::INITIAL_NETMAP;
        assert!(both.contains(NotifyWatchOpt::INITIAL_STATE));
        assert!(both.contains(NotifyWatchOpt::INITIAL_NETMAP));
        // Wire-compatible with Go's NotifyWatchOpt integer literals.
        assert_eq!(NotifyWatchOpt::INITIAL_STATE, NotifyWatchOpt(1 << 1));
        assert_eq!(NotifyWatchOpt::INITIAL_NETMAP, NotifyWatchOpt(1 << 3));
    }

    /// `NotifyInitialState` front-loads the current state into the first `Notify` (state only, no
    /// net_map).
    #[tokio::test]
    async fn initial_state_snapshot_emitted_when_masked() {
        let (_s, _p, _b, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE,
            DeviceState::Running,
            Vec::new(),
        );
        let n = w.next().await.expect("initial snapshot");
        assert_eq!(n.state, Some(DeviceState::Running));
        assert_eq!(n.net_map, None);
        assert_eq!(n.browse_to_url, None);
    }

    /// `NotifyInitialNetMap` front-loads the current peer set (net_map only, no state).
    #[tokio::test]
    async fn initial_netmap_snapshot_emitted_when_masked() {
        let (_s, _p, _b, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_NETMAP,
            DeviceState::Running,
            Vec::new(),
        );
        let n = w.next().await.expect("initial snapshot");
        assert_eq!(n.net_map, Some(Vec::new()));
        assert_eq!(n.state, None);
    }

    /// Both initial bits coalesce into ONE `Notify` (Go builds a single `ini` struct), not two
    /// separate events.
    #[tokio::test]
    async fn initial_snapshot_coalesces_both_fields() {
        let (_s, _p, _b, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE | NotifyWatchOpt::INITIAL_NETMAP,
            DeviceState::Running,
            Vec::new(),
        );
        let n = w.next().await.expect("initial snapshot");
        assert_eq!(n.state, Some(DeviceState::Running));
        assert_eq!(n.net_map, Some(Vec::new()));
    }

    /// An empty mask sends NO initial snapshot; the watcher then receives the next real transition.
    #[tokio::test]
    async fn empty_mask_skips_initial_then_streams_change() {
        let (state_tx, _p, _b, _sd, _me, mut w) =
            harness(NotifyWatchOpt::empty(), DeviceState::Connecting, Vec::new());
        // No initial snapshot: nothing within the quiet window.
        assert!(
            tokio::time::timeout(QUIET_WINDOW, w.next()).await.is_err(),
            "empty mask must not emit an initial snapshot"
        );
        // Positive anchor: the watcher is still live and delivers the next real transition (so the
        // negative assertion above was "nothing to send", not "stream already dead").
        state_tx.send_replace(DeviceState::Running);
        let n = w.next().await.expect("change after subscribe");
        assert_eq!(n.state, Some(DeviceState::Running));
    }

    /// A `NeedsLogin` transition derives `browse_to_url` alongside `state` — one source of truth for
    /// the auth URL.
    #[tokio::test]
    async fn needs_login_transition_derives_browse_to_url() {
        // Subscribe with INITIAL_STATE so awaiting the first `next()` (the snapshot) is a
        // deterministic barrier proving the bus task has finished its init borrows and entered the
        // streaming loop — only then is a post-subscribe send guaranteed to be observed (no sleeps,
        // no spawn-vs-send race). Any change after `.changed()`'s seen-version is detected even if
        // the loop is not yet parked on `.changed()`.
        let (state_tx, _p, _b, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE,
            DeviceState::Connecting,
            Vec::new(),
        );
        let snap = w.next().await.expect("initial snapshot");
        assert_eq!(snap.state, Some(DeviceState::Connecting));
        assert_eq!(snap.browse_to_url, None);
        state_tx.send_replace(DeviceState::NeedsLogin(login_url()));
        let n = w.next().await.expect("needs-login event");
        assert_eq!(n.state, Some(DeviceState::NeedsLogin(login_url())));
        assert_eq!(n.browse_to_url, Some(login_url()));
    }

    /// `NeedsLogin` present at subscribe is front-loaded with its `browse_to_url` (matches Go: the
    /// initial snapshot carries `BrowseToURL` only when `state == NeedsLogin`).
    #[tokio::test]
    async fn initial_needs_login_includes_browse_to_url() {
        let (_s, _p, _b, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE,
            DeviceState::NeedsLogin(login_url()),
            Vec::new(),
        );
        let n = w.next().await.expect("initial snapshot");
        assert_eq!(n.browse_to_url, Some(login_url()));
    }

    /// A peer-set change streams as a `net_map` notification (no state field), carrying the actual
    /// new peer payload (not just the degenerate empty round-trip).
    #[tokio::test]
    async fn peer_change_streams_netmap() {
        // INITIAL_NETMAP snapshot is the barrier (proves the task finished its init borrows and is
        // in the streaming loop) before we send — avoids the spawn-vs-send race.
        let (_s, peer_tx, _b, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_NETMAP,
            DeviceState::Running,
            Vec::new(),
        );
        let snap = w.next().await.expect("initial netmap snapshot");
        assert_eq!(snap.net_map, Some(Vec::new()));
        // Send a NON-EMPTY peer set so the assertion proves the payload is actually carried through,
        // not merely that a notification fires.
        let peers = vec![peer("peer-a"), peer("peer-b")];
        peer_tx.send_replace(peers.clone());
        let n = w.next().await.expect("netmap change");
        assert_eq!(n.net_map, Some(peers));
        assert_eq!(n.state, None);
    }

    /// After the initial snapshot, with no further changes, the bus does NOT re-emit — proving the
    /// `borrow_and_update` correctly marks the snapshotted values seen (no initial-value busy-loop).
    #[tokio::test]
    async fn no_spurious_reemit_after_initial() {
        let (state_tx, _p, _b, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE | NotifyWatchOpt::INITIAL_NETMAP,
            DeviceState::Running,
            Vec::new(),
        );
        let _initial = w.next().await.expect("initial snapshot");
        assert!(
            tokio::time::timeout(QUIET_WINDOW, w.next()).await.is_err(),
            "no change occurred, so no further notification must arrive"
        );
        // Positive liveness anchor: prove the watcher was genuinely alive during the quiet window
        // (not dropped/dead, which would ALSO deliver nothing and make the assertion above vacuous).
        // A real transition after the silence must still be delivered.
        state_tx.send_replace(DeviceState::Expired);
        let n = w
            .next()
            .await
            .expect("watcher still live after the quiet window");
        assert_eq!(n.state, Some(DeviceState::Expired));
    }

    /// Flipping the shutdown cell terminates the stream: `next()` returns `None`.
    #[tokio::test]
    async fn shutdown_terminates_stream() {
        let (_s, _p, _b, shutdown_tx, _me, mut w) =
            harness(NotifyWatchOpt::empty(), DeviceState::Running, Vec::new());
        shutdown_tx.send_replace(true);
        assert_eq!(w.next().await, None, "shutdown must end the stream");
    }

    /// If the runtime is already shutting down at subscribe time, the stream ends immediately.
    #[tokio::test]
    async fn already_shutdown_ends_immediately() {
        let (state_tx, state_rx) = watch::channel(DeviceState::Running);
        let (peer_tx, peer_rx) = watch::channel(Vec::new());
        let (browser_tx, browser_rx) = watch::channel(None);
        let (self_tx, self_rx) = watch::channel(None);
        let (_shutdown_tx, shutdown_rx) = watch::channel(true);
        let mut w = spawn_watcher(
            NotifyWatchOpt::INITIAL_STATE,
            state_rx,
            peer_rx,
            browser_rx,
            self_rx,
            shutdown_rx,
        );
        assert_eq!(w.next().await, None, "already-shutdown must emit nothing");
        // Keep the source senders alive until after the assertion so termination is attributable to
        // the shutdown flag, not a sender drop.
        drop((state_tx, peer_tx, browser_tx, self_tx));
    }

    /// Dropping every source sender (runtime tearing down without the graceful flag) also ends the
    /// stream rather than hanging.
    #[tokio::test]
    async fn source_sender_drop_terminates_stream() {
        let (state_tx, _p, _b, _sd, _me, mut w) =
            harness(NotifyWatchOpt::empty(), DeviceState::Running, Vec::new());
        drop((state_tx, _p, _b, _sd, _me));
        assert_eq!(w.next().await, None, "all senders gone must end the stream");
    }

    /// Streamed (post-subscribe) events are delivered per-source: a state change and a peer change
    /// arrive as TWO single-field `Notify`s, not one coalesced event. This pins the documented
    /// contract (only the *initial snapshot* coalesces; the loop is per-cell) so a future change to
    /// the merge loop can't silently alter it.
    #[tokio::test]
    async fn streamed_events_are_per_source_not_coalesced() {
        let (state_tx, peer_tx, _b, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE,
            DeviceState::Connecting,
            Vec::new(),
        );
        let _snap = w.next().await.expect("initial snapshot barrier");
        // Move two distinct sources. They are independent watch cells, so the bus emits one Notify
        // per source — never a single Notify carrying both `state` and `net_map`.
        state_tx.send_replace(DeviceState::Running);
        peer_tx.send_replace(vec![peer("peer-a")]);
        let first = w.next().await.expect("first event");
        let second = w.next().await.expect("second event");
        for n in [&first, &second] {
            assert!(
                n.state.is_some() ^ n.net_map.is_some(),
                "each streamed Notify carries exactly one of state / net_map, got {n:?}"
            );
        }
        // Both fields were delivered, just across two events (order is biased-but-unspecified here).
        assert!(
            first.state.is_some() || second.state.is_some(),
            "a state event arrived"
        );
        assert!(
            first.net_map.is_some() || second.net_map.is_some(),
            "a net_map event arrived"
        );
    }

    /// A sequence of state transitions yields one ordered `Notify` per transition, with
    /// `browse_to_url` set only on the `NeedsLogin` one — proving the loop re-arms correctly across
    /// more than a single cycle and preserves order.
    #[tokio::test]
    async fn sequential_state_transitions_stream_in_order() {
        let (state_tx, _p, _b, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE,
            DeviceState::Connecting,
            Vec::new(),
        );
        assert_eq!(
            w.next().await.expect("snapshot").state,
            Some(DeviceState::Connecting)
        );
        for next in [
            DeviceState::Running,
            DeviceState::NeedsLogin(login_url()),
            DeviceState::Expired,
        ] {
            state_tx.send_replace(next.clone());
            let n = w.next().await.expect("transition");
            assert_eq!(n.state, Some(next.clone()));
            assert_eq!(n.net_map, None);
            let expect_url = matches!(next, DeviceState::NeedsLogin(_)).then(login_url);
            assert_eq!(n.browse_to_url, expect_url);
        }
    }

    /// Each non-login state flows through as `state: Some(..)` with `browse_to_url: None` — closes
    /// the enum (the earlier tests only exercised Connecting / Running / NeedsLogin).
    #[tokio::test]
    async fn expired_and_failed_states_stream_without_url() {
        for state in [
            DeviceState::Expired,
            DeviceState::Failed(crate::RegistrationError::AuthRejected("bad key".into())),
        ] {
            let (state_tx, _p, _b, _sd, _me, mut w) = harness(
                NotifyWatchOpt::INITIAL_STATE,
                DeviceState::Connecting,
                Vec::new(),
            );
            let _snap = w.next().await.expect("snapshot barrier");
            state_tx.send_replace(state.clone());
            let n = w.next().await.expect("state event");
            assert_eq!(n.state, Some(state));
            assert_eq!(n.browse_to_url, None);
        }
    }

    fn full_queue() -> (BusSender, IpnBusWatcher) {
        let (sender, watcher) = bus_channel();
        for _ in 0..NOTIFY_BUFFER {
            assert!(!sender.deliver(state_notify(DeviceState::Connecting)));
        }
        (sender, watcher)
    }

    /// A full queue alone is fine. Freeing a slot lets the next update through in FIFO order,
    /// and ordinary shutdown preserves all queued frames.
    #[tokio::test]
    async fn full_queue_without_overflow_drains_in_order() {
        let (sender, mut watcher) = full_queue();
        let connecting = state_notify(DeviceState::Connecting);
        assert_eq!(watcher.recv().await, Ok(connecting.clone()));
        let running = state_notify(DeviceState::Running);
        assert!(!sender.deliver(running.clone()));
        drop(sender);
        for _ in 1..NOTIFY_BUFFER {
            assert_eq!(watcher.recv().await, Ok(connecting.clone()));
        }
        assert_eq!(watcher.recv().await, Ok(running));
        assert_eq!(watcher.recv().await, Err(WatchError::Closed));
    }

    /// Poll the real bus once to subscribe and again with a self-only change. No scheduling
    /// or source coalescing can mask the overflow, and waiting for capacity fails the second poll.
    #[tokio::test]
    async fn overflow_stops_bus_and_reports_lag_once_before_close() {
        let (sender, mut watcher) = full_queue();
        let (_state, state_rx) = watch::channel(DeviceState::Running);
        let (_peers, peer_rx) = watch::channel(Vec::new());
        let (_browser, browser_rx) = watch::channel(None);
        let (me, self_rx) = watch::channel(None);
        let (_shutdown, shutdown_rx) = watch::channel(false);
        let mut bus = std::pin::pin!(run_bus(
            NotifyWatchOpt::empty(),
            state_rx,
            peer_rx,
            browser_rx,
            self_rx,
            shutdown_rx,
            sender,
        ));
        assert!(futures::poll!(bus.as_mut()).is_pending());
        me.send_replace(Some(self_node("me")));
        assert!(futures::poll!(bus.as_mut()).is_ready());
        assert_eq!(me.receiver_count(), 0);
        let err = watcher.recv().await.unwrap_err();
        assert_eq!(err, WatchError::Lagged);
        assert!(err.is_lagged());
        assert_eq!(
            err.to_string(),
            "IPN bus consumer fell behind; closing watch"
        );
        assert_eq!(watcher.recv().await, Err(WatchError::Closed));
        assert_eq!(watcher.next().await, None);
    }

    /// Only the stalled watch should close on overflow (Go ipn/ipnlocal/local.go:3972,
    /// 4396-4402,4409-4429,4451-4459). A new subscription should see the current peer set.
    #[test]
    fn stalled_watcher_lags_alone_and_resubscribes_cleanly() {
        use futures::FutureExt;

        // Poll each bus once per change so watch cannot coalesce updates. Outside a Tokio task
        // there is no cooperative budget. A missing frame fails immediately since neither bus
        // can make progress while we read its queue.
        let (state_tx, _) = watch::channel(DeviceState::Running);
        let (peer_tx, _) = watch::channel(Vec::<StatusNode>::new());
        let (browser_tx, _) = watch::channel(None::<url::Url>);
        let (self_tx, _) = watch::channel(None::<ts_control::Node>);
        let (shutdown_tx, _) = watch::channel(false);
        let bus = |mask, sender| {
            run_bus(
                mask,
                state_tx.subscribe(),
                peer_tx.subscribe(),
                browser_tx.subscribe(),
                self_tx.subscribe(),
                shutdown_tx.subscribe(),
                sender,
            )
        };
        let peers = |i: usize| vec![peer(&format!("n{i}"))];
        let recv = |watcher: &mut IpnBusWatcher| {
            watcher
                .recv()
                .now_or_never()
                .expect("expected a ready frame or terminal error")
        };
        let (slow_tx, mut slow) = bus_channel();
        let (fast_tx, mut fast) = bus_channel();
        let mut slow_bus = std::pin::pin!(bus(NotifyWatchOpt::empty(), slow_tx));
        let mut fast_bus = std::pin::pin!(bus(NotifyWatchOpt::empty(), fast_tx));
        assert!(slow_bus.as_mut().now_or_never().is_none());
        assert!(fast_bus.as_mut().now_or_never().is_none());

        // Neither watch requested a snapshot, so all 128 slots are free before the first change.
        assert_eq!(NOTIFY_BUFFER, 128);
        const OVERFLOW: usize = NOTIFY_BUFFER + 1;
        const ATTEMPTS: usize = 2 * NOTIFY_BUFFER;
        for i in 1..=ATTEMPTS {
            peer_tx.send_replace(peers(i));
            if i <= OVERFLOW {
                assert_eq!(
                    slow_bus.as_mut().now_or_never().is_some(),
                    i == OVERFLOW,
                    "slow bus at attempt {i}"
                );
            }
            assert!(fast_bus.as_mut().now_or_never().is_none());
            assert_eq!(recv(&mut fast).unwrap().net_map, Some(peers(i)));
        }

        assert_eq!(recv(&mut slow), Err(WatchError::Lagged));
        assert_eq!(recv(&mut slow), Err(WatchError::Closed));
        assert_eq!(slow.next().now_or_never(), Some(None));

        let (again_tx, mut again) = bus_channel();
        let mut again_bus = std::pin::pin!(bus(NotifyWatchOpt::INITIAL_NETMAP, again_tx));
        assert!(again_bus.as_mut().now_or_never().is_none());
        assert_eq!(recv(&mut again).unwrap().net_map, Some(peers(ATTEMPTS)));
        peer_tx.send_replace(peers(ATTEMPTS + 1));
        assert!(again_bus.as_mut().now_or_never().is_none());
        assert!(fast_bus.as_mut().now_or_never().is_none());
        assert_eq!(recv(&mut again).unwrap().net_map, Some(peers(ATTEMPTS + 1)));
        assert_eq!(recv(&mut fast).unwrap().net_map, Some(peers(ATTEMPTS + 1)));
    }

    #[tokio::test]
    async fn parked_next_skips_stale_backlog_on_overflow() {
        let (sender, mut watcher) = bus_channel();
        {
            let mut next = std::pin::pin!(watcher.next());
            assert!(futures::poll!(next.as_mut()).is_pending());
            // Overflow before the waiting consumer gets polled again. A lag check only
            // before the await would return the first stale frame here.
            for _ in 0..NOTIFY_BUFFER {
                assert!(!sender.deliver(state_notify(DeviceState::Connecting)));
            }
            assert!(sender.deliver(state_notify(DeviceState::Running)));
            assert_eq!(next.await, None);
        }
        assert_eq!(watcher.recv().await, Err(WatchError::Closed));
    }

    /// Dropping the `IpnBusWatcher` reclaims the bus task PROMPTLY via the `tx.closed()` select arm —
    /// no subsequent source change is needed (the regression guard for the idle-device leak the
    /// `tx.closed()` arm fixes). Proven by observing the task drop its cloned `state_rx`, which falls
    /// the sender's `receiver_count` back to 0 once the task returns.
    #[tokio::test]
    async fn consumer_drop_terminates_task() {
        let (state_tx, _p, _b, _sd, _me, w) =
            harness(NotifyWatchOpt::empty(), DeviceState::Connecting, Vec::new());
        // Sanity: the bus task is live and holds a clone of the state receiver.
        assert_eq!(
            state_tx.receiver_count(),
            1,
            "bus task holds the source receiver"
        );
        // Drop the consumer with NO further change: its mpsc Receiver is gone, so `tx.closed()`
        // resolves and the task must return on its own (not wait for an event).
        drop(w);
        // Poll until the task has returned (and thus dropped its state_rx). Bounded: a real leak
        // never reaches 0 and fails by timing out under the suite cap. yield_now lets the task run.
        while state_tx.receiver_count() != 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            state_tx.receiver_count(),
            0,
            "bus task must reclaim (drop its source receiver) once the consumer is gone"
        );
    }

    /// A running-node consent URL (`MapResponse.PopBrowserURL`, via the de-thrashed browser cell)
    /// streams as a standalone `browse_to_url` event — no `state`, no `net_map`.
    #[tokio::test]
    async fn running_node_browser_url_streams_standalone() {
        // INITIAL_STATE snapshot is the barrier proving the task is in its streaming loop.
        let (_s, _p, browser_tx, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE,
            DeviceState::Running,
            Vec::new(),
        );
        let snap = w.next().await.expect("initial snapshot");
        assert_eq!(snap.state, Some(DeviceState::Running));
        assert_eq!(
            snap.browse_to_url, None,
            "running-node URL is not front-loaded"
        );
        // Control pushes a consent URL mid-session (the producer sends Some on a new URL).
        browser_tx.send_replace(Some(consent_url()));
        let n = w.next().await.expect("browse-to-url event");
        assert_eq!(n.browse_to_url, Some(consent_url()));
        assert_eq!(n.state, None);
        assert_eq!(n.net_map, None);
    }

    /// The running-node consent URL is NOT front-loaded into the initial snapshot even when present
    /// at subscribe time (Go replays only the registration `b.authURL`, never `PopBrowserURL`). The
    /// sticky value is reachable via the pull API, not the bus snapshot.
    #[tokio::test]
    async fn running_node_browser_url_not_in_initial_snapshot() {
        let (state_tx, state_rx) = watch::channel(DeviceState::Running);
        let (peer_tx, peer_rx) = watch::channel(Vec::new());
        // Browser cell already holds a URL at subscribe time.
        let (browser_tx, browser_rx) = watch::channel(Some(consent_url()));
        let (self_tx, self_rx) = watch::channel(None);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut w = spawn_watcher(
            NotifyWatchOpt::INITIAL_STATE | NotifyWatchOpt::INITIAL_NETMAP,
            state_rx,
            peer_rx,
            browser_rx,
            self_rx,
            shutdown_rx,
        );
        let snap = w.next().await.expect("initial snapshot");
        // The snapshot carries state + net_map (masked) but NOT the pre-existing browser URL.
        assert_eq!(snap.state, Some(DeviceState::Running));
        assert_eq!(snap.net_map, Some(Vec::new()));
        assert_eq!(
            snap.browse_to_url, None,
            "pre-existing running-node URL must not be front-loaded"
        );
        // It only arrives once it CHANGES post-subscribe.
        let next = consent_url();
        let mut next2 = next.clone();
        next2.set_path("/consent2");
        browser_tx.send_replace(Some(next2.clone()));
        let n = w.next().await.expect("browser-url change after subscribe");
        assert_eq!(n.browse_to_url, Some(next2));
        drop((state_tx, peer_tx, shutdown_tx, self_tx));
    }

    /// Mid-session re-auth, end to end through the bus: control returns `MachineNotAuthorized` on a
    /// live re-register, the control client surfaces the URL, the runtime bridge sets
    /// [`DeviceState::NeedsLogin`] — which the bus turns into a `browse_to_url` event — and then a
    /// successful re-register flips the device back to `Running`, clearing `browse_to_url`. This is
    /// the user-visible contract of the fix (the dropped re-auth URL now reaches the embedder, and
    /// goes away once the node recovers), exercised over the same `state_tx` the bridge writes.
    #[tokio::test]
    async fn mid_session_reauth_surfaces_browse_to_url_then_clears() {
        // Subscribe with INITIAL_STATE so the first `next()` (the snapshot) is the barrier proving
        // the bus task is in its streaming loop before we drive transitions.
        let (state_tx, _p, _b, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE,
            DeviceState::Running,
            Vec::new(),
        );
        let snap = w.next().await.expect("initial snapshot");
        assert_eq!(snap.state, Some(DeviceState::Running));
        assert_eq!(snap.browse_to_url, None);

        // Mid-session re-auth: the bridge sets NeedsLogin(url) on the state cell.
        state_tx.send_replace(DeviceState::NeedsLogin(login_url()));
        let n = w.next().await.expect("needs-login event");
        assert_eq!(n.state, Some(DeviceState::NeedsLogin(login_url())));
        assert_eq!(
            n.browse_to_url,
            Some(login_url()),
            "the re-auth URL must reach the embedder as browse_to_url"
        );

        // A later successful re-register: the netmap self-node handler flips back to Running, and
        // the bus reports the state change with browse_to_url cleared.
        state_tx.send_replace(DeviceState::Running);
        let n = w.next().await.expect("recovery event");
        assert_eq!(n.state, Some(DeviceState::Running));
        assert_eq!(
            n.browse_to_url, None,
            "recovering to Running clears the browse_to_url"
        );
    }

    /// Two distinct consent URLs in sequence stream as two `browse_to_url` events.
    #[tokio::test]
    async fn sequential_browser_urls_stream_each() {
        let (_s, _p, browser_tx, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE,
            DeviceState::Running,
            Vec::new(),
        );
        let _snap = w.next().await.expect("snapshot barrier");
        let url_a = consent_url();
        let mut url_b = consent_url();
        url_b.set_path("/consent-b");
        browser_tx.send_replace(Some(url_a.clone()));
        assert_eq!(
            w.next().await.expect("first url").browse_to_url,
            Some(url_a)
        );
        browser_tx.send_replace(Some(url_b.clone()));
        assert_eq!(
            w.next().await.expect("second url").browse_to_url,
            Some(url_b)
        );
    }

    /// A browser-URL change and a state change arrive as TWO distinct single-field events (the new
    /// browser arm doesn't coalesce into, or clobber, a concurrent state transition). Companion to
    /// `streamed_events_are_per_source_not_coalesced` (state+peer), for the browser+state pair.
    #[tokio::test]
    async fn browser_url_and_state_change_interleave() {
        let (state_tx, _p, browser_tx, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE,
            DeviceState::Running,
            Vec::new(),
        );
        let _snap = w.next().await.expect("snapshot barrier");
        browser_tx.send_replace(Some(consent_url()));
        state_tx.send_replace(DeviceState::Expired);
        let a = w.next().await.expect("first event");
        let b = w.next().await.expect("second event");
        for n in [&a, &b] {
            assert!(
                n.state.is_some() ^ n.browse_to_url.is_some(),
                "each streamed event carries exactly one of state / browse_to_url, got {n:?}"
            );
            assert_eq!(n.net_map, None);
        }
        assert!(
            a.browse_to_url.is_some() || b.browse_to_url.is_some(),
            "a browse_to_url event arrived"
        );
        assert!(
            a.state.is_some() || b.state.is_some(),
            "a state event arrived"
        );
    }

    /// A netmap update that moves only this node (here a MagicDNS rename) reaches the watcher as
    /// exactly one `net_map` frame carrying the unchanged peer set, as Go's `Notify.SelfChange`
    /// does. The peer cell is never touched, so before the self-node source this sent nothing.
    #[tokio::test]
    async fn self_only_change_ticks_netmap_once() {
        let peers = vec![peer("peer-a")];
        let (_s, _p, _b, _sd, self_tx, mut w) = harness_with_self(
            NotifyWatchOpt::INITIAL_NETMAP,
            DeviceState::Running,
            peers.clone(),
            Some(self_node("me")),
        );
        // The snapshot is the barrier proving the task is in its streaming loop.
        let snap = w.next().await.expect("initial netmap snapshot");
        assert_eq!(snap.net_map, Some(peers.clone()));

        self_tx.send_replace(Some(self_node("me-renamed")));
        let n = next_within(&mut w, "self-only change must tick net_map").await;
        assert_eq!(
            n.net_map,
            Some(peers),
            "the tick carries the current peer set"
        );
        assert_eq!(n.state, None);
        assert_eq!(n.browse_to_url, None);
        assert!(
            tokio::time::timeout(QUIET_WINDOW, w.next()).await.is_err(),
            "one self-only change must produce exactly one frame"
        );
    }

    /// Control re-sending the same self node (the cell is replaced on every netmap that carries
    /// one) sends nothing. The positive anchor afterwards proves the watcher was live during the
    /// quiet window, so the silence is the dedup and not a dead stream.
    #[tokio::test]
    async fn unchanged_self_node_sends_nothing() {
        let (_s, _p, _b, _sd, self_tx, mut w) = harness_with_self(
            NotifyWatchOpt::INITIAL_NETMAP,
            DeviceState::Running,
            Vec::new(),
            Some(self_node("me")),
        );
        let _snap = w.next().await.expect("initial netmap snapshot");

        self_tx.send_replace(Some(self_node("me")));
        assert!(
            tokio::time::timeout(QUIET_WINDOW, w.next()).await.is_err(),
            "an identical self node must not tick net_map"
        );

        self_tx.send_replace(Some(self_node("me-renamed")));
        let n = next_within(&mut w, "watcher still live after the quiet window").await;
        assert_eq!(n.net_map, Some(Vec::new()));
    }

    /// The first self node to arrive after subscribe (the cell starts empty) is a change and ticks.
    #[tokio::test]
    async fn first_self_node_after_subscribe_ticks_netmap() {
        let (_s, _p, _b, _sd, self_tx, mut w) = harness(
            NotifyWatchOpt::INITIAL_NETMAP,
            DeviceState::Running,
            Vec::new(),
        );
        let _snap = w.next().await.expect("initial netmap snapshot");
        self_tx.send_replace(Some(self_node("me")));
        let n = next_within(&mut w, "first self node must tick net_map").await;
        assert_eq!(n.net_map, Some(Vec::new()));
    }
}

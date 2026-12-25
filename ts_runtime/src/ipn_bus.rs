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
//!   node sends nothing. The tick carries the new node in [`Notify::self_change`] for every
//!   watcher; a watcher without peer deltas also gets the current peer set in `net_map`.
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

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
};

use tokio::sync::{Notify as TokioNotify, watch};
use ts_control::StableNodeId;

use crate::{
    device_state::DeviceState,
    peer_state::{PeerState, PeerStates},
    status::StatusNode,
};

/// Per-watcher notification buffer depth (Go `ipn/ipnlocal/local.go:3972`).
pub const NOTIFY_BUFFER: usize = 128;

/// Selects which initial-state fields and delivery modes apply to a watcher (Go `ipn.NotifyWatchOpt`,
/// `ipn/backend.go:82-228`). A bitfield; combine with `|`.
///
/// The numeric values match Go's `NotifyWatchOpt` literals exactly, so a mask built from Go's
/// integer constants is wire-compatible. Bits Go defines but this bus does not yet surface
/// (initial prefs/health/etc.) are simply not honored — passing them is harmless, exactly as an
/// unrecognized bit is in Go.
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
    /// `ObsoleteNotifyInitialNetMap` / legacy `NotifyInitialNetMap` (`1 << 3`).
    pub const INITIAL_NETMAP: Self = Self(1 << 3);

    /// Opt the watcher into peer-set delta notifications: [`Notify::peers_changed`] and
    /// [`Notify::peers_removed`]. Without [`Self::PEER_PATCHES`], narrow per-field mutations are
    /// promoted into full [`StatusNode`] entries in [`Notify::peers_changed`]. Go
    /// `NotifyPeerChanges` (`1 << 12`, `ipn/backend.go:123-142`).
    pub const PEER_CHANGES: Self = Self(1 << 12);

    /// Opt the watcher into narrow per-field peer patches via [`Notify::peer_changed_patch`].
    /// Implies [`Self::PEER_CHANGES`]: additions, non-patchable updates, and removals still arrive
    /// via [`Notify::peers_changed`] and [`Notify::peers_removed`]. Go `NotifyPeerPatches`
    /// (`1 << 15`, `ipn/backend.go:165-178`).
    pub const PEER_PATCHES: Self = Self(1 << 15);

    /// Deliver the WireGuard session state of peers in [`Notify::peer_state`]: every state that is
    /// not [`PeerWireGuardState::None`](crate::PeerWireGuardState::None) in the first notification,
    /// then each change. Go `NotifyPeerWireGuardState` (`1 << 18`, `ipn/backend.go:207-212`).
    pub const PEER_WIREGUARD_STATE: Self = Self(1 << 18);

    /// Suspend the watcher instead of closing it when its notification queue fills. Overflow
    /// discards the backlog and delivers one [`Notify`] with [`Notify::suspended`] set; further
    /// updates are dropped until [`IpnBusWatcher::resume`] or [`IpnBusResumeHandle::resume`]
    /// replays the initial snapshot and resumes delivery. The replay also carries the current peer
    /// set in [`Notify::net_map`] and the current self node in [`Notify::self_change`], so the
    /// watcher can rebase on them: the changes it missed while suspended are not replayed. Go
    /// `NotifySuspendWhenBehind` (`1 << 19`, `ipn/backend.go:214-227`).
    pub const SUSPEND_WHEN_BEHIND: Self = Self(1 << 19);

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

/// Narrow per-field peer delta carried in [`Notify::peer_changed_patch`] (Go `tailcfg.PeerChange`,
/// `ipn/backend.go:170-173,402-420`).
///
/// Each optional field is `None` when unchanged, `Some(None)` when cleared, and `Some(Some(v))`
/// when updated to `v`.
///
/// Only the control-sent fields a [`StatusNode`] carries are patchable: `Online` and `LastSeen`.
/// Go builds `PeerChangedPatch` only from control's `MapResponse` mutations
/// (`ipn/ipnlocal/local.go:2741-2756,2971-2998`), never from magicsock's path choice, so the
/// path-state fields (`cur_addr`, `relay`, `peer_relay`) are not patch inputs. The bus source
/// leaves them unset; read them from [`Runtime::status`](crate::Runtime::status).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerPatch {
    /// The peer's stable node id.
    pub stable_id: StableNodeId,
    /// Updated online status, if changed.
    pub online: Option<Option<bool>>,
    /// Updated last-seen timestamp, if changed.
    pub last_seen: Option<Option<chrono::DateTime<chrono::Utc>>>,
}

impl PeerPatch {
    /// Apply this patch in place to `node`.
    pub fn apply(&self, node: &mut StatusNode) {
        if let Some(online) = self.online {
            node.online = online;
        }
        if let Some(last_seen) = self.last_seen {
            node.last_seen = last_seen;
        }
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
    /// The current peer set, when the netmap changed (Go legacy `Notify.NetMap`, embedder-facing
    /// peer view). Populated for watchers that did not opt into [`NotifyWatchOpt::PEER_CHANGES`]
    /// or [`NotifyWatchOpt::PEER_PATCHES`], on initial snapshot when
    /// [`NotifyWatchOpt::INITIAL_NETMAP`] is set, and in every resume replay. A delta watcher
    /// replaces its peer set with the replayed one, then applies the deltas that follow.
    pub net_map: Option<Vec<StatusNode>>,
    /// An interactive-login / consent URL the embedder should open (Go `Notify.BrowseToURL`). Two
    /// sources feed it: the **registration-time** auth URL, derived from [`DeviceState::NeedsLogin`]
    /// and set alongside `state` when the device enters that state; and the **mid-session**
    /// `MapResponse.PopBrowserURL` (re-auth / consent on an already-running node), streamed on its own
    /// as a standalone event. See the module docs for which is front-loaded into the initial snapshot
    /// (only the registration URL) vs. streamed (both).
    pub browse_to_url: Option<url::Url>,
    /// This node's own control node, when it changed since the last one this watcher saw (Go
    /// `Notify.SelfChange`, `ipn/backend.go:363-379`). Like Go, it is not gated by any mask bit:
    /// every watcher receives it, alongside [`Self::net_map`] for watchers without peer deltas.
    /// A watcher that set [`NotifyWatchOpt::PEER_CHANGES`] or [`NotifyWatchOpt::PEER_PATCHES`]
    /// gets no `net_map` tick, so this field is how it learns that only this node moved. It is
    /// never part of the initial snapshot of a new watch (Go sends no initial `SelfChange`). A
    /// resume replay carries the current self node, because a change dropped while suspended is
    /// not replayed (Go clears the session's `lastSentSelf` on resume,
    /// `ipn/ipnlocal/local.go:4201-4203`).
    pub self_change: Option<ts_control::Node>,
    /// True when the watcher fell behind with [`NotifyWatchOpt::SUSPEND_WHEN_BEHIND`] set and the
    /// bus stopped delivering updates until resumed (Go `Notify.Suspended`, `ipn/backend.go:354-357`).
    pub suspended: bool,
    /// Peers added or replaced since the last notification (Go `Notify.PeersChanged`,
    /// `ipn/backend.go:422-430`). Populated when [`NotifyWatchOpt::PEER_CHANGES`] or
    /// [`NotifyWatchOpt::PEER_PATCHES`] is set.
    pub peers_changed: Option<Vec<StatusNode>>,
    /// Stable IDs of peers removed since the last notification (Go `Notify.PeersRemoved`,
    /// `ipn/backend.go:432-435`). Populated when [`NotifyWatchOpt::PEER_CHANGES`] or
    /// [`NotifyWatchOpt::PEER_PATCHES`] is set.
    pub peers_removed: Option<Vec<StableNodeId>>,
    /// Narrow per-field peer patches since the last notification (Go `Notify.PeerChangedPatch`,
    /// `ipn/backend.go:402-420`). Populated only when [`NotifyWatchOpt::PEER_PATCHES`] is set;
    /// watchers with only [`NotifyWatchOpt::PEER_CHANGES`] receive promoted full nodes in
    /// [`Self::peers_changed`] instead.
    pub peer_changed_patch: Option<Vec<PeerPatch>>,
    /// WireGuard session states by stable node id (Go `Notify.PeerState`, `ipn/backend.go:466-468`),
    /// only with [`NotifyWatchOpt::PEER_WIREGUARD_STATE`]. The first notification and a resume
    /// replay have every state that is not `None`, and replace what a watcher knew: a peer that is
    /// not in them has no session. The map is empty when a resume finds none. A later one has the change of one peer, `None`
    /// included. No change is merged into another, so a watcher sees them all, in order.
    pub peer_state: Option<HashMap<StableNodeId, PeerState>>,
}

impl Notify {
    /// Whether this notification carries no populated field. An all-`None` `Notify` is never
    /// delivered (the bus skips it), so observing one from [`IpnBusWatcher::next`] is impossible;
    /// the predicate exists for the bus's own "is there anything to send?" check.
    fn is_empty(&self) -> bool {
        !self.suspended
            && self.state.is_none()
            && self.net_map.is_none()
            && self.browse_to_url.is_none()
            && self.self_change.is_none()
            && self.peers_changed.is_none()
            && self.peers_removed.is_none()
            && self.peer_changed_patch.is_none()
            && self.peer_state.is_none()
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

#[derive(Debug, Default)]
struct QueueState {
    buf: VecDeque<Notify>,
    lagged: bool,
    suspended: bool,
    resume_pending: bool,
    closed: bool,
    receiver_dropped: bool,
}

impl QueueState {
    /// Whether nothing more may be queued.
    fn is_over(&self) -> bool {
        self.closed || self.lagged || self.receiver_dropped
    }
}

#[derive(Debug, Default)]
struct BusQueue {
    state: Mutex<QueueState>,
    data_ready: TokioNotify,
    closed_notify: TokioNotify,
    resume_notify: TokioNotify,
}

/// A clonable handle that resumes an [`IpnBusWatcher`] from another task (Go
/// `LocalBackend.ResumeWatchNotifications`, `ipn/ipnlocal/local.go:4183-4210`).
#[derive(Debug, Clone)]
pub struct IpnBusResumeHandle {
    queue: Arc<BusQueue>,
}

impl IpnBusResumeHandle {
    /// Request that the associated watcher clear any suspended state, discard queued backlog,
    /// replay its initial snapshot, and resume live delivery. Returns `false` if the watch is over:
    /// closed, or ended because the watcher fell behind. Until the replay is queued,
    /// [`IpnBusWatcher::recv`] waits rather than return a frame from the discarded backlog.
    pub fn resume(&self) -> bool {
        {
            let mut state = self.queue.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.is_over() {
                return false;
            }
            state.resume_pending = true;
        }
        self.queue.resume_notify.notify_one();
        true
    }
}

/// A handle to a live [IPN bus](self) subscription, mirroring Go's `IPNBusWatcher`.
/// Use [`recv`](Self::recv) to distinguish overflow from normal closure.
#[derive(Debug)]
pub struct IpnBusWatcher {
    queue: Arc<BusQueue>,
}

impl IpnBusWatcher {
    /// How many notifications wait to be read, and whether the watcher is suspended.
    #[cfg(test)]
    pub(crate) fn backlog(&self) -> (usize, bool) {
        let state = self.queue.state.lock().unwrap();
        (state.buf.len(), state.suspended)
    }

    /// Hold the queue as a slow reader or writer of it does.
    #[cfg(test)]
    pub(crate) fn hold(&self) -> impl Drop + '_ {
        self.queue.state.lock().unwrap()
    }

    /// Return a clonable handle that can resume this watcher from another task.
    pub fn resume_handle(&self) -> IpnBusResumeHandle {
        IpnBusResumeHandle {
            queue: Arc::clone(&self.queue),
        }
    }

    /// Resume this watcher after suspension (or drain and replay its initial snapshot while
    /// active), mirroring Go `LocalBackend.ResumeWatchNotifications`
    /// (`ipn/ipnlocal/local.go:4183-4210`).
    pub fn resume(&self) -> Result<(), WatchError> {
        if self.resume_handle().resume() {
            Ok(())
        } else {
            Err(WatchError::Closed)
        }
    }

    /// Receive the next notification. Overflow without [`NotifyWatchOpt::SUSPEND_WHEN_BEHIND`]
    /// discards the backlog and returns [`WatchError::Lagged`] once; every later call returns
    /// [`WatchError::Closed`]. On normal shutdown, queued notifications remain available before
    /// closure.
    pub async fn recv(&mut self) -> Result<Notify, WatchError> {
        loop {
            let notified = self.queue.data_ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.queue.state.lock().unwrap_or_else(|e| e.into_inner());
                if state.lagged {
                    state.lagged = false;
                    state.closed = true;
                    return Err(WatchError::Lagged);
                }
                // A pending resume discards the backlog; wait for the replay instead of
                // returning a stale frame. A closed watch has no replay coming.
                if !state.resume_pending || state.closed {
                    if let Some(frame) = state.buf.pop_front() {
                        return Ok(frame);
                    }
                    if state.closed {
                        return Err(WatchError::Closed);
                    }
                }
            }
            notified.await;
        }
    }

    /// Await the next [`Notify`]. Returns `None` on shutdown or lag.
    pub async fn next(&mut self) -> Option<Notify> {
        self.recv().await.ok()
    }
}

impl Drop for IpnBusWatcher {
    fn drop(&mut self) {
        let unread = {
            let mut state = self.queue.state.lock().unwrap_or_else(|e| e.into_inner());
            state.receiver_dropped = true;
            // Nobody can read these any more; a cloned resume handle must not keep them alive.
            std::mem::take(&mut state.buf)
        };
        drop(unread);
        self.queue.closed_notify.notify_one();
    }
}

/// A watcher's queue and what to do when it is full. The bus task has one in its [`BusSender`], and
/// the worker of [`PeerStates`] a clone when the watcher asked for session states.
#[derive(Clone)]
pub(crate) struct BusSink {
    queue: Arc<BusQueue>,
    suspend_when_behind: bool,
}

/// The bus task's end of a watcher's queue. Dropping it closes the watch.
struct BusSender {
    sink: BusSink,
}

impl Drop for BusSender {
    fn drop(&mut self) {
        self.sink.close();
    }
}

#[cfg(test)]
fn bus_channel() -> (BusSender, IpnBusWatcher) {
    bus_channel_for(NotifyWatchOpt::empty())
}

fn bus_channel_for(mask: NotifyWatchOpt) -> (BusSender, IpnBusWatcher) {
    let queue = Arc::new(BusQueue::default());
    let sender = BusSender {
        sink: BusSink {
            queue: Arc::clone(&queue),
            suspend_when_behind: mask.contains(NotifyWatchOpt::SUSPEND_WHEN_BEHIND),
        },
    };
    (sender, IpnBusWatcher { queue })
}

impl BusSink {
    /// Queue `n`, or lag or suspend the watcher when its queue is full. Returns true when the watch
    /// is over, by this overflow or before it.
    pub(crate) fn deliver(&self, n: Notify) -> bool {
        let should_notify;
        let should_stop;
        {
            let mut state = self.queue.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.is_over() {
                return true;
            }
            if state.suspended || state.resume_pending {
                // Go ipn/ipnlocal/local.go:4397: drop updates while suspended. A requested replay
                // discards the backlog and is built after this, so an update has no place in the
                // queue, and must not overflow it.
                return false;
            }
            if state.buf.len() < NOTIFY_BUFFER {
                state.buf.push_back(n);
                should_notify = true;
                should_stop = false;
            } else if self.suspend_when_behind {
                // Go ipn/ipnlocal/local.go:4420-4423,4468-4475: drain and send Suspended.
                state.suspended = true;
                state.buf.clear();
                state.buf.push_back(Notify {
                    suspended: true,
                    ..Default::default()
                });
                should_notify = true;
                should_stop = false;
            } else {
                // Go ipn/ipnlocal/local.go:4451-4459: discard backlog, signal Lagged, close.
                state.lagged = true;
                state.buf.clear();
                should_notify = true;
                should_stop = true;
            }
        }
        if should_notify {
            self.queue.data_ready.notify_one();
        }
        if should_stop {
            // The bus task may not be the caller.
            self.queue.closed_notify.notify_one();
        }
        should_stop
    }

    /// Queue the initial notification, or with `resume` replace the backlog by a replay
    /// ([`resume_with`](Self::resume_with)). Returns true when the watch is over.
    pub(crate) fn send_snapshot(&self, snapshot: Option<Notify>, resume: bool) -> bool {
        if resume {
            self.resume_with(snapshot)
        } else {
            snapshot.is_some_and(|snapshot| self.deliver(snapshot))
        }
    }

    /// End the watch. What is queued can still be read.
    pub(crate) fn close(&self) {
        {
            let mut state = self.queue.state.lock().unwrap_or_else(|e| e.into_inner());
            state.closed = true;
        }
        self.queue.data_ready.notify_one();
        self.queue.closed_notify.notify_one();
    }

    /// Whether the watch is over: closed, lagged, or its watcher gone.
    pub(crate) fn is_over(&self) -> bool {
        let state = self.queue.state.lock();
        state.unwrap_or_else(|e| e.into_inner()).is_over()
    }

    /// Whether both belong to the same watcher.
    pub(crate) fn same_watcher(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.queue, &other.queue)
    }

    /// Clear suspension, drain any stale backlog, and enqueue the replayed initial snapshot.
    /// Returns true if the watch is already over.
    fn resume_with(&self, initial: Option<Notify>) -> bool {
        {
            let mut state = self.queue.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.is_over() {
                return true;
            }
            state.suspended = false;
            state.resume_pending = false;
            state.buf.clear();
            if let Some(ini) = initial {
                state.buf.push_back(ini);
            }
        }
        self.queue.data_ready.notify_one();
        false
    }
}

impl BusSender {
    /// [`BusSink::deliver`].
    fn deliver(&self, n: Notify) -> bool {
        self.sink.deliver(n)
    }

    /// Wait until the watch is over.
    async fn wait_closed(&self) {
        loop {
            let notified = self.sink.queue.closed_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.sink.is_over() {
                return;
            }
            notified.await;
        }
    }

    async fn wait_resume(&self) {
        loop {
            let notified = self.sink.queue.resume_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self
                .sink
                .queue
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .resume_pending
            {
                return;
            }
            notified.await;
        }
    }
}

/// Spawn one bus task per watcher. Shutdown, source closure, consumer drop or lag ends it.
///
/// The watcher is registered when this returns: every session state change from then on reaches it.
pub(crate) fn spawn_watcher(
    mask: NotifyWatchOpt,
    state_rx: watch::Receiver<DeviceState>,
    peer_rx: watch::Receiver<Vec<StatusNode>>,
    browser_rx: watch::Receiver<Option<url::Url>>,
    self_rx: watch::Receiver<Option<ts_control::Node>>,
    shutdown_rx: watch::Receiver<bool>,
    peer_states: &PeerStates,
) -> IpnBusWatcher {
    let (sender, watcher) = bus_channel_for(mask);
    tokio::spawn(run_bus(
        mask,
        state_rx,
        peer_rx,
        browser_rx,
        self_rx,
        shutdown_rx,
        sender,
        mask.contains(NotifyWatchOpt::PEER_WIREGUARD_STATE)
            .then(|| peer_states.clone()),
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
        browse_to_url,
        ..Default::default()
    }
}

/// If `old` and `new` differ ONLY in patchable fields (`online`, `last_seen`), return the narrow
/// [`PeerPatch`]. Returns `None` if identical or if any
/// non-patchable field changed (caller must emit a full `StatusNode` in `peers_changed`, matching
/// Go `ipn/backend.go:406-408`).
fn peer_patch_if_narrow(old: &StatusNode, new: &StatusNode) -> Option<PeerPatch> {
    if old == new {
        return None;
    }
    let mut patched = old.clone();
    patched.online = new.online;
    patched.last_seen = new.last_seen;
    if patched != *new {
        return None;
    }
    Some(PeerPatch {
        stable_id: new.stable_id.clone(),
        online: (old.online != new.online).then_some(new.online),
        last_seen: (old.last_seen != new.last_seen).then_some(new.last_seen),
    })
}

/// Compute peer delta fields between `last_peers` and `next_peers`, updating `last_peers` in place.
/// Mirrors Go `ipn/ipnlocal/local.go:4491-4562` (gating + patch promotion when `wants_patches` is
/// false).
fn diff_peers(
    last_peers: &mut HashMap<StableNodeId, StatusNode>,
    next_peers: &[StatusNode],
    wants_patches: bool,
) -> Notify {
    let mut changed = Vec::new();
    let mut patches = Vec::new();
    let mut seen_ids = HashSet::with_capacity(next_peers.len());

    for peer in next_peers {
        seen_ids.insert(peer.stable_id.clone());
        match last_peers.get(&peer.stable_id) {
            None => changed.push(peer.clone()),
            Some(old) if old == peer => {}
            Some(old) => {
                if wants_patches && let Some(patch) = peer_patch_if_narrow(old, peer) {
                    patches.push(patch);
                } else {
                    changed.push(peer.clone());
                }
            }
        }
    }

    let mut removed: Vec<StableNodeId> = last_peers
        .keys()
        .filter(|id| !seen_ids.contains(*id))
        .cloned()
        .collect();
    removed.sort_by(|a, b| a.0.cmp(&b.0));

    *last_peers = next_peers
        .iter()
        .map(|p| (p.stable_id.clone(), p.clone()))
        .collect();

    Notify {
        peers_changed: (!changed.is_empty()).then_some(changed),
        peers_removed: (!removed.is_empty()).then_some(removed),
        peer_changed_patch: (!patches.is_empty()).then_some(patches),
        ..Default::default()
    }
}

/// Snapshot all source cells into the initial `Notify`, returning `(initial, last_peers, last_self)`.
/// `last_peers` is the per-watcher peer baseline for diffing; it stays empty when `track_peers` is
/// false so a watcher without peer deltas does not hold a copy of the whole peer set.
///
/// With `resume`, the snapshot is a resume replay: it always carries the current peer set and the
/// current self node, read under the same borrows as the new baselines. The watcher missed an
/// unknown part of the stream while suspended, and later deltas are diffed against these values.
fn snapshot_initial(
    mask: NotifyWatchOpt,
    track_peers: bool,
    resume: bool,
    state_rx: &mut watch::Receiver<DeviceState>,
    peer_rx: &mut watch::Receiver<Vec<StatusNode>>,
    browser_rx: &mut watch::Receiver<Option<url::Url>>,
    self_rx: &mut watch::Receiver<Option<ts_control::Node>>,
) -> (
    Option<Notify>,
    HashMap<StableNodeId, StatusNode>,
    Option<ts_control::Node>,
) {
    let mut initial = Notify::default();
    {
        let state = state_rx.borrow_and_update();
        if mask.contains(NotifyWatchOpt::INITIAL_STATE) {
            initial.browse_to_url = browse_url_for(&state);
            initial.state = Some(state.clone());
        }
    }
    let last_peers = {
        let peers = peer_rx.borrow_and_update();
        if resume || mask.contains(NotifyWatchOpt::INITIAL_NETMAP) {
            initial.net_map = Some(peers.clone());
        }
        if track_peers {
            peers
                .iter()
                .map(|p| (p.stable_id.clone(), p.clone()))
                .collect()
        } else {
            HashMap::new()
        }
    };
    browser_rx.borrow_and_update();
    let last_self = self_rx.borrow_and_update().clone();
    if resume {
        initial.self_change.clone_from(&last_self);
    }
    let initial = (!initial.is_empty()).then_some(initial);
    (initial, last_peers, last_self)
}

/// Send the initial notification or a resume replay. The future has true when the watch is over.
///
/// With `states`, their worker adds the current session states, sends the notification and has the
/// watcher follow the changes from there, as one step (Go holds one lock for it,
/// `ipn/ipnlocal/local.go:3980-4009`, `4147-4149`). The request is made at once, not when the future
/// is polled. The caller sends nothing else until the future is ready.
fn send_snapshot(
    sender: &BusSender,
    states: Option<&PeerStates>,
    snapshot: Option<Notify>,
    resume: bool,
) -> impl Future<Output = bool> + Send + use<> {
    let sent = match states {
        None => Ok(sender.sink.send_snapshot(snapshot, resume)),
        Some(states) => Err(states.follow(sender.sink.clone(), snapshot, resume)),
    };
    async move {
        match sent {
            Ok(over) => over,
            // The worker is gone: end the watch rather than send no states.
            Err(over) => over.await.unwrap_or(true),
        }
    }
}

/// The bus loop, factored out of [`spawn_watcher`] so the (subtle) ordering — the masked initial
/// snapshot, the `borrow_and_update` that prevents an initial-value busy-loop, the shutdown arm, and
/// sender-drop termination — is unit-testable against plain `watch`/`mpsc` channels without standing
/// up a runtime (mirrors [`device_state::wait_for_running`](crate::device_state::wait_for_running)).
///
/// The initial snapshot is taken by the call, not by the first poll of the future.
#[allow(clippy::too_many_arguments)]
fn run_bus(
    mask: NotifyWatchOpt,
    mut state_rx: watch::Receiver<DeviceState>,
    mut peer_rx: watch::Receiver<Vec<StatusNode>>,
    mut browser_rx: watch::Receiver<Option<url::Url>>,
    mut self_rx: watch::Receiver<Option<ts_control::Node>>,
    mut shutdown_rx: watch::Receiver<bool>,
    sender: BusSender,
    peer_states: Option<PeerStates>,
) -> impl Future<Output = ()> + Send {
    // If the runtime is already shutting down, end before doing anything. This also marks the
    // shutdown cell's initial `false` as *seen* so the `select!` arm below doesn't fire spuriously
    // on the unobserved initial value (the classic `watch`-in-`select!` busy-loop).
    let shut_down = *shutdown_rx.borrow_and_update();

    let wants_peer_changes =
        mask.contains(NotifyWatchOpt::PEER_CHANGES) || mask.contains(NotifyWatchOpt::PEER_PATCHES);
    let wants_peer_patches = mask.contains(NotifyWatchOpt::PEER_PATCHES);

    let started = (!shut_down).then(|| {
        let (initial, last_peers, last_self) = snapshot_initial(
            mask,
            wants_peer_changes,
            false,
            &mut state_rx,
            &mut peer_rx,
            &mut browser_rx,
            &mut self_rx,
        );
        let sent = send_snapshot(&sender, peer_states.as_ref(), initial, false);
        (sent, last_peers, last_self)
    });

    async move {
        let Some((sent, mut last_peers, mut last_self)) = started else {
            return;
        };
        if sent.await {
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
                // The consumer dropped its `IpnBusWatcher`, or the worker of the session states ended the
                // watch: reclaim the task immediately rather than waiting for the next source change.
                _ = sender.wait_closed() => return,
                // Resume requested (Go `LocalBackend.ResumeWatchNotifications`, local.go:4183-4210):
                // reset dedup baselines, drain stale backlog, replay initial snapshot plus the current
                // peer set and self node the new baselines came from, and resume.
                _ = sender.wait_resume() => {
                    let (replayed, peers, me) = snapshot_initial(
                        mask,
                        wants_peer_changes,
                        true,
                        &mut state_rx,
                        &mut peer_rx,
                        &mut browser_rx,
                        &mut self_rx,
                    );
                    last_peers = peers;
                    last_self = me;
                    if send_snapshot(&sender, peer_states.as_ref(), replayed, true).await {
                        return;
                    }
                }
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
                    let notify = if wants_peer_changes {
                        diff_peers(&mut last_peers, &peers, wants_peer_patches)
                    } else {
                        Notify {
                            net_map: Some(peers),
                            ..Default::default()
                        }
                    };
                    if !notify.is_empty() && sender.deliver(notify) {
                        return;
                    }
                }
                changed = self_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    // Go `Notify.SelfChange` (`ipn/backend.go:363-379`): a netmap update that moved
                    // only this node (key-expiry extension, rename, reassigned addresses) leaves the
                    // peer cell untouched. Every watcher gets the new self node; a watcher without
                    // peer deltas also gets a `net_map` tick with the current peer set.
                    let moved = {
                        let node = self_rx.borrow_and_update();
                        if *node == last_self {
                            None
                        } else {
                            last_self = node.clone();
                            Some(node.clone())
                        }
                    };
                    if let Some(node) = moved {
                        let peers = peer_rx.borrow_and_update().clone();
                        let mut notify = if wants_peer_changes {
                            diff_peers(&mut last_peers, &peers, wants_peer_patches)
                        } else {
                            Notify {
                                net_map: Some(peers),
                                ..Default::default()
                            }
                        };
                        notify.self_change = node;
                        if !notify.is_empty() && sender.deliver(notify) {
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
                            browse_to_url: Some(url),
                            ..Default::default()
                        };
                        if sender.deliver(notify) {
                            return;
                        }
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
        let watcher = spawn_watcher(
            mask,
            state_rx,
            peer_rx,
            browser_rx,
            self_rx,
            shutdown_rx,
            &PeerStates::spawn(),
        );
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
            primary_routes: Vec::new(),
            location: None,
            active: false,
            rx_bytes: 0,
            tx_bytes: 0,
            last_handshake: None,
            in_engine: false,
            protocol: None,
            last_protocol: None,
            node_id: 7,
            node_key: ts_keys::NodePublicKey::from([7; 32]),
            host_name: String::new(),
            os: String::new(),
            user_id: 0,
            sharer: None,
            tags: Vec::new(),
            created: None,
            key_expiry: None,
            capabilities: Vec::new(),
            peerapi_urls: Vec::new(),
            sharee_node: false,
            exit_node: false,
            taildrop_target: crate::status::TaildropTargetStatus::Unknown,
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
            &PeerStates::spawn(),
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
            None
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

    /// A watch that ended by falling behind cannot be resumed, also before its bus task has closed it
    /// (Go `ResumeWatchNotifications` refuses a session that is gone,
    /// `ipn/ipnlocal/local.go:4183-4203`). The overflow is still reported.
    #[tokio::test]
    async fn a_lagged_watch_cannot_be_resumed() {
        let (sender, mut watcher) = bus_channel();
        for _ in 0..NOTIFY_BUFFER {
            assert!(!sender.deliver(state_notify(DeviceState::Connecting)));
        }
        assert!(sender.deliver(state_notify(DeviceState::Running)));
        assert_eq!(watcher.resume(), Err(WatchError::Closed));
        assert_eq!(watcher.recv().await, Err(WatchError::Lagged));
        assert_eq!(watcher.recv().await, Err(WatchError::Closed));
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
                None,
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
            &PeerStates::spawn(),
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
        assert_eq!(n.self_change, Some(self_node("me-renamed")));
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

    /// New v1.106 `NotifyWatchOpt` bits match Go's `ipn/backend.go:142,178,227` literals.
    #[test]
    fn watch_opt_v106_bits_match_go_literals() {
        assert_eq!(NotifyWatchOpt::PEER_CHANGES, NotifyWatchOpt(1 << 12));
        assert_eq!(NotifyWatchOpt::PEER_PATCHES, NotifyWatchOpt(1 << 15));
        assert_eq!(
            NotifyWatchOpt::PEER_WIREGUARD_STATE,
            NotifyWatchOpt(1 << 18)
        );
        assert_eq!(NotifyWatchOpt::SUSPEND_WHEN_BEHIND, NotifyWatchOpt(1 << 19));
    }

    /// `PEER_CHANGES` without `PEER_PATCHES` delivers adds/removes and promotes narrow
    /// per-field peer mutations into full `StatusNode` entries in `peers_changed`
    /// (Go `ipn/ipnlocal/local.go:4491-4562`).
    #[tokio::test]
    async fn peer_changes_emits_added_removed_and_promotes_patches() {
        let p1 = peer("n1");
        let (_s, peer_tx, _b, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE | NotifyWatchOpt::PEER_CHANGES,
            DeviceState::Running,
            vec![p1.clone()],
        );
        let _snap = w.next().await.expect("initial state barrier");

        // Add p2.
        let p2 = peer("n2");
        peer_tx.send_replace(vec![p1.clone(), p2.clone()]);
        let n = next_within(&mut w, "peer add").await;
        assert_eq!(n.net_map, None);
        assert_eq!(n.peers_changed, Some(vec![p2.clone()]));
        assert_eq!(n.peers_removed, None);
        assert_eq!(n.peer_changed_patch, None);

        // Narrow change on p1 (online flipped): promoted to full node because PEER_PATCHES is unset.
        let mut p1_offline = p1.clone();
        p1_offline.online = Some(false);
        peer_tx.send_replace(vec![p1_offline.clone(), p2.clone()]);
        let n = next_within(&mut w, "promoted patch").await;
        assert_eq!(n.net_map, None);
        assert_eq!(n.peers_changed, Some(vec![p1_offline.clone()]));
        assert_eq!(n.peer_changed_patch, None);
        assert_eq!(n.peers_removed, None);

        // Unchanged peer set emits nothing.
        peer_tx.send_replace(vec![p1_offline.clone(), p2.clone()]);
        assert!(
            tokio::time::timeout(QUIET_WINDOW, w.next()).await.is_err(),
            "unchanged peers must not emit a delta"
        );

        // Remove p2.
        peer_tx.send_replace(vec![p1_offline]);
        let n = next_within(&mut w, "peer remove").await;
        assert_eq!(n.net_map, None);
        assert_eq!(n.peers_changed, None);
        assert_eq!(n.peer_changed_patch, None);
        assert_eq!(n.peers_removed, Some(vec![p2.stable_id]));
    }

    /// `PEER_PATCHES` implies `PEER_CHANGES` and emits narrow `PeerPatch`es when only
    /// patchable fields move, falling back to `peers_changed` for non-patchable fields
    /// (Go `ipn/backend.go:165-178,402-430`).
    #[tokio::test]
    async fn peer_patches_emits_narrow_patch_and_falls_back_to_full_node() {
        let p1 = peer("n1");
        let (_s, peer_tx, _b, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE | NotifyWatchOpt::PEER_PATCHES,
            DeviceState::Running,
            vec![p1.clone()],
        );
        let _snap = w.next().await.expect("initial state barrier");

        // Narrow patch: online + last_seen changed.
        let mut p1_patched = p1.clone();
        p1_patched.online = Some(false);
        p1_patched.last_seen = Some(chrono::DateTime::UNIX_EPOCH);
        peer_tx.send_replace(vec![p1_patched.clone()]);
        let n = next_within(&mut w, "narrow patch").await;
        assert_eq!(n.net_map, None);
        assert_eq!(n.peers_changed, None);
        assert_eq!(n.peers_removed, None);
        let patches = n.peer_changed_patch.expect("peer_changed_patch");
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].stable_id, p1.stable_id);
        assert_eq!(patches[0].online, Some(Some(false)));
        assert_eq!(
            patches[0].last_seen,
            Some(Some(chrono::DateTime::UNIX_EPOCH))
        );

        let mut applied = p1.clone();
        patches[0].apply(&mut applied);
        assert_eq!(applied, p1_patched);

        // Path state is not a patch input (Go patches only control's mutations,
        // ipn/ipnlocal/local.go:2971-2998): a change there goes out as the full node.
        let mut p1_direct = p1_patched.clone();
        p1_direct.cur_addr = Some("192.0.2.1:41641".parse().unwrap());
        peer_tx.send_replace(vec![p1_direct.clone()]);
        let n = next_within(&mut w, "path-state change").await;
        assert_eq!(n.peers_changed, Some(vec![p1_direct.clone()]));
        assert_eq!(n.peer_changed_patch, None);
        let p1_patched = p1_direct;

        // Non-patchable field changed (display_name): full node in peers_changed.
        let mut p1_renamed = p1_patched.clone();
        p1_renamed.display_name = "renamed.example.ts.net".to_string();
        peer_tx.send_replace(vec![p1_renamed.clone()]);
        let n = next_within(&mut w, "non-patchable change").await;
        assert_eq!(n.peers_changed, Some(vec![p1_renamed]));
        assert_eq!(n.peer_changed_patch, None);

        // Removal still delivered because PEER_PATCHES implies PEER_CHANGES.
        peer_tx.send_replace(Vec::new());
        let n = next_within(&mut w, "peer removed").await;
        assert_eq!(n.peers_removed, Some(vec![p1.stable_id]));
    }

    /// `SUSPEND_WHEN_BEHIND` drains the queue, emits one `suspended: true` frame, keeps the
    /// watcher alive while dropping updates, and replays the initial snapshot on `resume()`
    /// (Go `ipn/ipnlocal/local.go:4183-4210,4420-4423,4462-4475`).
    #[test]
    fn suspend_when_behind_suspends_and_resumes_with_initial_replay() {
        use futures::FutureExt;

        let (state_tx, _) = watch::channel(DeviceState::Connecting);
        let (peer_tx, _) = watch::channel(Vec::<StatusNode>::new());
        let (browser_tx, _) = watch::channel(None::<url::Url>);
        let (self_tx, _) = watch::channel(None::<ts_control::Node>);
        let (shutdown_tx, _) = watch::channel(false);

        let mask = NotifyWatchOpt::INITIAL_STATE | NotifyWatchOpt::SUSPEND_WHEN_BEHIND;
        let (sender, mut watcher) = bus_channel_for(mask);
        let resume = watcher.resume_handle();
        let mut bus = std::pin::pin!(run_bus(
            mask,
            state_tx.subscribe(),
            peer_tx.subscribe(),
            browser_tx.subscribe(),
            self_tx.subscribe(),
            shutdown_tx.subscribe(),
            sender,
            None
        ));

        // Subscribe and consume the initial state frame.
        assert!(bus.as_mut().now_or_never().is_none());
        let init = watcher.recv().now_or_never().unwrap().unwrap();
        assert_eq!(init.state, Some(DeviceState::Connecting));
        assert!(!init.suspended);

        // Fill all 128 slots without reading.
        for i in 1..=NOTIFY_BUFFER {
            peer_tx.send_replace(vec![peer(&format!("n{i}"))]);
            assert!(bus.as_mut().now_or_never().is_none());
        }

        // 129th update overflows -> suspends instead of closing.
        state_tx.send_replace(DeviceState::Running);
        assert!(
            bus.as_mut().now_or_never().is_none(),
            "suspended bus task must stay alive"
        );

        // Further updates while suspended are silently dropped.
        peer_tx.send_replace(vec![peer("dropped-while-suspended")]);
        assert!(bus.as_mut().now_or_never().is_none());

        // Consumer receives the single Suspended frame, then parks.
        let susp = watcher.recv().now_or_never().unwrap().unwrap();
        assert!(susp.suspended);
        assert_eq!(susp.state, None);
        assert_eq!(susp.net_map, None);
        assert!(watcher.recv().now_or_never().is_none());

        // Resume replays the current initial snapshot (Running) and resumes live delivery.
        assert!(resume.resume());
        assert!(bus.as_mut().now_or_never().is_none());
        let replayed = watcher.recv().now_or_never().unwrap().unwrap();
        assert!(!replayed.suspended);
        assert_eq!(replayed.state, Some(DeviceState::Running));

        // Live updates flow again.
        let live_peers = vec![peer("after-resume")];
        peer_tx.send_replace(live_peers.clone());
        assert!(bus.as_mut().now_or_never().is_none());
        let live = watcher.recv().now_or_never().unwrap().unwrap();
        assert_eq!(live.net_map, Some(live_peers));

        // Shutdown ends the bus and makes subsequent resume calls fail.
        shutdown_tx.send_replace(true);
        assert!(bus.as_mut().now_or_never().is_some());
        assert_eq!(watcher.recv().now_or_never(), Some(Err(WatchError::Closed)));
        assert!(!resume.resume());
        assert_eq!(watcher.resume(), Err(WatchError::Closed));
    }

    /// Resuming a non-suspended watcher drains queued frames and replays the initial snapshot
    /// (Go `ipn/ipnlocal/local.go:4183-4210`).
    #[test]
    fn resume_on_active_watcher_drains_and_replays_initial() {
        use futures::FutureExt;

        let (state_tx, _) = watch::channel(DeviceState::Connecting);
        let (peer_tx, _) = watch::channel(Vec::<StatusNode>::new());
        let (browser_tx, _) = watch::channel(None::<url::Url>);
        let (self_tx, _) = watch::channel(None::<ts_control::Node>);
        let (shutdown_tx, _) = watch::channel(false);

        let mask = NotifyWatchOpt::INITIAL_STATE | NotifyWatchOpt::SUSPEND_WHEN_BEHIND;
        let (sender, mut watcher) = bus_channel_for(mask);
        let mut bus = std::pin::pin!(run_bus(
            mask,
            state_tx.subscribe(),
            peer_tx.subscribe(),
            browser_tx.subscribe(),
            self_tx.subscribe(),
            shutdown_tx.subscribe(),
            sender,
            None
        ));

        // Initial Connecting frame is queued, plus a stale peer update.
        assert!(bus.as_mut().now_or_never().is_none());
        peer_tx.send_replace(vec![peer("stale")]);
        assert!(bus.as_mut().now_or_never().is_none());

        // Move state to Running, then resume without draining: stale frames are discarded and
        // the fresh Running snapshot is delivered.
        state_tx.send_replace(DeviceState::Running);
        assert!(bus.as_mut().now_or_never().is_none());
        watcher.resume().expect("resume live watcher");
        assert!(bus.as_mut().now_or_never().is_none());

        let replayed = watcher.recv().now_or_never().unwrap().unwrap();
        assert_eq!(replayed.state, Some(DeviceState::Running));
        assert!(watcher.recv().now_or_never().is_none());
    }

    /// A watcher with peer deltas gets no `net_map` tick, so a self-only change must still reach it
    /// through `self_change` (Go `Notify.SelfChange` is ungated, `ipn/backend.go:363-378`). Before
    /// this, the tick diffed an unchanged peer set to an empty frame and the rename was lost.
    #[tokio::test]
    async fn self_only_change_reaches_peer_delta_watcher() {
        let peers = vec![peer("peer-a")];
        let (state_tx, _p, _b, _sd, self_tx, mut w) = harness_with_self(
            NotifyWatchOpt::INITIAL_STATE | NotifyWatchOpt::PEER_PATCHES,
            DeviceState::Running,
            peers,
            Some(self_node("me")),
        );
        let snap = w.next().await.expect("initial state barrier");
        assert_eq!(
            snap.self_change, None,
            "a new watch gets no initial self_change"
        );

        self_tx.send_replace(Some(self_node("me-renamed")));
        let n = next_within(&mut w, "self change on a delta watcher").await;
        assert_eq!(n.self_change, Some(self_node("me-renamed")));
        assert_eq!(n.net_map, None, "delta watchers never get net_map");
        assert_eq!(n.peers_changed, None);
        assert_eq!(n.peers_removed, None);
        assert_eq!(n.peer_changed_patch, None);

        // Same node again: nothing. The state change afterwards proves the stream is live.
        self_tx.send_replace(Some(self_node("me-renamed")));
        assert!(tokio::time::timeout(QUIET_WINDOW, w.next()).await.is_err());
        state_tx.send_replace(DeviceState::Expired);
        let n = next_within(&mut w, "live after quiet window").await;
        assert_eq!(n.state, Some(DeviceState::Expired));
        assert_eq!(n.self_change, None);
    }

    /// Only a peer-delta watcher keeps a per-watcher copy of the peer set; a legacy watcher gets
    /// full `net_map` frames and must not pay O(peers) memory for a baseline it never reads.
    #[test]
    fn peer_baseline_kept_only_for_delta_watchers() {
        let (_st, mut state_rx) = watch::channel(DeviceState::Running);
        let (_pt, mut peer_rx) = watch::channel(vec![peer("a"), peer("b")]);
        let (_bt, mut browser_rx) = watch::channel(None::<url::Url>);
        let (_mt, mut self_rx) = watch::channel(None::<ts_control::Node>);
        let (_, legacy, _) = snapshot_initial(
            NotifyWatchOpt::empty(),
            false,
            false,
            &mut state_rx,
            &mut peer_rx,
            &mut browser_rx,
            &mut self_rx,
        );
        assert!(legacy.is_empty());
        let (_, delta, _) = snapshot_initial(
            NotifyWatchOpt::PEER_CHANGES,
            true,
            false,
            &mut state_rx,
            &mut peer_rx,
            &mut browser_rx,
            &mut self_rx,
        );
        assert_eq!(delta.len(), 2);
    }

    /// The reverse path of suspension for a delta watcher without an initial netmap: a peer removed
    /// while it was suspended must not stay in the consumer's view. The replay carries the
    /// authoritative peer set and the first delta after resume is diffed against it (Go resets
    /// per-session state on resume, `ipn/ipnlocal/local.go:4199-4208`). The test applies every
    /// frame to a consumer's peer set, as an embedder would.
    #[test]
    fn resume_rebases_peer_deltas_on_state_at_resume() {
        use futures::FutureExt;

        let (state_tx, _) = watch::channel(DeviceState::Running);
        let (peer_tx, _) = watch::channel(vec![peer("keep"), peer("gone")]);
        let (browser_tx, _) = watch::channel(None::<url::Url>);
        let (self_tx, _) = watch::channel(None::<ts_control::Node>);
        let (shutdown_tx, _) = watch::channel(false);

        let mask = NotifyWatchOpt::INITIAL_STATE
            | NotifyWatchOpt::PEER_CHANGES
            | NotifyWatchOpt::SUSPEND_WHEN_BEHIND;
        let (sender, mut watcher) = bus_channel_for(mask);
        let mut bus = std::pin::pin!(run_bus(
            mask,
            state_tx.subscribe(),
            peer_tx.subscribe(),
            browser_tx.subscribe(),
            self_tx.subscribe(),
            shutdown_tx.subscribe(),
            sender,
            None
        ));
        assert!(bus.as_mut().now_or_never().is_none());
        let init = watcher.recv().now_or_never().unwrap().unwrap();
        assert_eq!(
            init.net_map, None,
            "no snapshot on a new watch without INITIAL_NETMAP"
        );
        // The consumer seeds its view out of band (as Go watchers do via a status fetch).
        let mut view: std::collections::BTreeSet<String> =
            ["keep", "gone"].map(String::from).into();
        let apply = |view: &mut std::collections::BTreeSet<String>, n: &Notify| {
            if let Some(all) = &n.net_map {
                *view = all.iter().map(|p| p.stable_id.0.clone()).collect();
            }
            for p in n.peers_changed.iter().flatten() {
                view.insert(p.stable_id.0.clone());
            }
            for id in n.peers_removed.iter().flatten() {
                view.remove(&id.0);
            }
        };

        // Overflow with alternating peer sets so every update is a real delta.
        for i in 0..=NOTIFY_BUFFER {
            let extra = peer(&format!("x{i}"));
            peer_tx.send_replace(vec![peer("keep"), peer("gone"), extra]);
            assert!(bus.as_mut().now_or_never().is_none());
        }
        let susp = watcher.recv().now_or_never().unwrap().unwrap();
        assert!(susp.suspended);

        // While suspended, "gone" leaves and "new" joins; the watcher hears nothing.
        peer_tx.send_replace(vec![peer("keep"), peer("new")]);
        assert!(bus.as_mut().now_or_never().is_none());
        assert!(watcher.recv().now_or_never().is_none());

        assert!(watcher.resume().is_ok());
        assert!(bus.as_mut().now_or_never().is_none());
        let replay = watcher.recv().now_or_never().unwrap().unwrap();
        assert_eq!(replay.state, Some(DeviceState::Running));
        assert!(!replay.suspended);
        apply(&mut view, &replay);

        // The next change is diffed against {keep, new}: only "new" leaves. No stale "gone"
        // removal and no re-add of "new".
        peer_tx.send_replace(vec![peer("keep")]);
        assert!(bus.as_mut().now_or_never().is_none());
        let n = watcher.recv().now_or_never().unwrap().unwrap();
        assert_eq!(
            n.peers_removed,
            Some(vec![ts_control::StableNodeId("new".into())])
        );
        assert_eq!(n.peers_changed, None);
        apply(&mut view, &n);
        assert_eq!(
            view,
            std::collections::BTreeSet::from(["keep".to_owned()]),
            "the peer removed while suspended must not linger"
        );
    }

    /// A self-node rename dropped while suspended reaches the watcher in the resume replay.
    /// Otherwise a later publication of the same node compares equal and the rename is lost.
    #[test]
    fn resume_replays_self_change_missed_while_suspended() {
        use futures::FutureExt;

        let (state_tx, _) = watch::channel(DeviceState::Running);
        let (peer_tx, _) = watch::channel(Vec::<StatusNode>::new());
        let (browser_tx, _) = watch::channel(None::<url::Url>);
        let (self_tx, _) = watch::channel(Some(self_node("me")));
        let (shutdown_tx, _) = watch::channel(false);

        let mask = NotifyWatchOpt::INITIAL_STATE
            | NotifyWatchOpt::PEER_CHANGES
            | NotifyWatchOpt::SUSPEND_WHEN_BEHIND;
        let (sender, mut watcher) = bus_channel_for(mask);
        let mut bus = std::pin::pin!(run_bus(
            mask,
            state_tx.subscribe(),
            peer_tx.subscribe(),
            browser_tx.subscribe(),
            self_tx.subscribe(),
            shutdown_tx.subscribe(),
            sender,
            None
        ));
        assert!(bus.as_mut().now_or_never().is_none());
        let init = watcher.recv().now_or_never().unwrap().unwrap();
        assert_eq!(
            init.self_change, None,
            "a new watch gets no initial self_change"
        );

        for i in 0..=NOTIFY_BUFFER {
            peer_tx.send_replace(vec![peer(&format!("x{i}"))]);
            assert!(bus.as_mut().now_or_never().is_none());
        }
        assert!(watcher.recv().now_or_never().unwrap().unwrap().suspended);

        // Renamed while suspended: the frame is dropped.
        self_tx.send_replace(Some(self_node("me-renamed")));
        assert!(bus.as_mut().now_or_never().is_none());
        assert!(watcher.recv().now_or_never().is_none());

        watcher.resume().expect("resume");
        assert!(bus.as_mut().now_or_never().is_none());
        let replay = watcher.recv().now_or_never().unwrap().unwrap();
        assert_eq!(replay.self_change, Some(self_node("me-renamed")));

        // The same node again sends nothing: the replay was the delivery.
        self_tx.send_replace(Some(self_node("me-renamed")));
        assert!(bus.as_mut().now_or_never().is_none());
        assert!(watcher.recv().now_or_never().is_none());
    }

    /// After `resume` returns, `recv` must not hand out a frame from the backlog the resume
    /// discards, even when the bus task has not run yet (current-thread runtime).
    #[tokio::test(flavor = "current_thread")]
    async fn recv_waits_for_replay_after_resume() {
        use futures::FutureExt;

        let (state_tx, _p, _b, _sd, _me, mut w) = harness(
            NotifyWatchOpt::INITIAL_STATE,
            DeviceState::Connecting,
            Vec::new(),
        );
        // Let the bus task queue the Connecting snapshot and park.
        tokio::task::yield_now().await;
        state_tx.send_replace(DeviceState::Running);
        w.resume().expect("resume");
        assert_eq!(
            w.recv().now_or_never(),
            None,
            "the stale Connecting frame must not be returned while the replay is pending"
        );
        let replay = next_within(&mut w, "resume replay").await;
        assert_eq!(replay.state, Some(DeviceState::Running));
    }

    /// Dropping the watcher frees its unread frames even while a cloned resume handle keeps the
    /// queue alive. Ordinary sender shutdown keeps them (see
    /// `full_queue_without_overflow_drains_in_order`).
    #[test]
    fn watcher_drop_releases_unread_frames() {
        let (sender, watcher) = bus_channel();
        for _ in 0..3 {
            assert!(!sender.deliver(state_notify(DeviceState::Connecting)));
        }
        let handle = watcher.resume_handle();
        drop(watcher);
        let state = handle.queue.state.lock().unwrap();
        assert!(state.buf.is_empty(), "unread frames outlived the watcher");
        assert!(state.receiver_dropped);
    }
}

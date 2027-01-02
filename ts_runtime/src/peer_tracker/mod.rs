//! Peer delta update tracking.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use tokio::sync::watch;
use ts_control::{ExpiryManager, FoldedMap, Node, SessionOpen, UserId, UserProfile};
use ts_keys::DiscoPublicKey;
use ts_transport::PeerId;

use crate::{
    DeviceState, Error, ErrorKind,
    compat::LegacyProjection,
    dataplane::PeerDiscoKeyAdvertisement,
    direct::DiscoKeyObserved,
    env::Env,
    reply::Waiting,
    status::{StatusNode, StatusSnapshot},
};

#[cfg(test)]
mod block_tests;
#[cfg(test)]
mod differential_tests;
#[cfg(test)]
mod incremental_tests;
mod node_backend;
mod peer_db;
#[cfg(test)]
pub(crate) mod tka_wire_tests;

use node_backend::{Admission, AdmitCtx, NodeBackend};
use peer_db::{ControlRow, Upsert};
pub use peer_db::{DiscoKeyMatch, PeerDb};

/// Whether `key` is the all-zero disco key, which Go spells `key.DiscoPublic.IsZero()` and treats
/// everywhere as "this peer has no disco key" rather than as a usable key.
fn disco_key_is_zero(key: &DiscoPublicKey) -> bool {
    key.to_bytes() == [0u8; DiscoPublicKey::KEY_LEN_BYTES]
}

/// Normalize a disco key as it arrives from control: the all-zero key means "absent", exactly as
/// Go's `IsZero()` checks in `endpoint.updateDiscoKey` read it.
fn disco_key_from_control(key: Option<DiscoPublicKey>) -> Option<DiscoPublicKey> {
    key.filter(|k| !disco_key_is_zero(k))
}

/// The local wall clock as a UTC timestamp.
///
/// chrono is built without its `clock` feature in this workspace, so derive it from `SystemTime`
/// the same way the control runner and the ssh-policy paths do. A clock before the Unix epoch
/// (unrepresentable) falls back to the epoch itself, which the expiry pass then refuses as being
/// before its hardcoded epoch — fail-safe: flag nothing rather than expire everything.
pub(crate) fn local_now() -> chrono::DateTime<chrono::Utc> {
    #[cfg(test)]
    if let Some(now) = test_clock::now() {
        return now;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| chrono::DateTime::from_timestamp(d.as_secs() as i64, d.subsec_nanos()))
        .unwrap_or_default()
}

/// A wall clock that moves only with tokio's (paused) clock, for the tests whose expectations sit a
/// few seconds from a key's expiry: a scheduler pause then cannot move the wall time past them.
#[cfg(test)]
pub(crate) mod test_clock {
    use std::cell::RefCell;

    use chrono::{DateTime, Utc};

    thread_local! {
        static CLOCK: RefCell<Option<(DateTime<Utc>, tokio::time::Instant)>> =
            const { RefCell::new(None) };
        static TICK: RefCell<(chrono::TimeDelta, chrono::TimeDelta)> =
            const { RefCell::new((chrono::TimeDelta::zero(), chrono::TimeDelta::zero())) };
    }

    /// From now on every reading moves the clock on by `step`.
    pub(crate) fn tick(step: chrono::TimeDelta) {
        TICK.set((step, chrono::TimeDelta::zero()));
    }

    /// The installed clock's reading: its base plus the tokio time elapsed since it was installed.
    pub(crate) fn now() -> Option<DateTime<Utc>> {
        CLOCK.with_borrow(|clock| {
            let (base, start) = (*clock)?;
            let elapsed = tokio::time::Instant::now().saturating_duration_since(start);
            let drift = TICK.with_borrow_mut(|(step, total)| {
                let seen = *total;
                *total += *step;
                seen
            });
            Some(base + chrono::TimeDelta::from_std(elapsed).ok()? + drift)
        })
    }

    /// Keeps the clock installed on this thread until dropped.
    pub(crate) struct Guard;

    /// Read `base` now, and `base` plus tokio's elapsed time after that, on this thread.
    pub(crate) fn install(base: DateTime<Utc>) -> Guard {
        CLOCK.set(Some((base, tokio::time::Instant::now())));
        Guard
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            CLOCK.set(None);
            TICK.set(Default::default());
        }
    }
}

#[cfg(test)]
/// An observation seam for the tests: a count, per watched cell, of the notifications its watcher has
/// put in the tracker's mailbox. A test installs the counters before it spawns the tracker, writes
/// a cell, and waits for the count to move, which orders its next barrier behind the notification.
pub(crate) mod test_acks {
    use std::{
        cell::RefCell,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use tokio::sync::Notify;

    /// How many notifications one watcher has sent.
    #[derive(Default)]
    pub(crate) struct Sent {
        count: AtomicUsize,
        moved: Notify,
    }

    impl Sent {
        pub(crate) fn count(&self) -> usize {
            self.count.load(Ordering::SeqCst)
        }

        pub(super) fn bump(&self) {
            self.count.fetch_add(1, Ordering::SeqCst);
            self.moved.notify_waiters();
        }

        /// Wait until more than `seen` notifications have been sent.
        pub(crate) async fn after(&self, seen: usize) {
            loop {
                let moved = self.moved.notified();
                tokio::pin!(moved);
                moved.as_mut().enable();
                if self.count() > seen {
                    return;
                }
                moved.await;
            }
        }
    }

    /// The counters of the authority watcher and of the control-time watcher.
    #[derive(Default)]
    pub(crate) struct Acks {
        pub(crate) authority: Sent,
        pub(crate) time: Sent,
    }

    thread_local! {
        static NEXT: RefCell<Option<Arc<Acks>>> = const { RefCell::new(None) };
    }

    /// The counters the next tracker spawned on this thread reports to.
    pub(crate) fn install() -> Arc<Acks> {
        let acks = Arc::new(Acks::default());
        NEXT.set(Some(acks.clone()));
        acks
    }

    /// The installed counters, or fresh ones nothing reads.
    pub(super) fn take() -> Arc<Acks> {
        NEXT.take().unwrap_or_default()
    }
}

/// The two disco keys a peer can present, and which of them is currently active — Go
/// [`magicsock.endpointDisco`] (`wgengine/magicsock/endpoint.go`).
///
/// A peer's disco key reaches us from two independent sources: **control**, in a netmap node or a
/// `PeersChangedPatch`, and the **peer itself**, in a TSMP disco-key advertisement carried inside
/// the WireGuard tunnel. Go keeps both side by side on the endpoint, and so do we, because control
/// is the slower of the two: an advertisement exists precisely to cover the window where control has
/// not caught up with the peer's current key, so collapsing the two into one field would let the
/// next map poll overwrite a freshly-learned key with control's stale one — losing the feature's own
/// motivating case.
///
/// Only one key is active for sending at a time ([`key`](Self::key)). That active key is what the
/// peer db carries in [`Node::disco_key`], which is this fork's live lookup for every direct-path
/// consumer (`direct::DiscoPeerLookup` resolves against it, and `PeerDb`'s disco index is built from
/// it) — the stand-in for Go's per-endpoint `disco` pointer.
///
/// [`magicsock.endpointDisco`]: https://github.com/tailscale/tailscale/blob/49e148c4a30b4f8098f69468fd27a7021d85ea02/wgengine/magicsock/endpoint.go
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct EndpointDisco {
    /// The key learned from control (Go `endpointDisco.controlKey`).
    control: Option<DiscoPublicKey>,
    /// The key learned from a TSMP advertisement (Go `endpointDisco.tsmpKey`).
    tsmp: Option<DiscoPublicKey>,
    /// Whether [`tsmp`](Self::tsmp) is the active key (Go `endpointDisco.tsmpActive`).
    tsmp_active: bool,
    /// Whether [`tsmp`](Self::tsmp) is the key of a peer process that is gone. It is then no longer
    /// accepted ([`inactive_key`](Self::inactive_key)), but it stays here, so that a late
    /// advertisement of it is an unchanged key. In Go the key is gone from `peerMap.nodesOfDisco`.
    tsmp_retired: bool,
}

impl EndpointDisco {
    /// The key currently regarded as active — Go `endpointDisco.key()`.
    fn key(&self) -> Option<DiscoPublicKey> {
        if self.tsmp_active {
            self.tsmp
        } else {
            self.control
        }
    }

    /// The control-learned key, active or not — Go `endpointDisco.keyFromControl()`.
    fn key_from_control(&self) -> Option<DiscoPublicKey> {
        self.control
    }

    /// The TSMP-learned key, active or not — Go `endpointDisco.keyFromTSMP()`.
    fn key_from_tsmp(&self) -> Option<DiscoPublicKey> {
        self.tsmp
    }

    /// Replace the control-learned key, leaving any TSMP-learned key in place — Go
    /// [`endpoint.updateDiscoKey`].
    ///
    /// Control's key is always recorded in control's own slot. An active TSMP-learned key stays
    /// active: a key the peer told us itself is better evidence than control, which is the slower of
    /// the two sources. Upstream then returns to control's key when disco is *received* under it
    /// (`endpoint.checkAndUpdateDiscoKey`).
    ///
    /// The exception is a peer that restarted: the TSMP key is the one control had sent, and control
    /// now sends another. That one is newer, so it becomes active. Else a peer that restarts
    /// where no relay works is lost, because we ping it under a key that it no longer has. We no
    /// longer accept the old key either: Go takes it out of `peerMap.nodesOfDisco`
    /// (`peerMap.upsertEndpoint`).
    ///
    /// An absent (Go: zero) control key still hands the slot to the TSMP key, if there is one and it
    /// is not from before a restart: the peer then has no active key until control sends the next one.
    /// Go deletes the endpoint of a peer without a key (`Conn.upsertPeerLocked`), and with it the old
    /// key.
    ///
    /// When there is neither key, the caller drops the whole entry ([`is_empty`](Self::is_empty)) —
    /// which is what stops an active TSMP slot with no TSMP key in it outliving this call, exactly as
    /// Go nils the endpoint's `disco` pointer in the same case.
    ///
    /// [`endpoint.updateDiscoKey`]: https://github.com/tailscale/tailscale/blob/v1.106.8/wgengine/magicsock/endpoint.go#L1563
    fn update_from_control(&mut self, key: Option<DiscoPublicKey>) {
        if key.is_none() {
            self.tsmp_active = !self.tsmp_retired;
        } else if self.tsmp.is_some() && self.control == self.tsmp && key != self.control {
            self.tsmp_active = false;
            self.tsmp_retired = true;
        }
        self.control = key;
    }

    /// Replace the TSMP-learned key, leaving the control-learned key in place — Go
    /// `endpoint.updateTSMPDiscoKey`.
    fn update_from_tsmp(&mut self, key: Option<DiscoPublicKey>) {
        self.tsmp = key;
        self.tsmp_active = key.is_some();
        self.tsmp_retired = false;
    }

    /// The peer's other known key: the slot that is not active, when it holds a key that differs
    /// from the active one.
    ///
    /// This is what makes ingress under the peer's *other* key resolvable
    /// ([`PeerDb::set_inactive_disco_key`]). `None` when the inactive slot is empty, holds the same
    /// key as the active one, or holds the key from before a restart of the peer — there is no second
    /// key to accept in any of these cases.
    fn inactive_key(&self) -> Option<DiscoPublicKey> {
        let inactive = if self.tsmp_active {
            self.control
        } else {
            self.tsmp.filter(|_| !self.tsmp_retired)
        };

        inactive.filter(|k| Some(*k) != self.key())
    }

    /// Accept `key` as this peer's, switching the active slot to it when it is the currently
    /// *inactive* one — Go [`endpoint.checkAndUpdateDiscoKey`].
    ///
    /// Called with the sender key of a disco frame we have opened, which proves the sender holds
    /// that key's private half. Receiving under a key is therefore demonstrative: it is what the
    /// peer is actually using, so upstream makes it the key we send to as well.
    ///
    /// Returns `None` when `key` belongs to **neither** slot — the refusal that is the whole
    /// security value of the check, and the reason this is not simply "trust whatever key opened".
    /// Otherwise `Some(changed)`, where `changed` reports whether the active key moved (and so
    /// whether the direct path built under the old one has to be invalidated).
    ///
    /// [`endpoint.checkAndUpdateDiscoKey`]: https://github.com/tailscale/tailscale/blob/9ea7cba44591e0cd840c6c94d23274dd222059bf/wgengine/magicsock/endpoint.go
    fn check_and_update(&mut self, key: DiscoPublicKey) -> Option<bool> {
        if self.key() == Some(key) {
            return Some(false);
        }

        // Not the active key. Go's compare-and-swap on `tsmpActive`: the other slot becomes the
        // active one, if it holds this key and we still accept it.
        if self.inactive_key() == Some(key) {
            self.tsmp_active = !self.tsmp_active;
            return Some(true);
        }

        None
    }

    /// No key material from either source — Go nils out the endpoint's `disco` pointer here.
    fn is_empty(&self) -> bool {
        self.control.is_none() && self.tsmp.is_none()
    }
}

/// The row hook of every pass of [`NodeBackend`]: install an admitted row control sent
/// ([`PeerDb::upsert_admitted`]), resolving its disco key against anything this peer has told us
/// over TSMP first. `wire` is the row as control sent it, from the map the backend retains.
///
/// This is the disco half of Go [`endpoint.updateFromNode`]: control's key is written through
/// [`EndpointDisco::update_from_control`] **only when it differs from what control last said**
/// (Go's `if discoKey != n.DiscoKey()` guard, which compares `keyFromControl()`, never the
/// effective key). So a map that merely restates the key control already sent leaves an active
/// TSMP key alone — which is the entire point of the advertisement, whose motivating case is a peer
/// whose key control has not caught up with. Control genuinely changing its mind is *recorded* in
/// control's slot. It takes the active slot back from a TSMP-learned key only if that key is the one
/// control had sent before, which means that the peer restarted. Otherwise upstream switches back
/// when disco is received under control's key (`endpoint.checkAndUpdateDiscoKey`). See
/// [`EndpointDisco::update_from_control`]. Control's key is always `wire`'s, never the installed
/// view's, which carries the effective key.
///
/// The row lands in the db carrying the *effective* key ([`EndpointDisco::key`]), so the disco
/// index and every send path resolve against the key we would actually send to; the other known
/// key is registered for ingress attribution ([`PeerTracker::store_disco`]). Disco state carries
/// over only to a row the db keeps as the same endpoint ([`PeerDb::endpoint`]); any other row —
/// including one whose key this node broke or restored for expiry — starts afresh, as Go's new
/// endpoint does.
///
/// [`endpoint.updateFromNode`]: https://github.com/tailscale/tailscale/blob/49e148c4a30b4f8098f69468fd27a7021d85ea02/wgengine/magicsock/endpoint.go
fn install_row(
    endpoint_disco: &mut HashMap<PeerId, EndpointDisco>,
) -> impl FnMut(&mut PeerDb, ControlRow<'_>, &Node) -> Upsert {
    // The inactive key is written only through `PeerDb::set_inactive_disco_key`, whose index
    // resolves a key to the peer still holding it; no pass here restates vacated keys.
    move |peer_db, mut row, wire| {
        let from_control = disco_key_from_control(wire.disco_key);

        let mut disco = peer_db
            .endpoint(&row)
            .and_then(|id| endpoint_disco.get(&id))
            .copied()
            .unwrap_or_default();
        if disco.key_from_control() != from_control {
            disco.update_from_control(from_control);
        }
        if disco.key() != row.view().disco_key {
            row.set_disco_key(disco.key());
        }

        let mut upsert = peer_db.upsert_admitted(&row);
        let changes = peer_db.changes();
        peer_db.set_inactive_disco_key(upsert.id, disco.inactive_key());
        upsert.changed |= peer_db.changes() != changes;
        // No key material from either source: Go nils the endpoint's `disco` pointer, so a peer
        // that has never had a disco key costs us no entry either.
        if disco.is_empty() {
            endpoint_disco.remove(&upsert.id);
        } else {
            endpoint_disco.insert(upsert.id, disco);
        }
        upsert
    }
}

/// What the peer tracker knows now about a peer a caller holds a snapshot of: the answer to
/// [`RefreshPeer`].
///
/// The tracker decides it in one step, so the row lookups and the "has a netmap arrived" check
/// cannot see two different netmaps.
#[derive(Clone, Debug, PartialEq, kameo::Reply)]
pub enum PeerRefresh {
    /// The peer's current row: the one with the snapshot's control node ID, else the one with its
    /// stable ID (the same node under a new control node ID).
    Current(Box<Node>),
    /// A live map or a cache replay under the boot key has no row with either ID:
    /// control withdrew the peer, and may have given its old address to another node.
    Withdrawn,
    /// The peer set is still unknown, including after a replay under another node key.
    /// The caller's snapshot is all there is.
    NoNetmap,
}

impl From<&Node> for RefreshPeer {
    /// The [`RefreshPeer`] for a caller-held snapshot: its control node ID and its stable ID.
    fn from(snapshot: &Node) -> Self {
        Self {
            id: snapshot.id,
            stable_id: snapshot.stable_id.clone(),
        }
    }
}

/// Actor that installs each whole map the control runner sends and emits new states.
pub struct PeerTracker {
    /// The installed rows and the map they were admitted from: Go's `nodeBackend`. The only
    /// installer of the rows, which change by [`Install`], [`Reset`], the timer, a clock change and
    /// an authority change, and by the disco writes of this tracker.
    node: NodeBackend,
    /// The map being installed, until a [`PeerState`] or a [`MapInstalled`] has carried it.
    unpublished_map: Option<Arc<ts_control::StateUpdate>>,
    /// The number of the last [`PeerState`] ([`PeerDb::snapshot`]).
    snapshot: u64,
    /// The control epoch of the map [`node`](Self::node) holds: the epoch of the last [`Install`],
    /// `None` before one and after a [`Reset`]. A change of the authority re-judges that map only
    /// while the control runner is still in this epoch: a logout moves the runner's epoch at once,
    /// so from then on neither the expiry timer, a clock change nor an authority change installs a
    /// peer of the old session.
    map_epoch: Option<ts_control::Epoch>,
    /// The control runner's current epoch (Go's `b.cc`), bumped by a logout before anything else.
    epoch: watch::Receiver<ts_control::Epoch>,
    seen_state_update: bool,
    pending_requests: Vec<Pending>,
    /// Latest peer snapshot, published on every netmap update so embedders can watch for peer
    /// changes ([`WatchNetmap`]).
    peer_watch: watch::Sender<Vec<StatusNode>>,
    /// The installed map's user profiles (Go `mapSession.lastUserProfile`), keyed by user id, joined
    /// against a node's [`Node::user_id`](ts_control::Node::user_id) to resolve the owning user's
    /// login/display name for a [`WhoIs`](crate::status::WhoIs). The fold accumulates them over a
    /// map session, so each install replaces the table.
    user_profiles: HashMap<UserId, UserProfile>,
    /// Per-peer disco-key provenance ([`EndpointDisco`]), keyed by the peer's [`PeerId`].
    ///
    /// Go keeps this on the magicsock `endpoint`, one per node ID and node key
    /// (`magicsock.go:3332-3337`); here the peer db stores control's [`Node`] verbatim, so the
    /// second key (and which of the two is active) lives beside it. A `PeerId` names one control ID
    /// and node key, so the state is dropped when the peer leaves the netmap, and a peer that
    /// rotates its node key, or a node key that moves to another control ID, gets a fresh entry: a
    /// key learned over TSMP is never carried onto another endpoint. A row whose key this node
    /// broke or restored for expiry starts afresh as well, as Go's endpoint for the broken key
    /// does. [`prune_endpoint_disco`](PeerTracker::prune_endpoint_disco) does the dropping.
    endpoint_disco: HashMap<PeerId, EndpointDisco>,
    /// Tailnet-Lock (TKA) authority enforced at the peer-trust chokepoint, matching Go
    /// `tkaFilterNetmapLocked`. Read on demand from a [`watch`] cell the control runner owns: when it
    /// holds `Some` (a verified lock has been synced from control), enforcement is **active** — every
    /// upserted peer must present a `key_signature` this authority authorizes, or it is dropped
    /// (fail-closed), exactly as Go drops peers with a missing or failing signature. When it holds
    /// `None` (no lock, or the lock was disabled) enforcement is **inactive** and every peer is
    /// upserted, identical to pre-TKA behavior and to Go's `b.tka == nil` early return.
    ///
    /// A `watch::Receiver` (not the bus) is the transport on purpose: the authority is a single
    /// security-critical state cell, and `watch` is last-write-wins, never-dropped, and ordered by
    /// the control runner's own writes — so a disable (`None`) can never be reordered behind or
    /// silently dropped before a stale `Some` (which a best-effort broadcast bus could do, leaving a
    /// defunct lock enforcing forever). The control runner is the sole writer; we only ever read.
    ///
    /// The authority always passes through `VerifiedAumChain::verify` before the control runner
    /// publishes it, so enforcement only engages on a chain we have cryptographically verified.
    /// Connectivity now depends on `ts_tka` verifying genuinely-good signatures correctly (see
    /// SECURITY.md). Self is structurally never filtered here (the self node never enters `peer_db` —
    /// it is routed to the control runner's `self_node` cell), so a node cannot lock itself out of
    /// its own netmap.
    tka_authority: watch::Receiver<Option<Arc<ts_tka::Authority>>>,
    /// The local-to-control clock delta (Go `ipnlocal.expiryManager`, `ipn/ipnlocal/expiry.go`), fed
    /// from control's clock samples. Only the clock is used: [`node`](Self::node) judges every row
    /// under it and flags nothing here.
    expiry: ExpiryManager,
    /// The control runner's cell holding control's latest clock sample of its current epoch.
    control_time: watch::Receiver<Option<ts_control::ControlTimeSample>>,
    /// The most recent self node control sent, read for its `silent-disco` attribute. Never entered
    /// into the peer db (self is not a peer): the self-expiry *decision* is the control runner's
    /// (`expiry_action`).
    self_node: Option<Node>,
    /// The armed expiry timer — Go `LocalBackend.nmExpiryTimer`.
    ///
    /// Sleeps until the soonest future key expiry across the map's rows and the self node, then sends
    /// [`ExpiryTimerFired`] so expiry is re-evaluated **when it happens** rather than whenever the
    /// next netmap arrives. Re-armed (and the old one aborted) after every pass. Aborting rather than letting a stale timer run is this fork's equivalent of Go's
    /// `numClientStatusCalls` generation check.
    expiry_timer: Option<tokio::task::JoinHandle<()>>,
    /// The newest netmap-cache acknowledgement this tracker sent. When the Tailnet-Lock authority
    /// changes, and with it perhaps the installed peer set, the cache is told the peers kept through
    /// it, so it is written again without a peer this tracker dropped. Before the first live update
    /// there is none; the control runner removed the cache before enforcing the authority.
    last_cache_ack: Option<ts_control::NetmapCacheAck>,
    /// Whether the control runner has blocked the tunnel: this node's key expired, it is
    /// re-authenticating, or control removed it. A [`Block`] sets it whatever its epoch and so does a
    /// [`Reset`], so withdrawal outlives the epoch it began in. Only an
    /// [`Install`] this tracker accepts replaces it, with the runner's verdict stamped on that map.
    blocked: bool,
    env: Env,
}

impl PeerTracker {
    fn peer_by_name_opt(&self, name: &str) -> Option<&Node> {
        // Canonicalization (case + trailing dot) is handled inside the name index lookup.
        self.node.peers().get(&name).map(|(_id, node)| node)
    }

    fn peer_by_tailnet_ip_opt(&self, ip: IpAddr) -> Option<&Node> {
        self.node.peers().get(&ip).map(|(_id, node)| node)
    }

    /// Build the peer entries for a [`Status`](crate::Status) snapshot from the current peer db.
    ///
    /// Connectivity fields (`cur_addr`/`peer_relay`/`relay`) are left at their `from_node` defaults (`None`) here:
    /// this is the live-watch/hot path and must stay magicsock-free and synchronous. The explicit
    /// [`GetStatus`] snapshot enriches them ([`status_snapshot`](Self::status_snapshot)).
    fn status_peers(&self) -> Vec<StatusNode> {
        self.node
            .peers()
            .peers()
            .values()
            .map(StatusNode::from_node)
            .collect()
    }

    /// Like [`status_peers`](Self::status_peers) but pairs each entry with its [`PeerId`], so the
    /// caller can join per-peer connectivity (the direct manager's `best_addrs`, keyed by `PeerId`)
    /// onto the `StatusNode` before returning it, and adds what else a status takes from the same
    /// map. Order is unspecified (a `HashMap` walk).
    fn status_snapshot(&self) -> StatusSnapshot {
        let map = self.node.map();
        StatusSnapshot {
            peers: self
                .node
                .peers()
                .peers()
                .iter()
                .map(|(id, node)| (*id, StatusNode::from_node(node)))
                .collect(),
            unsigned_peers: self
                .node
                .peers()
                .peers()
                .iter()
                .filter(|(_, node)| node.unsigned_peer_api_only)
                .map(|(id, _)| *id)
                .collect(),
            facts: map.map(|map| (&**map).into()).unwrap_or_default(),
            usable: map.is_some() && !self.blocked,
        }
    }

    fn whois_opt(&self, addr: std::net::SocketAddr) -> Option<crate::status::WhoIs> {
        let ip = crate::status::whois_addr(addr);
        // Go indexes only host addresses, with peers winning ties against self
        // (ipn/ipnlocal/node_backend.go:749-770). Reset drops the installed map, which has
        // the self node, on logout. Self never enters the peer db. No peer can send from an address of
        // self, whatever its routes: the data plane drops such a packet.
        let owns_ip = |node: &&Node| crate::status::node_ips(node).any(|own| own == ip);
        let peers = self.node.peers();
        let node = crate::src_filter::peer_at(peers, ip)
            .or_else(|| self.node.map()?.self_node.as_deref().filter(owns_ip))
            .cloned()?;
        // Join the node's owning user id against the accumulated UserProfiles table. `None` when
        // control sent no profile for that user (e.g. tagged nodes with no human owner, or a
        // profile not yet delivered). The whole profile is handed over, not a flattened label:
        // `WhoIs` is what an embedder authorises on, and `UserProfile::groups` is the only owner
        // attribute it cannot re-derive from the netmap itself.
        let user_profile = self.resolve_user_profile(node.user_id);
        Some(crate::status::WhoIs::from_node_with_profile(
            node,
            user_profile,
        ))
    }

    /// The node holding `key`, self or a peer, with its owner's profile (Go
    /// `LocalBackend.WhoIsNodeKey`, `ipn/ipnlocal/local.go:1772-1783`). Go indexes self first and
    /// then each peer, so a peer wins a key it shares with self (`node_backend.go:781-787`). Of two
    /// peers with the key, it is the one the tunnel gives the key to. An expired peer is still found.
    fn whois_node_key_opt(&self, key: &ts_keys::NodePublicKey) -> Option<crate::status::WhoIs> {
        let peers = self.node.peers();
        let node = peers
            .get(key)
            .map(|(_id, node)| node)
            .or_else(|| peers.peers().values().find(|node| node.node_key == *key))
            .or_else(|| {
                self.node
                    .map()?
                    .self_node
                    .as_deref()
                    .filter(|node| node.node_key == *key)
            })
            .cloned()?;
        let user_profile = self.resolve_user_profile(node.user_id);
        Some(crate::status::WhoIs::from_node_with_profile(
            node,
            user_profile,
        ))
    }

    /// Merge a response's `MapResponse.UserProfiles` into the held table, keyed by user id, as the
    /// fold accumulates them over a map session: a profile already held for a user id that this
    /// response does not restate stays, and one it does restate is replaced wholesale (control's
    /// newer copy wins, including a group list that shrank).
    #[cfg(test)]
    fn accumulate_user_profiles(&mut self, profiles: &[UserProfile]) {
        for profile in profiles {
            self.user_profiles.insert(profile.id, profile.clone());
        }
    }

    /// Resolve a user id to its profile from the accumulated profile table. User id 0 is "no
    /// owner" (a tagged node), never a profile key, as `ts_control/src/view.rs` treats it.
    fn resolve_user_profile(&self, user_id: UserId) -> Option<UserProfile> {
        if user_id == 0 {
            return None;
        }
        self.user_profiles.get(&user_id).cloned()
    }

    /// Whether `node` may be admitted to the peer db under Tailnet Lock, matching Go
    /// `tkaFilterNetmapLocked`'s per-peer verdict (drop unsigned / failed-signature peers), under
    /// the live [`tka_authority`](Self::tka_authority) cell: the per-peer verdict tests' entry
    /// point to [`tka_snapshot_admits`](Self::tka_snapshot_admits). Every pass judges a whole peer
    /// set through [`NodeBackend`] instead.
    ///
    /// Fail-closed and gated:
    /// - No authority ⇒ no lock synced ⇒ always admit (Go's `b.tka == nil` early return; identical to
    ///   pre-TKA behavior).
    /// - **Empty trusted-key state** ⇒ always admit (logged at `error!` — see
    ///   [`tka_snapshot_admits`](Self::tka_snapshot_admits) for the full rationale).
    /// - Authority present + peer carries a `key_signature` the authority authorizes for the peer's
    ///   node key ⇒ admit.
    /// - Authority present + signature missing or unauthorized/invalid ⇒ **drop** (Go drops peers
    ///   with a missing signature or failed `NodeKeyAuthorized` under tailnet lock).
    #[cfg(test)]
    fn tka_admits(&self, node: &Node) -> bool {
        Self::tka_snapshot_admits(self.tka_authority.borrow().as_deref(), node).admitted
    }

    /// Borrow the current TKA authority once (cloning the cheap `Arc`) for a pass. Returns `None`
    /// when no lock is synced (admit-all), so a pass over N peers reads the cell once.
    fn tka_authority_snapshot(&self) -> Option<Arc<ts_tka::Authority>> {
        self.tka_authority.borrow().clone()
    }

    /// The per-peer Tailnet-Lock verdict against an already-borrowed `authority` snapshot, so the
    /// batch path verifies each peer exactly once.
    ///
    /// Returns whether the peer is admitted AND, for an admitted peer signed by a rotation chain, the
    /// [`RotationDetails`](ts_tka::RotationDetails) of that chain — so the `Full` path can run the
    /// cross-peer rotation filter (Go's `rotationTracker`) without a second verify per peer. A peer
    /// that is dropped, unsigned, or signed by a non-rotation chain carries `rotation == None`.
    ///
    /// Never logs key/signature bytes — only the `stable_id` and the `TkaError` Display (static
    /// descriptors).
    fn tka_snapshot_admits(authority: Option<&ts_tka::Authority>, node: &Node) -> TkaVerdict {
        let Some(auth) = authority else {
            return TkaVerdict::admit();
        };

        // Brick-guard: an authority with no trusted keys would drop every peer. A verified chain is
        // structurally guaranteed ≥1 key (genesis rejects an empty key set, and the last key cannot
        // be removed), so reaching here means a `ts_tka` invariant was violated — admit rather than
        // black-hole the whole netmap, and log at `error!` because it signals a real bug, not an
        // expected runtime input. This is OUR fail-safe, not a Go behavior. NOTE: it only catches the
        // empty-keyset shape; a non-empty authority that authorizes none of the offered peers still
        // (correctly) drops them — that is what a lock that revoked everyone means. The
        // "authorized-zero-peers" isolation case is surfaced separately by the caller.
        if auth.state().keys.is_empty() {
            tracing::error!(
                "TKA: authority has an empty trusted-key set (verified chains never do — likely a \
                 ts_tka bug); not enforcing (admitting all) to avoid isolating the node"
            );
            return TkaVerdict::admit();
        }

        // Go `tkaFilterNetmapLocked` (`ipn/ipnlocal/tailnet-lock.go:202-205`): not subject to the
        // lock, whatever signature it carries. The dataplane gives such a peer no network access
        // ([`ts_dataplane::DataPlane::peerapi_only_peers`]).
        if node.unsigned_peer_api_only {
            return TkaVerdict::admit();
        }

        if node.key_signature.is_empty() {
            tracing::warn!(
                stable_id = ?node.stable_id,
                "TKA: dropping unsigned peer under tailnet lock"
            );
            return TkaVerdict::drop();
        }

        match auth.node_key_authorized_with_details(&node.node_key.to_bytes(), &node.key_signature)
        {
            Ok(rotation) => {
                tracing::debug!(stable_id = ?node.stable_id, "TKA: peer node-key authorized");
                TkaVerdict {
                    admitted: true,
                    rotation,
                }
            }
            Err(e) => {
                tracing::warn!(
                    stable_id = ?node.stable_id,
                    error = %e,
                    "TKA: dropping peer with unauthorized node key"
                );
                TkaVerdict::drop()
            }
        }
    }

    /// The **keep** verdict for a whole batch of peers under `authority`: the per-peer signature
    /// verdict ([`tka_snapshot_admits`](Self::tka_snapshot_admits)), then the cross-peer rotation
    /// filter ([`keep_after_rotation`](Self::keep_after_rotation)), without the verdict memo.
    /// [`NodeBackend`]'s passes are Go's `tkaFilterNetmapLocked`; this is the rotation tests' entry
    /// point to the same two steps.
    #[cfg(test)]
    pub(crate) fn tka_keep_verdicts(
        authority: Option<&ts_tka::Authority>,
        nodes: &[&Node],
    ) -> Vec<bool> {
        let verdicts = nodes
            .iter()
            .map(|node| Self::tka_snapshot_admits(authority, node))
            .collect::<Vec<_>>();
        Self::keep_after_rotation(nodes, &verdicts)
    }

    /// The cross-peer rotation filter (Go `rotationTracker`) over the per-peer `verdicts`, one per
    /// node in `nodes`: a peer presenting a node key that a newer rotation has superseded — or a
    /// tied clone of one — is dropped even though its own signature verifies. That is whole-batch
    /// by nature (one peer's chain obsoletes another's key).
    fn keep_after_rotation(nodes: &[&Node], verdicts: &[TkaVerdict]) -> Vec<bool> {
        let mut rotation = RotationTracker::default();
        for (node, verdict) in nodes.iter().zip(verdicts) {
            if verdict.admitted
                && let Some(details) = &verdict.rotation
            {
                rotation.add(node.node_key.to_bytes().to_vec(), details);
            }
        }
        let obsolete = rotation.obsolete_keys();

        nodes
            .iter()
            .zip(verdicts)
            .map(|(node, v)| {
                // `contains` takes `&[u8]` (HashSet<Vec<u8>> borrows as a slice) — no alloc.
                v.admitted && !obsolete.contains(&node.node_key.to_bytes()[..])
            })
            .collect()
    }
}

/// The outcome of a per-peer Tailnet-Lock check: whether the peer is admitted, plus (for an admitted
/// peer signed by a rotation chain) the chain's [`RotationDetails`](ts_tka::RotationDetails) so the
/// `Full` path can run the cross-peer rotation filter from the SAME verify pass (no second verify).
#[derive(Clone)]
struct TkaVerdict {
    admitted: bool,
    rotation: Option<ts_tka::RotationDetails>,
}

/// The per-peer Tailnet-Lock verdicts ([`PeerTracker::tka_snapshot_admits`]) of the last whole-set
/// admission, by node key, with the signature each was judged on, under the authority they were
/// judged by. A map that changes more than Go's node mutations carry is admitted whole, so without
/// it a map that changes one peer's key would verify every peer's signature again. A verdict
/// depends only on the authority, the node key and the signature, so one whose three are unchanged
/// is reused; the cross-peer rotation filter still runs over the whole set each time. Holds the
/// last set's entries only. It does not gate the in-place path: the whole-admission record
/// ([`NodeBackend::update_delta`]) holds the authority the installed set was judged under, and a
/// map is installed in place only under that one.
#[derive(Default)]
struct TkaVerdictMemo {
    authority: Option<Arc<ts_tka::Authority>>,
    verdicts: HashMap<[u8; 32], (Vec<u8>, TkaVerdict)>,
    /// How many verdicts were computed rather than reused.
    #[cfg(test)]
    computed: usize,
    /// How many whole sets were judged.
    #[cfg(test)]
    sets: usize,
}

impl TkaVerdictMemo {
    /// The verdict of each of `nodes` under `authority`, reused where the memo holds one for the
    /// same node key and signature under the same authority.
    fn verdicts(
        &mut self,
        authority: Option<&Arc<ts_tka::Authority>>,
        nodes: &[&Node],
    ) -> Vec<TkaVerdict> {
        #[cfg(test)]
        {
            self.sets += 1;
        }
        let Some(authority) = authority else {
            self.authority = None;
            self.verdicts.clear();
            return nodes.iter().map(|_| TkaVerdict::admit()).collect();
        };
        if !self
            .authority
            .as_ref()
            .is_some_and(|held| Arc::ptr_eq(held, authority))
        {
            self.authority = Some(authority.clone());
            self.verdicts.clear();
        }
        let mut held = core::mem::take(&mut self.verdicts);
        nodes
            .iter()
            .map(|node| {
                // Not kept: the mark is not part of what a verdict is found by.
                if node.unsigned_peer_api_only {
                    return PeerTracker::tka_snapshot_admits(Some(authority), node);
                }
                let key = node.node_key.to_bytes();
                let entry = match held.remove(&key) {
                    Some(entry) if entry.0 == node.key_signature => entry,
                    _ => {
                        #[cfg(test)]
                        {
                            self.computed += 1;
                        }
                        (
                            node.key_signature.clone(),
                            PeerTracker::tka_snapshot_admits(Some(authority), node),
                        )
                    }
                };
                let verdict = entry.1.clone();
                self.verdicts.insert(key, entry);
                verdict
            })
            .collect()
    }
}

impl TkaVerdict {
    /// Admitted, no rotation details (no lock / brick-guard / non-rotation signature).
    fn admit() -> Self {
        Self {
            admitted: true,
            rotation: None,
        }
    }
    /// Dropped.
    fn drop() -> Self {
        Self {
            admitted: false,
            rotation: None,
        }
    }
}

/// Cross-peer rotation-obsolescence tracker, mirroring Go `ipnlocal.rotationTracker`. Fed the
/// [`RotationDetails`](ts_tka::RotationDetails) of every admitted, rotation-signed peer in a `Full`
/// netmap; [`obsolete_keys`](Self::obsolete_keys) then returns the node keys to drop on top of the
/// per-peer verdict. Two rules (Go `tkaFilterNetmapLocked` + `rotationTracker.obsoleteKeys`):
///
/// 1. Every prior node key named in any rotation chain is obsolete (a newer chain rotated it away).
/// 2. Among `Direct`-rooted chains sharing one wrapping pubkey (a clone signal), only the
///    longest-chain peer survives; if the two longest are tied, ALL in that group are dropped (we
///    cannot tell which is the latest, so reject for safety). `Credential`-rooted chains are exempt
///    from rule 2 — several nodes can legitimately join under one reusable auth key (same wrapping
///    pubkey), so sharing it is not a clone signal there. (Rule 1 still applies to them.)
///
/// Node keys are tracked as raw `Vec<u8>` (the verified 32-byte node-public bytes).
#[derive(Default)]
struct RotationTracker {
    obsolete: HashSet<Vec<u8>>,
    by_wrapping_key: HashMap<Vec<u8>, Vec<SigRotation>>,
}

/// One admitted peer's rotation entry within a wrapping-key group.
struct SigRotation {
    node_key: Vec<u8>,
    num_prev_keys: usize,
}

impl RotationTracker {
    /// Record an admitted peer `node_key` and its rotation `details` (Go `addRotationDetails`).
    fn add(&mut self, node_key: Vec<u8>, details: &ts_tka::RotationDetails) {
        // Rule 1: every prior key is obsolete — applied for ALL chains (incl. credential-rooted),
        // matching Go's ungated `obsolete.AddSlice(d.PrevNodeKeys)`.
        self.obsolete.extend(details.prev_node_keys.iter().cloned());
        // Rule 2 (clone-uniqueness) is gated to Direct-rooted chains only.
        if details.initial_sig_kind != ts_tka::SigKind::Direct {
            return;
        }
        self.by_wrapping_key
            .entry(details.initial_wrapping_pubkey.clone())
            .or_default()
            .push(SigRotation {
                node_key,
                num_prev_keys: details.prev_node_keys.len(),
            });
    }

    /// Compute the full obsolete node-key set (Go `rotationTracker.obsoleteKeys`). Processes each
    /// wrapping-key group, mutating the shared `obsolete` set as it goes (so a key obsoleted by one
    /// group is seen as obsolete by later groups via the `retain` below — Go's
    /// `slices.DeleteFunc(... Contains)`). Group iteration order (a `HashMap` drain) is
    /// nondeterministic, but the result is order-INDEPENDENT: this only ever *inserts* into
    /// `obsolete` (never removes), and rule 1 already obsoleted every prior key before this loop, so
    /// the final set is a union that does not depend on which group runs first (as in Go).
    fn obsolete_keys(mut self) -> HashSet<Vec<u8>> {
        // Drain only the group map so the loop can mutate `self.obsolete` without aliasing it; the
        // shared `obsolete` set itself is NOT drained, preserving the cross-group visibility above.
        let groups: Vec<Vec<SigRotation>> = self.by_wrapping_key.drain().map(|(_k, v)| v).collect();
        for mut group in groups {
            // Drop entries already obsoleted (rotated away) by another chain.
            group.retain(|rd| !self.obsolete.contains(&rd.node_key));
            if group.is_empty() {
                continue;
            }
            // Longest chain (most prior keys) is the newest ⇒ the survivor; sort decreasing.
            // `sort_by_key` is stable (like Go's `SortStableFunc`); `Reverse` gives descending order.
            group.sort_by_key(|rd| core::cmp::Reverse(rd.num_prev_keys));
            if group.len() >= 2 && group[0].num_prev_keys == group[1].num_prev_keys {
                // Tie for longest ⇒ cannot disambiguate the latest ⇒ drop the WHOLE group.
                tracing::warn!(
                    "TKA: multiple peers share a wrapping key with equal rotation depth; dropping all (cannot determine the latest)"
                );
                for rd in &group {
                    self.obsolete.insert(rd.node_key.clone());
                }
            } else {
                // Only the longest-chain peer survives; the rest are obsolete.
                for rd in &group[1..] {
                    self.obsolete.insert(rd.node_key.clone());
                }
            }
        }
        self.obsolete
    }
}

impl kameo::Actor for PeerTracker {
    /// `(env, tka_authority)`: the bus/keys env, plus the read end of the control runner's TKA
    /// enforcement-authority cell (Go `tkaFilterNetmapLocked`). The control runner is the sole
    /// writer; it publishes the verified `Authority` after a successful `/machine/tka/sync` and
    /// `None` when the lock is disabled. A `watch` cell (not a bus message) so the latest value is
    /// always readable on demand, never dropped, and never reordered (see the control runner's
    /// `tka_authority` cell).
    type Args = (
        Env,
        watch::Receiver<Option<Arc<ts_tka::Authority>>>,
        watch::Receiver<Option<ts_control::ControlTimeSample>>,
        watch::Receiver<ts_control::Epoch>,
    );
    type Error = Error;

    async fn on_start(
        (env, tka_authority, control_time, epoch): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        // The control runner's maps and epoch ends come through the broker, which delivers them in
        // one order with the disco keys the dataplane reports, as it delivered the updates they
        // replace. Their publishers hold `Env::tracker_input_order`, so no disco key comes between
        // a map's `StateUpdate` and its `Install`.
        env.subscribe::<Install>(&slf).await?;
        env.subscribe::<Reset>(&slf).await?;
        env.subscribe::<Block>(&slf).await?;
        env.subscribe::<PeerDiscoKeyAdvertisement>(&slf).await?;
        env.subscribe::<DiscoKeyObserved>(&slf).await?;

        // Judge the installed map again whenever the enforcement authority changes. Go gets this for
        // free: `SetControlClientStatus` runs `tkaSyncIfNeeded` and `tkaFilterNetmapLocked` back to
        // back over one netmap. Here the sync is asynchronous, so the peers admitted before the
        // authority arrived need a second pass ([`TkaAuthorityChanged`]). `changed()` resolves on every
        // write to the cell (enable, re-sync, disable); the task ends when the control runner drops
        // the sender (shutdown) or the tracker itself is gone.
        //
        // A **weak** ref on purpose: the runtime holds only a `WeakActorRef` to the peer tracker, so
        // a strong one parked in this task would keep the actor's mailbox alive past shutdown.
        let mut authority_changes = tka_authority.clone();
        let notify = slf.downgrade();
        #[cfg(test)]
        let acks = test_acks::take();
        #[cfg(test)]
        let authority_acks = acks.clone();
        tokio::spawn(async move {
            while authority_changes.changed().await.is_ok() {
                let Some(tracker) = notify.upgrade() else {
                    break; // the peer tracker is gone; nothing left to re-filter
                };
                if tracker.tell(TkaAuthorityChanged).await.is_err() {
                    break; // the peer tracker stopped
                }
                #[cfg(test)]
                authority_acks.authority.bump();
            }
        });

        // Control's clock also arrives outside the netmap updates, keep-alives included (Go
        // `onControlTime`); the control runner writes only samples of its current epoch. It also
        // writes the latest sample before it publishes an update, and the install applies the
        // cell, so a change noticed here may already be applied.
        let mut control_time_changes = control_time.clone();
        let notify = slf.downgrade();
        tokio::spawn(async move {
            while control_time_changes.changed().await.is_ok() {
                let Some(tracker) = notify.upgrade() else {
                    break;
                };
                if tracker.tell(ControlTimeChanged).await.is_err() {
                    break;
                }
                #[cfg(test)]
                acks.time.bump();
            }
        });

        let (peer_watch, _) = watch::channel(Vec::new());

        Ok(Self {
            node: NodeBackend::default(),
            map_epoch: None,
            epoch,
            pending_requests: Default::default(),
            seen_state_update: false,
            peer_watch,
            user_profiles: HashMap::new(),
            endpoint_disco: HashMap::new(),
            // The cell starts `None` (no lock synced ⇒ enforcement inactive, admit all, matching
            // Go's `b.tka == nil`); the control runner flips it to `Some` on the first sync.
            tka_authority,
            expiry: ExpiryManager::new(),
            control_time,
            self_node: None,
            expiry_timer: None,
            last_cache_ack: None,
            unpublished_map: None,
            snapshot: 0,
            blocked: false,
            env,
        })
    }
}

/// The most lookups that wait for the first netmap at once. Registration can take as long as a
/// person needs to log in, and a serving program looks peers up all that time.
const MAX_PENDING: usize = 1024;

/// A lookup that waits for the first netmap. Dropping it gives its caller an error.
enum Pending {
    PeerByName(PeerByName, Waiting<Option<Node>>),
    AcceptedRoute(PeerByAcceptedRoute, Waiting<Vec<Node>>),
    TailnetIp(PeerByTailnetIp, Waiting<Option<Node>>),
    WhoIs(Whois, Waiting<Option<crate::status::WhoIs>>),
    WhoIsNodeKey(WhoisNodeKey, Waiting<Option<crate::status::WhoIs>>),
}

impl Pending {
    /// Whether the caller has stopped waiting.
    fn is_gone(&self) -> bool {
        match self {
            Self::PeerByName(_, reply) | Self::TailnetIp(_, reply) => reply.is_gone(),
            Self::AcceptedRoute(_, reply) => reply.is_gone(),
            Self::WhoIs(_, reply) | Self::WhoIsNodeKey(_, reply) => reply.is_gone(),
        }
    }
}

/// Give every lookup that waits for the first netmap an error: the runtime is stopping. A later one
/// is refused, because the shutdown is already set.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReleaseLookups;

impl Message<ReleaseLookups> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, _: ReleaseLookups, _: &mut Context<Self, Self::Reply>) {
        self.pending_requests.clear();
    }
}

/// Answered once the tracker has handled every message ahead of it.
struct Handled;

impl Message<Handled> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, _: Handled, _: &mut Context<Self, Self::Reply>) {}
}

/// Ask `tracker` for a lookup that waits for the first netmap. A netmap from the cache answers it
/// at once. Without one it fails with [`ErrorKind::RegistrationRefused`] while control refuses this
/// node's credentials: no netmap comes until that changes.
pub(crate) async fn lookup<M>(
    tracker: &ActorRef<PeerTracker>,
    mut state: watch::Receiver<DeviceState>,
    lookup: M,
) -> Result<<<PeerTracker as Message<M>>::Reply as kameo::Reply>::Ok, Error>
where
    M: Send + 'static,
    PeerTracker: Message<M>,
{
    let mut answer = core::pin::pin!(async { Ok(tracker.ask(lookup).await?) });
    let refused = async {
        // The cell closes with the control runner; the shutdown then answers the lookup.
        if state.wait_for(DeviceState::is_refused).await.is_err() {
            core::future::pending::<()>().await;
        }
        // The lookup is in the mailbox since its first poll. When this later message is handled,
        // the tracker has answered the lookup or keeps it for the first netmap.
        drop(tracker.ask::<Handled>(Handled).await);
    };
    tokio::select! {
        biased;
        answer = &mut answer => return answer,
        () = refused => {}
    }
    futures::future::poll_immediate(answer)
        .await
        .unwrap_or(Err(Error {
            kind: ErrorKind::RegistrationRefused,
            target_actor: Some(tracker.into()),
            message_ty: Some(core::any::type_name::<M>()),
        }))
}

// For messages with arguments, a struct is generated with the args as fields. They aren't
// documented, and we can't apply attributes directly to the fields. Hence, wrap in a module where
// docs are turned off everywhere.
#[allow(missing_docs)]
mod msg_impl {
    use std::net::IpAddr;

    use kameo::prelude::DelegatedReply;

    use super::*;

    #[kameo::messages]
    impl PeerTracker {
        /// Lookup a peer by name.
        ///
        /// Waits until we've received at least one peer update from control.
        #[message(ctx)]
        pub async fn peer_by_name(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
            name: String,
        ) -> DelegatedReply<Option<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = name, "no peer state seen yet, queueing request");

                self.park(Pending::PeerByName(PeerByName { name }, sender.into()));

                return deleg;
            }

            sender.send(self.peer_by_name_opt(&name).cloned());

            deleg
        }

        /// Lookup all peers that accept packets addressed to the given IP.
        ///
        /// This includes the peer's tailnet address and any subnet routes it provides. Only
        /// the peers with the most specific subnet route match that covers `ip` will be
        /// returned.
        ///
        /// E.g., suppose:
        ///
        /// - We're querying for `10.1.2.3`
        /// - `PeerA` and `PeerB` have accepted routes for `10.1.2.0/24`
        /// - `PeerC` has an accepted route for `10.1.0.0/16`
        ///
        /// Only `PeerA` and `PeerB` will be returned, since they have the most specific
        /// prefix match.
        #[message(ctx)]
        pub fn peer_by_accepted_route(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Vec<Node>>>,
            ip: IpAddr,
        ) -> DelegatedReply<Vec<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = %ip, "no peer state seen yet, queueing request");

                self.park(Pending::AcceptedRoute(
                    PeerByAcceptedRoute { ip },
                    sender.into(),
                ));

                return deleg;
            }

            sender.send(
                self.node
                    .peers()
                    .get_route(ip.into())
                    .map(|(_id, node)| node.clone())
                    .collect(),
            );

            deleg
        }

        /// Lookup the peer that has the given tailnet IP address.
        #[message(ctx)]
        pub fn peer_by_tailnet_ip(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
            ip: IpAddr,
        ) -> DelegatedReply<Option<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = %ip, "no peer state seen yet, queueing request");

                self.park(Pending::TailnetIp(PeerByTailnetIp { ip }, sender.into()));

                return deleg;
            }

            sender.send(self.peer_by_tailnet_ip_opt(ip).cloned());

            deleg
        }

        /// Build the peer entries of a [`Status`](crate::Status) snapshot, each paired with its
        /// [`PeerId`] so [`Runtime::status`](crate::Runtime::status) can join per-peer connectivity
        /// (`cur_addr`/`peer_relay`/`relay`) from the direct manager before returning. The self node is *not*
        /// included here (it lives in the control runner); `Runtime::status` combines both and drops
        /// the ids.
        ///
        /// Answers at once, with no peers before the first netmap (Go `LocalBackend.Status`,
        /// `ipn/ipnlocal/local.go:1310`).
        #[message]
        pub fn get_status(&self) -> StatusSnapshot {
            self.status_snapshot()
        }

        /// Return every known peer's full domain [`Node`] (not the lossy [`StatusNode`]).
        ///
        /// Used by [`Runtime::file_targets`](crate::Runtime::file_targets), which needs the full node
        /// (peerAPI address, owning user id, cap map) to compute Taildrop send targets. The self node
        /// is not included (it lives in the control runner). Returns empty before the first netmap —
        /// the natural "not connected yet" analog (an immediate answer, no queueing needed: callers
        /// that need a populated list await `Running` first).
        #[message]
        pub fn all_peers(&self) -> Vec<Node> {
            self.node.peers().peers().values().cloned().collect()
        }

        /// Look up a peer by its control-assigned stable node id ([`Node::stable_id`]).
        ///
        /// A lookup a caller holding an older [`Node`] snapshot can use to refresh it before acting
        /// on it. Two rows can share a stable ID, and this answers the one with the higher control
        /// node ID; to refresh one row, use [`PeerByControlId`]. `None` means the db holds no peer
        /// with that id: either it has left the tailnet, or no netmap has arrived yet.
        ///
        /// Answers immediately in both cases; unlike [`PeerByName`] it does **not** queue until the
        /// first peer update. A caller that already holds a snapshot has one to fall back on, and
        /// blocking a send behind a netmap that may never come would be worse than answering from
        /// what is known.
        #[message]
        pub fn peer_by_stable_id(&self, stable_id: ts_control::StableNodeId) -> Option<Node> {
            self.node
                .peers()
                .get(&stable_id)
                .map(|(_id, node)| node.clone())
        }

        /// Look up a peer's dataplane [`PeerId`] by its control node ID.
        #[message]
        pub fn peer_id_by_control_id(&self, id: ts_control::NodeId) -> Option<PeerId> {
            self.node.peers().get(&id).map(|(pid, _)| pid)
        }

        /// Look up a peer by its dataplane [`PeerId`]. Answers immediately, with `None` when no
        /// live peer holds `id`.
        #[message]
        pub fn peer_by_id(&self, id: PeerId) -> Option<Node> {
            self.node.peers().peers().get(&id).cloned()
        }

        /// Look up a peer by its control node ID ([`Node::id`]): the current record of that one
        /// row, the one a caller holding its snapshot means.
        ///
        /// Two control node IDs can share a stable ID, and [`PeerByStableId`] then answers the one
        /// with the higher node ID, whichever row the caller holds. [`RefreshPeer`], which the
        /// Taildrop send path (`tailscale::Device::send_file`) refreshes its peer through, asks
        /// this row first, so the send decides on the row it was given. Like [`PeerByStableId`] it
        /// answers immediately, with `None` when the db holds no such row.
        #[message]
        pub fn peer_by_control_id(&self, id: ts_control::NodeId) -> Option<Node> {
            self.node.peers().get(&id).map(|(_id, node)| node.clone())
        }

        /// Refresh a caller-held peer snapshot, in one step: the row with control node ID `id`,
        /// else the row with `stable_id`, else whether a netmap has arrived.
        ///
        /// The row by control node ID comes first, because two rows can share a stable ID and
        /// [`PeerByStableId`] answers the one with the higher node ID. When that row is gone the
        /// node may live on under a new control node ID, and the stable ID finds it there.
        ///
        /// With no row by either ID, [`PeerRefresh::Withdrawn`] after a netmap and
        /// [`PeerRefresh::NoNetmap`] before the first one. A netmap replayed from the on-disk cache
        /// counts if its self key matches the boot key. Go installs the cached map through the
        /// same `setControlClientStatusLocked` as a live one
        /// (`ipn/ipnlocal/local.go:3413-3428`). The Taildrop send path
        /// (`tailscale::Device::send_file`) refuses a withdrawn peer, whose old address may now
        /// belong to another node, and uses its snapshot before the first netmap.
        ///
        /// Like [`PeerByControlId`] it answers immediately and never queues for a netmap.
        #[message]
        pub fn refresh_peer(
            &self,
            id: ts_control::NodeId,
            stable_id: ts_control::StableNodeId,
        ) -> PeerRefresh {
            let peers = self.node.peers();
            let current = peers.get(&id).or_else(|| peers.get(&stable_id));
            match current {
                Some((_id, node)) => PeerRefresh::Current(Box::new(node.clone())),
                None if self.seen_state_update => PeerRefresh::Withdrawn,
                None => PeerRefresh::NoNetmap,
            }
        }

        /// The profile of user `id` from the netmap's `UserProfiles` (Go
        /// `LocalBackend.UserProfile` → `nodeBackend.UserByID`, `ipn/ipnlocal/local.go:1894-1896`,
        /// `ipn/ipnlocal/node_backend.go:341-346`). `None` before a netmap, for user id 0, and for
        /// a user control sent no profile for. Answers at once, like [`RefreshPeer`].
        #[message]
        pub fn profile_of_user(&self, id: UserId) -> Option<UserProfile> {
            self.resolve_user_profile(id)
        }

        /// Resolve which node owns a tailnet source address.
        ///
        /// Maps the source IP of `addr` to the owning node, a peer or this node itself, returning
        /// a [`WhoIs`](crate::WhoIs) with the owner's profile from the netmap's `UserProfiles`.
        /// The port is ignored (a tailnet IP uniquely identifies a node), and an IPv4-mapped IPv6
        /// address is unmapped first. The flow-scoped `cap_map` is left empty here:
        /// [`Runtime::whois`](crate::Runtime::whois) fills it.
        ///
        /// Waits for the first usable map, which may contain only this node.
        #[message(ctx)]
        pub fn whois(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<crate::status::WhoIs>>>,
            addr: std::net::SocketAddr,
        ) -> DelegatedReply<Option<crate::status::WhoIs>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = %addr, "no peer state seen yet, queueing whois request");
                self.park(Pending::WhoIs(Whois { addr }, sender.into()));
                return deleg;
            }

            sender.send(self.whois_opt(addr));

            deleg
        }

        /// Resolve the node, self or a peer, that holds node key `key` (Go `WhoIsNodeKey`),
        /// with its owner's profile. The flow-scoped `cap_map` is left empty here:
        /// [`Runtime::whois_node_key`](crate::Runtime::whois_node_key) fills it.
        ///
        /// Waits for the first usable map, which may contain only this node.
        #[message(ctx)]
        pub fn whois_node_key(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<crate::status::WhoIs>>>,
            key: ts_keys::NodePublicKey,
        ) -> DelegatedReply<Option<crate::status::WhoIs>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                self.park(Pending::WhoIsNodeKey(WhoisNodeKey { key }, sender.into()));
                return deleg;
            }

            sender.send(self.whois_node_key_opt(&key));

            deleg
        }

        /// Subscribe to netmap peer-change events.
        ///
        /// Returns a [`watch::Receiver`] whose value is the current set of peer
        /// [`StatusNode`]s, updated on every netmap state update from control. Embedders can await
        /// changes via [`watch::Receiver::changed`] to react to peers joining, leaving, or changing.
        ///
        /// The receiver's initial value is the peer set at subscription time (empty before the
        /// first netmap update). This is a peer-only view; combine with the self node from
        /// [`Runtime::status`](crate::Runtime::status) when a full snapshot is needed.
        #[message(derive(Clone))]
        pub fn watch_netmap(&self) -> watch::Receiver<Vec<StatusNode>> {
            self.peer_watch.subscribe()
        }
    }
}

pub use msg_impl::*;

#[derive(Debug, Clone)]
pub(crate) struct PeerState {
    #[allow(unused)]
    pub deletions: HashSet<PeerId>,
    #[allow(unused)]
    pub upserts: HashSet<PeerId>,
    pub peers: Arc<PeerDb>,
    /// Control's `silent-disco` node attribute, read off the **self** node
    /// ([`ts_control::Node::silent_disco`]) and carried with the peer snapshot so
    /// [`crate::direct::DirectManager`] can push it onto the magicsock.
    ///
    /// It rides this message rather than a channel of its own because that is the shape it has
    /// upstream: Go hands `debugFlagsLocked().heartbeatDisabled` to `endpoint.updateFromNode` while
    /// applying the netmap, so the flag and the peer set land on the endpoints together. A snapshot
    /// published for some other reason (a disco-key switch, an expiry, a TKA eviction) carries the
    /// attribute's current value too, which is harmless — the push is idempotent.
    pub silent_disco: bool,
    /// The control runner has blocked the tunnel (expired key, re-authentication or removal): the
    /// dataplane holds no tunnel peer and no outbound route until a snapshot without this flag
    /// arrives ([`DataplaneActor`](crate::dataplane::DataplaneActor)).
    pub withdrawn: bool,
    /// The map this is the first snapshot of. Whoever builds DNS settings takes them from here, with
    /// the peers they belong to: Go builds both under one lock (v1.106.0
    /// `ipn/ipnlocal/node_backend.go:1247-1250`). A map that publishes no snapshot is announced with
    /// [`MapInstalled`].
    pub map: Option<Arc<ts_control::StateUpdate>>,
    /// The node key of the installed map's self node, `None` before the first map and after a
    /// [`Reset`]. A withdrawn tunnel recovers only under this key.
    pub self_key: Option<ts_keys::NodePublicKey>,
}

/// A map was installed and left the last [`PeerState`] as it was. A map that changed it comes with the
/// new one, in [`PeerState::map`].
#[derive(Debug, Clone)]
pub(crate) struct MapInstalled(pub(crate) Arc<ts_control::StateUpdate>);

/// What the control runner's legacy [`StateUpdate`](ts_control::StateUpdate) projection of a map
/// restated: the inputs of the publication rule the tracker had when it took that update off the
/// bus, and of the host's choice between installing a map in place and whole. They are the
/// projection's, not the folded map's: a `Fresh` or `Resumed` open restates the self node, and a
/// map that did not restate it has no new self for the snapshot.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct LegacyBits {
    /// The projection carried a peer set (`peer_update.is_some()`).
    pub(crate) peers: bool,
    /// The cache's self key differed from the boot key, so the runner withheld its peers.
    pub(crate) cached_key_mismatch: bool,
    /// The projection carried the self node (`node.is_some()`).
    pub(crate) node: bool,
    /// The projection carried something Go builds a whole netmap for
    /// (`mapResponseContainsNonPatchFields`, `nodemut.go:200-216`): a new self node, DERP map,
    /// DNS configuration, SSH policy or lock status.
    pub(crate) whole_netmap: bool,
    /// The projection was a `Rebuild` that removed no peer. The projected baseline is the last
    /// set projected, the backend's the last set installed, and the two diverge when a
    /// publication or an install failed, so the backend's own comparison does not stand in for it.
    pub(crate) rebuild_without_removal: bool,
    /// Control's clock as the projection carried it. The runner's own projection never has one (its
    /// samples travel in the control-time cell); the cold-start replay's can, from the cached frame.
    pub(crate) control_time: Option<chrono::DateTime<chrono::Utc>>,
}

impl LegacyBits {
    /// What `update`, a map's projection, restated.
    pub(crate) fn of(update: &ts_control::StateUpdate) -> Self {
        Self {
            peers: update.peer_update.is_some(),
            cached_key_mismatch: false,
            node: update.node.is_some(),
            whole_netmap: update.node.is_some()
                || update.derp.is_some()
                || update.dns_config.is_some()
                || update.ssh_policy.is_some()
                || update.tka.is_some(),
            rebuild_without_removal: matches!(
                &update.peer_update,
                Some(ts_control::PeerUpdate::Rebuild { remove, .. }) if remove.is_empty()
            ),
            control_time: update.control_time,
        }
    }
}

/// One map from the control runner, to be installed: the control runner publishes one on the bus
/// for every map it accepts, in the order control sent them, right after the `StateUpdate` the same
/// map projects to. Crate-private, so nothing outside the runtime can publish one.
#[derive(Clone)]
pub(crate) struct Install {
    /// The control epoch the map belongs to.
    pub(crate) epoch: ts_control::Epoch,
    /// How the map's session opened (Go's first map of a poll).
    pub(crate) open: SessionOpen,
    /// The whole map, as folded.
    pub(crate) map: Arc<FoldedMap>,
    /// The netmap cache's acknowledgement for the frame that made the map.
    pub(crate) cache_ack: Option<ts_control::NetmapCacheAck>,
    /// What the map's legacy projection restated.
    pub(crate) legacy: LegacyBits,
    /// The control runner's verdict when it published the map: this node's key is expired, it is
    /// re-authenticating, or control removed it. The tracker adopts it once it accepts the map.
    pub(crate) blocked: bool,
    /// The map's legacy projection, which the tracker hands on with the peers it left installed.
    pub(crate) update: Option<Arc<ts_control::StateUpdate>>,
}

impl Install {
    /// The one install that stands for `self` and the `later` one of the same epoch, whose updates
    /// merged into `merged` ([`compat::merge`](crate::compat::merge)): the later map, whole as every
    /// map is, the earlier open when the earlier map opened a session (so the merged map is
    /// installed whole, not as a delta of a map this tracker never held), and the later
    /// acknowledgement, which stands for the earlier one's frames too.
    pub(crate) fn merged_with(self, later: Self, merged: &ts_control::StateUpdate) -> Self {
        let cache_ack = match (self.cache_ack, later.cache_ack) {
            (Some(earlier), Some(mut ack)) => {
                ack.absorb(&earlier);
                Some(ack)
            }
            (earlier, later) => later.or(earlier),
        };
        Self {
            epoch: later.epoch,
            open: match self.open {
                SessionOpen::Continuing => later.open,
                opened => opened,
            },
            map: later.map,
            cache_ack,
            legacy: LegacyBits::of(merged),
            blocked: later.blocked,
            update: later.update,
        }
    }
}

/// The control runner moved to a new epoch (a logout, Go's new `b.cc`): drop the map and every
/// installed peer (Go `resetForProfileChangeLocked`, `setNetMapLocked(nil)`), and withdraw the tunnel
/// and its DNS until the next [`Install`]. Published on the bus
/// behind every map of the old epoch, before the runner stops the old epoch's Tailnet-Lock task; an
/// authority that task commits before this lands is refused by the epoch guard (the shared epoch
/// moved first), so it never judges the old map again.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reset {
    /// The new epoch.
    pub(crate) epoch: ts_control::Epoch,
}

/// The control runner has blocked the tunnel (Go `enterStateLocked` for `NeedsLogin`): its key
/// expired, it began re-authenticating, or control removed the node. Published at once under
/// [`Env::tracker_input_order`](crate::Env::tracker_input_order), never held with a map.
///
/// It applies whatever its epoch: it can only withdraw, and the ordered stream puts it before the
/// [`Reset`] that ends its epoch, so a logout cannot leave the tunnel up.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Block {
    pub(crate) epoch: ts_control::Epoch,
}

impl Message<Install> for PeerTracker {
    type Reply = ();

    /// Install a map, then acknowledge it to the netmap cache with the peers it left installed.
    ///
    /// The peer tracker is this runtime's node backend: `NodeBackend` holds the installed peer
    /// set after expiry and the Tailnet-Lock filter. Go writes its netmap cache once
    /// `setNetMapLocked` has installed the netmap and from the views it installed
    /// (`ipn/ipnlocal/local.go:7907`, and `:2717` for deltas), so a frame is written only once it
    /// is applied here, and a peer this tracker rejected is not written at all. Maps arrive in the
    /// order control sent them, so they are acknowledged in that order.
    ///
    /// A map of another epoch than the control runner's is dropped whole, acknowledgement
    /// included, as Go drops a status whose client a logout replaced (`b.cc != c`,
    /// `local.go:1940`); the [`Reset`] behind it withdraws the old session's peers. Otherwise the
    /// order is: the user profiles and the self node, control's clock, the install (in place when
    /// the map allows it, else whole), the expiry timer, then the publication (`LegacyBits` decide
    /// what is published), then the acknowledgement. The acknowledgement carries the installed
    /// peer set and the frame's generation, and the cache's ordered worker serializes and writes
    /// the netmap: the tracker does not wait for a write, so a large netmap's write does not hold up
    /// the next map. [`FlushNetmapCache`] waits for the queued writes.
    async fn handle(&mut self, msg: Install, ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!(epoch = ?msg.epoch, open = ?msg.open, "installing a map");
        // The sideband writer holds the cell while it reads the epoch, so the cell is read before
        // the epoch is, never under it.
        let sample = *self.control_time.borrow();
        let now = local_now();
        let offset_before = self.expiry.clock_delta();
        let Some((admission, locked, in_place)) = self.install_in_epoch(&msg, sample, now) else {
            tracing::debug!("dropping a stale map or a map without a self node");
            if *self.epoch.borrow() == msg.epoch {
                self.unpublished_map = msg.update;
                self.publish_map_installed().await;
            }
            return;
        };
        self.unpublished_map = msg.update;
        // A map installed in place walks no set, and leaves disco state behind only for a row it
        // retired.
        if !in_place || !admission.deletions.is_empty() {
            self.prune_endpoint_disco();
        }
        self.warn_if_isolated(locked);
        // The map is installed, so its stamp is the verdict: this is the only way back from a block.
        // A backward step this install consumed is published too: `ControlTimeChanged` will not see it.
        let flipped = std::mem::replace(&mut self.blocked, msg.blocked) != msg.blocked
            || self.expiry.clock_delta() < offset_before;
        self.after_pass(admission, msg.legacy, now, ctx.actor_ref(), flipped)
            .await;
        self.publish_map_installed().await;

        if let Some(ack) = msg.cache_ack {
            ack.submit_installed_with_peers(self.installed_peer_ids())
                .await;
            self.last_cache_ack = Some(ack);
        }
    }
}

impl Message<Reset> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, msg: Reset, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!(epoch = ?msg.epoch, "dropping the installed map");
        // Whatever the runner's verdict: Go leaves an empty router and DNS configuration behind a
        // logout, until the next login has a netmap (v1.106.0 `ipn/ipnlocal/local.go:7194-7204,
        // 7491-7509,8890`). An install the tracker accepts is the only way back.
        let withdraws = !std::mem::replace(&mut self.blocked, true);
        let Admission { deletions, .. } = self.node.reset();
        if let Some(timer) = self.expiry_timer.take() {
            timer.abort();
        }
        // The socket also needs a snapshot when the retiring self node was silent
        // and there are no peer deletions to announce.
        let was_silent = self.silent_disco();
        self.self_node = None;
        self.user_profiles.clear();
        self.endpoint_disco.clear();
        self.map_epoch = None;
        // The settings of the old map go with it.
        let nothing = LegacyProjection::default().project(
            ts_control::SessionOpen::Fresh,
            &ts_control::FoldedMap::default(),
        );
        self.unpublished_map = Some(Arc::new(nothing));
        // The cache is not written for the empty map; its flush handle stays for shutdown.
        if withdraws || was_silent || !deletions.is_empty() {
            self.peer_watch.send_replace(self.status_peers());
            self.publish_peer_state(HashSet::default(), deletions, "logout withdrew the peers")
                .await;
        }
        self.publish_map_installed().await;
        // A logout before the first map leaves lookups queued for a map that will not come.
        self.service_pending_requests();
    }
}

impl Message<Block> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, msg: Block, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!(epoch = ?msg.epoch, "the tunnel is blocked");
        if !std::mem::replace(&mut self.blocked, true) {
            self.publish_peer_state(
                HashSet::default(),
                HashSet::default(),
                "withdrawing the tunnel",
            )
            .await;
        }
    }
}

impl PeerTracker {
    /// The control node ids of the peers this tracker has installed, which is what the netmap cache
    /// may hold.
    fn installed_peer_ids(&self) -> std::collections::BTreeSet<ts_control::NodeId> {
        self.node
            .peers()
            .peers()
            .values()
            .map(|node| node.id)
            .collect()
    }

    /// The synchronous part of an install: `None` when the control runner has left the map's
    /// epoch or the map lacks a self node. Otherwise the pass, lock state and in-place flag.
    /// The epoch cell's read lock is held from the check until the rows are written, so a logout's
    /// move to a new epoch (`ControlRunner::enter_epoch`, a synchronous write to that cell) waits
    /// for a pass already past its check, and the pass is ordered wholly before the logout or
    /// wholly after it: nothing of the old session is installed once the epoch moved, and an
    /// authority sampled under the lock is one of the map's epoch. The pass awaits nothing.
    fn install_in_epoch(
        &mut self,
        install: &Install,
        sample: Option<ts_control::ControlTimeSample>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<(Admission, bool, bool)> {
        let epoch_cell = self.epoch.clone();
        let epoch = epoch_cell.borrow();
        if *epoch != install.epoch {
            return None;
        }
        let (map, legacy) = (&install.map, install.legacy);

        // A metadata-only cache replay can still reach the other subscribers. Reject
        // it here before changing the epoch, profiles, clock, timer or cache.
        let self_node = map.self_node.as_deref()?;

        // The session's profile table. A continuing map whose table is the retained map's has none
        // to restate, and keeps it: the fold copies the table only for a frame that carries
        // profiles, and an opening map or a changed table replaces it, so an earlier session's
        // profile, groups included, never answers `WhoIs` for this one (Go builds each netmap's
        // profiles from its own map session, `map.go:674-685`).
        let unchanged = install.open == SessionOpen::Continuing
            && (self.node.map())
                .is_some_and(|held| Arc::ptr_eq(&held.user_profiles, &map.user_profiles));
        if !unchanged {
            self.user_profiles = map
                .user_profiles
                .iter()
                .map(|(&id, profile)| (id, (**profile).clone()))
                .collect();
        }
        // Remember the self node (its `silent-disco` rides every snapshot) when the map restated it.
        if legacy.node {
            self.self_node = map.self_node.as_deref().cloned();
        }

        // Control's clock before the install reads expiry (Go publishes `ControlTime` before it
        // builds the netmap, and judges expiry against the last one it received). The control runner
        // copies the latest sample to the cell before it publishes the map, so the cell holds the
        // map's sample or a later one, with the local time its frame arrived: the order the samples
        // arrived in decides, not their control times, which go back when control's clock steps
        // back. A sample of another epoch is not this map's; without one, the map's own replayed
        // time is judged against `now`.
        let clock_before = self.expiry.clock_delta();
        let delta = match sample {
            Some(sample) if sample.epoch == install.epoch => Some(
                self.expiry
                    .on_control_time(sample.control, sample.local_at_receive),
            ),
            _ => legacy
                .control_time
                .map(|control| self.expiry.on_control_time(control, now)),
        };
        self.share_clock_offset();
        if let Some(delta) = delta
            && !delta.is_zero()
        {
            tracing::debug!(
                delta_secs = delta.num_seconds(),
                "control's clock differs from ours; expiry is judged against control's time"
            );
        }

        // Go's incremental path (`tryHandleIncrementally`, `map.go:277-355`) is for a continuing
        // map that only patched peers. A new clock offset can put a peer the map did not restate
        // past its expiry, so a map that moved it is installed whole, as is one control switched
        // off the incremental path (`disable-delta-updates`, `map.go:278-280`).
        let incremental = install.open == SessionOpen::Continuing
            && legacy.rebuild_without_removal
            && !legacy.whole_netmap
            && self.expiry.clock_delta() == clock_before
            && !self_node.delta_updates_disabled();

        let authority = self.tka_authority_snapshot();
        let admit = AdmitCtx {
            authority: authority.as_ref(),
            clock: &self.expiry,
            local_now: now,
        };
        let mut hook = install_row(&mut self.endpoint_disco);
        let in_place = incremental
            .then(|| self.node.update_delta(map.clone(), &admit, &mut hook))
            .flatten();
        let (admission, in_place) = match in_place {
            Some(admission) => (admission, true),
            None => {
                let whole = self
                    .node
                    .install_with(map.clone(), &admit, &mut hook)
                    .ok()?;
                (whole, false)
            }
        };
        self.map_epoch = Some(install.epoch);
        Some((admission, authority.is_some(), in_place))
    }

    /// Put the expiry manager's clock offset where the dataplane reads it, before any snapshot the
    /// offset affects is published.
    fn share_clock_offset(&self) {
        let offset = self.expiry.clock_delta();
        (self.env.clock_offset).send_if_modified(|held| std::mem::replace(held, offset) != offset);
    }

    /// Isolation diagnostic: an ACTIVE lock that authorized none of the map's peers leaves this node
    /// with no peers — surface it loudly so a self-lockout (vs an attack) is diagnosable.
    /// `authority_active` means a real keyed lock (the empty-keyset brick-guard admits all, so it
    /// never reaches here with zero installed).
    fn warn_if_isolated(&self, authority_active: bool) {
        let offered = self.node.map().map_or(0, |map| map.peers.len());
        if authority_active && offered > 0 && self.node.peers().peers().is_empty() {
            tracing::error!(
                offered,
                "TKA: active lock authorized ZERO of the offered peers; node is isolated \
                 (verify the lock state, or disable tailnet lock to recover)"
            );
        }
    }

    /// What follows an install: the expiry timer is aimed at the soonest expiry the pass found (Go `setControlClientStatusLocked`, which stops
    /// the old timer and starts a new one on every netmap), then the publication, by the rule the
    /// tracker has always had for a map ([`LegacyBits`]).
    async fn after_pass(
        &mut self,
        admission: Admission,
        legacy: LegacyBits,
        now: chrono::DateTime<chrono::Utc>,
        slf: &ActorRef<Self>,
        flipped: bool,
    ) {
        self.arm_expiry_timer(admission.next_expiry, now, slf);

        let Admission {
            upserts, deletions, ..
        } = admission;
        tracing::debug!(
            n_upsert = upserts.len(),
            n_delete = deletions.len(),
            peer_count = self.node.peers().peers().len(),
            "new peer state"
        );
        let first_map = !self.seen_state_update;
        let changed = !upserts.is_empty() || !deletions.is_empty();

        if !legacy.peers {
            // Control omits an empty `Peers` (Go tailcfg/tailcfg.go:2073-2080), so a first
            // self-only map normally establishes an empty peer set.
            if legacy.node && first_map {
                // A replay under another key still advances the watch, but cannot answer
                // lookups or establish that a peer was withdrawn. Wait for the first live map.
                if legacy.cached_key_mismatch {
                    // Go v1.106.0 ipn/ipnlocal/local.go:7828 applies the self node's
                    // silent-disco knob independently of peer admission. Send the
                    // snapshot without marking the peer set known.
                    self.peer_watch.send_replace(self.status_peers());
                    self.publish_peer_state(upserts, deletions, "publishing cached self settings")
                        .await;
                    return;
                }
                self.service_pending_requests();
                self.peer_watch.send_replace(self.status_peers());
            }
            // The refreshed snapshot, if the pass changed the netmap, so watchers (and `GetStatus`)
            // see it.
            if changed || flipped {
                self.service_pending_requests();
                self.peer_watch.send_replace(self.status_peers());
                self.publish_peer_state(upserts, deletions, "publishing expiry-only peer state")
                    .await;
            }
            return;
        }

        self.service_pending_requests();

        // Publish the latest peer snapshot to netmap watchers, for every installed map, as Go
        // notifies its watchers of every full netmap (`local.go:2198-2224`). `send_replace` keeps
        // the receiver's value current even when there are no subscribers, so a late subscriber
        // sees fresh state.
        self.peer_watch.send_replace(self.status_peers());

        // One that changed no peer and carried no new self node (whose attributes ride the
        // snapshot) has no peer change for the bus.
        if !changed && !legacy.node && !first_map && !flipped {
            return;
        }
        self.publish_peer_state(upserts, deletions, "publishing peer state update")
            .await;
    }

    /// Announce the map being installed, unless a snapshot already carried it.
    async fn publish_map_installed(&mut self) {
        if let Some(map) = self.unpublished_map.take()
            && let Err(e) = self.env.publish(MapInstalled(map)).await
        {
            tracing::error!(error = %e, "announcing an installed map");
        }
    }

    /// Publish the installed peers on the bus with the ids a pass changed.
    async fn publish_peer_state(
        &mut self,
        upserts: HashSet<PeerId>,
        deletions: HashSet<PeerId>,
        what: &str,
    ) {
        let mut state = self.peer_state(upserts, deletions);
        state.map = self.unpublished_map.take();
        if let Err(e) = self.env.publish(Arc::new(state)).await {
            tracing::error!(error = %e, "{what}");
        }
    }

    /// The installed peers as a snapshot, stamped with whether the tunnel is blocked and the key of
    /// the map's self node. Every snapshot the tracker publishes is built here.
    fn peer_state(&mut self, upserts: HashSet<PeerId>, deletions: HashSet<PeerId>) -> PeerState {
        self.snapshot += 1;
        PeerState {
            upserts,
            deletions,
            peers: Arc::new(self.node.peers().as_snapshot(self.snapshot)),
            silent_disco: self.silent_disco(),
            withdrawn: self.blocked,
            map: None,
            self_key: (self.node.map())
                .and_then(|map| map.self_node.as_deref())
                .map(|node| node.node_key),
        }
    }

    /// Judge the installed map again under the authority now, unless there is none or the
    /// control runner has left its epoch; returns the pass and whether a lock is in force. Not
    /// `async`: it holds the epoch cell's read lock from its check until the map is judged.
    fn readmit(&mut self, now: chrono::DateTime<chrono::Utc>) -> Option<(Admission, bool)> {
        let map_epoch = self.map_epoch?;
        let epoch_cell = self.epoch.clone();
        let epoch = epoch_cell.borrow();
        if *epoch != map_epoch {
            return None;
        }
        let authority = self.tka_authority_snapshot();
        let admission = self.node.readmit_with(
            &AdmitCtx {
                authority: authority.as_ref(),
                clock: &self.expiry,
                local_now: now,
            },
            &mut install_row(&mut self.endpoint_disco),
        );
        drop(epoch);
        Some((admission, authority.is_some()))
    }

    /// [`refilter`](Self::refilter)'s pass over the installed rows, unless there is no map or the
    /// control runner has left its epoch; returns the pass and whether a lock is in force. Not
    /// `async`: it holds the epoch cell's read lock from its check until the rows are judged, as
    /// [`readmit`](Self::readmit) does.
    fn refilter_in_epoch(
        &mut self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<(Admission, bool)> {
        let map_epoch = self.map_epoch?;
        let epoch_cell = self.epoch.clone();
        let epoch = epoch_cell.borrow();
        if *epoch != map_epoch {
            return None;
        }
        let authority = self.tka_authority_snapshot();
        let admission = self.node.refilter_expiry_with(
            &AdmitCtx {
                authority: authority.as_ref(),
                clock: &self.expiry,
                local_now: now,
            },
            &mut install_row(&mut self.endpoint_disco),
        );
        drop(epoch);
        Some((admission, authority.is_some()))
    }

    /// With no pending authority change, the timer and clock judge only installed rows (Go
    /// `handleNetmapExpiry`, `local.go:2255-2270`): a peer whose key expired is flagged, and under a
    /// lock leaves. It re-aims the timer at the next expiry after this one, whether or not anything
    /// changed: a timer that fired early (clock skew, or the slack) must not be the last one armed.
    ///
    /// Like an authority change, it judges only while the control runner is still in the
    /// installed map's epoch: between a logout's move to a new epoch and the [`Reset`] the runner
    /// publishes behind it, the authority cell can already hold one the stopped sync committed, and
    /// the old map is not judged under it. The `Reset` that follows withdraws the map and stops
    /// the timer.
    async fn refilter(&mut self, slf: &ActorRef<Self>) {
        let now = local_now();
        let installed = self.installed_peer_ids();
        let Some((admission, locked)) = self.refilter_in_epoch(now) else {
            return;
        };
        self.prune_endpoint_disco();
        self.warn_if_isolated(locked);
        self.arm_expiry_timer(admission.next_expiry, now, slf);

        let Admission {
            upserts, deletions, ..
        } = admission;
        if upserts.is_empty() && deletions.is_empty() {
            return;
        }

        // A newly expired peer lost its endpoints, its DERP home and its node key, so the
        // dataplane, route updater and source filter all have to see the new snapshot — the same
        // publish an install does after a peer set changes.
        self.service_pending_requests();
        self.peer_watch.send_replace(self.status_peers());
        self.publish_peer_state(
            upserts,
            deletions,
            "publishing peer state after a peer key expired",
        )
        .await;

        // A pass that changed which peers are installed changes what the netmap cache may hold, as
        // an authority change does: Go writes the netmap the timer installed. A peer that only got
        // flagged keeps its id, and the cache keeps it. The cache's ordered worker writes it, so the
        // tracker does not wait for the disk.
        if let Some(ack) = &self.last_cache_ack {
            let now_installed = self.installed_peer_ids();
            if now_installed != installed {
                ack.submit_installed_peers_changed(now_installed);
            }
        }
    }
}

impl Message<PeerDiscoKeyAdvertisement> for PeerTracker {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: PeerDiscoKeyAdvertisement,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if !self.learn_disco_key(msg.peer, msg.key) {
            return;
        }

        // The key changed, so republish: the direct-path machinery resolves a peer's disco key out
        // of the published `PeerState` snapshot (`direct::DiscoPeerLookup`), which is the whole
        // point of learning it — it is what lets disco reach this peer without waiting for a
        // netmap update. Go does the equivalent by writing the key straight into the magicsock
        // endpoint and re-keying its peer map.
        self.peer_watch.send_replace(self.status_peers());

        let state = self.peer_state(HashSet::from_iter([msg.peer]), HashSet::default());
        if let Err(e) = self.env.publish(Arc::new(state)).await {
            tracing::error!(error = %e, "publishing peer state after a TSMP disco-key advertisement");
        }
    }
}

impl Message<DiscoKeyObserved> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, msg: DiscoKeyObserved, _ctx: &mut Context<Self, Self::Reply>) {
        if !self.observe_disco_key(msg.peer, msg.key) {
            return;
        }

        // The active key moved, so republish. This is the *same* channel a TSMP advertisement and a
        // netmap disco-key change use, and it is what makes the direct manager invalidate the
        // trusted path built under the old key: it diffs consecutive snapshots
        // (`direct::disco_key_rotations`) and calls `MagicSock::changed_active_disco` — this fork's
        // `endpoint.changedActiveDiscoLocked`, which Go likewise reaches from
        // `checkAndUpdateDiscoKey`. Keeping the switch and the invalidation on one path is why the
        // switch is done here rather than on the packet path that spotted it.
        self.peer_watch.send_replace(self.status_peers());

        let state = self.peer_state(HashSet::from_iter([msg.peer]), HashSet::default());
        if let Err(e) = self.env.publish(Arc::new(state)).await {
            tracing::error!(error = %e, "publishing peer state after a disco active-key switch");
        }
    }
}

/// Internal self-message: the armed expiry timer fired — the soonest key expiry the peer set knew
/// about has now passed, so expiry must be re-evaluated.
///
/// This is the whole point of the timer (Go `LocalBackend.nmExpiryTimer` →
/// `handleNetmapExpiry`): without it a peer whose key expires between two netmaps stays fully
/// configured — endpoints, DERP home, live node key — until control happens to send another
/// response, which on a steady map poll may be a long time.
///
/// Upstream `0640312e5` had to fix this path, because the timer there closed over the netmap
/// captured when it was armed and reinstalling that stale copy rolled back any delta that arrived
/// meanwhile; the fix re-reads live peer state before reinstalling. Here the pass reads the peer db
/// — the live state — directly, so there is no captured copy to roll anything back.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExpiryTimerFired;

impl Message<ExpiryTimerFired> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, _msg: ExpiryTimerFired, ctx: &mut Context<Self, Self::Reply>) {
        self.refilter(ctx.actor_ref()).await;
    }
}

/// The control-time cell changed: control's clock, sampled when its frame arrived (Go
/// `onControlTime`, `expiry.go:65`). Every
/// expiry comparison is made against control's time, so a node with a skewed clock neither
/// expires peers early nor misses that they expired. When the offset moves, expiry is
/// re-evaluated now and the timer re-aimed, as the timer firing does.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ControlTimeChanged;

impl Message<ControlTimeChanged> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, _msg: ControlTimeChanged, ctx: &mut Context<Self, Self::Reply>) {
        // The cell's value now, not when the change was noticed: the control runner clears it at
        // a logout, so a sample from before the logout is never applied after it. Only a sample of
        // the installed map's epoch is: the order the tracker's own messages arrive in decides
        // what a sample belongs to.
        let Some(sample) = *self.control_time.borrow() else {
            return;
        };
        // The offset is changed under the epoch cell's read lock, as an install is: between a
        // logout's move to a new epoch and its `Reset`, a sample of the old epoch is not applied,
        // so its offset cannot reach the next session's first map.
        let moved = {
            let epoch = self.epoch.clone();
            let epoch = epoch.borrow();
            if Some(sample.epoch) != self.map_epoch || sample.epoch != *epoch {
                return;
            }
            let before = self.expiry.clock_delta();
            let delta = self
                .expiry
                .on_control_time(sample.control, sample.local_at_receive);
            (delta != before).then_some((delta, delta < before))
        };
        let Some((delta, backward)) = moved else {
            return;
        };
        self.share_clock_offset();
        tracing::debug!(
            delta_secs = delta.num_seconds(),
            "control's clock differs from ours; expiry is judged against control's time"
        );
        self.refilter(ctx.actor_ref()).await;
        if backward {
            // An empty snapshot has the dataplane judge its refused claims again.
            self.publish_peer_state(HashSet::default(), HashSet::default(), "re-judging claims")
                .await;
        }
    }
}

/// Internal self-message: the Tailnet-Lock enforcement-authority cell changed — the control runner
/// installed a freshly-synced [`Authority`](ts_tka::Authority) after a `/machine/tka/sync`, or
/// cleared it because the lock was disabled. Sent by the watch task
/// [`on_start`](kameo::Actor::on_start) spawns, so the installed map is judged again the moment
/// enforcement changes instead of at whatever later map happens to arrive.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TkaAuthorityChanged;

impl Message<TkaAuthorityChanged> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, _msg: TkaAuthorityChanged, ctx: &mut Context<Self, Self::Reply>) {
        // The whole installed map, judged under the authority just synced, as Go filters the netmap
        // it holds with it: a peer the new authority signs comes back, one it does not leaves.
        // After a logout there is no map; and the map is judged only while the control runner is
        // still in its epoch. The pass holds the epoch cell's read lock from its check until the
        // map is judged, so a logout's move to a new epoch (`ControlRunner::enter_epoch`, a
        // synchronous write to that cell) waits for a pass already past its check, at most one
        // admission's work, and the pass is ordered wholly before the logout or wholly after it.
        // The logout moves the epoch before it publishes any authority, so the authority the map is
        // judged under, sampled under that lock, is one of the map's epoch. The pass awaits nothing,
        // so the lock is never held across a suspension.
        let now = local_now();
        let Some((admission, locked)) = self.readmit(now) else {
            return;
        };
        self.prune_endpoint_disco();
        self.warn_if_isolated(locked);
        // A peer the new authority admitted may now hold the soonest key expiry, so the timer is
        // aimed again at the same instant, as after every install.
        self.arm_expiry_timer(admission.next_expiry, now, ctx.actor_ref());

        // An evicted peer must lose its data path, not just its db row, so republish the snapshot
        // the `Arc<PeerState>` subscribers (route updater, source filter, dataplane) resolve
        // against. Published before the cache rewrite below, so the eviction does not wait on cache
        // I/O.
        let Admission {
            upserts, deletions, ..
        } = admission;
        if !upserts.is_empty() || !deletions.is_empty() {
            self.peer_watch.send_replace(self.status_peers());
            self.publish_peer_state(
                upserts,
                deletions,
                "publishing peer state after a TKA authority change",
            )
            .await;
        }

        // The netmap cache must not keep a peer this tracker just evicted. Go never has to do this:
        // it syncs the authority and filters the netmap before installing it, and so before writing
        // it (`tkaSyncIfNeeded`, then `tkaFilterNetmapLocked`, `local.go:2106-2131`). The control
        // runner tried to remove the cache before it published the authority
        // (`control_runner::enforce_tka_authority`; a failed removal is tried again by the next
        // discard), so the peers kept are reported even when none was evicted: that writes the
        // cache again. Without a live acknowledgement yet (a cold
        // start's peers came from the cache) the next installed map writes it.
        if let Some(ack) = &self.last_cache_ack {
            ack.submit_installed_peers_changed(self.installed_peer_ids());
        }
    }
}

/// Wait until the netmap cache's ordered worker has performed every operation the peer tracker
/// handed it, so the cache on disk matches the netmap installed last. Sent by the
/// runtime's teardown once the actors that feed the
/// tracker have stopped: a queued write or removal is lost when the Tokio runtime ends, and the next
/// cold start would replay an older netmap, one that may still hold a removed peer.
#[derive(Debug, Clone, Copy)]
pub struct FlushNetmapCache;

impl Message<FlushNetmapCache> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, _msg: FlushNetmapCache, _ctx: &mut Context<Self, Self::Reply>) {
        if let Some(ack) = &self.last_cache_ack {
            ack.flush().await;
        }
    }
}

/// Ask the peer tracker to re-broadcast its current peer snapshot on the bus, without any peer
/// change. Sent after a runtime preference change so the route updater and source filter (both
/// `Arc<PeerState>` subscribers) re-resolve against the new value immediately, rather than waiting
/// for the next netmap update: `Device::set_exit_node` (new exit-node selector) and
/// `Device::set_accept_routes` (new accept-routes flag) both send it.
#[derive(Debug, Clone, Copy)]
pub struct RepublishState;

impl Message<RepublishState> for PeerTracker {
    type Reply = Result<(), crate::Error>;

    async fn handle(
        &mut self,
        _msg: RepublishState,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // An empty upsert/deletion set: this is a re-broadcast of the unchanged peer set, not a
        // delta. Subscribers recompute their routes/filters against the current peers and the
        // (just-updated) runtime preferences (exit-node selector, accept-routes flag).
        let state = self.peer_state(HashSet::default(), HashSet::default());
        if let Err(e) = self.env.publish(Arc::new(state)).await {
            tracing::error!(error = %e, "re-publishing peer state after a runtime preference change");
            return Err(e);
        }
        Ok(())
    }
}

impl PeerTracker {
    /// Learn a peer's disco key from a TSMP disco-key advertisement, returning whether the
    /// advertisement was applied.
    ///
    /// Go [`magicsock.Conn.HandleDiscoKeyAdvertisement`], reduced to the state this fork keeps:
    /// Go stores the learned key on the magicsock endpoint and re-keys its peer map, whereas here
    /// the peer db's `disco_key` (and its disco index) *is* the live lookup every direct-path
    /// consumer reads. The key is recorded in the peer's [`EndpointDisco`] TSMP slot — never on top
    /// of control's — and the peer db then carries whichever of the two is active, so the next
    /// netmap cannot silently undo it ([`install_row`]).
    ///
    /// The three refusals are Go's, in Go's order:
    ///
    /// 1. **A zero key is never learned.** Go checks it twice — `tstun` publishes only
    ///    `if !Key.IsZero()`, and `HandleDiscoKeyAdvertisement` rejects it again. The dataplane
    ///    already dropped it here too; this is the second check, kept because the cost of getting
    ///    it wrong is a peer bound to an unusable key.
    /// 2. **An unknown peer is ignored** (Go: "endpoint not found for node"). An advertisement
    ///    never creates a peer — only control does — so one that arrives before or after the
    ///    peer's netmap entry is a no-op, exactly like a `PeersChangedPatch` for an unknown node.
    /// 3. **An unchanged key is a no-op**, so a peer re-advertising the key we already hold costs
    ///    no upsert and no republish (Go counts this as
    ///    `magicsock_tsmp_disco_key_advertisement_unchanged` and returns). "Unchanged" is measured
    ///    against the **TSMP-learned** key (Go compares `epDisco.keyFromTSMP()`), NOT against the
    ///    effective one: an advertisement that merely restates what control already told us is new
    ///    information — it is the peer itself confirming the key — so it is recorded as the active
    ///    TSMP key and survives control later dropping or contradicting it.
    ///
    /// The tailnet-lock gate is deliberately *not* re-run: unlike a `PeersChangedPatch`, an
    /// advertisement cannot touch the node key or its TKA signature — only the disco key — so the
    /// peer-trust decision that admitted this node is unchanged by definition.
    ///
    /// [`magicsock.Conn.HandleDiscoKeyAdvertisement`]: https://github.com/tailscale/tailscale/blob/49e148c4a30b4f8098f69468fd27a7021d85ea02/wgengine/magicsock/magicsock.go
    fn learn_disco_key(&mut self, peer: PeerId, key: DiscoPublicKey) -> bool {
        if disco_key_is_zero(&key) {
            tracing::debug!(?peer, "TSMP-advertised disco key is the zero key; ignoring");
            return false;
        }

        let Some((id, existing)) = self.node.peers().get(&peer) else {
            tracing::debug!(
                ?peer,
                "TSMP disco-key advertisement for unknown peer; ignoring"
            );
            return false;
        };

        if self
            .endpoint_disco
            .get(&id)
            .and_then(EndpointDisco::key_from_tsmp)
            == Some(key)
        {
            tracing::trace!(?peer, "TSMP-advertised disco key is unchanged");
            return false;
        }

        let stable_id = existing.stable_id.clone();
        let disco = self.endpoint_disco.entry(id).or_default();
        disco.update_from_tsmp(Some(key));
        let disco = *disco;
        self.store_disco(id, disco);

        tracing::info!(
            ?peer,
            ?stable_id,
            %key,
            "learned peer disco key from a TSMP advertisement"
        );

        true
    }

    /// Write a peer's resolved disco state onto the peer db.
    ///
    /// The node lands carrying the **effective** key ([`EndpointDisco::key`]), which is what the
    /// disco index — and so every *send* path — resolves against, and the peer's other known key
    /// (if any) is registered as its inactive ingress key so a frame arriving under it still
    /// attributes to this peer ([`PeerDb::peer_by_known_disco_key`]).
    ///
    /// Every disco-key writer on a stored peer goes through here — a TSMP advertisement, and an
    /// active-slot switch on receive — and a control install writes both keys from one
    /// [`EndpointDisco`] with its row ([`install_row`]), so the two cannot drift apart
    /// on which key is which.
    fn store_disco(&mut self, id: PeerId, disco: EndpointDisco) {
        self.node.store_disco(id, disco.key(), disco.inactive_key());
    }

    /// Apply the sender key of an inbound disco frame to this peer's two-slot disco state — the
    /// `ts_runtime` half of Go [`endpoint.checkAndUpdateDiscoKey`].
    ///
    /// A peer mid-rotation keeps sending disco under the key it has not yet switched away from.
    /// Upstream accepts either of the two keys it knows for the peer and, when the one received is
    /// the currently-inactive one, makes it active: receiving under a key is proof of what the peer
    /// is using, and is stronger evidence than what control last said. Without this a rotation
    /// costs the peer its direct path until control catches up or the peer re-advertises.
    ///
    /// Returns whether the active key changed, so the caller can republish — which is how the
    /// direct manager learns to invalidate the trusted path built under the old key (Go's
    /// `changedActiveDiscoLocked`, reached here through the same snapshot diff every other
    /// disco-key transition uses).
    ///
    /// The refusals, all of which leave the peer db untouched:
    ///
    /// 1. **An unknown peer**, exactly as for a TSMP advertisement.
    /// 2. **A peer with no disco key material at all** (Go: `epDisco == nil` ⇒ `false`).
    /// 3. **A key belonging to neither slot.** This is the one that carries the security value:
    ///    a peer must not be able to move itself onto a key nobody told us about, so a third key
    ///    is refused even though the frame that carried it opened correctly.
    ///
    /// [`endpoint.checkAndUpdateDiscoKey`]: https://github.com/tailscale/tailscale/blob/9ea7cba44591e0cd840c6c94d23274dd222059bf/wgengine/magicsock/endpoint.go
    fn observe_disco_key(&mut self, peer: PeerId, key: DiscoPublicKey) -> bool {
        let Some((id, existing)) = self.node.peers().get(&peer) else {
            tracing::debug!(?peer, "disco received for an unknown peer; ignoring");
            return false;
        };

        let stable_id = existing.stable_id.clone();
        let Some(disco) = self.endpoint_disco.get_mut(&id) else {
            // Go's `epDisco == nil`: the peer has no key from either source, so there is nothing
            // this key could match and nothing to switch to.
            tracing::debug!(
                ?peer,
                "disco received for a peer with no known disco key; ignoring"
            );
            return false;
        };

        let Some(changed) = disco.check_and_update(key) else {
            tracing::debug!(
                ?peer,
                %key,
                "refusing disco under a key that is neither of the peer's known disco keys"
            );
            return false;
        };

        if !changed {
            return false;
        }

        let disco = *disco;
        self.store_disco(id, disco);

        tracing::info!(
            ?peer,
            ?stable_id,
            %key,
            "peer is sending disco under its other known key; making that key active"
        );

        true
    }

    /// Drop [`EndpointDisco`] state for peers the peer db no longer holds.
    ///
    /// Go gets this for free: the two keys live on the magicsock `endpoint`, which magicsock
    /// deletes when the peer leaves the netmap — and a peer that rotates its node key gets a
    /// brand-new endpoint, so a TSMP-learned key is not carried across a rotation. Here the state
    /// is a side table, so every control update prunes it to get the same lifetime.
    fn prune_endpoint_disco(&mut self) {
        if self.endpoint_disco.is_empty() {
            return;
        }

        let peers = self.node.peers().peers();
        self.endpoint_disco.retain(|id, _| peers.contains_key(id));
    }

    /// Whether control has asked this node to stop heartbeating its peers — the `silent-disco`
    /// attribute on the self node, published with every [`PeerState`] snapshot.
    ///
    /// Read off the self node this tracker last saw, which is the one the current response
    /// refreshed, so an attribute control grants takes effect on the netmap that granted it (the
    /// timing `delta_updates_disabled` already has here). No self node yet ⇒ `false` ⇒ the existing
    /// heartbeat cadence, which is the safe default: the cost of heartbeating a node control wanted
    /// quiet is a ping every 2s, while the cost of going quiet on a guess is a direct path falling
    /// back to DERP.
    fn silent_disco(&self) -> bool {
        self.self_node.as_ref().is_some_and(Node::silent_disco)
    }

    /// Stop the armed expiry timer and arm a new one at `next`, the soonest future key expiry a pass
    /// found (Go `setControlClientStatusLocked`'s `nmExpiryTimer` block): [`Admission::next_expiry`],
    /// which reads the expiries of the map's rows and the self node before the Tailnet-Lock filter
    /// (`local.go:1983`, the filter at `:2131`), so a peer the lock keeps out can still wake the
    /// timer: its expiry can make another peer admissible (a rotation successor that expires gives
    /// its predecessor back, on the next map or authority change).
    ///
    /// No future expiry (every peer tagged or already flagged, and no self expiry) leaves no timer
    /// armed; the next netmap re-decides. The delay carries upstream's
    /// [`EXPIRY_TIMER_SLACK_SECS`](ts_control::EXPIRY_TIMER_SLACK_SECS) of slack so the key is
    /// unambiguously past its expiry by the time the pass runs.
    ///
    /// The old timer is **aborted**, which is this fork's version of Go's `numClientStatusCalls`
    /// generation check: a task that has already been dropped cannot deliver a stale wake-up. The
    /// spawned task holds only a `WeakActorRef`, so it can never keep the tracker's mailbox alive
    /// past shutdown.
    fn arm_expiry_timer(
        &mut self,
        next: Option<chrono::DateTime<chrono::Utc>>,
        now: chrono::DateTime<chrono::Utc>,
        slf: &ActorRef<Self>,
    ) {
        if let Some(timer) = self.expiry_timer.take() {
            timer.abort();
        }
        let Some(next) = next else {
            return;
        };

        let delay = (next - now) + chrono::TimeDelta::seconds(ts_control::EXPIRY_TIMER_SLACK_SECS);
        // `next` is never before `now` (the expiry manager floors it), so the conversion holds; a
        // negative delta would only mean "fire immediately", which is also the safe reading.
        let delay = delay.to_std().unwrap_or(std::time::Duration::ZERO);

        tracing::debug!(
            delay_secs = delay.as_secs(),
            "arming the netmap expiry timer for the next node-key expiry"
        );

        let notify = slf.downgrade();
        self.expiry_timer = Some(tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let Some(tracker) = notify.upgrade() else {
                return; // the peer tracker is gone; nothing left to re-evaluate
            };
            if let Err(e) = tracker.tell(ExpiryTimerFired).await {
                tracing::debug!(error = %e, "peer tracker stopped before the expiry timer fired");
            }
        }));
    }
}

/// Test-only adapters over the tracker's one installer, so the tests that build a tracker, seed its
/// rows and install whole peer sets keep their shape: they install through the same hooked
/// [`NodeBackend`] path every pass takes.
#[cfg(test)]
impl PeerTracker {
    /// The stable ids of `peers` this tracker installs from one full map under `authority`: the
    /// one admission a cold start's replayed peers get (expiry first, then the Tailnet-Lock pass).
    pub(crate) fn admitted_for_test(
        authority: Option<ts_tka::Authority>,
        peers: Vec<Node>,
    ) -> Vec<String> {
        let (mut tracker, _tka_tx) = Self::for_test(tka_tests::test_env(), authority);
        let ids: Vec<_> = peers.iter().map(|p| p.stable_id.clone()).collect();
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(peers), local_now());
        ids.into_iter()
            .filter(|id| tracker.peer_db().get(id).is_some())
            .map(|id| id.0)
            .collect()
    }

    /// Test-only constructor: build a [`PeerTracker`] with a chosen initial TKA authority without
    /// going through the actor `on_start` path. Returns the tracker plus the **`watch::Sender`** for
    /// its enforcement-authority cell, so a test can drive the exact enable/disable transitions the
    /// control runner drives at runtime (`tx.send_replace(Some(..))` ⇒ enforce, `tx.send_replace(None)`
    /// ⇒ clear). The initial `Some` exercises the fail-closed chokepoint
    /// ([`tka_admits`](Self::tka_admits)); `None` is the no-lock admit-all path. The returned sender
    /// must be kept alive for the tracker to read updated values.
    fn for_test(
        env: Env,
        tka_authority: Option<ts_tka::Authority>,
    ) -> (Self, watch::Sender<Option<Arc<ts_tka::Authority>>>) {
        let (peer_watch, _) = watch::channel(Vec::new());
        let (tka_tx, tka_rx) = watch::channel(tka_authority.map(Arc::new));
        let tracker = Self {
            node: NodeBackend::default(),
            map_epoch: None,
            epoch: watch::channel(ts_control::Epoch::initial()).1,
            seen_state_update: false,
            pending_requests: Vec::new(),
            peer_watch,
            user_profiles: HashMap::new(),
            endpoint_disco: HashMap::new(),
            tka_authority: tka_rx,
            expiry: ExpiryManager::new(),
            control_time: watch::channel(None).1,
            self_node: None,
            expiry_timer: None,
            last_cache_ack: None,
            unpublished_map: None,
            snapshot: 0,
            blocked: false,
            env,
        };
        (tracker, tka_tx)
    }

    /// The installed rows.
    fn peer_db(&self) -> &PeerDb {
        self.node.peers()
    }

    /// The installed rows, to seed them.
    fn peer_db_mut(&mut self) -> &mut PeerDb {
        self.node.peers_mut()
    }

    /// The self node of a map built from rows alone: no expiry, no attributes.
    fn default_self() -> Arc<Node> {
        Arc::new(tka_tests::peer_node("self", [0xee; 32], Vec::new()))
    }

    /// `rows` as a map's peers, by control ID: a structural translation, with no judgement. A map
    /// has one row per ID, so a fixture must give each row its own.
    fn peer_map(rows: &[Node]) -> ts_control::PeerMap {
        let peers: ts_control::PeerMap = Arc::new(
            rows.iter()
                .map(|row| (row.id, Arc::new(row.clone())))
                .collect(),
        );
        assert_eq!(peers.len(), rows.len(), "a fixture repeats a control ID");
        peers
    }

    /// Install a whole peer set ([`PeerUpdate`](ts_control::PeerUpdate) `Full` or `Rebuild`): a map
    /// of those rows, with the retained map's self node or a default one, through
    /// [`NodeBackend::install_with`] under the live authority, at `now`. A `Delta` is not a whole
    /// set and changes nothing. Returns `(upserts, deletions)`.
    fn apply_peer_update(
        &mut self,
        peer_update: &ts_control::PeerUpdate,
        now: chrono::DateTime<chrono::Utc>,
    ) -> (HashSet<PeerId>, HashSet<PeerId>) {
        let peers = match peer_update {
            ts_control::PeerUpdate::Full(rows) => Self::peer_map(rows),
            ts_control::PeerUpdate::Rebuild { all, .. } => all.clone(),
            ts_control::PeerUpdate::Delta { .. } => return Default::default(),
        };
        let admission = self.install_peers(peers, None, now);
        (admission.upserts, admission.deletions)
    }

    /// Install `peers` as the map (see [`apply_peer_update`](Self::apply_peer_update)); `self_node`
    /// replaces the retained self node when given.
    fn install_peers(
        &mut self,
        peers: ts_control::PeerMap,
        self_node: Option<Arc<Node>>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Admission {
        let self_node = self_node
            .or_else(|| self.node.map().and_then(|map| map.self_node.clone()))
            .unwrap_or_else(Self::default_self);
        let map = Arc::new(FoldedMap {
            self_node: Some(self_node),
            peers,
            ..FoldedMap::default()
        });
        let authority = self.tka_authority_snapshot();
        let admission = self
            .node
            .install_with(
                map,
                &AdmitCtx {
                    authority: authority.as_ref(),
                    clock: &self.expiry,
                    local_now: now,
                },
                &mut install_row(&mut self.endpoint_disco),
            )
            .expect("a self node");
        self.map_epoch = Some(*self.epoch.borrow());
        self.prune_endpoint_disco();
        self.warn_if_isolated(authority.is_some());
        admission
    }

    /// The disco key control last gave us for `peer` — Go `endpointDisco.keyFromControl()`.
    fn control_disco_key(&self, peer: PeerId) -> Option<DiscoPublicKey> {
        self.endpoint_disco
            .get(&peer)
            .and_then(EndpointDisco::key_from_control)
    }

    /// The authority-change pass at `now` ([`TkaAuthorityChanged`]): `None` without a map or after
    /// the control runner left its epoch, else the ids the pass upserted and deleted.
    fn readmit_candidate(
        &mut self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<(HashSet<PeerId>, HashSet<PeerId>)> {
        let (admission, _) = self.readmit(now)?;
        self.prune_endpoint_disco();
        Some((admission.upserts, admission.deletions))
    }

    /// The authority-change pass now, returning the ids it deleted.
    fn tka_reevaluate_peer_db(&mut self) -> HashSet<PeerId> {
        self.readmit_candidate(local_now())
            .map(|(_, deletions)| deletions)
            .unwrap_or_default()
    }

    /// The expiry pass over the installed rows at `now`, returning the ids it changed.
    fn reevaluate_expiry(&mut self, now: chrono::DateTime<chrono::Utc>) -> HashSet<PeerId> {
        let authority = self.tka_authority_snapshot();
        let admission = self.node.refilter_expiry_with(
            &AdmitCtx {
                authority: authority.as_ref(),
                clock: &self.expiry,
                local_now: now,
            },
            &mut install_row(&mut self.endpoint_disco),
        );
        self.prune_endpoint_disco();
        admission.upserts
    }
}

/// Test-only: a `StateUpdate` told to the tracker (it subscribes to none) installs as the control runner's
/// map for it would: the one `Install` path, whole (`Fresh`), and no admission of its own. The
/// update's whole peer set (`Full` or `Rebuild`) is the map's peers; an update without one restates
/// the retained map's. The self node is the update's, or the retained map's, or a default one; a
/// `Full` set replaces the profile table, any other update adds to it.
#[cfg(test)]
impl Message<Arc<ts_control::StateUpdate>> for PeerTracker {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let epoch = *self.epoch.borrow();
        let peers = match &msg.peer_update {
            Some(ts_control::PeerUpdate::Full(rows)) => Some(Self::peer_map(rows)),
            Some(ts_control::PeerUpdate::Rebuild { all, .. }) => Some(all.clone()),
            _ => None,
        };
        let legacy = LegacyBits {
            peers: peers.is_some(),
            ..LegacyBits::of(&msg)
        };
        // The runner installs a map for every frame: one that sets no peers restates the retained
        // map's, and the first one, with none retained, is empty.
        let peers = peers.unwrap_or_else(|| {
            self.node
                .map()
                .map(|map| map.peers.clone())
                .unwrap_or_default()
        });
        let mut profiles = match msg.peer_update {
            Some(ts_control::PeerUpdate::Full(_)) => HashMap::new(),
            _ => self.user_profiles.clone(),
        };
        profiles.extend(msg.user_profiles.iter().map(|p| (p.id, p.clone())));
        let self_node = msg.node.clone().map(Arc::new);

        let cache_ack = msg.netmap_cache.clone();
        let self_node = self_node
            .or_else(|| self.node.map().and_then(|map| map.self_node.clone()))
            .unwrap_or_else(Self::default_self);
        let map = Arc::new(FoldedMap {
            self_node: Some(self_node),
            peers,
            user_profiles: Arc::new(
                profiles
                    .into_iter()
                    .map(|(id, profile)| (id, Arc::new(profile)))
                    .collect(),
            ),
            ..FoldedMap::default()
        });
        let install = Install {
            epoch,
            open: SessionOpen::Fresh,
            blocked: false,
            map,
            cache_ack,
            legacy,
            update: None,
        };
        Message::<Install>::handle(self, install, ctx).await;
    }
}

impl PeerTracker {
    /// Keep a lookup until the first netmap. With the list full, forget the lookups whose callers
    /// are gone, and refuse this one if none is.
    fn park(&mut self, lookup: Pending) {
        if *self.env.shutdown.borrow() {
            return;
        }
        if self.pending_requests.len() >= MAX_PENDING {
            self.pending_requests.retain(|lookup| !lookup.is_gone());
        }
        if self.pending_requests.len() >= MAX_PENDING {
            tracing::warn!(MAX_PENDING, "too many lookups wait for the first netmap");
            return;
        }
        self.pending_requests.push(lookup);
    }

    fn service_pending_requests(&mut self) {
        if self.seen_state_update {
            return;
        }

        self.seen_state_update = true;

        if !self.pending_requests.is_empty() {
            tracing::debug!(
                n_pending = self.pending_requests.len(),
                "state update received, servicing pending requests"
            );
        }

        for req in core::mem::take(&mut self.pending_requests) {
            match req {
                Pending::PeerByName(PeerByName { name }, reply) => {
                    reply.send(self.peer_by_name_opt(&name).cloned());
                }
                Pending::TailnetIp(PeerByTailnetIp { ip }, reply) => {
                    reply.send(self.peer_by_tailnet_ip_opt(ip).cloned());
                }
                Pending::AcceptedRoute(PeerByAcceptedRoute { ip }, reply) => {
                    reply.send(
                        self.node
                            .peers()
                            .get_route(ip.into())
                            .map(|(_id, node)| node.clone())
                            .collect(),
                    );
                }
                Pending::WhoIs(Whois { addr }, reply) => {
                    reply.send(self.whois_opt(addr));
                }
                Pending::WhoIsNodeKey(WhoisNodeKey { key }, reply) => {
                    reply.send(self.whois_node_key_opt(&key));
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tka_tests {
    //! Tailnet-Lock (TKA) enforcement tests for the peer-trust chokepoint.
    //!
    //! These exercise [`PeerTracker::tka_admits`] and the `tka_admits ⇒ upsert` loop the netmap
    //! handler runs. The test [`ts_tka::Authority`] is built with [`ts_tka::Authority::from_state`]
    //! over a known Ed25519 trusted key, and the signed node-key signature CBOR is produced through
    //! `ts_tka`'s public `cbor` encoder + `aum_hash` (the exact same canonical bytes `ts_tka`'s own
    //! `direct_signature_verifies_end_to_end` test signs, with no new crypto vectors invented and no
    //! private `ts_tka` API used).

    use ed25519_dalek::{Signer, SigningKey};
    use ts_control::{Node, StableNodeId, TailnetAddress};
    use ts_tka::{
        AumHash, Authority, Key, KeyKind, State,
        cbor::{self, Value},
    };

    use super::*;

    /// `SigKind::Direct` wire value (Go `SigKind`; `ts_tka::SigKind::Direct = 1`).
    const SIG_KIND_DIRECT: u64 = 1;

    /// The 32-byte node key used across the signed-peer fixtures.
    const NODE_KEY_BYTES: [u8; 32] = [7u8; 32];

    /// Build a real [`Env`] for the tracker. Only the bus/keys/shutdown plumbing matters here; the
    /// TKA gate reads neither, so the forwarding preferences are all benign defaults.
    /// An epoch cell that never moves: a tracker with no logout ahead of it.
    pub(crate) fn no_logout() -> watch::Receiver<ts_control::Epoch> {
        watch::channel(ts_control::Epoch::initial()).1
    }

    pub(crate) fn test_env() -> Env {
        test_env_with_shutdown().0
    }

    /// [`test_env`] with the shutdown sender kept, so tasks that stop on shutdown stay up.
    pub(crate) fn test_env_with_shutdown() -> (Env, watch::Sender<bool>) {
        test_env_keyed(ts_keys::NodeState::generate())
    }

    /// [`test_env`] booted under the node key the cached self nodes of the replay fixtures carry:
    /// a cache is replayed only under the key its node booted with.
    pub(crate) fn test_env_booted_as_the_cached_node() -> Env {
        let mut keys = ts_keys::NodeState::generate();
        keys.node_keys.public = [0xee; 32].into();
        test_env_keyed(keys).0
    }

    fn test_env_keyed(keys: ts_keys::NodeState) -> (Env, watch::Sender<bool>) {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(
            keys,
            shutdown_rx,
            crate::env::ForwarderConfig {
                accept_routes: false,
                accept_dns: true,
                exit_node: None,
                exit_node_allow_lan_access: false,
                forward_routes: Vec::new(),
                advertise_exit_node: false,
                forward_tcp_ports: Vec::new(),
                forward_udp_ports: Vec::new(),
                forward_all_ports: false,
                forward_exit_egress: false,
                block_incoming: false,
                exit_proxy: None,
                exit_node_dns: None,
                peerapi_port: None,
                taildrop_dir: None,
                enable_ipv6: false,
                wireguard_listen_port: None,
                network_monitor: false,
                port_mapper: None,
                persistent_keepalive_interval: None,
                ingress_active: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            },
        );
        (env, shutdown_tx)
    }

    /// A minimal peer [`Node`] carrying `node_key` and the given `key_signature`.
    ///
    /// `pub(crate)` so the cold-start replay tests in `control_runner` build their peers the same way
    /// this module's TKA tests do — both run the same filter, and a second hand-rolled fixture could
    /// drift from it.
    pub(crate) fn peer_node(stable_id: &str, node_key: [u8; 32], key_signature: Vec<u8>) -> Node {
        let mut node = Node {
            id: 1,
            stable_id: StableNodeId(stable_id.to_string()),
            hostname: stable_id.to_string(),
            user_id: 0,
            tailnet: Some("ts.net".to_string()),
            tags: Vec::new(),
            addresses: vec![
                "192.0.2.1/32".parse().unwrap(),
                "2001:db8::1/128".parse().unwrap(),
            ],
            tailnet_address: TailnetAddress {
                ipv4: "192.0.2.1/32".parse().unwrap(),
                ipv6: "2001:db8::1/128".parse().unwrap(),
            },
            node_key: node_key.into(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            key_signature,
            machine_key: None,
            disco_key: None,
            accepted_routes: Vec::new(),
            underlay_addresses: Vec::new(),
            derp_region: None,
            cap: Default::default(),
            cap_map: Default::default(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: Vec::new(),
            stable_tailnet_id: None,
            peer_relay: false,
            ssh_host_keys: Vec::new(),
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
            extra: Default::default(),
        };
        node.extra.machine_authorized = true;
        node
    }

    /// Encode a `Direct` [`ts_tka::NodeKeySignature`] CBOR exactly as `ts_tka`'s private `to_cbor`
    /// does (int-map keys: 1=kind, 2=pubkey, 3=key_id, 4=signature; empty byte fields omitted),
    /// using only the crate's *public* `cbor` encoder. `signature` of `None` produces the
    /// signing-digest preimage (the `SigHash` form).
    fn direct_sig_cbor(node_key: &[u8], key_id: &[u8], signature: Option<&[u8]>) -> Vec<u8> {
        let mut pairs = alloc_pairs(node_key, key_id);
        if let Some(sig) = signature {
            pairs.push((4, Some(Value::Bytes(sig.to_vec()))));
        }
        cbor::int_map(pairs).to_vec()
    }

    fn alloc_pairs(node_key: &[u8], key_id: &[u8]) -> Vec<(u64, Option<Value>)> {
        vec![
            (1, Some(Value::Uint(SIG_KIND_DIRECT))),
            (2, Some(Value::Bytes(node_key_binary(node_key)))),
            (3, Some(Value::Bytes(key_id.to_vec()))),
        ]
    }

    /// A node key in Go's binary form (`key.NodePublic.MarshalBinary`: `"np"` then the 32 bytes),
    /// the form a node-key signature names it in.
    fn node_key_binary(node_key: &[u8]) -> Vec<u8> {
        [b"np".as_slice(), node_key].concat()
    }

    /// Build a TKA [`Authority`] that trusts `signing.verifying_key()`, plus a valid `Direct`
    /// node-key signature CBOR authorizing [`NODE_KEY_BYTES`] under it.
    fn authority_and_valid_sig() -> (Authority, Vec<u8>) {
        // A fixed, known Ed25519 trusted key (mirrors ts_tka's own end-to-end test seed).
        let signing = SigningKey::from_bytes(&[42u8; 32]);
        let trusted_pub = signing.verifying_key().to_bytes().to_vec();

        let authority = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted_pub.clone(),
                }],
            },
        );

        // SigHash preimage = canonical CBOR with the signature field omitted; sign its blake2s hash.
        let preimage = direct_sig_cbor(&NODE_KEY_BYTES, &trusted_pub, None);
        let sig_hash = ts_tka::aum_hash(&preimage).0;
        let signature = signing.sign(&sig_hash).to_bytes().to_vec();

        let signed_cbor = direct_sig_cbor(&NODE_KEY_BYTES, &trusted_pub, Some(&signature));
        // Sanity: the authority accepts the signature we just built (same path the gate uses).
        assert!(
            authority
                .node_key_authorized(&NODE_KEY_BYTES, &signed_cbor)
                .is_ok()
        );

        (authority, signed_cbor)
    }

    #[tokio::test]
    async fn tka_inactive_upserts_all_peers() {
        // No authority ⇒ enforcement inactive ⇒ both a signed and an unsigned peer are admitted.
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);

        let signed = peer_node("signed", [1u8; 32], vec![0xde, 0xad, 0xbe, 0xef]);
        let mut unsigned = peer_node("unsigned", [2u8; 32], vec![]);
        unsigned.id = 2;

        assert!(tracker.tka_admits(&signed));
        assert!(tracker.tka_admits(&unsigned));

        tracker.peer_db_mut().upsert(&signed);
        tracker.peer_db_mut().upsert(&unsigned);
        assert_eq!(tracker.peer_db().peers().len(), 2);
    }

    #[tokio::test]
    async fn tka_active_rejects_unsigned_peer() {
        // Authority present + peer presents no signature ⇒ rejected (fail-closed), not in peer_db.
        let (authority, _sig) = authority_and_valid_sig();
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority));

        let unsigned = peer_node("unsigned", NODE_KEY_BYTES, vec![]);
        assert!(!tracker.tka_admits(&unsigned));

        // Mirror the handler's `if !tka_admits { continue }` loop.
        if tracker.tka_admits(&unsigned) {
            tracker.peer_db_mut().upsert(&unsigned);
        }
        assert_eq!(tracker.peer_db().peers().len(), 0);
        assert!(tracker.peer_db().get(&unsigned.node_key).is_none());
    }

    #[tokio::test]
    async fn tka_active_admits_an_unsigned_peer_only_while_it_is_peer_api_only() {
        let (authority, sig) = authority_and_valid_sig();
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority));
        // No signature, one that verifies, and one that does not: with the mark, none is asked.
        for (signature, admitted) in [(vec![], false), (sig, true), (vec![1], false)] {
            for marked in [false, true, false] {
                let mut peer = peer_node("peer", NODE_KEY_BYTES, signature.clone());
                peer.unsigned_peer_api_only = marked;
                let update = ts_control::PeerUpdate::Full(vec![peer]);
                tracker.apply_peer_update(&update, local_now());
                let peers = tracker.peer_db().peers();
                assert_eq!(peers.len() == 1, admitted || marked, "marked: {marked}");
                assert!(peers.values().all(|p| p.unsigned_peer_api_only == marked));
            }
        }
    }

    #[tokio::test]
    async fn tka_empty_keyset_authority_admits_unsigned_peer_api_only_peer() {
        // "An authority is present" is NOT on its own enough to drop an unsigned peer. The
        // brick-guard fires first, so an authority carrying no trusted keys enforces nothing.
        use ts_tka::{AumHash, Authority, State};
        let empty_auth = Authority::from_state(AumHash([0u8; 32]), State { keys: Vec::new() });
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(empty_auth));

        let mut peer_api_only = peer_node("peerapi-only", NODE_KEY_BYTES, vec![]);
        peer_api_only.unsigned_peer_api_only = true;

        assert!(
            tracker.tka_admits(&peer_api_only),
            "an empty-keyset authority must not enforce, not even against an unsigned peer"
        );

        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![peer_api_only.clone()]),
            local_now(),
        );
        assert!(
            tracker.peer_db().get(&peer_api_only.node_key).is_some(),
            "the peer reaches the peer db, so the gate's drop is keyset-conditional"
        );
    }

    #[tokio::test]
    async fn tka_active_rejects_bad_signature() {
        // Authority present + a signature that fails to verify ⇒ rejected, not in peer_db.
        let (authority, mut sig) = authority_and_valid_sig();
        // Tamper the last byte (the trailing signature byte) so verification fails.
        let last = sig.len() - 1;
        sig[last] ^= 0xff;

        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority));
        let bad = peer_node("bad", NODE_KEY_BYTES, sig);
        assert!(!tracker.tka_admits(&bad));

        if tracker.tka_admits(&bad) {
            tracker.peer_db_mut().upsert(&bad);
        }
        assert_eq!(tracker.peer_db().peers().len(), 0);
    }

    #[tokio::test]
    async fn tka_active_admits_authorized_peer() {
        // Authority present + correctly-signed node key ⇒ admitted and upserted.
        let (authority, sig) = authority_and_valid_sig();
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority));

        let good = peer_node("good", NODE_KEY_BYTES, sig);
        assert!(tracker.tka_admits(&good));

        if tracker.tka_admits(&good) {
            tracker.peer_db_mut().upsert(&good);
        }
        assert_eq!(tracker.peer_db().peers().len(), 1);
        assert!(tracker.peer_db().get(&good.node_key).is_some());
    }

    // ---------------------------------------------------------------------------------------------
    // Tests that drive REAL peer lists through the test adapter
    // ([`PeerTracker::apply_peer_update`], which installs them through the same
    // `NodeBackend::install_with` the actor's `Install` handler calls), so the install site is
    // exercised via the actual enforcement path — not by hand-mirroring `if !tka_admits { continue }`.
    // ---------------------------------------------------------------------------------------------

    #[tokio::test]
    async fn tka_active_full_admits_only_authorized_in_mixed_batch() {
        // Drive a real `Full` carrying a MIX of authorized + unauthorized peers. Only the
        // correctly-signed peer survives the Full upsert site; the unsigned and bad-sig peers are
        // dropped fail-closed.
        let (authority, sig) = authority_and_valid_sig();
        // A bad-sig variant of the same authorized signature (tamper the trailing byte).
        let mut bad_sig = sig.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0xff;

        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority));

        // Only the authorized peer carries NODE_KEY_BYTES (the key the authority signed); the
        // rejected peers use distinct node keys so the survivor is unambiguous.
        let good = peer_node("good", NODE_KEY_BYTES, sig);
        let unsigned = Node {
            id: 2,
            ..peer_node("unsigned", [8u8; 32], vec![])
        };
        let bad = Node {
            id: 3,
            ..peer_node("bad", [9u8; 32], bad_sig)
        };

        let update =
            ts_control::PeerUpdate::Full(vec![good.clone(), unsigned.clone(), bad.clone()]);

        tracker.apply_peer_update(&update, local_now());

        assert_eq!(tracker.peer_db().peers().len(), 1);
        assert!(tracker.peer_db().get(&good.node_key).is_some());
        assert!(tracker.peer_db().get(&unsigned.node_key).is_none());
        assert!(tracker.peer_db().get(&bad.node_key).is_none());
    }

    /// Every map installs the whole folded set, so a continuing map that leaves every node key and
    /// signature as it was reuses their verdicts: on main a patch-only frame verified only the rows
    /// it changed, and verifying every peer on every frame costs about half a second per frame at
    /// 20,000 peers. A new row is verified, and a new authority verifies every row again.
    #[tokio::test]
    async fn a_continuing_map_reuses_unchanged_verdicts() {
        let (authority, sig) = authority_and_valid_sig();
        let (mut tracker, tka_tx) = PeerTracker::for_test(test_env(), Some(authority));
        let good = peer_node("good", NODE_KEY_BYTES, sig);
        let unsigned = Node {
            id: 2,
            ..peer_node("unsigned", [8u8; 32], vec![])
        };
        let all = |nodes: &[&Node]| -> ts_control::PeerMap {
            Arc::new(
                nodes
                    .iter()
                    .map(|node| (node.id, Arc::new((*node).clone())))
                    .collect(),
            )
        };
        let rebuild = |nodes: &[&Node]| ts_control::PeerUpdate::Rebuild {
            upsert: Vec::new(),
            remove: Vec::new(),
            all: all(nodes),
        };

        tracker.apply_peer_update(&rebuild(&[&good, &unsigned]), local_now());
        assert_eq!(
            tracker.node.verdicts().computed,
            2,
            "each row verified once"
        );
        assert_eq!(
            tracker.peer_db().peers().len(),
            1,
            "the unsigned row is kept out"
        );

        let moved = Node {
            online: Some(true),
            ..good.clone()
        };
        tracker.apply_peer_update(&rebuild(&[&moved, &unsigned]), local_now());
        assert_eq!(
            tracker.node.verdicts().computed,
            2,
            "same keys and signatures: nothing verified again"
        );
        assert_eq!(tracker.peer_db().peers().len(), 1, "and the verdicts hold");

        let newcomer = Node {
            id: 3,
            ..peer_node("newcomer", [7u8; 32], vec![1, 2, 3])
        };
        tracker.apply_peer_update(&rebuild(&[&moved, &unsigned, &newcomer]), local_now());
        assert_eq!(
            tracker.node.verdicts().computed,
            3,
            "only the new row is verified"
        );
        assert_eq!(
            tracker.peer_db().peers().len(),
            1,
            "a bad signature is still refused"
        );

        let (authority, _) = authority_and_valid_sig();
        tka_tx.send_replace(Some(Arc::new(authority)));
        tracker.apply_peer_update(&rebuild(&[&moved, &unsigned, &newcomer]), local_now());
        assert_eq!(
            tracker.node.verdicts().computed,
            6,
            "a new authority judges every row"
        );
    }

    /// CodeRabbit on #740: every installed map wakes the netmap watchers, as Go notifies its
    /// watchers of every full netmap (`local.go:2198-2224`), also one that restates the installed
    /// peers and carries no self node. Before, the tracker returned before it told the watch.
    #[tokio::test]
    async fn every_installed_map_wakes_the_netmap_watchers() {
        use kameo::actor::Spawn as _;

        let (_tka_tx, tka_rx) = watch::channel(None);
        let (_time_tx, time_rx) = watch::channel(None);
        let (_epoch_tx, epoch_rx) = watch::channel(ts_control::Epoch::initial());
        let tracker = PeerTracker::spawn((test_env(), tka_rx, time_rx, epoch_rx));
        let peer = peer_node("peer", NODE_KEY_BYTES, Vec::new());
        tracker
            .ask(Arc::new(netmap_with_peers(vec![peer.clone()])))
            .await
            .unwrap();
        let mut netmap = tracker.ask(WatchNetmap).await.unwrap();
        assert_eq!(netmap.borrow_and_update().len(), 1);

        tracker
            .ask(Arc::new(netmap_with_peers(vec![peer])))
            .await
            .unwrap();
        assert!(
            netmap.has_changed().unwrap(),
            "a map that restates the peers woke no watcher"
        );
        assert_eq!(netmap.borrow_and_update().len(), 1);
    }

    /// End-to-end through the REAL enforcement-authority transport (the `watch` cell the control
    /// runner writes), not a direct field poke: writing `Some(authority)` flips enforcement on so a
    /// mixed batch drops the unsigned/bad peers, and a subsequent `None` (lock disabled) clears
    /// enforcement so a peer DROPPED while enforced is re-admitted. Exercises the exact `borrow`-based
    /// read path `tka_admits` uses — a broken receiver wiring would pass every for_test-field test but
    /// fail here.
    #[tokio::test]
    async fn tka_authority_watch_enables_then_clears_enforcement() {
        let (authority, sig) = authority_and_valid_sig();
        let mut bad_sig = sig.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0xff;

        let (mut tracker, tka_tx) = PeerTracker::for_test(test_env(), None);

        // 1) No authority yet ⇒ admit-all (Go b.tka == nil).
        let good = peer_node("good", NODE_KEY_BYTES, sig.clone());
        let mut unsigned = peer_node("unsigned", [8u8; 32], vec![]);
        unsigned.id = 2;
        let mut bad = peer_node("bad", [9u8; 32], bad_sig);
        bad.id = 3;
        let batch = ts_control::PeerUpdate::Full(vec![good.clone(), unsigned.clone(), bad.clone()]);
        tracker.apply_peer_update(&batch, local_now());
        assert_eq!(tracker.peer_db().peers().len(), 3, "no lock ⇒ admit all");

        // 2) Publish the verified authority over the watch cell (exactly what the control runner does
        //    on a successful sync) ⇒ enforcement ON. A re-applied Full now drops unsigned + bad.
        tka_tx.send_replace(Some(Arc::new(authority)));
        tracker.apply_peer_update(&batch, local_now());
        assert_eq!(
            tracker.peer_db().peers().len(),
            1,
            "lock active ⇒ only the signed peer survives"
        );
        assert!(tracker.peer_db().get(&good.node_key).is_some());
        assert!(tracker.peer_db().get(&unsigned.node_key).is_none());
        assert!(tracker.peer_db().get(&bad.node_key).is_none());

        // 3) Lock disabled (None) ⇒ enforcement cleared ⇒ a peer that was DROPPED while enforced is
        //    re-admitted by a fresh netmap. Assert the specific previously-dropped key returns (not
        //    merely a count), so this proves the drop→clear→re-admit transition, not "admit-all-fresh".
        tka_tx.send_replace(None);
        tracker.apply_peer_update(&batch, local_now());
        assert_eq!(
            tracker.peer_db().peers().len(),
            3,
            "lock disabled ⇒ admit all again"
        );
        assert!(
            tracker.peer_db().get(&unsigned.node_key).is_some(),
            "the peer dropped under enforcement must come back once the lock is cleared"
        );
        assert!(tracker.peer_db().get(&bad.node_key).is_some());
    }

    /// The ordering gap this closes. A peer admitted BEFORE the lock synced must be re-checked the
    /// moment the authority is installed — not left in the db until control happens to send another
    /// `Full`. Go never has this problem: `SetControlClientStatus` runs `tkaSyncIfNeeded` and then
    /// `tkaFilterNetmapLocked(st.NetMap)` on the SAME netmap in one pass, so the netmap that
    /// announced the lock is itself filtered. Here the sync is a spawned task: the control runner
    /// holds a map that turns the lock on until it ends (`control_runner::MapHold`), but a map
    /// filtered by an older chain lands before a newer one, and `tka_reevaluate_peer_db` re-checks
    /// it.
    ///
    /// Note this test applies NO second netmap: the eviction must come from the authority install
    /// alone, which is exactly what was missing before.
    #[tokio::test]
    async fn tka_authority_install_reevaluates_already_admitted_peers() {
        let (authority, sig) = authority_and_valid_sig();
        let mut bad_sig = sig.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0xff;

        let (mut tracker, tka_tx) = PeerTracker::for_test(test_env(), None);

        // 1) A netmap arrives while nothing is synced ⇒ enforcement inactive ⇒ all three admitted.
        let good = peer_node("good", NODE_KEY_BYTES, sig);
        let mut unsigned = peer_node("unsigned", [8u8; 32], vec![]);
        unsigned.id = 2;
        let mut bad = peer_node("bad", [9u8; 32], bad_sig);
        bad.id = 3;
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![good.clone(), unsigned.clone(), bad.clone()]),
            local_now(),
        );
        assert_eq!(
            tracker.peer_db().peers().len(),
            3,
            "no lock yet ⇒ admit all"
        );
        let unsigned_id = tracker
            .peer_db()
            .get(&unsigned.node_key)
            .expect("unsigned peer admitted while no lock is synced")
            .0;
        let bad_id = tracker
            .peer_db()
            .get(&bad.node_key)
            .expect("bad-sig peer admitted while no lock is synced")
            .0;

        // 2) The sync completes and the control runner installs the verified authority.
        tka_tx.send_replace(Some(Arc::new(authority)));
        let evicted = tracker.tka_reevaluate_peer_db();

        assert_eq!(
            evicted,
            HashSet::from_iter([unsigned_id, bad_id]),
            "the unsigned and bad-signature peers are the ones reported evicted"
        );
        assert_eq!(tracker.peer_db().peers().len(), 1);
        assert!(
            tracker.peer_db().get(&good.node_key).is_some(),
            "the authorized peer stays admitted"
        );
        assert!(tracker.peer_db().get(&unsigned.node_key).is_none());
        assert!(tracker.peer_db().get(&bad.node_key).is_none());

        // 3) Idempotent: a second pass over the now-clean db evicts nobody.
        assert!(tracker.tka_reevaluate_peer_db().is_empty());
    }

    /// With no authority the re-evaluation evicts nobody — enforcement is inactive and every peer is
    /// admitted, exactly Go's `b.tka == nil` early return. Covers both "never synced" and "the lock
    /// was disabled after enforcing", the two ways the cell holds `None`.
    #[tokio::test]
    async fn tka_reevaluate_without_authority_evicts_nothing() {
        let (authority, sig) = authority_and_valid_sig();
        let (mut tracker, tka_tx) = PeerTracker::for_test(test_env(), None);

        let good = peer_node("good", NODE_KEY_BYTES, sig);
        let mut unsigned = peer_node("unsigned", [8u8; 32], vec![]);
        unsigned.id = 2;
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![good.clone(), unsigned.clone()]),
            local_now(),
        );

        // Never synced.
        assert!(tracker.tka_reevaluate_peer_db().is_empty());
        assert_eq!(tracker.peer_db().peers().len(), 2);

        // Enforced, then disabled: the disable must not evict the peer the lock had authorized, and
        // must not start dropping the unsigned one either.
        tka_tx.send_replace(Some(Arc::new(authority)));
        assert_eq!(tracker.tka_reevaluate_peer_db().len(), 1);
        tka_tx.send_replace(None);
        assert!(tracker.tka_reevaluate_peer_db().is_empty());
        assert!(tracker.peer_db().get(&good.node_key).is_some());
    }

    /// The re-evaluation runs the WHOLE Go `tkaFilterNetmapLocked` pass, not just the per-peer
    /// signature check: a peer presenting a node key that a newer rotation superseded is evicted too,
    /// even though its own `Direct` signature still verifies against the authority. Both peers are
    /// already in the db when the authority lands, so the cross-peer rotation filter has to run over
    /// the db contents — which is why `tka_keep_verdicts` is shared with the `Full` path rather than
    /// re-derived here.
    #[tokio::test]
    async fn tka_reevaluate_applies_the_cross_peer_rotation_filter() {
        use ed25519_dalek::SigningKey;
        use ts_tka::NodeKeySignature;

        let trusted = SigningKey::from_bytes(&[42u8; 32]);
        let authority = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted.verifying_key().to_bytes().to_vec(),
                }],
            },
        );
        // `stale` holds the pivot key with a valid Direct signature; `rotated` holds a key whose
        // rotation chain rotated the pivot key AWAY, which obsoletes `stale`.
        let pivot = SigningKey::from_bytes(&[9u8; 32]);
        let pivot_pub: [u8; 32] = pivot.verifying_key().to_bytes();
        let stale = peer_node(
            "stale",
            pivot_pub,
            NodeKeySignature::sign_direct(&pivot_pub, &trusted).serialize(),
        );
        let new_key = [4u8; 32];
        let mut rotated = peer_node(
            "rotated",
            new_key,
            NodeKeySignature::sign_rotation(&new_key, &trusted, &pivot).serialize(),
        );
        rotated.id = 2;

        // Both admitted while nothing is synced.
        let (mut tracker, tka_tx) = PeerTracker::for_test(test_env(), None);
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![stale.clone(), rotated.clone()]),
            local_now(),
        );
        assert_eq!(
            tracker.peer_db().peers().len(),
            2,
            "no lock yet ⇒ admit all"
        );

        tka_tx.send_replace(Some(Arc::new(authority)));
        let evicted = tracker.tka_reevaluate_peer_db();

        assert_eq!(
            evicted.len(),
            1,
            "only the rotation-obsolete peer is evicted"
        );
        assert!(
            tracker.peer_db().get(&rotated.node_key).is_some(),
            "the freshly-rotated peer stays"
        );
        assert!(
            tracker.peer_db().get(&stale.node_key).is_none(),
            "the peer whose key a rotation superseded is evicted, though its own signature verifies"
        );
    }

    /// A `StateUpdate` carrying nothing but a `Full` peer set — the netmap shape the live-actor test
    /// publishes on the bus.
    pub(crate) fn netmap_with_peers(peers: Vec<Node>) -> ts_control::StateUpdate {
        ts_control::StateUpdate {
            session_handle: None,
            seq: 0,
            keep_alive: false,
            derp: None,
            node: None,
            peer_update: Some(ts_control::PeerUpdate::Full(peers)),
            peer_patches: Vec::new(),
            user_profiles: Vec::new(),
            ping: None,
            packetfilter: None,
            cap_grants: None,
            pop_browser_url: None,
            dial_plan: None,
            dns_config: None,
            ssh_policy: None,
            tka: None,
            online_change: Default::default(),
            peer_seen_change: Default::default(),
            control_time: None,
            netmap_cache: None,
        }
    }

    /// Poll a live [`PeerTracker`] until it holds exactly `want` peers, bounded by a timeout so a
    /// broken wiring fails the test instead of hanging the suite.
    pub(crate) async fn await_peer_count(
        tracker: &ActorRef<PeerTracker>,
        want: usize,
    ) -> Vec<Node> {
        let settled = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let peers = tracker.ask(AllPeers).await.expect("peer tracker is alive");
                if peers.len() == want {
                    return peers;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;
        settled.unwrap_or_else(|_| panic!("peer tracker never settled at {want} peer(s)"))
    }

    /// Control omits `Peers` when a node may see no peers (`omitempty`), so a netmap carrying the
    /// self node and no peer set is that node's complete initial state. Peer queries made before it
    /// must be answered, with nothing, instead of waiting forever for a peer set.
    #[tokio::test]
    async fn self_only_netmap_answers_a_pending_lookup() {
        use kameo::actor::Spawn as _;

        let env = test_env();
        let (_tka_tx, tka_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        let mut pending = Box::pin({
            let tracker = tracker.clone();
            async move {
                tracker
                    .ask(PeerByName {
                        name: "peer".into(),
                    })
                    .await
            }
        });
        // The first poll puts the lookup in the mailbox, ahead of the status. The lookup is parked
        // until control's first netmap; the status is not.
        assert!(futures::poll!(&mut pending).is_pending());
        assert!(tracker.ask(GetStatus).await.unwrap().peers.is_empty());
        assert!(futures::poll!(&mut pending).is_pending());

        let mut update = netmap_with_peers(vec![]);
        update.peer_update = None;
        update.node = Some(peer_node("self", [9u8; 32], vec![]));
        tracker
            .tell(Arc::new(update))
            .await
            .expect("publish netmap");

        let peer = tokio::time::timeout(std::time::Duration::from_secs(5), pending)
            .await
            .expect("the lookup still waits after a self-only netmap")
            .expect("peer tracker is alive");
        assert!(peer.is_none());
    }

    /// The list of lookups that wait for the first netmap is bounded. Lookups whose callers are gone
    /// make room, a waiting one is never dropped for a new one, and none is added after a shutdown.
    #[tokio::test]
    async fn waiting_lookups_are_bounded() {
        fn lookup() -> (Pending, tokio::sync::oneshot::Receiver<impl Sized>) {
            let (waiting, caller) = Waiting::for_test();
            (
                Pending::PeerByName(PeerByName { name: "a".into() }, waiting),
                caller,
            )
        }
        let (env, shutdown) = test_env_with_shutdown();
        let (mut tracker, _tka) = PeerTracker::for_test(env, None);
        let mut callers = Vec::new();
        for _ in 0..MAX_PENDING {
            let (pending, caller) = lookup();
            tracker.park(pending);
            callers.push(caller);
        }

        let (refused, mut caller) = lookup();
        tracker.park(refused);
        assert_eq!(tracker.pending_requests.len(), MAX_PENDING);
        assert!(caller.try_recv().is_err(), "a full list refuses");
        assert!(tracker.pending_requests.iter().all(|p| !p.is_gone()));

        callers.truncate(1);
        let (kept, _kept) = lookup();
        tracker.park(kept);
        assert_eq!(tracker.pending_requests.len(), 2, "gone callers make room");

        shutdown.send_replace(true);
        let (late, _late) = lookup();
        tracker.park(late);
        assert_eq!(tracker.pending_requests.len(), 2, "the runtime is stopping");
    }

    /// End-to-end through the LIVE actor, which is the only thing that proves the wiring: the peer
    /// tracker watches its own enforcement cell, so the control runner's `send_replace` re-filters
    /// the peer db with no further netmap. If the watch task were never spawned (or the message not
    /// handled) the unsigned peer would stay admitted forever — a hole every `for_test` unit test
    /// above would still pass over, because they call the re-evaluation by hand.
    #[tokio::test]
    async fn tka_authority_change_refilters_through_the_live_actor() {
        use kameo::actor::Spawn as _;

        let (authority, sig) = authority_and_valid_sig();
        let env = test_env();
        let (tka_tx, tka_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));

        // Await one reply first: the actor's `on_start` (which registers it on the bus) has then
        // completed, so the netmap published below cannot race the subscription.
        assert!(
            tracker
                .ask(AllPeers)
                .await
                .expect("peer tracker started")
                .is_empty()
        );

        let good = peer_node("good", NODE_KEY_BYTES, sig);
        let mut unsigned = peer_node("unsigned", [8u8; 32], vec![]);
        unsigned.id = 2;
        tracker
            .tell(Arc::new(netmap_with_peers(vec![
                good.clone(),
                unsigned.clone(),
            ])))
            .await
            .expect("publish netmap");

        // No lock synced ⇒ both peers land.
        await_peer_count(&tracker, 2).await;

        // The control runner installs the verified authority. No netmap follows.
        tka_tx.send_replace(Some(Arc::new(authority)));

        let peers = await_peer_count(&tracker, 1).await;
        assert_eq!(
            peers[0].stable_id, good.stable_id,
            "only the authorized peer survives the authority install"
        );
    }

    /// One map-poll frame, as Go's control sends it: a self node granted the cache, a DERP map with
    /// region 7, and two peers with whole node keys and addresses. Peer 1 (`good`) carries a valid
    /// `KeySignature` under [`authority_and_valid_sig`]'s authority, in Go's wire form (base64,
    /// `tkatype.MarshaledSignature` is a `[]byte`); peer 2 (`unsigned`) carries none.
    fn signed_cache_frame(signature: &[u8]) -> String {
        use base64::Engine as _;
        let key = |byte: u8| format!("nodekey:{}", format!("{byte:02x}").repeat(32));
        format!(
            r#"{{
                "Node": {{"ID": 9, "StableID": "self", "CapMap": {{"cache-network-maps": null}}}},
                "DERPMap": {{"Regions": {{"7": {{"RegionID": 7, "RegionCode": "r7", "RegionName": "R7", "Nodes": []}}}}}},
                "Peers": [
                    {{"ID": 1, "StableID": "good", "Key": "{good}", "KeySignature": "{sig}",
                      "Addresses": ["100.64.0.2/32"]}},
                    {{"ID": 2, "StableID": "unsigned", "Key": "{unsigned}",
                      "Addresses": ["100.64.0.3/32"]}}
                ]
            }}"#,
            good = key(NODE_KEY_BYTES[0]),
            unsigned = key(8),
            sig = base64::engine::general_purpose::STANDARD.encode(signature),
        )
    }

    /// The update the runtime installs from `frame`: exactly what the map poll's decoder makes of
    /// it, with the netmap cache's acknowledgement for that same frame.
    fn installed_from_frame(
        frame: &str,
        writer: &ts_control::NetmapCacheWriter,
    ) -> ts_control::StateUpdate {
        let mut update = ts_control::NetmapFrameDecoder::default()
            .state_update(frame.as_bytes())
            .expect("an update");
        update.netmap_cache = writer.fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH);
        update
    }

    /// The peers in the cache at `dir`, as a cold start reads them before its lock check.
    async fn cached_peers_at(dir: &std::path::Path) -> Vec<Node> {
        match ts_control::NetmapCache::new(dir)
            .load_state_update_vouched(|_, peers| peers)
            .await
            .and_then(|update| update.peer_update)
        {
            Some(ts_control::PeerUpdate::Full(peers)) => peers,
            _ => Vec::new(),
        }
    }

    /// Wait for the cache at `dir` to hold exactly the peers with stable ids `want`: the bus
    /// delivers to the tracker on its own schedule.
    async fn await_cached_peers(dir: &std::path::Path, want: &[&str]) -> Vec<Node> {
        for _ in 0..2000 {
            let peers = cached_peers_at(dir).await;
            if peers
                .iter()
                .map(|p| p.stable_id.0.as_str())
                .eq(want.iter().copied())
            {
                return peers;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!(
            "the cache never held {want:?}; it holds {:?}",
            cached_peers_at(dir)
                .await
                .iter()
                .map(|p| p.stable_id.0.clone())
                .collect::<Vec<_>>()
        );
    }

    /// The netmap cache is written by this tracker once it has installed an update, with the peers
    /// it kept: under an active lock, an unsigned peer control sent is not written, and a later
    /// update that does not re-send the peers does not bring it back (Go writes the netmap
    /// `setNetMapLocked` installed, after `tkaFilterNetmapLocked`).
    ///
    /// The tracker installs the same decoded frame the cache folds ([`installed_from_frame`]). The
    /// cached peer it kept is compared whole: id, stable id, node key, addresses, and its
    /// signature, which the cache holds as the bytes control sent.
    #[tokio::test]
    async fn the_netmap_cache_holds_the_peers_this_tracker_installed() {
        use kameo::actor::Spawn as _;

        let dir =
            std::env::temp_dir().join(format!("ts-rs-netmap-cache-tracker-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let cache = ts_control::NetmapCache::new(&dir);
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());

        let (authority, sig) = authority_and_valid_sig();
        let env = test_env();
        let (_tka_tx, tka_rx) = watch::channel(Some(Arc::new(authority)));
        let tracker = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        assert!(
            tracker
                .ask(AllPeers)
                .await
                .expect("peer tracker started")
                .is_empty()
        );

        let frame = signed_cache_frame(&sig);
        tracker
            .tell(Arc::new(installed_from_frame(&frame, &writer)))
            .await
            .expect("publish netmap");
        let installed = await_peer_count(&tracker, 1).await;
        assert_eq!(installed[0].stable_id.0, "good");

        let cached = await_cached_peers(&dir, &["good"]).await;
        let summary = |p: &Node| {
            (
                p.id,
                p.stable_id.0.clone(),
                p.node_key.to_bytes(),
                p.addresses.clone(),
            )
        };
        assert_eq!(summary(&cached[0]), summary(&installed[0]));
        assert_eq!(cached[0].node_key.to_bytes(), NODE_KEY_BYTES);
        assert_eq!(
            cached[0].key_signature, installed[0].key_signature,
            "the cache holds the signature the tracker admitted"
        );
        assert_eq!(installed[0].key_signature, sig);

        let cached_peers = async || {
            cached_peers_at(&dir)
                .await
                .into_iter()
                .map(|p| p.stable_id.0)
                .collect::<Vec<_>>()
        };
        assert_eq!(cached_peers().await, ["good"]);

        // Every later update form reaches the disk once installed: one with no peer change, a
        // peer patch, and a self-only withdrawal, which removes the netmap and leaves the chain.
        let install = async |frame: &[u8]| {
            let mut update = ts_control::NetmapFrameDecoder::default()
                .state_update(frame)
                .expect("an update");
            update.netmap_cache = writer.fold(frame, chrono::DateTime::UNIX_EPOCH);
            tracker
                .tell(Arc::new(update))
                .await
                .expect("publish update");
        };
        // The bus delivers to the tracker on its own schedule, so wait for the disk to change.
        let eventually =
            async |what: &str, check: &dyn Fn(Option<ts_control::StateUpdate>) -> bool| {
                for _ in 0..2000 {
                    let cached = ts_control::NetmapCache::new(&dir)
                        .load_state_update_vouched(|_, peers| peers)
                        .await;
                    if check(cached) {
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                panic!("the cache never showed {what}");
            };

        install(br#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#).await;
        eventually("the DNS-only update", &|c| {
            c.is_some_and(|c| c.dns_config.is_some())
        })
        .await;
        assert_eq!(
            cached_peers().await,
            ["good"],
            "the rejected peer stays out"
        );

        install(br#"{"PeersChangedPatch": [{"NodeID": 1, "Endpoints": ["192.0.2.9:41641"]}]}"#)
            .await;
        let patched: std::net::SocketAddr = "192.0.2.9:41641".parse().unwrap();
        eventually("the patch-only update", &|c| {
            matches!(
                c.and_then(|c| c.peer_update),
                Some(ts_control::PeerUpdate::Full(peers))
                    if peers.len() == 1 && peers[0].underlay_addresses == [patched]
            )
        })
        .await;

        crate::tka_chain::store_chain_fixture(&cache, b"chain");
        install(br#"{"Node": {"ID": 9, "StableID": "self", "CapMap": {}}}"#).await;
        for _ in 0..2000 {
            if !cache.path().exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            !cache.path().exists(),
            "a self-only withdrawal discards the netmap"
        );
        assert!(
            cache.load_tka_chain().await.is_some(),
            "and leaves the chain: only the authority path removes it"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// GeiserX #715: the tracker hands each acknowledgement, with the peers it installed, to the
    /// netmap cache's ordered worker, and does not wait for the serialization or the disk. While the
    /// cache I/O is held, as on a slow disk or with a large netmap, the tracker still installs the
    /// next update and answers queries; once the I/O is released, the cache holds the newest
    /// installed netmap.
    #[tokio::test]
    async fn the_tracker_does_not_wait_for_the_netmap_cache() {
        use kameo::actor::Spawn as _;

        let dir = std::env::temp_dir().join(format!(
            "ts-rs-netmap-cache-tracker-no-wait-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        let cache = ts_control::NetmapCache::new(&dir);
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());
        let (_tka_tx, tka_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((
            test_env(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        let install = async |frame: &str| {
            let mut update = ts_control::NetmapFrameDecoder::default()
                .state_update(frame.as_bytes())
                .expect("an update");
            update.netmap_cache = writer.fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH);
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                tracker.ask(Arc::new(update)),
            )
            .await
            .expect("the tracker installs the update without waiting for the cache")
            .expect("peer tracker is alive");
        };

        let held = writer.hold_io().await;
        install(
            r#"{"Node": {"ID": 9, "StableID": "self", "CapMap": {"cache-network-maps": null}},
                "Peers": [{"ID": 2, "StableID": "peer-2"}]}"#,
        )
        .await;
        install(r#"{"Peers": [{"ID": 2, "StableID": "peer-2"}, {"ID": 3, "StableID": "peer-3"}]}"#)
            .await;
        assert_eq!(await_peer_count(&tracker, 2).await.len(), 2);
        assert!(
            !cache.path().exists(),
            "nothing is written while the I/O is held"
        );

        drop(held);
        await_cached_peers(&dir, &["peer-2", "peer-3"]).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    /// GeiserX #715, review: [`FlushNetmapCache`], which a graceful shutdown sends, returns only
    /// once the cache worker has performed what the tracker queued, so the cache on disk matches
    /// the netmap installed last before the Tokio runtime can end.
    #[tokio::test]
    async fn flushing_the_tracker_waits_for_the_netmap_cache() {
        use kameo::actor::Spawn as _;

        let dir = std::env::temp_dir().join(format!(
            "ts-rs-netmap-cache-tracker-flush-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        let cache = ts_control::NetmapCache::new(&dir);
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());
        let (_tka_tx, tka_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((
            test_env(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        let frame = r#"{"Node": {"ID": 9, "StableID": "self", "CapMap": {"cache-network-maps": null}},
            "Peers": [{"ID": 2, "StableID": "peer-2"}]}"#;
        let mut update = ts_control::NetmapFrameDecoder::default()
            .state_update(frame.as_bytes())
            .expect("an update");
        update.netmap_cache = writer.fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH);

        let held = writer.hold_io().await;
        tracker
            .ask(Arc::new(update))
            .await
            .expect("peer tracker is alive");
        let flush = tokio::spawn({
            let tracker = tracker.clone();
            async move { tracker.ask(FlushNetmapCache).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            !flush.is_finished(),
            "the flush returned while the write was still queued"
        );
        drop(held);
        flush
            .await
            .expect("the flush task")
            .expect("peer tracker is alive");
        assert!(cache.path().exists(), "the queued write is on disk");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 62: a Tailnet-Lock authority that arrives, or is replaced, after a netmap is installed
    /// evicts peers without a control update, and the netmap cache follows: it is rewritten with
    /// the peers the tracker kept, and a later home-only rewrite keeps that set. Before, the cache
    /// writer kept the peer set of the last control update, and a home-region change wrote the
    /// evicted peer back to disk.
    ///
    /// The runtime's ordinary first sync: the netmap is installed with no authority yet (both
    /// peers admitted), then the verified authority arrives (the unsigned peer is evicted), then a
    /// replacement authority that does not trust `good`'s signer (both evicted).
    #[tokio::test]
    async fn an_authority_change_rewrites_the_netmap_cache_with_the_peers_kept() {
        use kameo::actor::Spawn as _;

        let dir = std::env::temp_dir().join(format!(
            "ts-rs-netmap-cache-tracker-authority-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        let cache = ts_control::NetmapCache::new(&dir);
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());

        let (authority, sig) = authority_and_valid_sig();
        let env = test_env();
        let (tka_tx, tka_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        assert!(
            tracker
                .ask(AllPeers)
                .await
                .expect("peer tracker started")
                .is_empty()
        );
        let tracker_ids = async || {
            let mut ids: Vec<_> = tracker
                .ask(AllPeers)
                .await
                .expect("peer tracker is alive")
                .into_iter()
                .map(|p| p.id)
                .collect();
            ids.sort_unstable();
            ids
        };
        let cached_ids = async || {
            cached_peers_at(&dir)
                .await
                .into_iter()
                .map(|p| p.id)
                .collect::<Vec<_>>()
        };

        let frame = signed_cache_frame(&sig);
        tracker
            .tell(Arc::new(installed_from_frame(&frame, &writer)))
            .await
            .expect("publish netmap");
        await_peer_count(&tracker, 2).await;
        await_cached_peers(&dir, &["good", "unsigned"]).await;

        // The verified authority arrives; no netmap follows.
        tka_tx.send_replace(Some(Arc::new(authority)));
        await_peer_count(&tracker, 1).await;
        await_cached_peers(&dir, &["good"]).await;
        assert_eq!(cached_ids().await, tracker_ids().await);

        // A home-only rewrite writes the peers the tracker holds, not those of the last update.
        writer.on_home_derp_update(0, 7).await;
        assert_eq!(
            cache.load_home_derp().await,
            Some(ts_derp::RegionId(core::num::NonZeroU32::new(7).unwrap()))
        );
        assert_eq!(
            cached_ids().await,
            tracker_ids().await,
            "a home rewrite cached a peer the authority change evicted"
        );

        // A replacement authority that trusts another key evicts `good` too.
        let other = SigningKey::from_bytes(&[43u8; 32]);
        tka_tx.send_replace(Some(Arc::new(Authority::from_state(
            AumHash([1; 32]),
            State {
                keys: vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: other.verifying_key().to_bytes().to_vec(),
                }],
            },
        ))));
        await_peer_count(&tracker, 0).await;
        await_cached_peers(&dir, &[]).await;
        writer.on_home_derp_update(7, 7).await;
        assert!(
            cached_ids().await.is_empty(),
            "a later write brings no evicted peer back"
        );
        assert!(
            cache.load_state_update().await.is_some(),
            "the netmap itself stays cached"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 62, round 2: the same eviction after a missed map-poll frame. The writer then holds
    /// writes for the rest of the session. The cache on disk was the first netmap, written before
    /// the lock was on, with the unsigned peer, and a cold start replays such a cache without a
    /// lock check. The missed frame removes it, and the eviction must not bring it back. Before,
    /// it stayed, and `load_cached_netmap` (the production cold-start load) brought the evicted
    /// peer back.
    #[tokio::test]
    async fn an_authority_change_after_a_missed_frame_removes_the_unlocked_cache() {
        use kameo::actor::Spawn as _;

        let dir = std::env::temp_dir().join(format!(
            "ts-rs-netmap-cache-tracker-missed-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        let cache = ts_control::NetmapCache::new(&dir);
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());

        let (authority, _) = authority_and_valid_sig();
        let (tka_tx, tka_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((
            test_env(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        assert!(
            tracker
                .ask(AllPeers)
                .await
                .expect("peer tracker started")
                .is_empty()
        );
        let install = async |frame: &str| {
            let mut update = ts_control::NetmapFrameDecoder::default()
                .state_update(frame.as_bytes())
                .expect("an update");
            update.netmap_cache = writer.fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH);
            tracker
                .ask(Arc::new(update))
                .await
                .expect("peer tracker is alive");
            writer.flush().await;
        };

        install(
            r#"{"Node": {"ID": 9, "StableID": "self", "CapMap": {"cache-network-maps": null}},
                "Peers": [{"ID": 2, "StableID": "unsigned"}]}"#,
        )
        .await;
        assert!(cache.path().exists());

        // Folded by the map poll, never installed.
        let _missed = writer.fold(
            br#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#,
            chrono::DateTime::UNIX_EPOCH,
        );
        install(&format!(
            r#"{{"TKAInfo": {{"Head": "{}", "Disabled": false}}}}"#,
            authority.head().to_base32()
        ))
        .await;
        assert!(
            !cache.path().exists(),
            "a missed frame holds writes and removes the first netmap"
        );

        tka_tx.send_replace(Some(Arc::new(authority)));
        await_peer_count(&tracker, 0).await;
        writer.flush().await;
        let replayed: Vec<_> = match crate::control_runner::replay_from_disk(&cache)
            .await
            .and_then(|update| update.peer_update)
        {
            Some(ts_control::PeerUpdate::Full(peers)) => {
                peers.into_iter().map(|p| p.stable_id.0).collect()
            }
            _ => Vec::new(),
        };
        let remains = cache.path().exists();
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(
            (remains, replayed),
            (false, Vec::<String>::new()),
            "the unlocked cache outlived the eviction and replays the evicted peer"
        );
    }

    /// The stable ids of the peers the production cold-start load replays from `cache`.
    async fn replayed_peers(cache: &ts_control::NetmapCache) -> Vec<String> {
        match crate::control_runner::replay_from_disk(cache)
            .await
            .and_then(|update| update.peer_update)
        {
            Some(ts_control::PeerUpdate::Full(peers)) => {
                peers.into_iter().map(|p| p.stable_id.0).collect()
            }
            _ => Vec::new(),
        }
    }

    /// Review 62, round 3 (`review62_cold_start_eviction_before_first_live_ack_removes_cache`): the
    /// eviction on a cold start, before this tracker has installed any live update. An earlier
    /// process cached the netmap while the lock was off, with an unsigned peer that has a real node
    /// key and address. This process replays it, then folds control's first netmap, which turns the
    /// lock on; its delivery to the tracker is held back until the verified authority is enforced,
    /// as the authority cell and the netmap bus allow. The tracker has no acknowledgement to tell
    /// the cache through, so the control runner's `enforce_tka_authority` must already have removed
    /// it. Before, the unlocked file stayed, and `load_cached_netmap` replayed the evicted peer.
    #[tokio::test]
    async fn an_authority_enforced_before_the_first_live_update_removes_the_unlocked_cache() {
        use kameo::actor::Spawn as _;

        let dir = std::env::temp_dir().join(format!(
            "ts-rs-netmap-cache-tracker-cold-start-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        let cache = ts_control::NetmapCache::new(&dir);
        let unsigned_key = format!("nodekey:{}", "08".repeat(32));
        let unsigned_peer = format!(
            r#"{{"ID": 2, "StableID": "unsigned", "Key": "{unsigned_key}", "Addresses": ["100.64.0.3/32"]}}"#
        );
        let self_node = r#""Node": {"ID": 9, "StableID": "self", "Key": "nodekey:0101010101010101010101010101010101010101010101010101010101010101", "CapMap": {"cache-network-maps": null}}"#;

        // The earlier process: an unlocked, granted cache with the unsigned peer.
        let earlier = ts_control::NetmapCacheWriter::new(cache.clone());
        let frame = format!(r#"{{{self_node}, "Peers": [{unsigned_peer}]}}"#);
        earlier
            .fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH)
            .expect("an acknowledgement")
            .installed()
            .await;
        assert_eq!(replayed_peers(&cache).await, ["unsigned"]);

        // This process replays it into a fresh tracker; no live update is installed yet.
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());
        let (authority, _) = authority_and_valid_sig();
        let (tka_tx, tka_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((
            test_env(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        let replay = crate::control_runner::replay_from_disk(&cache)
            .await
            .expect("a cached netmap");
        assert!(replay.netmap_cache.is_none());
        tracker
            .ask(Arc::new(replay))
            .await
            .expect("peer tracker is alive");
        assert_eq!(
            await_peer_count(&tracker, 1).await[0].node_key.to_bytes(),
            [8; 32]
        );

        // Control's first netmap turns the lock on. The map poll folds it; the tracker has not
        // received it yet.
        let live = format!(
            r#"{{{self_node}, "TKAInfo": {{"Head": "{}", "Disabled": false}}, "Peers": [{unsigned_peer}]}}"#,
            authority.head().to_base32()
        );
        let mut delayed = ts_control::NetmapFrameDecoder::default()
            .state_update(live.as_bytes())
            .expect("an update");
        delayed.netmap_cache = writer.fold(live.as_bytes(), chrono::DateTime::UNIX_EPOCH);

        // The verified authority is enforced, and evicts the cached peer.
        crate::control_runner::enforce_tka_authority(Some(&writer), &tka_tx, Arc::new(authority))
            .await;
        await_peer_count(&tracker, 0).await;
        let after_eviction = (cache.path().exists(), replayed_peers(&cache).await);

        // The live update arrives: the tracker rejects the unsigned peer, and the cache is written
        // again, from the locked netmap, without it.
        tracker
            .ask(Arc::new(delayed))
            .await
            .expect("peer tracker is alive");
        writer.flush().await;
        let rewritten = cache.path().exists();
        let raw = cached_peers_at(&dir).await.len();
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(
            after_eviction,
            (false, Vec::<String>::new()),
            "the unlocked cache outlived the eviction and replays the evicted peer"
        );
        assert!(rewritten, "the first live update writes the cache again");
        assert_eq!(raw, 0, "without the rejected peer");
    }

    /// Review 63 (codex's `review63_authority_is_unpublished_while_discard_waits_for_io`):
    /// `enforce_tka_authority` publishes the authority only once the cache is gone. The test above
    /// cannot tell "remove, then publish" from "publish, then remove": both leave no file by the
    /// time the tracker has evicted. Here the runtime's only blocking worker is held, so the
    /// removal cannot finish, and the authority must not be visible while it waits.
    #[test]
    fn the_authority_is_published_only_after_the_cache_is_removed() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            let dir = std::env::temp_dir().join(format!(
                "ts-rs-netmap-cache-enforce-order-{}",
                std::process::id()
            ));
            std::fs::remove_dir_all(&dir).ok();
            let cache = ts_control::NetmapCache::new(&dir);
            let writer = ts_control::NetmapCacheWriter::new(cache.clone());
            writer
                .fold(
                    br#"{"Node": {"ID": 9, "StableID": "self", "CapMap": {"cache-network-maps": null}}}"#,
                    chrono::DateTime::UNIX_EPOCH,
                )
                .expect("an acknowledgement")
                .installed()
                .await;
            let written = cache.path().exists();
            let (authority, _) = authority_and_valid_sig();
            let (cell, _rx) = watch::channel(None);

            // Hold the only blocking worker, so the cache's file removal queues behind it.
            let (held_tx, held_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let holder = tokio::task::spawn_blocking(move || {
                held_tx.send(()).ok();
                release_rx.recv().ok();
            });
            held_rx.await.expect("the blocking worker is held");

            let mut enforcing = std::pin::pin!(crate::control_runner::enforce_tka_authority(
                Some(&writer),
                &cell,
                Arc::new(authority),
            ));
            let waiting = futures::poll!(enforcing.as_mut()).is_pending();
            let while_waiting = (cache.path().exists(), cell.borrow().is_some());

            release_tx.send(()).ok();
            holder.await.expect("the holder finishes");
            enforcing.await;
            let after = (cache.path().exists(), cell.borrow().is_some());
            std::fs::remove_dir_all(&dir).ok();

            assert!(written, "the granted netmap is cached");
            assert!(waiting, "the removal waits for the blocking worker");
            assert_eq!(
                while_waiting,
                (true, false),
                "the authority was published before the cache was removed"
            );
            assert_eq!(after, (false, true));
        });
    }

    /// An authority change that evicts a peer publishes the eviction before it rewrites the netmap
    /// cache, so the dataplane does not keep the evicted peer while the cache I/O waits. Here the
    /// runtime's only blocking worker is held, so the rewrite cannot finish, and the eviction must
    /// still reach the `Arc<PeerState>` subscribers. Before, the tracker awaited the rewrite first.
    #[test]
    fn an_eviction_is_published_before_the_cache_is_rewritten() {
        use kameo::actor::Spawn as _;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .expect("a runtime");
        runtime.block_on(async {
            let dir = std::env::temp_dir().join(format!(
                "ts-rs-netmap-cache-eviction-order-{}",
                std::process::id()
            ));
            std::fs::remove_dir_all(&dir).ok();
            let writer = ts_control::NetmapCacheWriter::new(ts_control::NetmapCache::new(&dir));
            let (authority, sig) = authority_and_valid_sig();
            let env = test_env();
            let (tka_tx, tka_rx) = watch::channel(None);
            let tracker = PeerTracker::spawn((
                env.clone(),
                tka_rx,
                tokio::sync::watch::channel(None).1,
                crate::peer_tracker::tka_tests::no_logout(),
            ));
            let seen: Arc<std::sync::Mutex<Vec<bool>>> = Default::default();
            let tap = SilentDiscoTap::spawn(seen.clone());
            env.subscribe::<Arc<PeerState>>(&tap)
                .await
                .expect("subscribe the tap");

            // Installed with no authority: both peers admitted, and the cache written.
            tracker
                .ask(Arc::new(installed_from_frame(
                    &signed_cache_frame(&sig),
                    &writer,
                )))
                .await
                .expect("peer tracker is alive");
            await_cached_peers(&dir, &["good", "unsigned"]).await;
            let published = await_tap(&seen, 1).await.len();

            // Hold the only blocking worker, so the cache rewrite queues behind it.
            let (held_tx, held_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let holder = tokio::task::spawn_blocking(move || {
                held_tx.send(()).ok();
                release_rx.recv().ok();
            });
            held_rx.await.expect("the blocking worker is held");

            // The authority evicts `unsigned`.
            tka_tx.send_replace(Some(Arc::new(authority)));
            let mut evicted = false;
            for _ in 0..200 {
                if seen.lock().expect("tap mutex").len() > published {
                    evicted = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }

            release_tx.send(()).ok();
            holder.await.expect("the holder finishes");
            await_cached_peers(&dir, &["good"]).await;
            std::fs::remove_dir_all(&dir).ok();
            assert!(
                evicted,
                "the eviction waited for the netmap cache rewrite before reaching the dataplane"
            );
        });
    }

    /// Review 62, round 3: an authority that evicts nothing still removes the cache first
    /// (`enforce_tka_authority`), and the tracker, holding a live acknowledgement, writes it again
    /// at once with the peers it kept, rather than leaving it absent until control's next netmap.
    #[tokio::test]
    async fn an_authority_that_evicts_nothing_leaves_the_cache_written() {
        use kameo::actor::Spawn as _;

        let dir = std::env::temp_dir().join(format!(
            "ts-rs-netmap-cache-tracker-no-eviction-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        let cache = ts_control::NetmapCache::new(&dir);
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());
        let (authority, _) = authority_and_valid_sig();
        let (tka_tx, tka_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((
            test_env(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));

        let frame =
            br#"{"Node": {"ID": 9, "StableID": "self", "CapMap": {"cache-network-maps": null}}}"#;
        let mut update = ts_control::NetmapFrameDecoder::default()
            .state_update(frame)
            .expect("an update");
        update.netmap_cache = writer.fold(frame, chrono::DateTime::UNIX_EPOCH);
        tracker
            .ask(Arc::new(update))
            .await
            .expect("peer tracker is alive");
        writer.flush().await;
        assert!(cache.path().exists());

        crate::control_runner::enforce_tka_authority(Some(&writer), &tka_tx, Arc::new(authority))
            .await;
        let mut written = false;
        for _ in 0..2000 {
            if cache.path().exists() {
                written = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        std::fs::remove_dir_all(&dir).ok();
        assert!(
            written,
            "the cache stayed removed after an authority that evicted nothing"
        );
    }

    /// Degenerate input: two DISTINCT nodes sharing one `stable_id` in a single `Full`, one with a
    /// valid signature and one unsigned, under an active lock. Each node is judged by its OWN verdict
    /// (the per-node `admits` vector), so the unsigned node is never admitted on the strength of its
    /// signed twin. The single-verify `Full` refactor keeps this per-node semantics (a stable_id-set
    /// alone would have admitted whichever node was upserted last). Malformed control input; asserted
    /// only to lock the verdict-per-node behavior against regression.
    #[tokio::test]
    async fn tka_full_duplicate_stable_id_judges_each_node_on_its_own_signature() {
        let (authority, sig) = authority_and_valid_sig();
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority));

        // Both carry stable_id "dup"; the signed one authorizes NODE_KEY_BYTES, the other is unsigned
        // and uses a different node key. Order them unsigned-last so a last-writer-wins stable_id set
        // would (wrongly) leave the unsigned node's key in the db.
        let signed = peer_node("dup", NODE_KEY_BYTES, sig);
        let unsigned = Node {
            id: 2,
            ..peer_node("dup", [8u8; 32], vec![])
        };
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![signed.clone(), unsigned.clone()]),
            local_now(),
        );

        // The unsigned node's own verdict failed, so its key must NOT be present, regardless of the
        // shared stable_id. (The signed twin retained the stable_id; the db holds the signed key.)
        assert!(
            tracker.peer_db().get(&unsigned.node_key).is_none(),
            "a node whose own signature fails must not be admitted via a stable_id twin"
        );
        assert!(tracker.peer_db().get(&signed.node_key).is_some());
    }

    /// Full-path consistency under two KEPT nodes sharing a `stable_id`: `peer_db.upsert` is
    /// last-writer-wins on `stable_id`, so the db ends holding exactly one node for that id (the last
    /// kept), and `retain` never evicts that just-upserted id (`retained_ids` contains the shared id
    /// because at least one of its nodes was kept). No lock here, so both nodes are "kept". This pins
    /// the published-state invariant the whole-surface audit flagged: `retain` and the upsert loop
    /// agree on the surviving stable_id. Malformed control input; asserted for robustness.
    #[tokio::test]
    async fn tka_full_duplicate_stable_id_both_kept_is_consistent() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let first = peer_node("dup", [1u8; 32], vec![]);
        let last = Node {
            id: 2,
            ..peer_node("dup", [2u8; 32], vec![])
        };
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![first.clone(), last.clone()]),
            local_now(),
        );

        // Two control IDs sharing a stable ID are two rows; each is kept on its own verdict.
        assert_eq!(tracker.peer_db().peers().len(), 2, "one row per control ID");
        assert!(tracker.peer_db().get(&last.node_key).is_some());
        assert!(tracker.peer_db().get(&first.node_key).is_some());
    }

    /// A peer admitted in one `Full`, then in a later `Full` presenting a key that a co-resident
    /// peer's rotation chain has rotated away, is EVICTED — the cross-peer rotation filter applies on
    /// every resync, not only at first admission. Exercises the rotation filter through two
    /// sequential `Full` updates with real signing.
    #[tokio::test]
    async fn tka_full_rotation_obsolete_evicts_on_resync() {
        use ed25519_dalek::SigningKey;
        use ts_tka::NodeKeySignature;

        let trusted = SigningKey::from_bytes(&[42u8; 32]);
        let trusted_pub = trusted.verifying_key().to_bytes().to_vec();
        let authority = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted_pub.clone(),
                }],
            },
        );
        let pivot = SigningKey::from_bytes(&[9u8; 32]);
        let pivot_pub: [u8; 32] = pivot.verifying_key().to_bytes();

        // First Full: the soon-to-be-stale peer presents the pivot key with a valid Direct sig.
        let stale_sig = NodeKeySignature::sign_direct(&pivot_pub, &trusted).serialize();
        let stale_peer = peer_node("stale", pivot_pub, stale_sig);
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority));
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![stale_peer.clone()]),
            local_now(),
        );
        assert!(
            tracker.peer_db().get(&stale_peer.node_key).is_some(),
            "the stale peer is admitted while no rotation has superseded it yet"
        );

        // Second Full: a freshly-rotated peer (whose chain rotated AWAY the pivot key) joins, and the
        // stale peer is re-included. The rotation filter now obsoletes the pivot key ⇒ stale evicted.
        let new_key = [4u8; 32];
        let new_sig = NodeKeySignature::sign_rotation(&new_key, &trusted, &pivot).serialize();
        let new_peer = Node {
            id: 2,
            ..peer_node("rotated", new_key, new_sig)
        };
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![new_peer.clone(), stale_peer.clone()]),
            local_now(),
        );
        assert!(
            tracker.peer_db().get(&new_peer.node_key).is_some(),
            "the freshly-rotated peer is admitted"
        );
        assert!(
            tracker.peer_db().get(&stale_peer.node_key).is_none(),
            "the stale peer is EVICTED on the resync once a rotation supersedes its key"
        );
    }

    /// Design requirement F2a-1: expiry runs before the Tailnet-Lock pass, as Go flags the netmap
    /// before `tkaFilterNetmapLocked`. Live signed A; a rebuild carries B, expired on the local
    /// clock but not flagged by control, holding a valid rotation away from A's key. B's key is
    /// broken before its rotation details are read, so B is not admitted under the lock and A,
    /// whose key nothing valid obsoletes, stays usable. Without a lock B is installed as expired.
    /// On the tree before this change the raw B obsoleted A and A was evicted.
    #[tokio::test]
    async fn a_locally_expired_successor_keeps_its_live_predecessor() {
        use ed25519_dalek::SigningKey;
        use ts_tka::NodeKeySignature;

        let trusted = SigningKey::from_bytes(&[42u8; 32]);
        let authority = || {
            Authority::from_state(
                AumHash([0; 32]),
                State {
                    keys: vec![Key {
                        kind: KeyKind::Ed25519,
                        votes: 1,
                        public: trusted.verifying_key().to_bytes().to_vec(),
                    }],
                },
            )
        };
        let pivot = SigningKey::from_bytes(&[9u8; 32]);
        let a_key: [u8; 32] = pivot.verifying_key().to_bytes();
        let a = peer_node(
            "a",
            a_key,
            NodeKeySignature::sign_direct(&a_key, &trusted).serialize(),
        );
        let b_key = [4u8; 32];
        let mut b = peer_node(
            "b",
            b_key,
            NodeKeySignature::sign_rotation(&b_key, &trusted, &pivot).serialize(),
        );
        b.id = 2;
        b.node_key_expiry = Some(local_now() - chrono::TimeDelta::hours(1));
        assert!(!b.expired, "control did not flag it");

        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority()));
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![a.clone()]), local_now());
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![a.clone(), b.clone()]),
            local_now(),
        );
        let (_, kept) = tracker
            .peer_db()
            .get(&a.stable_id)
            .expect("A stays installed");
        assert_eq!(kept.node_key, a.node_key, "A stays usable");
        assert!(
            tracker.peer_db().get(&b.stable_id).is_none(),
            "B is absent under the lock, under any key"
        );

        let (mut unlocked, _tka_tx) = PeerTracker::for_test(test_env(), None);
        unlocked.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![a.clone(), b.clone()]),
            local_now(),
        );
        let (_, installed) = unlocked
            .peer_db()
            .get(&b.stable_id)
            .expect("B is installed");
        assert!(installed.expired, "as expired");
        assert_ne!(installed.node_key, b.node_key, "with its key broken");
        assert!(
            installed.underlay_addresses.is_empty() && installed.derp_region.is_none(),
            "with no endpoints and no home DERP (Go expiry.go:128-129)"
        );
        assert!(
            unlocked.peer_db().get(&a.stable_id).is_some(),
            "and A stays"
        );
    }

    /// An authority trusting only `signer`'s key.
    pub(crate) fn authority_trusting(signer: &ed25519_dalek::SigningKey) -> Authority {
        Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: signer.verifying_key().to_bytes().to_vec(),
                }],
            },
        )
    }

    /// A and its rotation successor B are offered; B obsoletes A. B's key then expires and a map
    /// arrives that changes only DNS, so the fold keeps the same peer `Arc`. Every map is installed
    /// whole, and the expiry-first admission over it brings A back and keeps B out. The expiry
    /// timer alone does not: it judges the installed rows only, so A comes back with the next map
    /// or an authority change, as in Go.
    #[tokio::test]
    async fn a_peer_free_rebuild_readmits_the_predecessor_after_expiry() {
        use ed25519_dalek::SigningKey;
        use ts_tka::NodeKeySignature;

        let trusted = SigningKey::from_bytes(&[42u8; 32]);
        let pivot = SigningKey::from_bytes(&[9u8; 32]);
        let a_key = pivot.verifying_key().to_bytes();
        let mut a = peer_node(
            "a",
            a_key,
            NodeKeySignature::sign_direct(&a_key, &trusted).serialize(),
        );
        a.id = 2;
        let b_key = [4u8; 32];
        let mut b = peer_node(
            "b",
            b_key,
            NodeKeySignature::sign_rotation(&b_key, &trusted, &pivot).serialize(),
        );
        b.id = 3;
        let before = local_now();
        let expiry = before + chrono::TimeDelta::hours(1);
        b.node_key_expiry = Some(expiry);
        let map = ts_control::FoldedMap {
            peers: Arc::new(
                [(a.id, Arc::new(a.clone())), (b.id, Arc::new(b.clone()))]
                    .into_iter()
                    .collect(),
            ),
            ..Default::default()
        };
        let after = expiry + chrono::TimeDelta::seconds(1);

        // Through the shim: a DNS-only map after B expired.
        let mut shim = crate::compat::LegacyProjection::default();
        let (mut tracker, _tka_tx) =
            PeerTracker::for_test(test_env(), Some(authority_trusting(&trusted)));
        let fresh = shim.project(ts_control::SessionOpen::Fresh, &map);
        tracker.apply_peer_update(fresh.peer_update.as_ref().unwrap(), before);
        assert!(
            tracker.peer_db().get(&a.stable_id).is_none(),
            "B obsoletes A"
        );
        assert!(tracker.peer_db().get(&b.stable_id).is_some());
        let dns_only = map
            .with_response(br#"{"DNSConfig":{"Domains":["example.com"]}}"#)
            .unwrap();
        assert!(Arc::ptr_eq(&map.peers, &dns_only.peers));
        let continuing = shim.project(ts_control::SessionOpen::Continuing, &dns_only);
        let update = continuing
            .peer_update
            .as_ref()
            .expect("an unchanged set still reaches the tracker");
        let (upserts, deletions) = tracker.apply_peer_update(update, after);
        assert!(tracker.peer_db().get(&a.stable_id).is_some(), "A returns");
        assert!(
            tracker.peer_db().get(&b.stable_id).is_none(),
            "expired B is not admitted under the lock"
        );
        assert_eq!((upserts.len(), deletions.len()), (1, 1));

        // Through the expiry timer, with no map at all: it judges the installed rows only,
        // so B leaves and A, which the lock kept out, stays out until a map or an authority
        // change judges the whole set (Go `handleNetmapExpiry`, `local.go:2255-2270`).
        let (mut tracker, _tka_tx) =
            PeerTracker::for_test(test_env(), Some(authority_trusting(&trusted)));
        tracker.apply_peer_update(fresh.peer_update.as_ref().unwrap(), before);
        assert!(tracker.peer_db().get(&a.stable_id).is_none());
        tracker.reevaluate_expiry(after);
        assert!(
            tracker.peer_db().get(&a.stable_id).is_none(),
            "the timer does not bring A back"
        );
        assert!(tracker.peer_db().get(&b.stable_id).is_none());
        tracker
            .readmit_candidate(after)
            .expect("the installed map is retained");
        assert!(
            tracker.peer_db().get(&a.stable_id).is_some(),
            "an authority change judges the whole map, and A comes back"
        );
        assert!(tracker.peer_db().get(&b.stable_id).is_none());
    }

    /// Review 88 M11: an A+B rotation through a continuing session, from the fold's maps through
    /// the shim's `Rebuild` into the tracker's admission. A session opens with signed A. A
    /// continuing map adds B, which rotates away from A's key: B is installed and A evicted. A
    /// later map changes B's endpoint, then its key (a fresh rotation from the same pivot): B keeps
    /// its `PeerId` across the endpoint change and gets a fresh one with the new key, its old key
    /// stops resolving, and A stays out. A new session that restates
    /// only A installs A again and drops B.
    #[tokio::test]
    async fn a_continuing_rotation_through_the_shim_installs_the_successor() {
        use ed25519_dalek::SigningKey;
        use ts_tka::NodeKeySignature;

        let trusted = SigningKey::from_bytes(&[42u8; 32]);
        let pivot = SigningKey::from_bytes(&[9u8; 32]);
        let a_key = pivot.verifying_key().to_bytes();
        let mut a = peer_node(
            "a",
            a_key,
            NodeKeySignature::sign_direct(&a_key, &trusted).serialize(),
        );
        a.id = 2;
        let rotated = |key: [u8; 32]| {
            let mut b = peer_node(
                "b",
                key,
                NodeKeySignature::sign_rotation(&key, &trusted, &pivot).serialize(),
            );
            b.id = 3;
            b
        };
        let b = rotated([4u8; 32]);
        let a_row = Arc::new(a.clone());
        let folded = |rows: Vec<Arc<Node>>| ts_control::FoldedMap {
            peers: Arc::new(rows.into_iter().map(|row| (row.id, row)).collect()),
            ..Default::default()
        };
        let mut shim = crate::compat::LegacyProjection::default();
        let (mut tracker, _tka_tx) =
            PeerTracker::for_test(test_env(), Some(authority_trusting(&trusted)));
        let install = |tracker: &mut PeerTracker,
                       shim: &mut crate::compat::LegacyProjection,
                       open,
                       map: &ts_control::FoldedMap| {
            let update = shim.project(open, map);
            tracker.apply_peer_update(
                update.peer_update.as_ref().expect("a peer update"),
                local_now(),
            )
        };
        use ts_control::SessionOpen::{Continuing, Fresh};

        install(&mut tracker, &mut shim, Fresh, &folded(vec![a_row.clone()]));
        assert!(
            tracker.peer_db().get(&a.stable_id).is_some(),
            "A opens the session"
        );

        let b_row = Arc::new(b.clone());
        let (upserts, deletions) = install(
            &mut tracker,
            &mut shim,
            Continuing,
            &folded(vec![a_row.clone(), b_row]),
        );
        let (b_id, _) = tracker.peer_db().get(&b.stable_id).expect("B is installed");
        assert!(
            tracker.peer_db().get(&a.stable_id).is_none(),
            "B obsoletes A"
        );
        assert_eq!((upserts.len(), deletions.len()), (1, 1));

        let mut moved = b.clone();
        moved.underlay_addresses = vec!["192.0.2.9:41641".parse().unwrap()];
        install(
            &mut tracker,
            &mut shim,
            Continuing,
            &folded(vec![a_row.clone(), Arc::new(moved.clone())]),
        );
        let (id, installed) = tracker.peer_db().get(&b.stable_id).unwrap();
        assert_eq!(
            (id, &installed.underlay_addresses),
            (b_id, &moved.underlay_addresses)
        );
        assert!(tracker.peer_db().get(&a.stable_id).is_none());

        let rekeyed = rotated([5u8; 32]);
        install(
            &mut tracker,
            &mut shim,
            Continuing,
            &folded(vec![a_row.clone(), Arc::new(rekeyed.clone())]),
        );
        let (rekeyed_id, _) = tracker.peer_db().get(&rekeyed.node_key).expect("B rekeyed");
        assert_ne!(rekeyed_id, b_id, "a new key is a new peer");
        assert!(
            tracker.peer_db().get(&b.node_key).is_none(),
            "B's old key stops resolving"
        );
        assert!(tracker.peer_db().get(&a.stable_id).is_none(), "A stays out");

        shim.reset();
        install(&mut tracker, &mut shim, Fresh, &folded(vec![a_row]));
        assert!(
            tracker.peer_db().get(&a.stable_id).is_some(),
            "a new session restates A"
        );
        assert!(tracker.peer_db().get(&b.stable_id).is_none());
    }

    /// Review 88 R2-H2, authority change: X is signed by a key H does not trust, so H keeps it out.
    /// The lock advances to H', which trusts that key. A later map that changes only DNS hands the
    /// tracker the whole set, which H' admits; the authority change alone does the same, as Go
    /// filters the netmap it holds with the authority it just synced. Before the fix X stayed out
    /// until a map changed the peer set.
    #[tokio::test]
    async fn a_row_rejected_under_h_is_admitted_once_h_prime_signs_it() {
        use ed25519_dalek::SigningKey;
        use ts_tka::NodeKeySignature;

        let (k1, k2) = (
            SigningKey::from_bytes(&[42u8; 32]),
            SigningKey::from_bytes(&[43u8; 32]),
        );
        let x_key = [7u8; 32];
        let mut x = peer_node(
            "x",
            x_key,
            NodeKeySignature::sign_direct(&x_key, &k2).serialize(),
        );
        x.id = 2;
        let map = ts_control::FoldedMap {
            peers: Arc::new([(x.id, Arc::new(x.clone()))].into_iter().collect()),
            ..Default::default()
        };
        let dns_only = map
            .with_response(br#"{"DNSConfig":{"Domains":["example.com"]}}"#)
            .unwrap();

        // A later map.
        let mut shim = crate::compat::LegacyProjection::default();
        let (mut tracker, tka_tx) =
            PeerTracker::for_test(test_env(), Some(authority_trusting(&k1)));
        let fresh = shim.project(ts_control::SessionOpen::Fresh, &map);
        tracker.apply_peer_update(fresh.peer_update.as_ref().unwrap(), local_now());
        assert!(tracker.peer_db().get(&x.stable_id).is_none(), "H rejects X");
        tka_tx.send_replace(Some(Arc::new(authority_trusting(&k2))));
        let continuing = shim.project(ts_control::SessionOpen::Continuing, &dns_only);
        tracker.apply_peer_update(continuing.peer_update.as_ref().unwrap(), local_now());
        assert!(tracker.peer_db().get(&x.stable_id).is_some(), "H' admits X");

        // The authority change alone.
        let (mut tracker, tka_tx) =
            PeerTracker::for_test(test_env(), Some(authority_trusting(&k1)));
        tracker.apply_peer_update(fresh.peer_update.as_ref().unwrap(), local_now());
        assert!(tracker.peer_db().get(&x.stable_id).is_none());
        tka_tx.send_replace(Some(Arc::new(authority_trusting(&k2))));
        let (upserts, _) = tracker
            .readmit_candidate(local_now())
            .expect("the offered set is retained");
        assert!(tracker.peer_db().get(&x.stable_id).is_some(), "H' admits X");
        assert_eq!(upserts.len(), 1);
    }

    /// Whether the tracker has an expiry timer armed.
    struct ExpiryArmed;

    impl Message<ExpiryArmed> for PeerTracker {
        type Reply = bool;

        async fn handle(&mut self, _: ExpiryArmed, _: &mut Context<Self, Self::Reply>) -> bool {
            self.expiry_timer.is_some()
        }
    }

    /// Review 88 R3-H2, through the actor: H rejects X, the only peer with a key expiry. H' signs
    /// X, and the authority change admits it; the timer is armed for X's expiry. Before the fix the
    /// admission left no timer, and X stayed past its expiry until some later map.
    ///
    /// CodeRabbit on #740: the timer is armed while H still rejects X, as Go arms it from the
    /// netmap before its lock filter. Before, only installed peers armed it, so an expiry that
    /// would make a rejected peer's rival admissible woke nothing.
    #[tokio::test]
    async fn an_authority_that_admits_a_peer_arms_its_expiry() {
        use ed25519_dalek::SigningKey;
        use kameo::actor::Spawn as _;
        use ts_tka::NodeKeySignature;

        let (k1, k2) = (
            SigningKey::from_bytes(&[42u8; 32]),
            SigningKey::from_bytes(&[43u8; 32]),
        );
        let key = [7u8; 32];
        let mut x = peer_node(
            "x",
            key,
            NodeKeySignature::sign_direct(&key, &k2).serialize(),
        );
        x.node_key_expiry = Some(local_now() + chrono::TimeDelta::hours(1));
        let (tka_tx, tka_rx) = watch::channel(Some(Arc::new(authority_trusting(&k1))));
        let actor = PeerTracker::spawn((test_env(), tka_rx, watch::channel(None).1, no_logout()));
        let map = ts_control::FoldedMap {
            peers: Arc::new([(x.id, Arc::new(x.clone()))].into_iter().collect()),
            ..Default::default()
        };
        let fresh = crate::compat::LegacyProjection::default()
            .project(ts_control::SessionOpen::Fresh, &map);
        actor.ask(Arc::new(fresh)).await.unwrap();
        assert!(
            actor.ask(ExpiryArmed).await.unwrap(),
            "the expiry of a peer H rejects is armed too"
        );

        tka_tx.send_replace(Some(Arc::new(authority_trusting(&k2))));
        actor.ask(TkaAuthorityChanged).await.unwrap();
        assert!(
            actor
                .ask(PeerByStableId {
                    stable_id: x.stable_id.clone()
                })
                .await
                .unwrap()
                .is_some(),
            "H' admits X"
        );
        assert!(
            actor.ask(ExpiryArmed).await.unwrap(),
            "the admitted peer's expiry is armed"
        );
    }

    /// A signed rotation: A, signed by `trusted` with the pivot key as its node key, and B, which
    /// rotates A away and expires in an hour (ids 2 and 3). The lock keeps B and drops A until B
    /// expires.
    pub(crate) fn rotation_with_expiring_successor(
        trusted: &ed25519_dalek::SigningKey,
        now: chrono::DateTime<chrono::Utc>,
    ) -> (Node, Node) {
        use ts_tka::NodeKeySignature;
        let pivot = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let a_key = pivot.verifying_key().to_bytes();
        let b_key = [4u8; 32];
        let mut a = peer_node(
            "a",
            a_key,
            NodeKeySignature::sign_direct(&a_key, trusted).serialize(),
        );
        a.id = 2;
        let mut b = peer_node(
            "b",
            b_key,
            NodeKeySignature::sign_rotation(&b_key, trusted, &pivot).serialize(),
        );
        b.id = 3;
        b.node_key_expiry = Some(now + chrono::TimeDelta::hours(1));
        (a, b)
    }

    /// B rotates A away, and the cache holds B alone. Control's clock moves two hours on and B
    /// expires. The expiry pass judges the installed peers only, as Go's `handleNetmapExpiry` does
    /// (`local.go:2255-2270`): B leaves, its broken key failing the lock, and A, which the lock
    /// kept out, stays out. The cache follows the installed set at once, without another map: it
    /// holds nothing. The next map judges control's rows again and admits A, and the cache holds A.
    #[tokio::test]
    async fn an_expiry_readmission_rewrites_the_cached_peers() {
        use base64::Engine as _;
        use kameo::actor::Spawn as _;

        let trusted = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let now = local_now();
        let (a, b) = rotation_with_expiring_successor(&trusted, now);
        let encode = |sig: &[u8]| base64::engine::general_purpose::STANDARD.encode(sig);
        let opening = serde_json::json!({
            "Node": {"ID": 1, "StableID": "self", "CapMap": {"cache-network-maps": null}},
            "Peers": [
                {"ID": 2, "StableID": "a", "Key": a.node_key.to_string(),
                    "KeySignature": encode(&a.key_signature)},
                {"ID": 3, "StableID": "b", "Key": b.node_key.to_string(),
                    "KeySignature": encode(&b.key_signature), "KeyExpiry": b.node_key_expiry},
            ],
        })
        .to_string();

        let dir = std::env::temp_dir().join(format!(
            "ts-rs-expiry-readmission-cache-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        let writer = ts_control::NetmapCacheWriter::new(ts_control::NetmapCache::new(&dir));
        let update = installed_from_frame(&opening, &writer);
        let (_tka_tx, tka_rx) = watch::channel(Some(Arc::new(authority_trusting(&trusted))));
        let (time_tx, time_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((test_env(), tka_rx, time_rx, no_logout()));
        tracker.ask(Arc::new(update)).await.unwrap();
        tracker.ask(FlushNetmapCache).await.unwrap();
        let cached = cached_peers_at(&dir).await;
        assert_eq!(
            cached
                .iter()
                .map(|p| p.stable_id.0.as_str())
                .collect::<Vec<_>>(),
            ["b"]
        );

        // The cache I/O is held, as on a slow disk: the expiry pass hands the rewrite to the
        // cache's ordered worker and does not wait for it (GeiserX #715).
        let held = writer.hold_io().await;
        time_tx.send_replace(Some(ts_control::ControlTimeSample {
            epoch: ts_control::Epoch::initial(),
            control: now + chrono::TimeDelta::hours(2),
            local_at_receive: now,
        }));
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tracker.ask(ControlTimeChanged),
        )
        .await
        .expect("the expiry pass waited for the netmap cache")
        .unwrap();
        let has = async |node: &Node| {
            tracker
                .ask(PeerByStableId {
                    stable_id: node.stable_id.clone(),
                })
                .await
                .unwrap()
                .is_some()
        };
        assert!(
            !has(&a).await,
            "B's expiry judges the installed peers only: A stays out"
        );
        assert!(!has(&b).await, "B's broken key fails the lock");
        drop(held);
        tracker.ask(FlushNetmapCache).await.unwrap();
        let cached = cached_peers_at(&dir).await;
        assert!(
            cached.is_empty(),
            "the cached peers follow the installed set without another map: {cached:?}"
        );

        // The next map judges control's rows again, and admits A.
        let next = installed_from_frame(&opening, &writer);
        tracker.ask(Arc::new(next)).await.unwrap();
        assert!(has(&a).await, "the next map admits A");
        tracker.ask(FlushNetmapCache).await.unwrap();
        let cached = cached_peers_at(&dir).await;
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(
            cached
                .iter()
                .map(|p| p.stable_id.0.as_str())
                .collect::<Vec<_>>(),
            ["a"],
            "the cached peers follow the installed set"
        );
    }

    /// B rotates A away. A logout moves the runner's epoch; then B's expiry comes
    /// due (a clock change) and the authority changes. Neither installs A from the old session's
    /// set, although the reset that drops that set has not arrived yet: once the epoch moved, no
    /// pass judges the old map. Once it has, every installed
    /// peer is withdrawn, and a new session's set is installed and judged again.
    #[tokio::test]
    async fn a_logout_fences_the_retained_peer_set() {
        use ed25519_dalek::SigningKey;
        use kameo::actor::Spawn as _;
        use ts_tka::NodeKeySignature;

        let trusted = SigningKey::from_bytes(&[42u8; 32]);
        let now = local_now();
        let (a, b) = rotation_with_expiring_successor(&trusted, now);
        let mut z = peer_node(
            "z",
            [11u8; 32],
            NodeKeySignature::sign_direct(&[11u8; 32], &trusted).serialize(),
        );
        z.id = 5;
        let (tka_tx, tka_rx) = watch::channel(Some(Arc::new(authority_trusting(&trusted))));
        let (time_tx, time_rx) = watch::channel(None);
        let (epoch_tx, epoch_rx) = watch::channel(ts_control::Epoch::initial());
        let tracker = PeerTracker::spawn((test_env(), tka_rx, time_rx, epoch_rx));
        tracker
            .ask(Arc::new(netmap_with_peers(vec![
                a.clone(),
                b.clone(),
                z.clone(),
            ])))
            .await
            .unwrap();
        let has = async |stable_id: &StableNodeId| {
            tracker
                .ask(PeerByStableId {
                    stable_id: stable_id.clone(),
                })
                .await
                .unwrap()
        };
        assert!(has(&a.stable_id).await.is_none(), "B rotates A away");
        assert!(has(&b.stable_id).await.is_some());
        assert!(has(&z.stable_id).await.is_some());

        // The logout: the epoch moves, the reset is still on its way.
        let next = ts_control::Epoch::initial().next();
        epoch_tx.send_replace(next);
        time_tx.send_replace(Some(ts_control::ControlTimeSample {
            epoch: ts_control::Epoch::initial(),
            control: now + chrono::TimeDelta::hours(2),
            local_at_receive: now,
        }));
        tracker.ask(ControlTimeChanged).await.unwrap();
        assert!(
            has(&b.stable_id).await.is_some_and(|b| !b.expired),
            "once the epoch moved no pass judges the old map: B stays as installed until the reset"
        );
        assert!(
            has(&a.stable_id).await.is_none(),
            "the expiry pass installs nothing of the old session"
        );
        tracker.ask(TkaAuthorityChanged).await.unwrap();
        assert!(
            has(&a.stable_id).await.is_none(),
            "nor does an authority change"
        );

        // The runner's reset: every installed peer is withdrawn, B included.
        tracker.ask(Reset { epoch: next }).await.unwrap();
        assert!(
            has(&z.stable_id).await.is_none(),
            "the logout withdraws the installed peers"
        );
        // Then the new session: X, which the new authority signs, is admitted.
        let k2 = SigningKey::from_bytes(&[43u8; 32]);
        let mut x = peer_node(
            "x",
            [7u8; 32],
            NodeKeySignature::sign_direct(&[7u8; 32], &k2).serialize(),
        );
        x.id = 4;
        tracker
            .ask(Arc::new(netmap_with_peers(vec![x.clone()])))
            .await
            .unwrap();
        assert!(has(&x.stable_id).await.is_none(), "the lock keeps X out");
        tka_tx.send_replace(Some(Arc::new(authority_trusting(&k2))));
        tracker.ask(TkaAuthorityChanged).await.unwrap();
        assert!(
            has(&x.stable_id).await.is_some(),
            "the new session's set is re-admitted"
        );
    }

    /// After the reset: a logout withdraws every installed peer and drops the
    /// map, so the authority the logout then publishes, H', which signs X, installs nothing of the
    /// old session's set: the runner publishes the reset before it stops the old epoch's lock task
    /// (Go `resetForProfileChangeLocked`, `setNetMapLocked(nil)`).
    #[tokio::test]
    async fn a_logout_deletes_all_and_a_later_authority_installs_nothing_of_the_old_map() {
        use ed25519_dalek::SigningKey;
        use kameo::actor::Spawn as _;

        let (old, new) = (
            SigningKey::from_bytes(&[42; 32]),
            SigningKey::from_bytes(&[43; 32]),
        );
        let (x, _) = rotation_with_expiring_successor(&new, local_now());
        let (tka_tx, tka_rx) = watch::channel(Some(Arc::new(authority_trusting(&old))));
        let (epoch_tx, epoch_rx) = watch::channel(ts_control::Epoch::initial());
        let tracker = PeerTracker::spawn((test_env(), tka_rx, watch::channel(None).1, epoch_rx));
        let mut y = peer_node(
            "y",
            [11u8; 32],
            ts_tka::NodeKeySignature::sign_direct(&[11u8; 32], &old).serialize(),
        );
        y.id = 9;
        tracker
            .ask(Arc::new(netmap_with_peers(vec![x.clone(), y.clone()])))
            .await
            .unwrap();
        let has = async |node: &Node| {
            tracker
                .ask(PeerByStableId {
                    stable_id: node.stable_id.clone(),
                })
                .await
                .unwrap()
                .is_some()
        };
        assert!(!has(&x).await, "H rejects X");
        assert!(has(&y).await, "H admits Y");

        // The logout, as the runner does it: the epoch first, then the reset, then the chain its
        // sync committed.
        let next = ts_control::Epoch::initial().next();
        epoch_tx.send_replace(next);
        tracker.ask(Reset { epoch: next }).await.unwrap();
        assert!(!has(&y).await, "the logout withdraws the installed peer");
        tka_tx.send_replace(Some(Arc::new(authority_trusting(&new))));
        tracker.ask(TkaAuthorityChanged).await.unwrap();
        assert!(
            !has(&x).await,
            "the old session's set is not judged under the authority published after the logout"
        );
    }

    /// Review 88 M4 (DS1 through the tracker, design §2d.5): a continuing map that replaces an
    /// installed peer's row under the same node id with one the lock rejects evicts the installed
    /// row; a different-id replacement of the same stable identity installs the new id only.
    #[tokio::test]
    async fn a_rejected_replacement_evicts_the_installed_row() {
        use ed25519_dalek::SigningKey;
        use ts_tka::NodeKeySignature;

        let trusted = SigningKey::from_bytes(&[42u8; 32]);
        let authority = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted.verifying_key().to_bytes().to_vec(),
                }],
            },
        );
        let key = [9u8; 32];
        let signed = peer_node(
            "p",
            key,
            NodeKeySignature::sign_direct(&key, &trusted).serialize(),
        );
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority));
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![signed.clone()]),
            local_now(),
        );
        let (signed_id, _) = tracker.peer_db().get(&signed.stable_id).expect("admitted");

        let unsigned = peer_node("p", [10u8; 32], Vec::new());
        let all: ts_control::PeerMap = Arc::new(
            [(unsigned.id, Arc::new(unsigned.clone()))]
                .into_iter()
                .collect(),
        );
        let published = tracker.apply_peer_update(
            &ts_control::PeerUpdate::Rebuild {
                upsert: vec![unsigned.clone()],
                remove: Vec::new(),
                all,
            },
            local_now(),
        );
        assert!(
            tracker.peer_db().get(&signed.stable_id).is_none(),
            "the rejected replacement evicts the installed row"
        );
        assert_eq!(
            published,
            (HashSet::new(), [signed_id].into()),
            "published as one deletion and no upsert"
        );

        let mut moved = signed.clone();
        moved.id = 77;
        let all: ts_control::PeerMap =
            Arc::new([(moved.id, Arc::new(moved.clone()))].into_iter().collect());
        let (upserts, removed) = tracker.apply_peer_update(
            &ts_control::PeerUpdate::Rebuild {
                upsert: vec![moved.clone()],
                remove: vec![signed.id],
                all,
            },
            local_now(),
        );
        let (moved_id, installed) = tracker.peer_db().get(&moved.stable_id).expect("installed");
        assert_eq!(installed.id, 77, "the new control id");
        assert_eq!(upserts, [moved_id].into());
        assert!(
            removed.is_empty(),
            "nothing installed was under the old id any more"
        );
    }

    /// On the whole set the control
    /// runner sends: control id 2 restated as a different stable identity replaces the installed
    /// row, as the fold keys rows by control id. Accepted, the new identity is the only row under
    /// id 2; rejected by the lock, neither is installed, and the old identity's key and id claims
    /// leave with it.
    #[tokio::test]
    async fn a_whole_set_with_a_new_stable_identity_replaces_the_old_row() {
        use ed25519_dalek::SigningKey;
        use ts_tka::NodeKeySignature;

        let trusted = SigningKey::from_bytes(&[42u8; 32]);
        let signed = |stable: &str, key: [u8; 32]| {
            let mut node = peer_node(
                stable,
                key,
                NodeKeySignature::sign_direct(&key, &trusted).serialize(),
            );
            node.id = 2;
            node
        };
        let old = signed("old-stable", [9u8; 32]);
        let accepted = signed("new-stable", [10u8; 32]);
        let mut rejected = peer_node("new-stable", [11u8; 32], Vec::new());
        rejected.id = 2;

        for (replacement, admitted) in [(&accepted, true), (&rejected, false)] {
            let (mut tracker, _tka_tx) =
                PeerTracker::for_test(test_env(), Some(authority_trusting(&trusted)));
            tracker.apply_peer_update(
                &ts_control::PeerUpdate::Full(vec![old.clone()]),
                local_now(),
            );
            let (old_id, _) = tracker.peer_db().get(&old.stable_id).expect("A installed");
            let all: ts_control::PeerMap =
                Arc::new([(2, Arc::new(replacement.clone()))].into_iter().collect());
            let (upserts, removed) = tracker.apply_peer_update(
                &ts_control::PeerUpdate::Rebuild {
                    upsert: vec![replacement.clone()],
                    remove: Vec::new(),
                    all,
                },
                local_now(),
            );
            assert!(
                tracker.peer_db().get(&old.stable_id).is_none(),
                "the displaced identity leaves (admitted: {admitted})"
            );
            let new_id = tracker
                .peer_db()
                .get(&replacement.stable_id)
                .map(|(id, _)| id);
            assert_eq!(
                (upserts, removed),
                (new_id.into_iter().collect(), [old_id].into()),
                "published as the old peer's deletion and the new peer's upsert, if admitted"
            );
            assert!(tracker.peer_db().get(&old.node_key).is_none());
            assert_eq!(
                tracker.peer_db().get(&replacement.stable_id).is_some(),
                admitted
            );
            assert_eq!(
                tracker.peer_db().get(&2).map(|(_, n)| n.stable_id.clone()),
                admitted.then(|| replacement.stable_id.clone()),
                "control id 2 resolves to the replacement only"
            );
            assert_eq!(tracker.peer_db().peers().len(), usize::from(admitted));
        }
    }

    /// The lock gate on a whole set, for a row that keeps its control ID and node key but comes
    /// back unsigned under a new stable ID: the installed row is evicted, published as exactly
    /// its deletion, and nothing answers for the key.
    #[tokio::test]
    async fn a_whole_set_restating_a_key_unsigned_under_a_new_stable_id_evicts_it() {
        let (authority, sig) = authority_and_valid_sig();
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority));
        let good = peer_node("good", NODE_KEY_BYTES, sig);
        let (upserts, _) = tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![good.clone()]),
            local_now(),
        );
        let admitted = tracker.peer_db().has(&good.id).expect("admitted");
        assert_eq!(upserts, [admitted].into());

        let renamed = peer_node("renamed", NODE_KEY_BYTES, vec![]);
        let all: ts_control::PeerMap = Arc::new(
            [(renamed.id, Arc::new(renamed.clone()))]
                .into_iter()
                .collect(),
        );
        let published = tracker.apply_peer_update(
            &ts_control::PeerUpdate::Rebuild {
                upsert: vec![renamed],
                remove: Vec::new(),
                all,
            },
            local_now(),
        );
        assert_eq!(published, (HashSet::new(), [admitted].into()));
        assert!(tracker.peer_db().get(&good.node_key).is_none());
        assert!(tracker.peer_db().peers().is_empty());
    }

    /// On a whole set: control keeps a live peer under its control ID and
    /// also sends it under a second one, same stable ID and node key (the fold keys rows by control
    /// ID, so a `Rebuild` can carry both, as Go's map session keys `ms.peers` by node ID). Both
    /// rows stay, each with its own `PeerId`; the old ID still resolves to its original peer.
    /// The shared node key goes to the higher control ID, as in Go's WireGuard config (#748,
    /// `node_backend.go:785-786`): the key lookup answers with it, and the dataplane withholds the
    /// lower one.
    #[tokio::test]
    async fn a_whole_set_keeping_both_control_ids_keeps_both_rows() {
        let live = peer_node("p", [9u8; 32], Vec::new());
        let moved = Node {
            id: 77,
            ..live.clone()
        };
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![live.clone()]),
            local_now(),
        );
        let (live_id, _) = tracker.peer_db().get(&live.stable_id).unwrap();

        let all: ts_control::PeerMap = Arc::new(
            [
                (live.id, Arc::new(live.clone())),
                (moved.id, Arc::new(moved.clone())),
            ]
            .into_iter()
            .collect(),
        );
        let (upserts, removed) = tracker.apply_peer_update(
            &ts_control::PeerUpdate::Rebuild {
                upsert: vec![moved.clone()],
                remove: Vec::new(),
                all,
            },
            local_now(),
        );
        let (moved_id, _) = tracker.peer_db().get(&77).expect("the new id is installed");
        assert_ne!(moved_id, live_id, "a new control id is a new peer");
        assert_eq!((upserts, removed), ([moved_id].into(), HashSet::new()));
        assert_eq!(
            tracker.peer_db().get(&live.id).map(|(id, _)| id),
            Some(live_id),
            "the old control id still resolves to its peer"
        );
        assert_eq!(tracker.peer_db().peers().len(), 2);
        assert_eq!(
            tracker.peer_db().get(&live.node_key).map(|(id, _)| id),
            Some(moved_id),
            "the key lookup follows the higher control id"
        );
        assert_eq!(
            crate::dataplane::contested_rows(tracker.peer_db()),
            [live_id].into(),
            "the dataplane withholds the lower control id"
        );
    }

    /// The empty-trusted-key-state brick-guard: an authority with no keys must NOT drop the whole
    /// netmap (a `ts_tka` invariant violation / replayer edge). A verified chain always carries ≥1
    /// key, so this never weakens a genuine lock — it only prevents a black-hole. Uses ≥2 peers
    /// (one signed, one unsigned) to prove it admits **all**, not accidentally just one.
    #[tokio::test]
    async fn tka_empty_keyset_authority_admits_all() {
        use ts_tka::{AumHash, Authority, State};
        let empty_auth = Authority::from_state(AumHash([0u8; 32]), State { keys: Vec::new() });
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(empty_auth));
        let signed = peer_node("signed", [7u8; 32], vec![0xde, 0xad]);
        let mut unsigned = peer_node("unsigned", [8u8; 32], vec![]);
        unsigned.id = 2;
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![signed.clone(), unsigned.clone()]),
            local_now(),
        );
        assert_eq!(
            tracker.peer_db().peers().len(),
            2,
            "an empty-keyset authority must admit ALL peers (brick-guard), not enforce"
        );
    }

    /// Signature-replay / `NodeKeyMismatch`: a structurally-valid signature that authorizes
    /// `NODE_KEY_BYTES` must NOT admit a DIFFERENT node key carrying that same signature blob. This is
    /// the highest-value bypass — if the sig↔node-key binding in `verify_signature` were dropped, this
    /// is the only test that would catch it (the other "bad" peers only flip a byte ⇒ `BadSignature`).
    #[tokio::test]
    async fn tka_active_rejects_valid_sig_for_wrong_node_key() {
        let (authority, sig) = authority_and_valid_sig();
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority));

        // The signature authorizes NODE_KEY_BYTES; attach it to an imposter with a different key.
        let imposter = peer_node("imposter", [0x55u8; 32], sig);
        assert!(
            !tracker.tka_admits(&imposter),
            "a signature bound to one node key must not authorize a different node key"
        );
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![imposter.clone()]),
            local_now(),
        );
        assert!(tracker.peer_db().get(&imposter.node_key).is_none());
    }

    /// `UntrustedKey`: a signature produced by a well-formed Ed25519 key that is NOT in the
    /// authority's trusted-key state must be rejected — distinct from a tampered-byte `BadSignature`.
    #[tokio::test]
    async fn tka_active_rejects_sig_from_untrusted_key() {
        use ed25519_dalek::{Signer, SigningKey};
        let (authority, _sig) = authority_and_valid_sig();
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority));

        // Sign a valid CBOR with a DIFFERENT key (not the one the authority trusts). The key_id in
        // the signature names this untrusted key, so `get_key` misses ⇒ UntrustedKey.
        let rogue = SigningKey::from_bytes(&[99u8; 32]);
        let rogue_pub = rogue.verifying_key().to_bytes().to_vec();
        let preimage = direct_sig_cbor(&NODE_KEY_BYTES, &rogue_pub, None);
        let sig_hash = ts_tka::aum_hash(&preimage).0;
        let signature = rogue.sign(&sig_hash).to_bytes().to_vec();
        let rogue_cbor = direct_sig_cbor(&NODE_KEY_BYTES, &rogue_pub, Some(&signature));

        let peer = peer_node("rogue-signed", NODE_KEY_BYTES, rogue_cbor);
        assert!(
            !tracker.tka_admits(&peer),
            "a signature from a key outside the trusted set must be rejected"
        );
        // Drive the real upsert path too (match the sibling replay test's depth): an untrusted-key
        // signature must keep the peer out of the db, not merely fail the verdict in isolation.
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![peer.clone()]),
            local_now(),
        );
        assert!(tracker.peer_db().get(&peer.node_key).is_none());
    }

    #[tokio::test]
    async fn tka_full_resync_revocation_behavior() {
        // Revocation-on-resync: admit a peer, then re-include the SAME stable_id in a `Full` with a
        // now-invalid signature. Per the Logic review finding, the pre-fix `retain` kept the stale
        // (previously-admitted) entry because membership was decided purely by stable_id.
        //
        // FIXED (not merely documented): the `Full` `retain` now keys on `tka_admits`-passing
        // stable_ids, so a peer whose re-included signature no longer verifies under the active
        // authority is EVICTED. This test asserts eviction. The inactive (authority=None) path is
        // provably unchanged — `tka_admits` always returns `true` there, so the retained set equals
        // the set of re-included stable_ids exactly (see `tka_inactive_full_resync_keeps_*`).
        let (authority, sig) = authority_and_valid_sig();
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority));

        // 1) Admit the peer with a valid signature via a real `Full`.
        let good = peer_node("revoked", NODE_KEY_BYTES, sig.clone());
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![good.clone()]),
            local_now(),
        );
        assert_eq!(tracker.peer_db().peers().len(), 1);
        assert!(tracker.peer_db().get(&good.node_key).is_some());

        // 2) Re-sync the SAME stable_id, but with a now-invalid signature (tamper trailing byte).
        let mut bad_sig = sig;
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0xff;
        let revoked = peer_node("revoked", NODE_KEY_BYTES, bad_sig);
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![revoked.clone()]),
            local_now(),
        );

        // Eviction: the stale entry is dropped because its re-included signature fails the gate.
        assert_eq!(tracker.peer_db().peers().len(), 0);
        assert!(tracker.peer_db().get(&revoked.node_key).is_none());
    }

    #[tokio::test]
    async fn tka_inactive_full_resync_keeps_reincluded_peer() {
        // Guard the inactive (authority=None) path against the revocation fix: with no authority,
        // a peer re-included in a `Full` survives regardless of its signature bytes — byte-for-byte
        // pre-TKA behavior, proving the `Full` `retain` change does not regress the always-taken
        // branch this wave.
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);

        let peer = peer_node("p", NODE_KEY_BYTES, vec![0xde, 0xad]);
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![peer.clone()]),
            local_now(),
        );
        assert_eq!(tracker.peer_db().peers().len(), 1);

        // Re-sync the same stable_id with garbage signature bytes; inactive enforcement keeps it.
        let resynced = peer_node("p", NODE_KEY_BYTES, vec![0x00]);
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![resynced.clone()]),
            local_now(),
        );
        assert_eq!(tracker.peer_db().peers().len(), 1);
        assert!(tracker.peer_db().get(&resynced.node_key).is_some());
    }

    /// A self node carrying `attrs` in its capability map — the channel control uses to set node
    /// attributes, and the one `Node::delta_updates_disabled` reads.
    fn self_node_with(attrs: &[&str]) -> Node {
        let mut node = peer_node("self", [9u8; 32], vec![]);
        for attr in attrs {
            node.cap_map.insert((*attr).to_string(), vec![]);
        }
        node
    }

    /// The node attribute by which control tells this node to stop heartbeating its peers (Go
    /// `tailcfg/nodecap`'s `SilentDisco`).
    const SILENT_DISCO: &str = "silent-disco";

    /// A stand-in for the `Arc<PeerState>` subscribers (`DirectManager` among them) that records the
    /// `silent_disco` flag of every snapshot the tracker publishes, so a test can read what the
    /// direct manager would have been handed without standing up the socket, the dataplane and the
    /// DERP mesh behind it.
    struct SilentDiscoTap {
        seen: Arc<std::sync::Mutex<Vec<bool>>>,
    }
    impl kameo::Actor for SilentDiscoTap {
        type Args = Arc<std::sync::Mutex<Vec<bool>>>;
        type Error = Error;
        async fn on_start(seen: Self::Args, _s: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(Self { seen })
        }
    }
    impl Message<Arc<PeerState>> for SilentDiscoTap {
        type Reply = ();
        async fn handle(&mut self, m: Arc<PeerState>, _c: &mut Context<Self, Self::Reply>) {
            self.seen.lock().expect("tap mutex").push(m.silent_disco);
        }
    }

    /// End to end through the live tracker and the bus: control's `silent-disco` attribute on the
    /// **self** node rides the published peer snapshot, which is how it reaches
    /// `DirectManager` and, from there, the magicsock. Granting and withdrawing both land, and the
    /// attribute is read off the self node of the very response that carried it — the same timing
    /// `disable-delta-updates` has.
    #[tokio::test]
    async fn silent_disco_rides_the_published_peer_snapshot() {
        use kameo::actor::Spawn as _;

        let env = test_env();
        let (_tka_tx, tka_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        let seen: Arc<std::sync::Mutex<Vec<bool>>> = Default::default();
        let tap = SilentDiscoTap::spawn(seen.clone());
        env.subscribe::<Arc<PeerState>>(&tap)
            .await
            .expect("subscribe the tap");

        // Await one reply so the tracker's `on_start` (which subscribes it to the bus) has run.
        assert!(
            tracker
                .ask(AllPeers)
                .await
                .expect("peer tracker started")
                .is_empty()
        );

        // A netmap whose self node carries the attribute.
        tracker
            .tell(Arc::new(ts_control::StateUpdate {
                node: Some(self_node_with(&[SILENT_DISCO])),
                ..netmap_with_peers(vec![peer_node("a", [1u8; 32], vec![])])
            }))
            .await
            .expect("publish the granting netmap");
        await_peer_count(&tracker, 1).await;

        let granted = await_tap(&seen, 1).await;
        assert_eq!(
            granted.last(),
            Some(&true),
            "the attribute on the self node must reach the peer snapshot the direct manager reads"
        );

        // Control withdraws it on the next netmap: the flag has to come back down, because
        // magicsock's setter is live and would otherwise leave the node silent forever.
        tracker
            .tell(Arc::new(ts_control::StateUpdate {
                node: Some(self_node_with(&[])),
                ..netmap_with_peers(vec![peer_node("a", [1u8; 32], vec![])])
            }))
            .await
            .expect("publish the withdrawing netmap");

        let withdrawn = await_tap(&seen, granted.len() + 1).await;
        assert_eq!(
            withdrawn.last(),
            Some(&false),
            "withdrawing the attribute must publish the node back onto the heartbeat cadence"
        );
    }

    /// Wait for the tap to have recorded at least `want` snapshots, returning them.
    async fn await_tap(seen: &Arc<std::sync::Mutex<Vec<bool>>>, want: usize) -> Vec<bool> {
        for _ in 0..1000 {
            {
                let got = seen.lock().expect("tap mutex");
                if got.len() >= want {
                    return got.clone();
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("the tap never saw {want} published peer snapshot(s)");
    }

    /// A node's `user_id` joins against the accumulated UserProfiles table to resolve the owning
    /// user's profile in `WhoIs.user_profile`. With no matching profile, it is `None` (the
    /// pre-existing behavior); once a profile arrives, the same node resolves to it. This
    /// proves the accumulate-then-join path the netmap handler builds.
    fn profile(id: ts_control::UserId, login: &str) -> ts_control::UserProfile {
        ts_control::UserProfile {
            id,
            login_name: login.to_string(),
            display_name: None,
            profile_pic_url: None,
            groups: Vec::new(),
        }
    }

    #[tokio::test]
    async fn whois_resolves_user_from_accumulated_profiles() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);

        // A peer owned by user id 42 at 192.0.2.1 (the peer_node fixture's address).
        let mut peer = peer_node("p", NODE_KEY_BYTES, Vec::new());
        peer.user_id = 42;
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer]), local_now());
        let addr = "192.0.2.1:0".parse().unwrap();

        // No profile yet: the node resolves but its owner is unknown.
        let who = tracker.whois_opt(addr).expect("peer is known");
        assert_eq!(who.user_profile, None);
        assert_eq!(who.user(), None);

        // Profile for a DIFFERENT user must not match.
        tracker
            .user_profiles
            .insert(7, profile(7, "someone-else@example.com"));
        assert_eq!(tracker.whois_opt(addr).unwrap().user(), None);

        // The owning user's profile arrives (as the netmap handler would accumulate it): now the
        // login resolves.
        tracker
            .user_profiles
            .insert(42, profile(42, "alice@example.com"));
        assert_eq!(
            tracker.whois_opt(addr).unwrap().user(),
            Some("alice@example.com".to_string())
        );
    }

    /// The whole carry, end to end: a real `MapResponse` body — the JSON control writes on the map
    /// poll — decoded by the production wire types and the production `From` impls, accumulated by
    /// the production profile merge, and read back out of `whois`.
    ///
    /// `Groups` is why `WhoIs` carries the profile rather than one display label: it is the only
    /// attribute of an owning user that a node cannot re-derive from anything else in the netmap,
    /// so an embedder authorising an inbound connection on group membership has no other source
    /// for it. Every hop here is production code; the only thing the test assembles is the
    /// `StateUpdate` struct itself (`ts_control`'s frame decode is not public, and its own tests
    /// pin the body-to-`StateUpdate` half).
    fn state_update_from_body(body: &str) -> ts_control::StateUpdate {
        let wire: ts_control_serde::MapResponse<'_> =
            serde_json::from_str(body).expect("a real MapResponse body decodes");
        let peers = wire
            .peers
            .as_ref()
            .expect("the fixture carries a full peer set")
            .iter()
            .map(ts_control::Node::from)
            .collect();
        ts_control::StateUpdate {
            user_profiles: wire
                .user_profiles
                .iter()
                .map(ts_control::UserProfile::from)
                .collect(),
            ..netmap_with_peers(peers)
        }
    }

    /// The body control sends for a tailnet with one peer owned by user 42, whose profile carries
    /// `Groups`. `groups` is spliced in so the present and absent cases share one fixture.
    fn netmap_body_with_profile_groups(groups: &str) -> String {
        format!(
            r#"{{
                "MapSessionHandle": "sess-1",
                "Seq": 9,
                "Peers": [{{
                    "ID": 2,
                    "StableID": "peer-2",
                    "Name": "peer.example.ts.net.",
                    "Addresses": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
                    "User": 42
                }}],
                "UserProfiles": [{{
                    "ID": 42,
                    "LoginName": "alice@example.com",
                    "DisplayName": "Alice Smith",
                    "ProfilePicURL": "https://pics.example.com/a?s=1\u0026v=2"{groups}
                }}]
            }}"#
        )
    }

    #[tokio::test]
    async fn whois_carries_user_groups_from_a_real_map_response() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let update = state_update_from_body(&netmap_body_with_profile_groups(
            r#", "Groups": ["engineering@example.com", "group:eng"]"#,
        ));

        tracker.accumulate_user_profiles(&update.user_profiles);
        tracker.apply_peer_update(
            update.peer_update.as_ref().expect("a full peer set"),
            local_now(),
        );

        let who = tracker
            .whois_opt("100.64.0.1:0".parse().unwrap())
            .expect("the peer owns that address");

        let profile = who.user_profile.as_ref().expect("user 42's profile");
        assert_eq!(profile.id, 42);
        assert_eq!(profile.login_name, "alice@example.com");
        assert_eq!(profile.display_name.as_deref(), Some("Alice Smith"));
        assert_eq!(
            profile.profile_pic_url.as_deref(),
            Some("https://pics.example.com/a?s=1&v=2")
        );
        assert_eq!(
            who.user_groups(),
            ["engineering@example.com", "group:eng"],
            "the groups control reported reach the embedder in the order control sent them"
        );
        // The flattened label the pre-widening `WhoIs.user` field carried is unchanged.
        assert_eq!(who.user(), Some("alice@example.com".to_string()));
    }

    /// The absent case, which is what every control server that does not send the field looks
    /// like: no `Groups` key at all. That must yield a profile with an EMPTY group list — never a
    /// missing profile, and never a failed decode that would drop the owner identity entirely.
    #[tokio::test]
    async fn a_map_response_without_groups_yields_an_empty_group_list() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let update = state_update_from_body(&netmap_body_with_profile_groups(""));

        tracker.accumulate_user_profiles(&update.user_profiles);
        tracker.apply_peer_update(
            update.peer_update.as_ref().expect("a full peer set"),
            local_now(),
        );

        let who = tracker
            .whois_opt("100.64.0.1:0".parse().unwrap())
            .expect("the peer owns that address");

        assert!(
            who.user_profile.is_some(),
            "an omitted Groups must not cost us the profile"
        );
        assert_eq!(who.user(), Some("alice@example.com".to_string()));
        assert!(who.user_groups().is_empty());
    }

    /// Control sends profiles incrementally, so a later response restating user 42 replaces the
    /// held copy wholesale — including a group list that SHRANK. A membership control has revoked
    /// must stop being reported, or an embedder authorising on it keeps honouring it forever.
    #[tokio::test]
    async fn a_restated_profile_replaces_the_held_group_list() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let first = state_update_from_body(&netmap_body_with_profile_groups(
            r#", "Groups": ["group:eng", "group:oncall"]"#,
        ));
        tracker.accumulate_user_profiles(&first.user_profiles);
        tracker.apply_peer_update(
            first.peer_update.as_ref().expect("a full peer set"),
            local_now(),
        );

        let second = state_update_from_body(&netmap_body_with_profile_groups(
            r#", "Groups": ["group:eng"]"#,
        ));
        tracker.accumulate_user_profiles(&second.user_profiles);

        let who = tracker
            .whois_opt("100.64.0.1:0".parse().unwrap())
            .expect("the peer owns that address");
        assert_eq!(who.user_groups(), ["group:eng"]);
    }

    /// A new map session replaces the profile table. Session A sends user 42's profile with a group;
    /// session B opens with a peer of user 42 and no profile for it. `WhoIs` must not answer with
    /// session A's groups (CodeRabbit on #740).
    #[tokio::test]
    async fn a_fresh_session_replaces_the_profile_table() {
        use kameo::actor::Spawn as _;

        let (_tka_tx, tka_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((test_env(), tka_rx, watch::channel(None).1, no_logout()));
        let mut peer = peer_node("p", NODE_KEY_BYTES, Vec::new());
        peer.user_id = 42;
        let mut projection = crate::compat::LegacyProjection::default();
        let with_groups = ts_control::UserProfile {
            groups: vec!["group:eng".into()],
            ..profile(42, "alice@example.com")
        };
        let session_a = ts_control::FoldedMap {
            peers: Arc::new([(peer.id, Arc::new(peer.clone()))].into_iter().collect()),
            user_profiles: Arc::new([(42, Arc::new(with_groups))].into_iter().collect()),
            ..Default::default()
        };
        let session_b = ts_control::FoldedMap {
            peers: session_a.peers.clone(),
            ..Default::default()
        };
        let addr: std::net::SocketAddr = "192.0.2.1:0".parse().unwrap();

        let opening = projection.project(ts_control::SessionOpen::Fresh, &session_a);
        tracker.ask(Arc::new(opening)).await.unwrap();
        let who = tracker
            .ask(Whois { addr })
            .await
            .unwrap()
            .expect("the peer");
        assert_eq!(who.user_groups(), ["group:eng"], "session A's profile");

        let opening = projection.project(ts_control::SessionOpen::Fresh, &session_b);
        tracker.ask(Arc::new(opening)).await.unwrap();
        let who = tracker
            .ask(Whois { addr })
            .await
            .unwrap()
            .expect("the peer");
        assert_eq!(
            who.user_profile, None,
            "session B sent no profile for user 42"
        );
    }

    /// `ProfileOfUser` (LocalAPI `user-profile`) answers from the installed map's profile table
    /// at once: nothing before a map, nothing for id 0 or an unknown id, and the profile control
    /// sent otherwise (Go `nodeBackend.UserByID`, `ipn/ipnlocal/node_backend.go:341-346`).
    #[tokio::test]
    async fn profile_of_user_reads_the_installed_profiles() {
        use kameo::actor::Spawn as _;

        let (_tka_tx, tka_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((test_env(), tka_rx, watch::channel(None).1, no_logout()));
        assert_eq!(
            tracker.ask(ProfileOfUser { id: 42 }).await.unwrap(),
            None,
            "no map yet, and the ask does not wait for one"
        );

        let mut projection = crate::compat::LegacyProjection::default();
        let alice = ts_control::UserProfile {
            groups: vec!["group:eng".into()],
            ..profile(42, "alice@example.com")
        };
        let map = ts_control::FoldedMap {
            user_profiles: Arc::new([(42, Arc::new(alice.clone()))].into_iter().collect()),
            ..Default::default()
        };
        let opening = projection.project(ts_control::SessionOpen::Fresh, &map);
        tracker.ask(Arc::new(opening)).await.unwrap();

        assert_eq!(
            tracker.ask(ProfileOfUser { id: 42 }).await.unwrap(),
            Some(alice)
        );
        assert_eq!(tracker.ask(ProfileOfUser { id: 7 }).await.unwrap(), None);
        assert_eq!(tracker.ask(ProfileOfUser { id: 0 }).await.unwrap(), None);
    }

    /// `node` holding exactly `addrs`, with `tailnet_address` projected as the wire decode does
    /// (first prefix of each family, the unspecified placeholder for a missing family).
    pub(crate) fn at_addresses(mut node: Node, addrs: &[&str]) -> Node {
        node.addresses = addrs.iter().map(|a| a.parse().unwrap()).collect();
        node.tailnet_address = TailnetAddress {
            ipv4: (node.addresses.iter())
                .find_map(|p| match p {
                    ipnet::IpNet::V4(v4) => Some(*v4),
                    ipnet::IpNet::V6(_) => None,
                })
                .unwrap_or_else(|| "0.0.0.0/32".parse().unwrap()),
            ipv6: (node.addresses.iter())
                .find_map(|p| match p {
                    ipnet::IpNet::V6(v6) => Some(*v6),
                    ipnet::IpNet::V4(_) => None,
                })
                .unwrap_or_else(|| "::/128".parse().unwrap()),
        };
        node
    }

    /// The self node of the self-lookup tests, owned by user 10.
    fn self_at(addrs: &[&str]) -> Node {
        let mut me = at_addresses(peer_node("self", [9u8; 32], vec![]), addrs);
        me.id = 1000;
        me.user_id = 10;
        me
    }

    /// A folded map with `self_node`, `peers` and `profiles`, opened fresh through the production
    /// projection, as the control runner installs it.
    async fn install_fresh(
        tracker: &ActorRef<PeerTracker>,
        self_node: Node,
        peers: Vec<Node>,
        profiles: Vec<ts_control::UserProfile>,
    ) {
        let map = ts_control::FoldedMap {
            self_node: Some(Arc::new(self_node)),
            peers: Arc::new(peers.into_iter().map(|p| (p.id, Arc::new(p))).collect()),
            user_profiles: Arc::new(profiles.into_iter().map(|p| (p.id, Arc::new(p))).collect()),
            ..Default::default()
        };
        let mut projection = crate::compat::LegacyProjection::default();
        let opening = projection.project(ts_control::SessionOpen::Fresh, &map);
        tracker.ask(Arc::new(opening)).await.unwrap();
    }

    fn spawn_tracker() -> ActorRef<PeerTracker> {
        use kameo::actor::Spawn as _;
        let (_tka_tx, tka_rx) = watch::channel(None);
        PeerTracker::spawn((test_env(), tka_rx, watch::channel(None).1, no_logout()))
    }

    async fn whois_of(tracker: &ActorRef<PeerTracker>, addr: &str) -> Option<crate::status::WhoIs> {
        tracker
            .ask(Whois {
                addr: addr.parse().unwrap(),
            })
            .await
            .unwrap()
    }

    /// While control refuses the node's credentials, a lookup is still answered from a netmap of the
    /// cache. Without one it fails, whether it waits already or comes later, until control gives the
    /// login another answer.
    #[tokio::test]
    async fn a_refused_registration_ends_only_lookups_without_a_netmap() {
        use crate::RegistrationError;

        let refused = DeviceState::Failed(RegistrationError::AuthRejected("invalid key".into()));
        let (state, seen) = watch::channel(DeviceState::Connecting);
        let tracker = spawn_tracker();
        let whois = || {
            let addr = "100.64.0.1:0".parse().unwrap();
            lookup(&tracker, seen.clone(), Whois { addr })
        };
        let answered = |who: Result<Option<crate::status::WhoIs>, Error>| {
            who.map(|who| who.map(|who| who.node.id))
                .map_err(|e| e.kind)
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            for passing in [
                DeviceState::Connecting,
                DeviceState::Failed(RegistrationError::NetworkUnreachable),
                DeviceState::NeedsLogin("https://login.example/x".parse().unwrap()),
            ] {
                state.send_replace(passing.clone());
                let mut waiting = Box::pin(whois());
                assert!(futures::poll!(&mut waiting).is_pending());
                tracker.ask(GetStatus).await.unwrap();
                assert!(futures::poll!(&mut waiting).is_pending(), "{passing:?}");
                state.send_replace(refused.clone());
                assert_eq!(answered(waiting.await), Err(ErrorKind::RegistrationRefused));
                assert_eq!(answered(whois().await), Err(ErrorKind::RegistrationRefused));
            }
            let me = self_at(&["100.64.0.1/32"]);
            install_fresh(&tracker, me, vec![], vec![]).await;
            assert_eq!(answered(whois().await), Ok(Some(1000)));
        })
        .await
        .expect("no lookup waits");
    }

    /// Go indexes the self node's addresses next to the peers' (`updateNodeByAddrLocked`,
    /// `ipn/ipnlocal/node_backend.go:749-770`), so `WhoIs` of this node's own address answers with
    /// the self node and its owner (`local.go:1815-1855`) — what `tailscale whoami` asks
    /// (`cmd/tailscale/cli/whoami.go:40-51`). On a self-only map, too, and for a query parked
    /// before the first map. Self stays out of the peer set.
    #[tokio::test]
    async fn whois_answers_the_self_node_on_a_self_only_map() {
        let tracker = spawn_tracker();
        // Enqueue before the install so the actor handles the query first, even on a busy runner.
        let parked = tracker
            .ask(Whois {
                addr: "100.64.0.1:0".parse().unwrap(),
            })
            .enqueue()
            .await
            .unwrap();

        let me = self_at(&["100.64.0.1/32", "fd7a:115c:a1e0::1/128"]);
        install_fresh(&tracker, me, vec![], vec![profile(10, "alice@example.com")]).await;

        let parked = tokio::time::timeout(std::time::Duration::from_secs(5), parked)
            .await
            .expect("the parked whois is answered")
            .unwrap()
            .expect("the parked whois resolves the self node");
        assert_eq!(parked.node.id, 1000);
        assert_eq!(parked.user(), Some("alice@example.com".to_string()));

        for addr in ["100.64.0.1:0", "[fd7a:115c:a1e0::1]:443"] {
            let who = whois_of(&tracker, addr).await.expect(addr);
            assert_eq!(who.node.id, 1000, "{addr}");
            assert_eq!(who.user(), Some("alice@example.com".to_string()), "{addr}");
        }
        assert!(
            tracker.ask(AllPeers).await.unwrap().is_empty(),
            "self is not a peer"
        );
        assert!(tracker.ask(GetStatus).await.unwrap().peers.is_empty());
    }

    #[tokio::test]
    async fn whois_matches_every_self_host_address_but_no_subnet_or_zero_user() {
        let tracker = spawn_tracker();
        let mut me = self_at(&["2001:db8::/64", "2001:db8::1/128", "2001:db8::2/128"]);
        me.user_id = 0;
        me.tags = vec!["tag:server".into()];
        install_fresh(&tracker, me, vec![], vec![profile(0, "bogus@example.com")]).await;

        for addr in ["[2001:db8::1]:0", "[2001:db8::2]:0"] {
            let who = whois_of(&tracker, addr).await.expect(addr);
            assert_eq!(who.node.id, 1000);
            assert_eq!(who.node.tags, ["tag:server"]);
            assert_eq!(who.user_profile, None);
        }
        for addr in ["[2001:db8::]:0", "[2001:db8::3]:0", "0.0.0.0:0"] {
            assert_eq!(whois_of(&tracker, addr).await, None, "{addr}");
        }
    }

    #[tokio::test]
    async fn whois_prefers_an_exact_peer_address_but_ignores_a_covering_prefix() {
        let tracker = spawn_tracker();
        let me = self_at(&["100.64.0.1/32", "2001:db8::1/128"]);
        let peer = at_addresses(
            peer_node("p", [7u8; 32], vec![]),
            &["100.64.0.0/24", "2001:db8::1/128"],
        );
        install_fresh(&tracker, me, vec![peer], vec![]).await;

        let owner = whois_of(&tracker, "100.64.0.1:0").await.unwrap();
        assert_eq!(owner.node.id, 1000);
        assert_eq!(whois_of(&tracker, "100.64.0.3:0").await, None);
        let owner = whois_of(&tracker, "[2001:db8::1]:0").await.unwrap();
        assert_eq!(owner.node.id, 1);
    }

    /// Peers and self both resolve. A family self lacks leaves the unspecified
    /// placeholder in `tailnet_address`, which is never an address (Go indexes only
    /// `Addresses()`, `node_backend.go:757-761`). A logout drops the self node with the map.
    #[tokio::test]
    async fn whois_answers_peers_and_self_and_never_the_placeholder() {
        let tracker = spawn_tracker();
        let me = self_at(&["100.64.0.1/32"]);
        let mut peer = at_addresses(peer_node("p", [7u8; 32], vec![]), &["100.64.0.2/32"]);
        peer.id = 2;
        peer.user_id = 20;
        install_fresh(
            &tracker,
            me,
            vec![peer],
            vec![
                profile(10, "alice@example.com"),
                profile(20, "bob@example.com"),
            ],
        )
        .await;

        let who = whois_of(&tracker, "100.64.0.2:0").await.expect("the peer");
        assert_eq!(
            (who.node.id, who.user()),
            (2, Some("bob@example.com".into()))
        );
        let who = whois_of(&tracker, "100.64.0.1:0").await.expect("self");
        assert_eq!(
            (who.node.id, who.user()),
            (1000, Some("alice@example.com".into()))
        );
        for addr in ["0.0.0.0:0", "[::]:0"] {
            assert_eq!(whois_of(&tracker, addr).await, None, "{addr}");
        }

        tracker
            .ask(Reset {
                epoch: ts_control::Epoch::initial().next(),
            })
            .await
            .unwrap();
        assert_eq!(whois_of(&tracker, "100.64.0.1:0").await, None, "logged out");
    }

    /// Go `WhoIsNodeKey` finds self and peers by node key (`ipn/ipnlocal/local.go:1772-1783`),
    /// with the owner's profile, and a peer wins a key it shares with self
    /// (`node_backend.go:781-787`). An unknown key and a logged-out node answer `None`.
    #[tokio::test]
    async fn whois_node_key_answers_self_and_peers() {
        let tracker = spawn_tracker();
        let by_key = |byte: u8| {
            tracker.ask(WhoisNodeKey {
                key: ts_keys::NodePublicKey::from([byte; 32]),
            })
        };
        // Asked before any map: the answer waits for it, as `whois` does.
        let parked = {
            let tracker = tracker.clone();
            tokio::spawn(async move {
                tracker
                    .ask(WhoisNodeKey {
                        key: ts_keys::NodePublicKey::from([7u8; 32]),
                    })
                    .await
            })
        };
        let me = self_at(&["100.64.0.1/32"]);
        let mut peer = at_addresses(peer_node("p", [7u8; 32], vec![]), &["100.64.0.2/32"]);
        peer.id = 2;
        peer.user_id = 20;
        install_fresh(
            &tracker,
            me,
            vec![peer],
            vec![
                profile(10, "alice@example.com"),
                profile(20, "bob@example.com"),
            ],
        )
        .await;

        let who = parked.await.unwrap().unwrap().expect("the peer");
        assert_eq!(
            (who.node.id, who.user()),
            (2, Some("bob@example.com".into()))
        );
        let who = by_key(9).await.unwrap().expect("self");
        assert_eq!(
            (who.node.id, who.user()),
            (1000, Some("alice@example.com".into()))
        );
        assert_eq!(by_key(1).await.unwrap(), None, "unknown key");

        let mut twin = at_addresses(peer_node("twin", [9u8; 32], vec![]), &["100.64.0.3/32"]);
        twin.id = 3;
        install_fresh(&tracker, self_at(&["100.64.0.1/32"]), vec![twin], vec![]).await;
        assert_eq!(by_key(9).await.unwrap().map(|w| w.node.id), Some(3));

        // Two peers with one key: the higher control ID, which the tunnel gives the key to.
        let twins = (3..11).map(|id| {
            let mut twin = peer_node(&format!("twin{id}"), [9u8; 32], vec![]);
            twin.id = id;
            twin
        });
        install_fresh(
            &tracker,
            self_at(&["100.64.0.1/32"]),
            twins.collect(),
            vec![],
        )
        .await;
        assert_eq!(by_key(9).await.unwrap().map(|w| w.node.id), Some(10));

        tracker
            .ask(Reset {
                epoch: ts_control::Epoch::initial().next(),
            })
            .await
            .unwrap();
        assert_eq!(by_key(9).await.unwrap(), None, "logged out");
    }

    /// A lookup asked before the first map is answered when a logout comes instead of the map.
    #[tokio::test]
    async fn logout_before_the_first_map_answers_queued_lookups() {
        let tracker = spawn_tracker();
        let key = ts_keys::NodePublicKey::from([7u8; 32]);
        let parked = tracker.ask(WhoisNodeKey { key }).enqueue().await.unwrap();
        tracker
            .ask(Reset {
                epoch: ts_control::Epoch::initial().next(),
            })
            .await
            .unwrap();
        let who = tokio::time::timeout(std::time::Duration::from_secs(5), parked)
            .await
            .expect("answered")
            .unwrap();
        assert_eq!(who, None);
    }

    /// Go unmaps an IPv4-mapped IPv6 query before the lookup (`ipn/ipnlocal/local.go:1800-1802`,
    /// case `round1Peer2Mapped4in6` at `local_test.go:3512`): `[::ffff:100.64.0.2]` is the peer
    /// at `100.64.0.2`, and `[::ffff:100.64.0.1]` is self.
    #[tokio::test]
    async fn whois_unmaps_ipv4_mapped_ipv6() {
        let tracker = spawn_tracker();
        let me = self_at(&["100.64.0.1/32", "fd7a:115c:a1e0::1/128"]);
        let mut peer = at_addresses(
            peer_node("p", [7u8; 32], vec![]),
            &["100.64.0.2/32", "fd7a:115c:a1e0::2/128"],
        );
        peer.id = 2;
        install_fresh(&tracker, me, vec![peer], vec![]).await;

        let who = whois_of(&tracker, "[::ffff:100.64.0.2]:123").await;
        assert_eq!(who.map(|w| w.node.id), Some(2));
        let who = whois_of(&tracker, "[::ffff:100.64.0.1]:123").await;
        assert_eq!(who.map(|w| w.node.id), Some(1000));
    }

    /// Go indexes every host address of every peer after self, so a peer wins an address it
    /// lists second (`ipn/ipnlocal/node_backend.go:749-770`). The peer index keeps only the
    /// first address per family, so this also covers a peer's secondary address.
    #[tokio::test]
    async fn whois_matches_a_peer_secondary_address_before_self() {
        let tracker = spawn_tracker();
        let me = self_at(&["100.64.0.9/32"]);
        let mut peer = at_addresses(
            peer_node("p", [7u8; 32], vec![]),
            &["100.64.0.2/32", "100.64.0.9/32", "100.64.0.7/32"],
        );
        peer.id = 2;
        install_fresh(&tracker, me, vec![peer], vec![]).await;

        for addr in ["100.64.0.9:0", "100.64.0.7:0"] {
            let who = whois_of(&tracker, addr).await;
            assert_eq!(who.map(|w| w.node.id), Some(2), "{addr}");
        }
    }

    /// Of two peers with one address, WhoIs names the one whose packets the tunnel takes from it, also
    /// when that peer has it as a further address.
    #[tokio::test]
    async fn whois_of_a_shared_address_is_the_peer_the_tunnel_takes_it_from() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let node = |id: u8, addresses: &[&str]| {
            let mut node = at_addresses(peer_node(&format!("p{id}"), [id; 32], vec![]), addresses);
            node.id = id.into();
            node.is_wireguard_only = true;
            node.accepted_routes = node.addresses.clone();
            node
        };
        let peers = vec![
            node(2, &["100.64.0.2/32", "100.64.0.9/32"]),
            node(1, &["100.64.0.9/32"]),
        ];
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(peers), local_now());
        let who = tracker.whois_opt("100.64.0.9:0".parse().unwrap());
        assert_eq!(who.unwrap().node.id, 2);

        // The source filter can have a new setting earlier or later than WhoIs. So an expired peer has
        // its address only if no setting lets another one send from it.
        let mut expired = node(1, &["100.64.0.9/32"]);
        expired.expired = true;
        let mut router = node(2, &["100.64.0.2/32"]);
        let exit = ts_control::ExitNodeSelector::StableId(router.stable_id.clone());
        for (route, named) in [
            ("192.0.2.0/24", Some(1)),
            ("100.64.0.0/24", None),
            ("0.0.0.0/0", None),
        ] {
            router.accepted_routes = vec![route.parse().unwrap()];
            let peers = vec![expired.clone(), router.clone()];
            tracker.apply_peer_update(&ts_control::PeerUpdate::Full(peers), local_now());
            for (accept_routes, exit_node) in
                [(false, None), (true, None), (false, Some(exit.clone()))]
            {
                tracker.env.accept_routes_rx = watch::channel(accept_routes).1;
                tracker.env.exit_node_rx = watch::channel(exit_node).1;
                let who = tracker.whois_opt("100.64.0.9:0".parse().unwrap());
                assert_eq!(who.map(|w| w.node.id), named, "{route} {accept_routes}");
            }
        }

        // Only accepted routes let a live peer send from a further address outside the tailnet range. It
        // has the address if no setting lets another one send from it: the router with a route to it if
        // the peer itself has none, and as the exit node while routes are not accepted.
        let mut owner = node(1, &["100.64.0.1/32", "192.0.2.9/32"]);
        for (own_route, route, named) in [
            (true, "198.51.100.0/24", Some(1)),
            (true, "192.0.2.0/24", Some(1)),
            (true, "0.0.0.0/0", None),
            (false, "198.51.100.0/24", Some(1)),
            (false, "192.0.2.0/24", None),
        ] {
            owner.accepted_routes = owner.addresses.clone();
            owner.accepted_routes.truncate(1 + usize::from(own_route));
            router.accepted_routes = vec![route.parse().unwrap()];
            let peers = vec![owner.clone(), router.clone()];
            tracker.apply_peer_update(&ts_control::PeerUpdate::Full(peers), local_now());
            for accept_routes in [false, true] {
                tracker.env.accept_routes_rx = watch::channel(accept_routes).1;
                let who = tracker.whois_opt("192.0.2.9:0".parse().unwrap());
                assert_eq!(
                    who.map(|w| w.node.id),
                    named,
                    "{own_route} {route} {accept_routes}"
                );
            }
        }
    }

    /// Of two live peers with one address, a lookup finds the one the tunnel sends to: a ping or a path
    /// query for the other one, which has no route, would fail.
    #[tokio::test]
    async fn a_shared_address_resolves_to_the_peer_that_has_a_route() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let node = |id: u8, reachable: bool| {
            let mut node = at_addresses(
                peer_node(&format!("p{id}"), [id; 32], vec![]),
                &["100.64.0.9/32"],
            );
            node.id = id.into();
            node.disco_key = None;
            node.derp_region = None;
            node.is_wireguard_only = reachable;
            node.accepted_routes = node.addresses.clone();
            node
        };
        for (reachable, found) in [
            ([true, false], 1),
            ([false, true], 2),
            ([true, true], 2),
            ([false, false], 2),
        ] {
            let peers = vec![node(1, reachable[0]), node(2, reachable[1])];
            tracker.apply_peer_update(&ts_control::PeerUpdate::Full(peers), local_now());
            let peer = tracker.peer_by_tailnet_ip_opt("100.64.0.9".parse().unwrap());
            assert_eq!(peer.map(|n| n.id), Some(found), "{reachable:?}");
        }
    }

    /// User id 0 is "no owner" (tagged nodes), never a key into the profile table, as
    /// `ts_control/src/view.rs:66` and Go's `UserProfiles` builder treat it. A profile control sent
    /// under id 0 must not name a tagged node's owner.
    #[tokio::test]
    async fn whois_of_a_tagged_node_has_no_owner_profile() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let mut peer = peer_node("p", NODE_KEY_BYTES, Vec::new());
        peer.user_id = 0;
        peer.tags = vec!["tag:server".into()];
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer]), local_now());
        tracker
            .user_profiles
            .insert(0, profile(0, "bogus@example.com"));

        let who = tracker
            .whois_opt("192.0.2.1:0".parse().unwrap())
            .expect("the tagged peer resolves");
        assert_eq!(who.node.tags, ["tag:server"]);
        assert_eq!(who.user_profile, None);
    }

    /// `UserProfile::best_label` prefers the login name, falling back to display name, else `None`.
    #[test]
    fn user_profile_best_label_prefers_login() {
        assert_eq!(
            profile(1, "alice@example.com").best_label(),
            Some("alice@example.com".to_string())
        );
        let display_only = ts_control::UserProfile {
            id: 2,
            login_name: String::new(),
            display_name: Some("Bob".to_string()),
            profile_pic_url: None,
            groups: Vec::new(),
        };
        assert_eq!(display_only.best_label(), Some("Bob".to_string()));
        let empty = ts_control::UserProfile {
            id: 3,
            login_name: String::new(),
            display_name: None,
            profile_pic_url: None,
            groups: Vec::new(),
        };
        assert_eq!(empty.best_label(), None);
    }

    // ----- tsr-jo1: RotationTracker (Go ipnlocal.rotationTracker.obsoleteKeys) -----

    /// A `RotationDetails` for a `Direct`-rooted chain with the given prior keys + wrapping key.
    fn rot_details(
        prev: &[&[u8]],
        wrapping: &[u8],
        kind: ts_tka::SigKind,
    ) -> ts_tka::RotationDetails {
        ts_tka::RotationDetails {
            prev_node_keys: prev.iter().map(|p| p.to_vec()).collect(),
            initial_sig_kind: kind,
            initial_wrapping_pubkey: wrapping.to_vec(),
        }
    }

    /// Rule 1: every prior node key named by any rotation chain is obsolete, regardless of the
    /// chain's root kind (Go's ungated `obsolete.AddSlice(d.PrevNodeKeys)`).
    #[test]
    fn rotation_tracker_prev_keys_always_obsolete() {
        let mut t = RotationTracker::default();
        // A Direct-rooted chain that rotated away OLD1, and a Credential-rooted one that rotated OLD2.
        t.add(
            b"newA".to_vec(),
            &rot_details(&[b"OLD1"], b"wrapA", ts_tka::SigKind::Direct),
        );
        t.add(
            b"newB".to_vec(),
            &rot_details(&[b"OLD2"], b"wrapB", ts_tka::SigKind::Credential),
        );
        let obsolete = t.obsolete_keys();
        assert!(
            obsolete.contains(b"OLD1".as_slice()),
            "Direct chain's prior key obsolete"
        );
        assert!(
            obsolete.contains(b"OLD2".as_slice()),
            "Credential chain's prior key obsolete too (rule 1 is ungated)"
        );
        // The current keys themselves are not obsolete (only one peer per wrapping key here).
        assert!(!obsolete.contains(b"newA".as_slice()));
        assert!(!obsolete.contains(b"newB".as_slice()));
    }

    /// Rule 2: among `Direct`-rooted chains sharing a wrapping key, only the longest survives; the
    /// shorter (older) clone's key is obsolete.
    #[test]
    fn rotation_tracker_unequal_chain_keeps_longest() {
        let mut t = RotationTracker::default();
        // Same wrapping key; "long" has 2 prior keys, "short" has 1 ⇒ "short" is the older clone.
        t.add(
            b"long".to_vec(),
            &rot_details(&[b"p1", b"p2"], b"wrap", ts_tka::SigKind::Direct),
        );
        t.add(
            b"short".to_vec(),
            &rot_details(&[b"q1"], b"wrap", ts_tka::SigKind::Direct),
        );
        let obsolete = t.obsolete_keys();
        assert!(
            obsolete.contains(b"short".as_slice()),
            "the shorter-chain clone is obsolete"
        );
        assert!(
            !obsolete.contains(b"long".as_slice()),
            "the longest-chain peer survives"
        );
    }

    /// Rule 2 tie: two `Direct`-rooted chains sharing a wrapping key with EQUAL chain length cannot
    /// be disambiguated ⇒ BOTH are dropped (Go's safety branch).
    #[test]
    fn rotation_tracker_equal_chain_drops_both() {
        let mut t = RotationTracker::default();
        t.add(
            b"cloneA".to_vec(),
            &rot_details(&[b"p1"], b"wrap", ts_tka::SigKind::Direct),
        );
        t.add(
            b"cloneB".to_vec(),
            &rot_details(&[b"p2"], b"wrap", ts_tka::SigKind::Direct),
        );
        let obsolete = t.obsolete_keys();
        assert!(
            obsolete.contains(b"cloneA".as_slice()),
            "tied clone A dropped"
        );
        assert!(
            obsolete.contains(b"cloneB".as_slice()),
            "tied clone B dropped"
        );
    }

    /// `Credential`-rooted chains sharing a wrapping key are EXEMPT from rule 2 (reusable-authkey
    /// carve-out): both are kept even with equal chain length.
    #[test]
    fn rotation_tracker_credential_root_clones_both_kept() {
        let mut t = RotationTracker::default();
        t.add(
            b"credA".to_vec(),
            &rot_details(&[b"p1"], b"wrap", ts_tka::SigKind::Credential),
        );
        t.add(
            b"credB".to_vec(),
            &rot_details(&[b"p2"], b"wrap", ts_tka::SigKind::Credential),
        );
        let obsolete = t.obsolete_keys();
        assert!(
            !obsolete.contains(b"credA".as_slice()),
            "credential-rooted clone A kept"
        );
        assert!(
            !obsolete.contains(b"credB".as_slice()),
            "credential-rooted clone B kept"
        );
    }

    /// A peer that another chain already rotated away does not also act as a surviving clone: it is
    /// removed from its wrapping-key group before the longest-survivor pick (Go's `DeleteFunc`).
    #[test]
    fn rotation_tracker_already_obsolete_peer_not_a_survivor() {
        let mut t = RotationTracker::default();
        // "victim" is rotated away by "rotator" (different wrapping key), AND shares wrapping key
        // "w" with "other". Because "victim" is already obsolete, only "other" is in play for "w" and
        // survives (no spurious tie-drop of "other").
        t.add(
            b"rotator".to_vec(),
            &rot_details(&[b"victim"], b"wRot", ts_tka::SigKind::Direct),
        );
        t.add(
            b"victim".to_vec(),
            &rot_details(&[b"x"], b"w", ts_tka::SigKind::Direct),
        );
        t.add(
            b"other".to_vec(),
            &rot_details(&[b"y"], b"w", ts_tka::SigKind::Direct),
        );
        let obsolete = t.obsolete_keys();
        assert!(
            obsolete.contains(b"victim".as_slice()),
            "victim rotated away by rotator"
        );
        assert!(
            !obsolete.contains(b"other".as_slice()),
            "other survives — victim was removed from the group before the tie check"
        );
    }

    /// Empty tracker (no rotation-signed peers) ⇒ no obsolete keys (the non-rotation netmap path).
    #[test]
    fn rotation_tracker_empty_is_noop() {
        let t = RotationTracker::default();
        assert!(t.obsolete_keys().is_empty());
    }

    /// End-to-end through the real `Full` path: a peer presenting a freshly-rotated key (a Rotation
    /// chain) is admitted, while a second peer still presenting the rotated-AWAY pivot key — even with
    /// that key's own still-valid Direct signature — is DROPPED by the cross-peer rotation filter.
    /// This is the gap closed here: Go `tkaFilterNetmapLocked` drops the stale clone; we used to admit
    /// it. Uses real `ts_tka` signing (`sign_direct` + `sign_rotation`) so the whole
    /// verify → details → filter pipeline runs.
    ///
    /// Construction: the trusted key signs an inner `Direct` over the PIVOT keypair's public key; the
    /// pivot key then signs an outer `Rotation` authorizing `new_key`. That chain's `prev_node_keys`
    /// names the pivot pubkey — so a peer presenting the pivot pubkey as its node key is the
    /// rotated-away key the filter must drop.
    #[tokio::test]
    async fn tka_full_drops_rotated_away_key_e2e() {
        use ed25519_dalek::SigningKey;
        use ts_tka::NodeKeySignature;

        let trusted = SigningKey::from_bytes(&[42u8; 32]);
        let trusted_pub = trusted.verifying_key().to_bytes().to_vec();
        let authority = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted_pub.clone(),
                }],
            },
        );

        // The rotation pivot: a keypair whose public key the inner Direct authorizes and whose
        // private key signs the outer rotation wrap. This pivot pubkey IS the key being rotated away.
        let pivot = SigningKey::from_bytes(&[9u8; 32]);
        let pivot_pub: [u8; 32] = pivot.verifying_key().to_bytes();

        let new_key = [4u8; 32]; // the freshly-rotated node key

        // Fresh peer: a Rotation chain authorizing `new_key`, inner Direct over the pivot signed by
        // trusted, outer wrap signed by the pivot. Its prev_node_keys names `pivot_pub`.
        let new_sig = NodeKeySignature::sign_rotation(&new_key, &trusted, &pivot).serialize();
        let new_peer = peer_node("rotated", new_key, new_sig);

        // Stale peer: still presents the pivot pubkey (the rotated-away key) with its own valid
        // Direct signature — valid in isolation, but obsoleted by the fresh peer's rotation chain.
        let stale_sig = NodeKeySignature::sign_direct(&pivot_pub, &trusted).serialize();
        let stale_peer = Node {
            id: 2,
            ..peer_node("stale", pivot_pub, stale_sig)
        };

        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), Some(authority));
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![new_peer.clone(), stale_peer.clone()]),
            local_now(),
        );

        assert!(
            tracker.peer_db().get(&new_peer.node_key).is_some(),
            "the freshly-rotated peer is admitted"
        );
        assert!(
            tracker.peer_db().get(&stale_peer.node_key).is_none(),
            "the peer presenting the rotated-away key is dropped (Go tkaFilterNetmapLocked)"
        );
    }

    /// Go `signNodeKey` with a `RotationPubkey`: a Direct signature by `nl` over `node`, naming
    /// `rotation`'s tailnet-lock key, which may re-sign it for a new node key ([`ts_tka::resign_nks`]).
    pub(crate) fn sign_with_rotation_pubkey(
        node: &[u8; 32],
        nl: &SigningKey,
        rotation: &SigningKey,
    ) -> Vec<u8> {
        let mut sig = ts_tka::NodeKeySignature {
            sig_kind: ts_tka::SigKind::Direct,
            pubkey: node_key_binary(node),
            key_id: nl.verifying_key().to_bytes().to_vec(),
            signature: Vec::new(),
            nested: None,
            wrapping_pubkey: rotation.verifying_key().to_bytes().to_vec(),
        };
        // Unsigned, `serialize` is the signature-hash preimage.
        let sig_hash = ts_tka::aum_hash(&sig.serialize()).0;
        sig.signature = nl.sign(&sig_hash).to_bytes().to_vec();
        sig.serialize()
    }

    /// Go `TestTKAFilterNetmap`'s rotated-node rows (`ipn/ipnlocal/tailnet-lock_test.go`), with the
    /// rotations made by [`ts_tka::resign_nks`]: a rotated-away key is dropped, two nodes re-signed
    /// from one chain are both dropped, and a chain re-signed 100 times (trimmed on the way) still
    /// obsoletes the key it rotated away. Node keys are the raw 32 bytes the filter compares today.
    #[test]
    fn tka_filter_netmap_rotated_rows() {
        use ts_tka::{NodeKeySignature, resign_nks};

        let nl = SigningKey::from_bytes(&[0x21; 32]);
        let authority = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 2,
                    public: nl.verifying_key().to_bytes().to_vec(),
                }],
            },
        );
        let n1 = [0x01; 32];
        let n1_sig = NodeKeySignature::sign_direct(&n1, &nl).serialize();

        let n5 = [0x05; 32];
        let n5_nl = SigningKey::from_bytes(&[0x25; 32]);
        let n5_initial = sign_with_rotation_pubkey(&[0x05; 32], &nl, &n5_nl);

        let mut next_key = 0x50u8;
        let mut resign = |sig: &[u8]| {
            next_key += 1;
            let key = [next_key; 32];
            (key, resign_nks(&n5_nl, &key, sig).unwrap())
        };
        let keep = |peers: &[([u8; 32], &Vec<u8>)]| {
            let nodes: Vec<Node> = peers
                .iter()
                .enumerate()
                .map(|(i, (key, sig))| peer_node(&format!("p{i}"), *key, sig.to_vec()))
                .collect();
            PeerTracker::tka_keep_verdicts(Some(&authority), &nodes.iter().collect::<Vec<_>>())
        };

        let (n5_rotated, n5_rotated_sig) = resign(&n5_initial);
        assert_eq!(
            keep(&[
                (n1, &n1_sig),
                (n5, &n5_initial),
                (n5_rotated, &n5_rotated_sig)
            ]),
            [true, false, true]
        );

        // Two more nodes re-signed from n5's rotated signature share its chain: both are dropped.
        let (n7, n7_sig) = resign(&n5_rotated_sig);
        let (n8, n8_sig) = resign(&n5_rotated_sig);
        assert_eq!(
            keep(&[
                (n1, &n1_sig),
                (n5, &n5_initial),
                (n5_rotated, &n5_rotated_sig),
                (n7, &n7_sig),
                (n8, &n8_sig)
            ]),
            [true, false, false, false, false]
        );

        // Repeated rotation: the chain grows until it names 15 previous keys, then every re-sign
        // trims it, so it stabilizes at 16 signatures, and it still obsoletes its last key.
        let (mut n5_rotated, mut n5_rotated_sig) = (n5_rotated, n5_rotated_sig);
        for _ in 0..100 {
            (n5_rotated, n5_rotated_sig) = resign(&n5_rotated_sig);
        }
        let (n51, n51_sig) = resign(&n5_rotated_sig);
        assert_eq!(
            keep(&[
                (n1, &n1_sig),
                (n5_rotated, &n5_rotated_sig),
                (n51, &n51_sig)
            ]),
            [true, false, true]
        );
    }
}

#[cfg(test)]
mod tsmp_disco_key_tests {
    //! Receive side of the TSMP disco-key advertisement, at the point the key is *learned*.
    //!
    //! These exercise [`PeerTracker::learn_disco_key`] — the fork's stand-in for Go
    //! `magicsock.Conn.HandleDiscoKeyAdvertisement` — which is the single place an advertisement
    //! reaches peer state. The wire decode and the "consumed, not delivered" drop are covered in
    //! `ts_packet::tsmp` and `ts_dataplane` respectively.

    use ts_keys::DiscoPublicKey;

    use super::{
        tka_tests::{peer_node, test_env},
        *,
    };

    /// The key a peer advertises, and a second one for the re-advertise case.
    const ADVERTISED: [u8; 32] = [0xa5u8; 32];
    const READVERTISED: [u8; 32] = [0x5au8; 32];
    /// The (staler) key control has for that same peer, and the one control eventually catches up
    /// to.
    const FROM_CONTROL: [u8; 32] = [0xc0u8; 32];
    const CONTROL_CAUGHT_UP: [u8; 32] = [0x0cu8; 32];

    /// The node key of the single peer these tests use.
    const PEER_NODE_KEY: [u8; 32] = [1u8; 32];

    /// A tracker holding one peer with no disco key yet, plus that peer's [`PeerId`].
    fn tracker_with_peer() -> (PeerTracker, PeerId) {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let node = peer_node("peer", PEER_NODE_KEY, Vec::new());
        let id = tracker.peer_db_mut().upsert(&node);
        (tracker, id)
    }

    /// The peer as CONTROL describes it: the same node, carrying whatever disco key the netmap says
    /// it has (`None` for a peer control has no disco key for at all).
    fn node_from_control(disco_key: Option<[u8; 32]>) -> Node {
        let mut node = peer_node("peer", PEER_NODE_KEY, Vec::new());
        node.disco_key = disco_key.map(DiscoPublicKey::from);
        node
    }

    /// A netmap `Full` carrying just this peer, as control currently describes it.
    fn control_full(disco_key: Option<[u8; 32]>) -> ts_control::PeerUpdate {
        ts_control::PeerUpdate::Full(vec![node_from_control(disco_key)])
    }

    /// A tracker whose single peer arrived through the netmap carrying `disco_key`, exactly as the
    /// actor's handler applies it. Returns the peer's [`PeerId`] too.
    fn tracker_with_control_peer(disco_key: Option<[u8; 32]>) -> (PeerTracker, PeerId) {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let node = node_from_control(disco_key);
        tracker.apply_peer_update(&control_full(disco_key), local_now());
        let id = tracker
            .peer_db()
            .has(&node.node_key)
            .expect("control delivered it");
        (tracker, id)
    }

    /// The disco key the peer db currently holds for `peer` — the effective key every direct-path
    /// consumer resolves against.
    fn effective_key(tracker: &PeerTracker, peer: PeerId) -> Option<DiscoPublicKey> {
        tracker
            .peer_db()
            .get(&peer)
            .expect("peer still present")
            .1
            .disco_key
    }

    /// The happy path: an advertised key is applied to the peer AND lands in the disco index, which
    /// is what the direct-path machinery (`direct::DiscoPeerLookup`) reads. Re-advertising the same
    /// key is a no-op; advertising a different one replaces it, retracting the old index entry.
    #[tokio::test]
    async fn advertisement_learns_the_peers_disco_key() {
        let (mut tracker, peer) = tracker_with_peer();
        let key = DiscoPublicKey::from(ADVERTISED);

        assert!(
            tracker.learn_disco_key(peer, key),
            "a first advertisement changes the peer db"
        );
        assert_eq!(
            tracker
                .peer_db()
                .get(&peer)
                .expect("peer still present")
                .1
                .disco_key,
            Some(key),
            "the advertised disco key is learned"
        );
        assert_eq!(
            tracker.peer_db().has(&key),
            Some(peer),
            "and is reachable through the disco index the direct path resolves against"
        );

        assert!(
            !tracker.learn_disco_key(peer, key),
            "re-advertising the same key is a no-op (Go counts it 'unchanged' and returns)"
        );

        let rotated = DiscoPublicKey::from(READVERTISED);
        assert!(tracker.learn_disco_key(peer, rotated));
        assert_eq!(
            tracker
                .peer_db()
                .get(&peer)
                .expect("peer still present")
                .1
                .disco_key,
            Some(rotated),
            "a later advertisement replaces the key without a netmap update"
        );
        assert_eq!(tracker.peer_db().has(&rotated), Some(peer));
        assert_eq!(
            tracker.peer_db().has(&key),
            None,
            "the superseded key no longer resolves to the peer"
        );
    }

    /// The refusals, each of which must leave the peer db untouched: the zero key is never learned,
    /// and an advertisement never creates a peer.
    #[tokio::test]
    async fn refused_advertisements_change_nothing() {
        let (mut tracker, peer) = tracker_with_peer();

        assert!(
            !tracker.learn_disco_key(peer, DiscoPublicKey::from([0u8; 32])),
            "the zero key is never learned"
        );
        assert_eq!(
            tracker
                .peer_db()
                .get(&peer)
                .expect("peer still present")
                .1
                .disco_key,
            None,
            "a zero-key advertisement must not bind the peer to an unusable key"
        );

        // An advertisement for a peer control has never told us about. Go logs "endpoint not found
        // for node" and returns; it must not conjure a peer into existence.
        let unknown = PeerId(4242);
        assert_eq!(tracker.peer_db().get(&unknown), None, "precondition");
        assert!(
            !tracker.learn_disco_key(unknown, DiscoPublicKey::from(ADVERTISED)),
            "an advertisement for an unknown peer is ignored"
        );
        assert_eq!(
            tracker.peer_db().peers().len(),
            1,
            "an advertisement never creates a peer — only control does"
        );
        assert_eq!(
            tracker.peer_db().has(&DiscoPublicKey::from(ADVERTISED)),
            None,
            "and never indexes a key against a peer that does not exist"
        );
    }

    /// The feature's motivating case, end to end: the peer told us a key control has not caught up
    /// with, and then control polls again with the SAME stale key it had before. The advertisement
    /// must survive.
    ///
    /// Go keeps the two keys apart on the endpoint (`endpointDisco.controlKey` /
    /// `tsmpKey`), and `updateFromNode` only rewrites the control side when control's key actually
    /// changed — so a netmap restating the old key never touches the active TSMP key. With a single
    /// field the next map poll silently reverted the peer to control's stale key, which is precisely
    /// the state the advertisement exists to escape.
    #[tokio::test]
    async fn netmap_restating_controls_stale_key_keeps_the_tsmp_key() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let advertised = DiscoPublicKey::from(ADVERTISED);
        assert_eq!(
            effective_key(&tracker, peer),
            Some(DiscoPublicKey::from(FROM_CONTROL)),
            "precondition: the peer starts on the key control gave us"
        );

        assert!(tracker.learn_disco_key(peer, advertised));
        assert_eq!(effective_key(&tracker, peer), Some(advertised));

        // Control polls again, still behind: a `Full` resync, then a folded rebuild, both
        // carrying the key control already sent.
        tracker.apply_peer_update(&control_full(Some(FROM_CONTROL)), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "a Full restating control's stale key must not undo the TSMP-learned key"
        );
        let mut restated = node_from_control(Some(FROM_CONTROL));
        restated.online = Some(true);
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Rebuild {
                all: PeerTracker::peer_map(std::slice::from_ref(&restated)),
                upsert: vec![restated],
                remove: vec![],
            },
            local_now(),
        );
        assert_eq!(tracker.peer_db().get(&peer).unwrap().1.online, Some(true));
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "nor may a continuing map that changes liveness"
        );
        assert_eq!(
            tracker.peer_db().has(&advertised),
            Some(peer),
            "the direct path still resolves the peer by the key it advertised"
        );
        assert_eq!(
            tracker.peer_db().has(&DiscoPublicKey::from(FROM_CONTROL)),
            None,
            "and control's superseded key does not resolve to it"
        );

        // Control finally changes its mind. The new key is recorded in control's slot, but the key
        // the peer itself told us stays active — upstream returns to control's key only when disco
        // is received under it (`endpoint.checkAndUpdateDiscoKey`).
        tracker.apply_peer_update(&control_full(Some(CONTROL_CAUGHT_UP)), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "a control-side key change must not preempt an active TSMP-learned key"
        );
        assert_eq!(
            tracker.control_disco_key(peer),
            Some(DiscoPublicKey::from(CONTROL_CAUGHT_UP)),
            "but control's new key IS recorded in control's slot"
        );
    }

    /// An advertisement that merely restates the key control already gave us is still *new*
    /// information — it is the peer itself confirming the key — so Go records it as the TSMP key and
    /// makes it active. Its "unchanged" early return compares `epDisco.keyFromTSMP()`, the
    /// TSMP-learned key specifically, never the effective one.
    ///
    /// The observable consequence, asserted here: once the peer has confirmed the key, control
    /// dropping it (a netmap node with no disco key) leaves the confirmed key in place instead of
    /// blinding the direct path.
    #[tokio::test]
    async fn advertisement_restating_controls_key_is_recorded_as_the_tsmp_key() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let key = DiscoPublicKey::from(FROM_CONTROL);

        assert!(
            tracker.learn_disco_key(peer, key),
            "an advertisement of the key control already sent is recorded, not dropped"
        );
        assert_eq!(
            tracker
                .endpoint_disco
                .get(&peer)
                .and_then(EndpointDisco::key_from_tsmp),
            Some(key),
            "it lands in the TSMP slot (Go epDisco.tsmpKey), not only in control's"
        );
        assert!(
            !tracker.learn_disco_key(peer, key),
            "re-advertising it now IS unchanged, and is refused"
        );

        // Control drops the peer's disco key. The key the peer itself confirmed stays active.
        tracker.apply_peer_update(&control_full(None), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(key),
            "a control key going away hands the active slot to the TSMP-learned key"
        );
        assert_eq!(tracker.peer_db().has(&key), Some(peer));
    }

    /// The rule this whole pair of slots exists to express: once the peer has told us its key over
    /// TSMP, control changing its mind is *recorded* but does not take the active slot back — Go
    /// `endpoint.updateDiscoKey`'s default case. Here the two keys differ; for a peer that restarted, see
    /// [`a_peer_that_starts_again_is_reached_under_controls_new_key`].
    ///
    /// Control is the slower source; a key the peer sent us itself is the better evidence. Upstream
    /// hands the slot back only when disco is actually *received* under control's key
    /// (`endpoint.checkAndUpdateDiscoKey`). Here the peer re-advertising is the path back, and it is
    /// asserted at the end so the sticky rule cannot be read as "the TSMP key is now permanent".
    #[tokio::test]
    async fn a_control_key_change_does_not_preempt_an_active_tsmp_key() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let advertised = DiscoPublicKey::from(ADVERTISED);
        let caught_up = DiscoPublicKey::from(CONTROL_CAUGHT_UP);
        assert!(tracker.learn_disco_key(peer, advertised));

        tracker.apply_peer_update(&control_full(Some(CONTROL_CAUGHT_UP)), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "the TSMP-learned key stays active across a control-side change"
        );
        assert_eq!(
            tracker.peer_db().has(&advertised),
            Some(peer),
            "so the direct path still resolves the peer by the key it advertised"
        );
        assert_eq!(
            tracker.peer_db().has(&caught_up),
            None,
            "and control's new key is not what we send to"
        );
        assert_eq!(
            tracker.control_disco_key(peer),
            Some(caught_up),
            "control's new key is recorded all the same — it is not discarded, just not active"
        );

        // Control changing its mind a second time, and then dropping the key entirely, changes
        // nothing about which key is active.
        tracker.apply_peer_update(&control_full(Some(FROM_CONTROL)), local_now());
        tracker.apply_peer_update(&control_full(None), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "neither a second control change nor control dropping the key moves the active slot"
        );

        // The peer itself is what moves it: it advertises the key control had been trying to give
        // us, and that advertisement is what we act on.
        assert!(tracker.learn_disco_key(peer, caught_up));
        assert_eq!(
            effective_key(&tracker, peer),
            Some(caught_up),
            "a peer re-advertising moves the active key, because the peer is the evidence"
        );
    }

    /// A tracker with a peer whose program started again: control and the peer had both told us
    /// `old`, and now control sends `new`.
    fn tracker_with_restarted_peer(old: [u8; 32], new: [u8; 32]) -> (PeerTracker, PeerId) {
        let (mut tracker, peer) = tracker_with_control_peer(Some(old));
        assert!(tracker.learn_disco_key(peer, old.into()));
        tracker.apply_peer_update(&control_full(Some(new)), local_now());
        (tracker, peer)
    }

    /// Asserts that `active` is the key we send to, and that `refused` is not accepted from the peer.
    fn assert_only_key(
        tracker: &mut PeerTracker,
        peer: PeerId,
        active: [u8; 32],
        refused: [u8; 32],
    ) {
        let (active, refused) = (active.into(), refused.into());
        assert_eq!(effective_key(tracker, peer), Some(active));
        assert_eq!(
            ingress_match(tracker, active),
            Some((peer, peer_db::DiscoKeyMatch::Active))
        );
        assert_eq!(ingress_match(tracker, refused), None);
        assert!(!tracker.observe_disco_key(peer, refused));
        assert_eq!(effective_key(tracker, peer), Some(active));
    }

    /// A peer that starts again has a new disco key, and control is often the first to tell. The key
    /// that the peer itself told us is then the one from before. Go has this case since 1.106
    /// ("Peer restarted" in `endpoint.updateDiscoKey`), also for a peer that restarts many times.
    #[tokio::test]
    async fn a_peer_that_starts_again_is_reached_under_controls_new_key() {
        let keys = [FROM_CONTROL, CONTROL_CAUGHT_UP, ADVERTISED, READVERTISED];
        let (mut tracker, peer) = tracker_with_control_peer(Some(keys[0]));
        for pair in keys.windows(2) {
            assert!(tracker.learn_disco_key(peer, pair[0].into()));
            tracker.apply_peer_update(&control_full(Some(pair[1])), local_now());
            assert_only_key(&mut tracker, peer, pair[1], pair[0]);
        }

        // It also restarts before it has told us its key.
        let (mut tracker, peer) = tracker_with_restarted_peer(keys[0], keys[1]);
        tracker.apply_peer_update(&control_full(Some(keys[2])), local_now());
        assert_only_key(&mut tracker, peer, keys[2], keys[1]);
        assert_only_key(&mut tracker, peer, keys[2], keys[0]);
    }

    /// The same, when the new key comes from the peer first and from control later.
    #[tokio::test]
    async fn a_peer_that_starts_again_can_tell_its_new_key_before_control() {
        let keys = [FROM_CONTROL, CONTROL_CAUGHT_UP, ADVERTISED];
        let (mut tracker, peer) = tracker_with_control_peer(Some(keys[0]));
        assert!(tracker.learn_disco_key(peer, keys[0].into()));
        for pair in keys.windows(2) {
            let new = DiscoPublicKey::from(pair[1]);
            assert!(tracker.learn_disco_key(peer, new));
            assert_eq!(effective_key(&tracker, peer), Some(new));
            tracker.apply_peer_update(&control_full(Some(pair[1])), local_now());
            assert_only_key(&mut tracker, peer, pair[1], pair[0]);
        }
    }

    /// The old key of a peer that started again can still arrive late over TSMP. It is no news then,
    /// and a frame under it changes nothing.
    #[tokio::test]
    async fn the_old_key_of_a_peer_that_started_again_does_not_come_back() {
        let (mut tracker, peer) = tracker_with_restarted_peer(FROM_CONTROL, CONTROL_CAUGHT_UP);
        assert!(!tracker.learn_disco_key(peer, FROM_CONTROL.into()));
        assert_only_key(&mut tracker, peer, CONTROL_CAUGHT_UP, FROM_CONTROL);

        // The same map again keeps it out too.
        tracker.apply_peer_update(&control_full(Some(CONTROL_CAUGHT_UP)), local_now());
        assert_only_key(&mut tracker, peer, CONTROL_CAUGHT_UP, FROM_CONTROL);

        // Control can give the peer that key again.
        tracker.apply_peer_update(&control_full(Some(FROM_CONTROL)), local_now());
        assert_only_key(&mut tracker, peer, FROM_CONTROL, CONTROL_CAUGHT_UP);
    }

    /// The same when control then sends no key: the peer has none until control sends the next one.
    #[tokio::test]
    async fn no_key_from_control_does_not_bring_the_old_key_back() {
        let (mut tracker, peer) = tracker_with_restarted_peer(FROM_CONTROL, CONTROL_CAUGHT_UP);
        tracker.apply_peer_update(&control_full(None), local_now());
        for _ in 0..2 {
            assert_eq!(effective_key(&tracker, peer), None);
            for key in [FROM_CONTROL, CONTROL_CAUGHT_UP] {
                assert_eq!(ingress_match(&tracker, key.into()), None);
                assert!(!tracker.observe_disco_key(peer, key.into()));
            }
            // It arrives late over TSMP.
            assert!(!tracker.learn_disco_key(peer, FROM_CONTROL.into()));
        }
        tracker.apply_peer_update(&control_full(Some(ADVERTISED)), local_now());
        assert_only_key(&mut tracker, peer, ADVERTISED, FROM_CONTROL);
    }

    /// Control's key is active after a frame under it. Control then catches up with the key that the
    /// peer told us, and later sends another: the peer started again.
    #[tokio::test]
    async fn a_restart_also_retires_a_key_that_control_made_active() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        assert!(tracker.learn_disco_key(peer, ADVERTISED.into()));
        assert!(tracker.observe_disco_key(peer, FROM_CONTROL.into()));
        tracker.apply_peer_update(&control_full(Some(ADVERTISED)), local_now());
        assert_only_key(&mut tracker, peer, ADVERTISED, FROM_CONTROL);
        tracker.apply_peer_update(&control_full(Some(CONTROL_CAUGHT_UP)), local_now());
        assert_only_key(&mut tracker, peer, CONTROL_CAUGHT_UP, ADVERTISED);
    }

    /// Only a restart retires a key. The same two keys, with control's made active by a frame under
    /// it, are both accepted. So is the next key that a peer tells after a restart.
    #[tokio::test]
    async fn a_key_that_was_not_replaced_by_a_restart_is_still_accepted() {
        let control = DiscoPublicKey::from(CONTROL_CAUGHT_UP);
        let inactive = Some(peer_db::DiscoKeyMatch::Inactive);
        let (mut switched, peer) = tracker_with_control_peer(Some(CONTROL_CAUGHT_UP));
        assert!(switched.learn_disco_key(peer, FROM_CONTROL.into()));
        let (mut restarted, other) = tracker_with_restarted_peer(FROM_CONTROL, CONTROL_CAUGHT_UP);
        assert!(restarted.learn_disco_key(other, ADVERTISED.into()));

        for (tracker, peer, told) in [
            (&mut switched, peer, DiscoPublicKey::from(FROM_CONTROL)),
            (&mut restarted, other, DiscoPublicKey::from(ADVERTISED)),
        ] {
            assert_eq!(effective_key(tracker, peer), Some(told));
            assert!(tracker.observe_disco_key(peer, control));
            assert_eq!(effective_key(tracker, peer), Some(control));
            assert_eq!(ingress_match(tracker, told).map(|(_, m)| m), inactive);
            assert!(tracker.observe_disco_key(peer, told));
            assert_eq!(effective_key(tracker, peer), Some(told));
        }
    }

    /// The sticky flag must not strand a peer that never had a TSMP key: control sending nothing
    /// leaves no key material at all, and the key control sends next must become the active one.
    ///
    /// This is the case Go covers by nil-ing the endpoint's `disco` pointer when both keys are
    /// zero; here the host install hook drops the entry, so the "no control key means
    /// the TSMP slot is active" flag cannot survive to shadow a later control key with nothing.
    #[tokio::test]
    async fn a_first_control_key_is_active_even_after_control_sent_none() {
        let (mut tracker, peer) = tracker_with_control_peer(None);
        assert_eq!(effective_key(&tracker, peer), None, "precondition");
        assert!(
            tracker.endpoint_disco.is_empty(),
            "a peer with no key material from either source costs no entry"
        );

        tracker.apply_peer_update(&control_full(Some(FROM_CONTROL)), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(DiscoPublicKey::from(FROM_CONTROL)),
            "control's first key is active — there is no TSMP key for it to defer to"
        );
        assert_eq!(
            tracker.peer_db().has(&DiscoPublicKey::from(FROM_CONTROL)),
            Some(peer)
        );
    }

    /// The other half of that rule (`old.tsmpActive`, or a zero key), in the one state where the
    /// left operand is false *and* a TSMP key exists: after disco was received under control's key,
    /// which is upstream's only route back to control holding the active slot
    /// (`endpoint.checkAndUpdateDiscoKey`).
    ///
    /// Two things follow, and neither is obvious from the sticky rule alone. Control's later changes
    /// **do** land, because what is sticky is the flag, not the TSMP key — so this is not "the TSMP
    /// key wins forever", and a peer that genuinely rotated is not stranded. And control *dropping*
    /// its key does not leave the peer with no disco key at all: the `key.IsZero()` operand hands the
    /// slot to the TSMP key still sitting in the other slot, which is why Go only nils the endpoint's
    /// `disco` pointer when **both** keys are zero.
    #[tokio::test]
    async fn control_regains_the_slot_by_being_received_under_and_then_keeps_it() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let from_control = DiscoPublicKey::from(FROM_CONTROL);
        let advertised = DiscoPublicKey::from(ADVERTISED);
        let caught_up = DiscoPublicKey::from(CONTROL_CAUGHT_UP);

        // Get into the state: the peer advertises, then sends disco under control's key anyway, so
        // control's key is active again with the TSMP key demoted but retained.
        assert!(tracker.learn_disco_key(peer, advertised));
        assert!(tracker.observe_disco_key(peer, from_control));
        assert_eq!(
            effective_key(&tracker, peer),
            Some(from_control),
            "precondition: control holds the active slot because we received under its key"
        );
        assert_eq!(
            ingress_match(&tracker, advertised),
            Some((peer, peer_db::DiscoKeyMatch::Inactive)),
            "precondition: the TSMP key is demoted, not discarded"
        );

        // Control changes its key. With the TSMP key demoted the sticky operand is false, so this
        // one does take the active slot — the flag is what is sticky, not the TSMP key.
        tracker.apply_peer_update(&control_full(Some(CONTROL_CAUGHT_UP)), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(caught_up),
            "a demoted TSMP key does not block control's next key from becoming active"
        );
        assert_eq!(
            ingress_match(&tracker, advertised),
            Some((peer, peer_db::DiscoKeyMatch::Inactive)),
            "and the TSMP key is still the peer's other known key for ingress"
        );
        assert_eq!(
            ingress_match(&tracker, from_control),
            None,
            "control's superseded key is not a third slot"
        );

        // Control drops its key entirely. `key.IsZero()` is the operand that carries the peer here:
        // the retained TSMP key becomes active rather than the peer losing disco altogether.
        tracker.apply_peer_update(&control_full(None), local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "control dropping its key falls back to the TSMP key, not to no key"
        );
        assert_eq!(
            ingress_match(&tracker, advertised),
            Some((peer, peer_db::DiscoKeyMatch::Active))
        );
        assert_eq!(
            tracker.control_disco_key(peer),
            None,
            "control's slot is cleared, so there is no second key to accept"
        );
        assert_eq!(
            ingress_match(&tracker, caught_up),
            None,
            "the key control withdrew stops resolving on ingress"
        );
    }

    /// The TSMP-learned key lives exactly as long as Go's endpoint does: it is dropped when the peer
    /// leaves the netmap, and it is not carried across a node-key rotation (Go builds the rotated
    /// peer a brand-new endpoint, with a brand-new `endpointDisco`).
    #[tokio::test]
    async fn tsmp_key_does_not_outlive_the_peer_or_its_node_key() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        assert!(tracker.learn_disco_key(peer, DiscoPublicKey::from(ADVERTISED)));

        // The peer leaves the netmap, then comes back on control's key.
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![]), local_now());
        assert!(tracker.peer_db().peers().is_empty());
        assert!(
            tracker.endpoint_disco.is_empty(),
            "the departed peer's disco state goes with it"
        );
        tracker.apply_peer_update(&control_full(Some(FROM_CONTROL)), local_now());
        let readded = node_from_control(Some(FROM_CONTROL));
        let peer = tracker.peer_db().has(&readded.node_key).expect("re-added");
        assert_eq!(
            effective_key(&tracker, peer),
            Some(DiscoPublicKey::from(FROM_CONTROL)),
            "a peer that left and rejoined starts from control's key again"
        );

        // Learn a key again, then rotate the node key underneath it.
        assert!(tracker.learn_disco_key(peer, DiscoPublicKey::from(READVERTISED)));
        let mut rotated = node_from_control(Some(FROM_CONTROL));
        rotated.node_key = [2u8; 32].into();
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Full(vec![rotated.clone()]),
            local_now(),
        );
        let peer = tracker
            .peer_db()
            .has(&rotated.node_key)
            .expect("rotated peer");
        assert_eq!(
            effective_key(&tracker, peer),
            Some(DiscoPublicKey::from(FROM_CONTROL)),
            "a key learned under the old node key is not carried onto the new one"
        );
        assert_eq!(
            tracker.endpoint_disco.len(),
            1,
            "and the old node key's state is pruned"
        );
    }

    /// How the peer db resolves `key` for an inbound disco frame: the peer it belongs to and which
    /// of that peer's two slots it matched.
    fn ingress_match(
        tracker: &PeerTracker,
        key: DiscoPublicKey,
    ) -> Option<(PeerId, peer_db::DiscoKeyMatch)> {
        tracker
            .peer_db()
            .peer_by_known_disco_key(&key)
            .map(|(id, _node, matched)| (id, matched))
    }

    /// The bead's case, end to end: the peer advertised K2 over TSMP so we send to K2, but it is
    /// still sending disco under the K1 control gave us. That frame must resolve to the peer, and
    /// receiving under K1 must make K1 the key we send to — because it is demonstrably what the
    /// peer uses.
    ///
    /// Go: every inbound disco comparison goes through `endpoint.checkAndUpdateDiscoKey`, which
    /// accepts either slot and compare-and-swaps `tsmpActive` when the key seen is the inactive one.
    #[tokio::test]
    async fn disco_under_the_inactive_key_is_accepted_and_makes_that_key_active() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let from_control = DiscoPublicKey::from(FROM_CONTROL);
        let advertised = DiscoPublicKey::from(ADVERTISED);

        assert!(tracker.learn_disco_key(peer, advertised));
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "precondition: we are sending to the TSMP-learned key"
        );
        assert_eq!(
            ingress_match(&tracker, from_control),
            Some((peer, peer_db::DiscoKeyMatch::Inactive)),
            "control's key is still the peer's other known key, and still resolves on ingress"
        );

        // Disco arrives under control's key: accepted, and it becomes the active one.
        assert!(
            tracker.observe_disco_key(peer, from_control),
            "receiving under the inactive key switches the active key"
        );
        assert_eq!(
            effective_key(&tracker, peer),
            Some(from_control),
            "we now send to the key the peer is demonstrably using"
        );
        assert_eq!(
            tracker.peer_db().has(&from_control),
            Some(peer),
            "and it is the key the send-side disco index carries"
        );
        assert_eq!(
            ingress_match(&tracker, from_control),
            Some((peer, peer_db::DiscoKeyMatch::Active))
        );
        assert_eq!(
            ingress_match(&tracker, advertised),
            Some((peer, peer_db::DiscoKeyMatch::Inactive)),
            "the TSMP key is retained in the other slot, so ingress under it still resolves"
        );

        assert!(
            !tracker.observe_disco_key(peer, from_control),
            "a second frame under the now-active key changes nothing (and forces no republish)"
        );

        // And it switches back: the peer resumes sending under the key it advertised.
        assert!(tracker.observe_disco_key(peer, advertised));
        assert_eq!(effective_key(&tracker, peer), Some(advertised));
        assert_eq!(
            ingress_match(&tracker, from_control),
            Some((peer, peer_db::DiscoKeyMatch::Inactive))
        );
    }

    /// The refusal that is the whole security value of the check: a key belonging to NEITHER slot
    /// is rejected, leaving the peer on the key it was on. Plus the two other refusals Go has —
    /// an unknown peer, and a peer with no disco key material at all (`epDisco == nil`).
    #[tokio::test]
    async fn disco_under_a_key_in_neither_slot_is_refused() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let from_control = DiscoPublicKey::from(FROM_CONTROL);
        let advertised = DiscoPublicKey::from(ADVERTISED);
        let third = DiscoPublicKey::from(READVERTISED);

        assert!(tracker.learn_disco_key(peer, advertised));

        assert!(
            !tracker.observe_disco_key(peer, third),
            "a third key is refused: a peer must not move itself onto a key nobody told us about"
        );
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "and the peer stays on the key it was on"
        );
        assert_eq!(
            ingress_match(&tracker, third),
            None,
            "the refused key never becomes resolvable"
        );
        assert_eq!(
            ingress_match(&tracker, from_control),
            Some((peer, peer_db::DiscoKeyMatch::Inactive)),
            "the two real slots are untouched"
        );

        // An unknown peer: like a TSMP advertisement, this never creates one.
        assert!(!tracker.observe_disco_key(PeerId(4242), from_control));
        assert_eq!(tracker.peer_db().peers().len(), 1);

        // A peer with no disco key from either source — Go returns false on `epDisco == nil`.
        let (mut bare, bare_peer) = tracker_with_control_peer(None);
        assert_eq!(effective_key(&bare, bare_peer), None, "precondition");
        assert!(
            !bare.observe_disco_key(bare_peer, from_control),
            "a peer with no known disco key has no slot for this key to match"
        );
        assert_eq!(effective_key(&bare, bare_peer), None);
    }

    /// A peer that has only ever had one key registers no inactive key at all, so the second index
    /// stays empty and an inbound frame under any other key is refused.
    #[tokio::test]
    async fn a_single_key_peer_has_no_second_slot() {
        let (tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let from_control = DiscoPublicKey::from(FROM_CONTROL);

        assert_eq!(
            ingress_match(&tracker, from_control),
            Some((peer, peer_db::DiscoKeyMatch::Active))
        );
        assert_eq!(
            ingress_match(&tracker, DiscoPublicKey::from(ADVERTISED)),
            None,
            "no second key was ever learned, so nothing else resolves to this peer"
        );
    }

    /// An advertisement that merely restates control's key must not leave the peer with the same
    /// key in both slots pretending to be two — `inactive_key` reports `None` when the inactive
    /// slot holds the active key, so ingress sees exactly one key.
    #[tokio::test]
    async fn the_same_key_in_both_slots_is_one_key() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let from_control = DiscoPublicKey::from(FROM_CONTROL);

        assert!(tracker.learn_disco_key(peer, from_control));
        assert_eq!(
            tracker
                .endpoint_disco
                .get(&peer)
                .and_then(EndpointDisco::inactive_key),
            None,
            "both slots hold the same key, so there is no second key"
        );
        assert_eq!(
            ingress_match(&tracker, from_control),
            Some((peer, peer_db::DiscoKeyMatch::Active))
        );
        assert!(
            !tracker.observe_disco_key(peer, from_control),
            "and receiving under it is a no-op, not a switch"
        );
    }

    /// A peer that leaves the netmap takes BOTH its keys with it: the inactive-key index must not
    /// keep attributing frames to a peer that is gone.
    #[tokio::test]
    async fn a_departed_peer_stops_resolving_under_either_key() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let advertised = DiscoPublicKey::from(ADVERTISED);
        assert!(tracker.learn_disco_key(peer, advertised));
        assert!(ingress_match(&tracker, DiscoPublicKey::from(FROM_CONTROL)).is_some());

        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![]), local_now());
        assert_eq!(ingress_match(&tracker, advertised), None);
        assert_eq!(
            ingress_match(&tracker, DiscoPublicKey::from(FROM_CONTROL)),
            None,
            "the inactive key is retracted with the peer, not left dangling"
        );
    }

    /// A continuing map that changes only the peer's inactive disco key (control's key moved from
    /// K1 to K2 while the peer's TSMP-learned key stays active) still counts as an upsert, so the
    /// tracker publishes it and the direct path learns K2 (CodeRabbit on #740). The stored row is
    /// unchanged; only the inactive-key index moved.
    #[tokio::test]
    async fn an_inactive_disco_key_change_is_an_upsert() {
        let (mut tracker, peer) = tracker_with_control_peer(Some(FROM_CONTROL));
        let advertised = DiscoPublicKey::from(ADVERTISED);
        assert!(tracker.learn_disco_key(peer, advertised));

        let caught_up = node_from_control(Some(CONTROL_CAUGHT_UP));
        let rebuild = ts_control::PeerUpdate::Rebuild {
            upsert: vec![caught_up.clone()],
            remove: Vec::new(),
            all: Arc::new([(caught_up.id, Arc::new(caught_up))].into_iter().collect()),
        };
        let (upserts, deletions) = tracker.apply_peer_update(&rebuild, local_now());
        assert_eq!(
            effective_key(&tracker, peer),
            Some(advertised),
            "T stays active"
        );
        assert_eq!(
            ingress_match(&tracker, DiscoPublicKey::from(CONTROL_CAUGHT_UP)).map(|(id, _)| id),
            Some(peer),
            "K2 resolves to the peer"
        );
        assert!(upserts.contains(&peer), "the index change is published");
        assert!(deletions.is_empty());
    }
}

#[cfg(test)]
mod index_eviction_tests {
    //! A departing peer must not evict the index rows of the peer that took its place.
    //!
    //! Control reassigns a churning (typically ephemeral) peer's tailnet IP and MagicDNS name to a
    //! newer node, and the newer node's upsert can reach us before the old node's removal — either
    //! in an earlier `MapResponse`, or reordered inside one batch. These drive real
    //! peer lists through [`PeerTracker::apply_peer_update`] and assert the lookups an embedder
    //! actually depends on — `peer_by_tailnet_ip` (whois, peerAPI source checks) and
    //! `peer_by_name` — still answer with the live peer.

    use ts_keys::NodePublicKey;

    use super::{
        tka_tests::{peer_node, test_env},
        *,
    };

    /// A peer holding a specific control node id, tailnet address pair and hostname.
    fn peer_at(stable_id: &str, control_id: i64, key: u8, host: u8) -> Node {
        let mut node = peer_node(stable_id, [key; 32], Vec::new());
        node.id = control_id;
        node.hostname = stable_id.to_string();
        node.tailnet = Some("ts.net".to_string());

        let ipv4: ipnet::Ipv4Net = format!("100.64.0.{host}/32").parse().unwrap();
        let ipv6: ipnet::Ipv6Net = format!("fd7a:115c:a1e0::{host}/128").parse().unwrap();
        node.addresses = vec![ipv4.into(), ipv6.into()];
        node.tailnet_address = ts_control::TailnetAddress { ipv4, ipv6 };
        node.disco_key = Some([key; 32].into());
        node
    }

    /// Each snapshot has a higher number, and the dataplane says which one its source filter is from.
    #[tokio::test]
    async fn the_dataplane_reports_the_snapshot_of_its_source_filter() {
        use kameo::actor::Spawn;

        let env = test_env();
        let updater = crate::src_filter::SourceFilterUpdater::spawn(env.clone());
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        updater.wait_for_startup().await;
        dataplane.wait_for_startup().await;
        let (mut tracker, _tka_tx) = PeerTracker::for_test(env.clone(), None);
        let mut reported = env.source_filter_of.subscribe();
        for number in [1, 2] {
            let state = tracker.peer_state(HashSet::default(), HashSet::default());
            assert_eq!(state.peers.snapshot(), number);
            env.publish(Arc::new(state)).await.unwrap();
            let number = reported.wait_for(|reported| *reported == number);
            let in_time = tokio::time::timeout(std::time::Duration::from_secs(5), number).await;
            in_time.expect("the dataplane has it").unwrap();
        }
    }

    /// A device re-registered as a new node keeps its node key, and this node, reconnecting,
    /// sees the new node in a fresh full map that no longer has the old one. The tracker deletes
    /// the old row and upserts the new one in one snapshot; the tunnel ends with the new row on
    /// the key.
    #[tokio::test]
    async fn a_node_key_reregistered_under_a_new_node_reaches_the_tunnel() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        let mut withheld = crate::dataplane::Withheld::default();
        let key = NodePublicKey::from([7u8; 32]);
        let row = |stable_id: &str, control_id: i64| {
            let mut node = peer_at(stable_id, control_id, 7, 9);
            let ipv4: ipnet::Ipv4Net = "192.0.2.9/32".parse().unwrap();
            let ipv6: ipnet::Ipv6Net = "2001:db8::9/128".parse().unwrap();
            node.addresses = vec![ipv4.into(), ipv6.into()];
            node.tailnet_address = ts_control::TailnetAddress { ipv4, ipv6 };
            node
        };
        for row in [row("old", 1), row("new", 2)] {
            let (upserts, deletions) = tracker.apply_peer_update(
                &ts_control::PeerUpdate::Full(vec![row.clone()]),
                local_now(),
            );
            let state = PeerState {
                upserts,
                withdrawn: false,
                self_key: None,
                deletions,
                peers: Arc::new(tracker.peer_db().clone()),
                silent_disco: false,
                map: None,
            };
            let contested = crate::dataplane::contested_rows(&state.peers);
            crate::dataplane::apply_peer_state(
                &mut wg,
                &state,
                contested,
                ts_capabilityversion::CapabilityVersion::CURRENT,
                None,
                &mut withheld,
                &local_now,
            );
            let (id, holder) = tracker.peer_db().get(&key).unwrap();
            assert_eq!(holder.stable_id, row.stable_id);
            assert_eq!(wg.peer_key(ts_tunnel::PeerId(id.0)), Some(key));
        }
    }

    /// The same device seen through continuing maps, which the runtime feeds the tracker as
    /// `PeerUpdate::Rebuild`: the new node appears before the old one leaves. While both rows hold
    /// the key, the higher control node ID (the new node) holds it in the tunnel, as in Go.
    #[tokio::test]
    async fn a_node_key_reregistered_in_a_continuing_map_reaches_the_tunnel() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
        let mut withheld = crate::dataplane::Withheld::default();
        let key = NodePublicKey::from([7u8; 32]);
        let old = peer_at("old", 1, 7, 9);
        let new = peer_at("new", 2, 7, 10);
        let rebuild = |nodes: &[&Node]| ts_control::PeerUpdate::Rebuild {
            upsert: Vec::new(),
            remove: Vec::new(),
            all: Arc::new(
                nodes
                    .iter()
                    .map(|node| (node.id, Arc::new((*node).clone())))
                    .collect(),
            ),
        };
        for (step, holder) in [
            (vec![&old], &old),
            (vec![&old, &new], &new),
            (vec![&new], &new),
        ] {
            let (upserts, deletions) = tracker.apply_peer_update(&rebuild(&step), local_now());
            let state = PeerState {
                upserts,
                withdrawn: false,
                self_key: None,
                deletions,
                peers: Arc::new(tracker.peer_db().clone()),
                silent_disco: false,
                map: None,
            };
            let contested = crate::dataplane::contested_rows(&state.peers);
            crate::dataplane::apply_peer_state(
                &mut wg,
                &state,
                contested,
                ts_capabilityversion::CapabilityVersion::CURRENT,
                None,
                &mut withheld,
                &local_now,
            );
            let (id, _) = tracker.peer_db().get(&holder.stable_id).unwrap();
            assert_eq!(
                wg.peer_id(key),
                Some(ts_tunnel::PeerId(id.0)),
                "rows {:?}",
                step.iter().map(|n| &n.stable_id).collect::<Vec<_>>()
            );
        }
    }
}

#[cfg(test)]
mod expiry_tests {
    //! Node-key expiry enforcement at the peer tracker — the port of Go's `expiryManager`
    //! (`ipn/ipnlocal/expiry.go`) wired into this fork's netmap.
    //!
    //! [`ts_control::ExpiryManager`] carries its own unit tests for the decision itself. These
    //! cover the wiring: that the pass runs at the install site, that the state it leaves is
    //! observable through [`StatusNode`], and that the timer catches a peer that expires with **no
    //! netmap in between** — the case the timer exists for.

    use chrono::TimeDelta;
    use kameo::actor::Spawn as _;

    use super::{
        tka_tests::{await_peer_count, netmap_with_peers, peer_node, test_env},
        *,
    };

    /// A peer with a chosen key expiry, endpoints and a DERP home — the three things the expiry
    /// pass strips.
    fn expiring_peer(
        stable_id: &str,
        key: u8,
        expiry: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Node {
        let mut node = peer_node(stable_id, [key; 32], Vec::new());
        node.node_key_expiry = expiry;
        node.underlay_addresses = vec!["192.0.2.9:41641".parse().unwrap()];
        node.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(3).unwrap()));
        node.peerapi_port = Some(8080);
        node
    }

    /// The fail-closed direction here is to **flag, not drop**: Go deliberately keeps an expired
    /// peer in the netmap so callers can give a clear error, and removing it would lose that. The
    /// peer stays addressable by stable id while losing everything that could carry traffic.
    #[tokio::test]
    async fn an_expired_peer_is_flagged_and_kept_not_dropped() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let now = local_now();
        let peer = expiring_peer("eXpIrEd", 7, Some(now - TimeDelta::hours(1)));
        let pristine_key = peer.node_key;

        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer.clone()]), now);

        let (_id, stored) = tracker
            .peer_db()
            .get(&peer.stable_id)
            .expect("the expired peer is KEPT in the netmap, not dropped");
        assert!(stored.expired);
        assert!(
            stored.underlay_addresses.is_empty(),
            "endpoints are cleared"
        );
        assert_eq!(stored.derp_region, None, "the DERP home is cleared");
        assert_eq!(
            stored.node_key,
            ts_keys::node_public_with_bad_old_prefix(pristine_key),
            "the node key is broken, so nothing can handshake with the peer"
        );
        assert_eq!(
            stored.peerapi_addr(),
            None,
            "a peerAPI dial to the expired peer is refused"
        );

        let status = tracker.status_peers();
        assert_eq!(status.len(), 1);
        assert!(status[0].expired, "the state is observable to a watcher");
    }

    /// The negative case: a tagged node carries no key expiry at all (Go's zero `KeyExpiry`) and is
    /// never flagged, however far the clock is pushed.
    #[tokio::test]
    async fn a_peer_with_no_expiry_is_never_flagged() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let now = local_now();
        let tagged = expiring_peer("tAgGeD", 8, None);

        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![tagged.clone()]), now);
        assert!(
            tracker
                .reevaluate_expiry(now + TimeDelta::days(3650))
                .is_empty(),
            "a node with no expiry never expires, ten years on"
        );

        let (_id, stored) = tracker
            .peer_db()
            .get(&tagged.stable_id)
            .expect("still a peer");
        assert!(!stored.expired);
        assert_eq!(stored.node_key, tagged.node_key, "its key is left alone");
        assert_eq!(stored.underlay_addresses, tagged.underlay_addresses);
        assert_eq!(stored.derp_region, tagged.derp_region);
    }

    /// The case the timer exists for: a peer that is perfectly live when it is installed, and whose
    /// key expiry then passes with **no netmap in between**. `reevaluate_expiry` is what the fired
    /// timer runs.
    #[tokio::test]
    async fn a_peer_that_expires_between_netmaps_is_flagged_by_the_timer_pass() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let now = local_now();
        let peer = expiring_peer("lIvE", 9, Some(now + TimeDelta::hours(1)));

        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer.clone()]), now);
        let (_id, stored) = tracker.peer_db().get(&peer.stable_id).expect("installed");
        assert!(!stored.expired, "not expired when control handed it to us");

        // No netmap arrives. The clock crosses the peer's expiry.
        let upserts = tracker.reevaluate_expiry(now + TimeDelta::hours(2));

        assert_eq!(upserts.len(), 1, "the peer is re-installed, flagged");
        let (_id, stored) = tracker
            .peer_db()
            .get(&peer.stable_id)
            .expect("still kept, just flagged");
        assert!(stored.expired);
        assert!(stored.underlay_addresses.is_empty());
        assert_eq!(stored.derp_region, None);
    }

    /// An already-expired peer must be skipped rather than re-flagged, or the log and the
    /// invalidation it triggers repeat on every pass — and the broken key would be re-broken.
    #[tokio::test]
    async fn an_already_flagged_peer_is_not_reflagged() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let now = local_now();
        let peer = expiring_peer("lIvE", 9, Some(now + TimeDelta::hours(1)));
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer.clone()]), now);

        let later = now + TimeDelta::hours(2);
        assert_eq!(tracker.reevaluate_expiry(later).len(), 1);
        let after_first = tracker
            .peer_db()
            .get(&peer.stable_id)
            .expect("kept")
            .1
            .clone();

        assert!(
            tracker.reevaluate_expiry(later).is_empty(),
            "the second pass reports no transition, so nothing is re-published"
        );
        assert_eq!(
            tracker.peer_db().get(&peer.stable_id).expect("kept").1,
            &after_first,
            "and nothing is mutated a second time"
        );
    }

    /// End to end through the LIVE actor, which is the only thing that proves the wiring: a peer
    /// that is live when the netmap installs it, and whose key then expires while the map poll sits
    /// idle, is flagged by the timer alone. If the timer were never armed — or its firing never
    /// re-ran the pass — the peer would keep its endpoints, its DERP home and a usable node key
    /// until control happened to send another netmap.
    #[tokio::test]
    async fn a_key_expiring_with_no_netmap_in_between_is_caught_by_the_live_timer() {
        let env = test_env();
        let (_tka_tx, tka_rx) = watch::channel(None);
        let live = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        assert!(live.ask(AllPeers).await.expect("started").is_empty());

        // Expires shortly, but strictly in the future: the install-time pass must NOT flag it. The
        // window has to outlast actor start + publish + one ask on a loaded box, hence seconds
        // rather than milliseconds; the test does not wait it out, it only waits for the wall clock
        // to cross it (below).
        let expiry = local_now() + TimeDelta::seconds(2);
        let peer = expiring_peer("sHoRtLiVeD", 4, Some(expiry));
        live.tell(Arc::new(netmap_with_peers(vec![peer.clone()])))
            .await
            .expect("publish netmap");

        let installed = await_peer_count(&live, 1).await;
        assert!(
            local_now() < expiry,
            "the install has to finish inside the window, or this test is not testing the timer"
        );
        assert!(
            !installed[0].expired,
            "still live when control handed it to us"
        );

        // Let the key really expire on the wall clock the pass reads...
        while local_now() <= expiry {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        // ...then jump the runtime's timer wheel past the armed delay (the peer's expiry plus Go's
        // slack) so the timer fires now instead of ten seconds from now. No netmap in between.
        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(
            ts_control::EXPIRY_TIMER_SLACK_SECS as u64 + 5,
        ))
        .await;
        tokio::time::resume();

        let flagged = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let peers = live.ask(AllPeers).await.expect("peer tracker is alive");
                if peers.first().is_some_and(|p| p.expired) {
                    return peers;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the expiry timer flagged the peer with no netmap in between");

        assert_eq!(flagged.len(), 1, "flagged, not dropped");
        assert!(flagged[0].underlay_addresses.is_empty());
        assert_eq!(flagged[0].derp_region, None);
        assert_eq!(
            flagged[0].node_key,
            ts_keys::node_public_with_bad_old_prefix(peer.node_key)
        );
    }

    /// The recovery path, on the whole set the control runner sends: control extends an expired
    /// peer's key (a `PeerChange` restating only `KeyExpiry`, folded into the row). The peer has
    /// to come back with its direct candidates and its home DERP, not merely with a usable node
    /// key: flagging cleared all three, and a peer that is un-expired but has neither an endpoint
    /// nor a DERP home is unroutable.
    #[tokio::test]
    async fn an_extension_in_a_whole_set_restores_the_peers_routes() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let now = local_now();
        let peer = expiring_peer("eXtEnDeD", 6, Some(now - TimeDelta::hours(1)));

        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer.clone()]), now);
        assert!(
            tracker
                .peer_db()
                .get(&peer.stable_id)
                .expect("kept")
                .1
                .expired,
            "flagged on the way in"
        );

        let extended = Node {
            node_key_expiry: Some(now + TimeDelta::days(30)),
            ..peer.clone()
        };
        let all: ts_control::PeerMap = Arc::new(
            [(extended.id, Arc::new(extended.clone()))]
                .into_iter()
                .collect(),
        );
        tracker.apply_peer_update(
            &ts_control::PeerUpdate::Rebuild {
                upsert: vec![extended],
                remove: Vec::new(),
                all,
            },
            now,
        );

        let (_id, stored) = tracker
            .peer_db()
            .get(&peer.stable_id)
            .expect("still a peer");
        assert!(!stored.expired, "the extension un-expires the peer");
        assert_eq!(stored.node_key, peer.node_key, "its real node key is back");
        assert_eq!(
            stored.underlay_addresses, peer.underlay_addresses,
            "and its direct-path candidates"
        );
        assert_eq!(
            stored.derp_region, peer.derp_region,
            "and its home DERP route"
        );
        assert_eq!(
            stored.peerapi_addr(),
            peer.peerapi_addr(),
            "so a peerAPI dial to it is answerable again"
        );
    }

    /// The lookup a caller holding an older [`Node`] snapshot refreshes it through, end to end
    /// through the live actor: `tailscale::Device::send_file` re-reads the peer by stable id so it
    /// refuses an expired peer with the reason instead of dialing a broken one and reporting a
    /// timeout. Also pins that the query answers *immediately* before the first netmap — queueing
    /// it (as [`PeerByName`] does) would park a send behind a netmap that may never arrive.
    #[tokio::test]
    async fn peer_by_stable_id_answers_with_the_current_flagged_record() {
        let env = test_env();
        let (_tka_tx, tka_rx) = watch::channel(None);
        let live = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));

        let peer = expiring_peer("eXpIrEd", 7, Some(local_now() - TimeDelta::hours(1)));

        // Before any netmap: an immediate `None`, not a queued reply.
        let unknown = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            live.ask(PeerByStableId {
                stable_id: peer.stable_id.clone(),
            }),
        )
        .await
        .expect("the query answers without waiting for a netmap")
        .expect("peer tracker is alive");
        assert_eq!(unknown, None);

        live.tell(Arc::new(netmap_with_peers(vec![peer.clone()])))
            .await
            .expect("publish netmap");
        await_peer_count(&live, 1).await;

        let current = live
            .ask(PeerByStableId {
                stable_id: peer.stable_id.clone(),
            })
            .await
            .expect("peer tracker is alive")
            .expect("the expired peer is kept, so it is still resolvable by stable id");
        assert!(
            current.expired,
            "the record carries the flag, not the stale state"
        );
        assert_eq!(
            current.peerapi_addr(),
            None,
            "so a peerAPI dial resolved from it is refused"
        );
    }

    /// [`RefreshPeer`] is how `tailscale::Device::send_file` re-reads the peer it was handed,
    /// through the live actor: `NoNetmap` before the first netmap (answered at once, not queued),
    /// the row by control node ID over a row that shares its stable ID, the row by stable ID when
    /// the control node ID is gone, and `Withdrawn` once a netmap has removed the peer (#774).
    /// The send refuses only `Withdrawn`, so mixing up the last two would dial a withdrawn peer's
    /// old address, which control may have given to another node.
    #[tokio::test]
    async fn refresh_peer_tells_no_netmap_yet_from_a_withdrawn_peer() {
        let env = test_env();
        let (_tka_tx, tka_rx) = watch::channel(None);
        let live = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));

        let at = |id: ts_control::NodeId, key: u8, host: u8| {
            let mut node = expiring_peer("sHaReD", key, None);
            node.id = id;
            let ipv4: ipnet::Ipv4Net = format!("192.0.2.{host}/32").parse().unwrap();
            let ipv6: ipnet::Ipv6Net = format!("2001:db8::{host}/128").parse().unwrap();
            node.addresses = vec![ipv4.into(), ipv6.into()];
            node.tailnet_address = ts_control::TailnetAddress { ipv4, ipv6 };
            node
        };
        let low = at(1, 7, 1);
        let high = at(2, 8, 2);
        let tracker = &live;
        // The message `send_file` sends for a snapshot with these IDs.
        let refresh = move |id: ts_control::NodeId, stable: &str| {
            let mut snapshot = expiring_peer(stable, 7, None);
            snapshot.id = id;
            tracker.ask(RefreshPeer::from(&snapshot))
        };

        let before = tokio::time::timeout(std::time::Duration::from_secs(5), refresh(1, "sHaReD"))
            .await
            .expect("the query answers without waiting for a netmap")
            .expect("peer tracker is alive");
        assert_eq!(before, PeerRefresh::NoNetmap, "no netmap has arrived yet");

        live.tell(Arc::new(netmap_with_peers(vec![low.clone(), high.clone()])))
            .await
            .expect("publish netmap");
        await_peer_count(&live, 2).await;

        let PeerRefresh::Current(by_id) = refresh(1, "sHaReD").await.expect("alive") else {
            panic!("row 1 is in the netmap");
        };
        assert_eq!(
            (by_id.id, by_id.tailnet_address.ipv4),
            (1, low.tailnet_address.ipv4),
            "the row by control node ID, not the higher row a stable-ID lookup answers"
        );
        let PeerRefresh::Current(by_stable) = refresh(9, "sHaReD").await.expect("alive") else {
            panic!("the stable ID is in the netmap");
        };
        assert_eq!(
            (by_stable.id, by_stable.tailnet_address.ipv4),
            (2, high.tailnet_address.ipv4),
            "with control node ID 9 gone, the row by stable ID"
        );

        // The next netmap withdraws both rows.
        live.tell(Arc::new(netmap_with_peers(Vec::new())))
            .await
            .expect("publish netmap");
        await_peer_count(&live, 0).await;
        assert_eq!(
            refresh(1, "sHaReD").await.expect("alive"),
            PeerRefresh::Withdrawn,
            "a netmap has arrived and has no row by either ID"
        );
    }

    /// Control's clock reaches the tracker on its own cell, keep-alives included (Go
    /// `onControlTime`), not inside a netmap update: a sample that puts a peer's key expiry in the
    /// past expires the peer through the live actor with no netmap after it.
    #[tokio::test]
    async fn a_control_time_sample_expires_a_peer_through_the_live_actor() {
        let env = test_env();
        let (_tka_tx, tka_rx) = watch::channel(None);
        let (time_tx, time_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            time_rx,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        assert!(tracker.ask(AllPeers).await.unwrap().is_empty());

        let now = local_now();
        // Local time says this expires in an hour.
        let peer = expiring_peer("sKeWeD", 5, Some(now + TimeDelta::hours(1)));
        tracker
            .tell(Arc::new(netmap_with_peers(vec![peer])))
            .await
            .unwrap();
        let peers = await_peer_count(&tracker, 1).await;
        assert!(!peers[0].expired);

        // Control's clock is two hours ahead of ours.
        time_tx.send_replace(Some(ts_control::ControlTimeSample {
            epoch: ts_control::Epoch::initial(),
            control: now + TimeDelta::hours(2),
            local_at_receive: now,
        }));
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !tracker.ask(AllPeers).await.unwrap()[0].expired {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("expired against control's clock");
    }

    /// An update's own control time is applied before its peers are judged, even when the
    /// control-time cell has not caught up: the cell reaches the tracker on its own path, so the
    /// netmap can arrive first. Here the host is two hours ahead of control, and the peer's key
    /// expires an hour from now by control's clock.
    #[tokio::test]
    async fn an_updates_control_time_is_applied_before_its_peers_are_judged() {
        let env = test_env();
        let (_tka_tx, tka_rx) = watch::channel(None);
        let (_time_tx, time_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            time_rx,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        assert!(tracker.ask(AllPeers).await.unwrap().is_empty());

        let now = local_now();
        let peer = expiring_peer("sKeWeD", 5, Some(now - TimeDelta::hours(1)));
        let mut update = netmap_with_peers(vec![peer]);
        update.control_time = Some(now - TimeDelta::hours(2));
        tracker.tell(Arc::new(update)).await.unwrap();
        let peers = await_peer_count(&tracker, 1).await;
        assert!(
            !peers[0].expired,
            "the update's control time puts the expiry an hour in the future"
        );
    }

    /// When the cell already holds the update's sample, its arrival time is used, not the time
    /// the update is installed, so an update that waited in a queue does not skew the offset.
    /// The sample is in the cell from the start, so only the install applies it.
    #[tokio::test]
    async fn an_update_queued_after_its_sample_keeps_the_arrival_time() {
        let env = test_env();
        let (_tka_tx, tka_rx) = watch::channel(None);
        let now = local_now();
        // Control is two hours ahead; the frame arrived ten minutes before it is installed.
        let arrived = now - TimeDelta::minutes(10);
        let control = arrived + TimeDelta::hours(2);
        let (_time_tx, time_rx) = watch::channel(Some(ts_control::ControlTimeSample {
            epoch: ts_control::Epoch::initial(),
            control,
            local_at_receive: arrived,
        }));
        let tracker = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            time_rx,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        assert!(tracker.ask(AllPeers).await.unwrap().is_empty());

        // By control's clock this key went five minutes ago. With the offset taken at install
        // (an hour and fifty minutes) it would have five minutes left, and with no offset almost
        // two hours.
        let expiry = now + TimeDelta::hours(2) - TimeDelta::minutes(5);
        let peer = expiring_peer("qUeUeD", 6, Some(expiry));
        let mut update = netmap_with_peers(vec![peer]);
        update.control_time = Some(control);
        tracker.tell(Arc::new(update)).await.unwrap();
        let peers = await_peer_count(&tracker, 1).await;
        assert!(
            peers[0].expired,
            "the offset is taken at the frame's arrival"
        );
    }

    /// The sample that arrived last decides, not the larger control time. Control's clock stepped
    /// back two hours: a later frame's sample is in the cell, and an update that waited in a queue
    /// still carries the time from before the step. Judged by that time, a peer with an hour left
    /// would be flagged.
    #[tokio::test]
    async fn the_latest_sample_decides_when_controls_clock_steps_back() {
        let env = test_env();
        let (_tka_tx, tka_rx) = watch::channel(None);
        let now = local_now();
        let (_time_tx, time_rx) = watch::channel(Some(ts_control::ControlTimeSample {
            epoch: ts_control::Epoch::initial(),
            control: now,
            local_at_receive: now,
        }));
        let tracker = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            time_rx,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        assert!(tracker.ask(AllPeers).await.unwrap().is_empty());

        let peer = expiring_peer("sTePpEd", 6, Some(now + TimeDelta::hours(1)));
        let mut update = netmap_with_peers(vec![peer]);
        update.control_time = Some(now + TimeDelta::hours(2));
        tracker.tell(Arc::new(update)).await.unwrap();
        let peers = await_peer_count(&tracker, 1).await;
        assert!(
            !peers[0].expired,
            "the later sample in the cell leaves the peer an hour"
        );
    }

    /// When an update's own clock sample moves the offset, the peers it does not restate are
    /// judged again too. `ControlTimeChanged` then finds the offset already applied, and the timer
    /// skips a peer already past its expiry, so nothing else would flag them. Both shapes of
    /// update that leave a peer in place: a self-only netmap and a folded peer change.
    #[tokio::test]
    async fn a_clock_moved_by_an_update_judges_the_peers_it_keeps() {
        let now = local_now();
        let mut self_only = netmap_with_peers(vec![]);
        self_only.peer_update = None;
        self_only.node = Some(expiring_peer("sElF", 9, None));
        let kept = expiring_peer("kEpT", 5, Some(now + TimeDelta::hours(1)));
        let mut rebuild = netmap_with_peers(vec![]);
        let mut other = expiring_peer("oThEr", 8, None);
        other.id = 8;
        rebuild.peer_update = Some(ts_control::PeerUpdate::Rebuild {
            all: PeerTracker::peer_map(&[kept.clone(), other.clone()]),
            upsert: vec![other],
            remove: Vec::new(),
        });

        for (shape, mut update) in [("self-only", self_only), ("rebuild", rebuild)] {
            let env = test_env();
            let (_tka_tx, tka_rx) = watch::channel(None);
            let (time_tx, time_rx) = watch::channel(None);
            let tracker = PeerTracker::spawn((
                env.clone(),
                tka_rx,
                time_rx,
                crate::peer_tracker::tka_tests::no_logout(),
            ));
            assert!(tracker.ask(AllPeers).await.unwrap().is_empty());

            // An hour left by this host's clock, which control's agrees with so far.
            tracker
                .tell(Arc::new(netmap_with_peers(vec![kept.clone()])))
                .await
                .unwrap();
            assert!(!await_peer_count(&tracker, 1).await[0].expired);

            // Control is two hours ahead. The sample is in the cell, but its change has not been
            // noticed yet: it is written without a notice, so only the install applies it.
            let control = now + TimeDelta::hours(2);
            time_tx.send_if_modified(|cell| {
                *cell = Some(ts_control::ControlTimeSample {
                    epoch: ts_control::Epoch::initial(),
                    control,
                    local_at_receive: now,
                });
                false
            });
            update.control_time = Some(control);
            tracker.ask(Arc::new(update)).await.unwrap();
            let peers = tracker.ask(AllPeers).await.unwrap();
            assert!(
                peers
                    .iter()
                    .any(|p| p.stable_id == kept.stable_id && p.expired),
                "{shape}: the kept peer is judged against the new offset"
            );
            assert_eq!(peers.iter().any(|p| p.id == 8), shape == "rebuild");
        }
    }

    /// `MapResponse.ControlTime` is the reason the comparison is exact rather than approximate: a
    /// node whose own clock is hours behind control's must still see a peer as expired.
    #[tokio::test]
    async fn a_control_time_delta_decides_expiry_against_controls_clock() {
        let (mut tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
        let now = local_now();
        // Local time says this expires in an hour.
        let peer = expiring_peer("sKeWeD", 5, Some(now + TimeDelta::hours(1)));

        // Control's clock is two hours ahead of ours, so by control's reckoning it went an hour ago.
        tracker
            .expiry
            .on_control_time(now + TimeDelta::hours(2), now);
        tracker.apply_peer_update(&ts_control::PeerUpdate::Full(vec![peer.clone()]), now);

        let (_id, stored) = tracker.peer_db().get(&peer.stable_id).expect("kept");
        assert!(
            stored.expired,
            "expiry is judged against control's clock, not this host's"
        );
    }
}

#[cfg(test)]
mod peer_identity_tests {
    //! A [`PeerId`] names one control node ID and node key for its life, and is never used again:
    //! a new key or a new node ID is a new peer, reaching the tunnel as a fresh peer and
    //! session, and the disco state learned for the old one stays with it.

    use chrono::TimeDelta;
    use ts_keys::NodePublicKey;

    use super::{
        tka_tests::{peer_node, test_env},
        *,
    };

    /// A row under control ID `control_id` with stable ID `stable`, node key `[key; 32]`, disco
    /// key `[disco; 32]` and tailnet address `192.0.2.{host}`.
    fn row(control_id: i64, stable: &str, key: u8, disco: u8, host: u8) -> Node {
        let mut node = peer_node(stable, [key; 32], Vec::new());
        node.id = control_id;
        node.hostname = "runner".to_string();
        node.tailnet = Some("example.ts.net".to_string());
        let ipv4: ipnet::Ipv4Net = format!("192.0.2.{host}/32").parse().unwrap();
        let ipv6: ipnet::Ipv6Net = format!("2001:db8::{host}/128").parse().unwrap();
        node.addresses = vec![ipv4.into(), ipv6.into()];
        node.tailnet_address = ts_control::TailnetAddress { ipv4, ipv6 };
        node.disco_key = Some([disco; 32].into());
        node
    }

    /// A tracker and the tunnel it feeds, as the runtime wires them.
    struct Harness {
        tracker: PeerTracker,
        _tka_tx: watch::Sender<Option<Arc<ts_tka::Authority>>>,
        wg: ts_tunnel::Endpoint,
        withheld: crate::dataplane::Withheld,
    }

    impl Harness {
        fn new() -> Self {
            let (tracker, _tka_tx) = PeerTracker::for_test(test_env(), None);
            Self {
                tracker,
                _tka_tx,
                wg: ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new()),
                withheld: Default::default(),
            }
        }

        /// Install `update` at `now` and apply the snapshot it publishes to the tunnel.
        fn install_at(
            &mut self,
            update: ts_control::PeerUpdate,
            now: chrono::DateTime<chrono::Utc>,
        ) -> (HashSet<PeerId>, HashSet<PeerId>) {
            let (upserts, deletions) = self.tracker.apply_peer_update(&update, now);
            self.publish(upserts.clone(), deletions.clone());
            (upserts, deletions)
        }

        fn install(
            &mut self,
            update: ts_control::PeerUpdate,
        ) -> (HashSet<PeerId>, HashSet<PeerId>) {
            self.install_at(update, local_now())
        }

        fn full(&mut self, rows: Vec<Node>) -> (HashSet<PeerId>, HashSet<PeerId>) {
            self.install(ts_control::PeerUpdate::Full(rows))
        }

        fn publish(&mut self, upserts: HashSet<PeerId>, deletions: HashSet<PeerId>) {
            let state = PeerState {
                upserts,
                withdrawn: false,
                self_key: None,
                deletions,
                peers: Arc::new(self.tracker.peer_db().clone()),
                silent_disco: false,
                map: None,
            };
            let contested = crate::dataplane::contested_rows(&state.peers);
            crate::dataplane::apply_peer_state(
                &mut self.wg,
                &state,
                contested,
                ts_capabilityversion::CapabilityVersion::CURRENT,
                None,
                &mut self.withheld,
                &local_now,
            );
        }

        /// The `PeerId` of the row under `control_id`.
        fn id(&self, control_id: i64) -> PeerId {
            self.tracker
                .peer_db()
                .has(&control_id)
                .expect("row installed")
        }

        fn tunnel_key(&self, id: PeerId) -> Option<NodePublicKey> {
            self.wg.peer_key(ts_tunnel::PeerId(id.0))
        }

        /// Stage a packet to `id`, so the tunnel starts a handshake and arms its timers.
        fn stage_handshake(&mut self, id: PeerId) {
            let staged = vec![ts_packet::PacketMut::from(&b"staged"[..])];
            assert!(
                !self
                    .wg
                    .send([(ts_tunnel::PeerId(id.0), staged)])
                    .to_peers
                    .is_empty()
            );
            assert!(self.wg.next_event().is_some());
        }
    }

    fn key(byte: u8) -> NodePublicKey {
        NodePublicKey::from([byte; 32])
    }

    /// The same node with a new node key is a new peer. The old one leaves the tunnel
    /// with its handshake and timers, and the new one starts with no session.
    #[tokio::test]
    async fn a_new_node_key_is_a_new_peer_with_a_fresh_session() {
        let mut net = Harness::new();
        net.full(vec![row(1, "a", 7, 1, 1)]);
        let old = net.id(1);
        net.stage_handshake(old);

        let (upserts, deletions) = net.full(vec![row(1, "a", 8, 1, 1)]);
        let new = net.id(1);
        assert_ne!(new, old);
        assert_eq!((upserts, deletions), ([new].into(), [old].into()));
        assert_eq!(
            (net.tunnel_key(old), net.tunnel_key(new)),
            (None, Some(key(8)))
        );
        assert!(
            net.wg.next_event().is_none(),
            "no handshake or timer of the old key survives"
        );
    }

    /// A node key that moves to a new control ID, even with the same stable ID, is a new
    /// peer, and the tunnel hands the key over without a collision.
    #[tokio::test]
    async fn a_node_key_under_a_new_control_id_is_a_new_peer() {
        let mut net = Harness::new();
        net.full(vec![row(1, "s", 7, 1, 1)]);
        let old = net.id(1);

        let (upserts, deletions) = net.full(vec![row(2, "s", 7, 1, 1)]);
        let new = net.id(2);
        assert_ne!(new, old);
        assert_eq!((upserts, deletions), ([new].into(), [old].into()));
        assert_eq!(
            (net.tunnel_key(old), net.tunnel_key(new)),
            (None, Some(key(7)))
        );
    }

    /// The same control ID and key is the same peer, whatever else changed, the stable ID
    /// included; its session is kept.
    #[tokio::test]
    async fn the_same_control_id_and_key_is_the_same_peer() {
        let mut net = Harness::new();
        net.full(vec![row(1, "s", 7, 1, 1)]);
        let id = net.id(1);
        net.stage_handshake(id);

        let mut moved = row(1, "t", 7, 2, 3);
        moved.online = Some(true);
        let (upserts, deletions) = net.full(vec![moved]);
        assert_eq!(
            (net.id(1), upserts, deletions),
            (id, [id].into(), HashSet::new())
        );
        assert_eq!(net.tunnel_key(id), Some(key(7)));
        assert!(
            net.wg.next_event().is_some(),
            "the staged handshake is still pending"
        );
    }

    /// A row that expires on this node's clock keeps its `PeerId` (its key is broken,
    /// not changed) and loses its tunnel peer; once control extends it, the same `PeerId` claims
    /// the key again.
    #[tokio::test]
    async fn expiry_and_extension_keep_the_peer_id() {
        let mut net = Harness::new();
        let now = local_now();
        let mut peer = row(1, "a", 7, 1, 1);
        peer.node_key_expiry = Some(now + TimeDelta::hours(1));
        net.install_at(ts_control::PeerUpdate::Full(vec![peer.clone()]), now);
        let id = net.id(1);
        assert_eq!(net.tunnel_key(id), Some(key(7)));

        let later = now + TimeDelta::hours(2);
        net.install_at(ts_control::PeerUpdate::Full(vec![peer.clone()]), later);
        assert_eq!(net.id(1), id);
        assert!(net.tracker.peer_db().get(&id).unwrap().1.expired);
        assert_eq!(net.tunnel_key(id), None);

        peer.node_key_expiry = Some(later + TimeDelta::hours(1));
        net.install_at(ts_control::PeerUpdate::Full(vec![peer]), later);
        assert_eq!(net.id(1), id);
        assert_eq!(net.tunnel_key(id), Some(key(7)));
    }

    /// T13 through the expiry timer and an extension: the row the timer breaks keeps its
    /// `PeerId`, published as an upsert that takes it out of the tunnel, and the whole set that
    /// extends it (the expiry pass restores its key) keeps it too, with no deletion.
    #[tokio::test]
    async fn timer_expiry_and_patch_extension_keep_the_peer_id() {
        let mut net = Harness::new();
        let now = local_now();
        let mut peer = row(1, "a", 7, 1, 1);
        peer.node_key_expiry = Some(now + TimeDelta::hours(1));
        net.install_at(ts_control::PeerUpdate::Full(vec![peer.clone()]), now);
        let id = net.id(1);

        let later = now + TimeDelta::hours(2);
        let upserts = net.tracker.reevaluate_expiry(later);
        net.publish(upserts.clone(), HashSet::new());
        assert_eq!(upserts, [id].into());
        assert_eq!(net.id(1), id);
        assert!(net.tracker.peer_db().get(&id).unwrap().1.expired);
        assert_eq!(net.tunnel_key(id), None);

        peer.node_key_expiry = Some(later + TimeDelta::hours(1));
        let (upserts, deletions) = net.install_at(ts_control::PeerUpdate::Full(vec![peer]), later);
        assert_eq!((upserts, deletions), ([id].into(), HashSet::new()));
        assert_eq!(net.tunnel_key(id), Some(key(7)));
    }

    /// A whole set rotating the key of a peer this node holds expired, with a new expiry, makes
    /// it a live new peer: the new key control sent is not held broken, as Go flags the pristine
    /// row again.
    #[tokio::test]
    async fn a_whole_set_rotating_an_expired_peers_key_is_a_live_new_peer() {
        let mut net = Harness::new();
        let now = local_now();
        let mut peer = row(1, "a", 7, 1, 1);
        peer.node_key_expiry = Some(now + TimeDelta::hours(1));
        net.install_at(ts_control::PeerUpdate::Full(vec![peer.clone()]), now);
        let id = net.id(1);
        let later = now + TimeDelta::hours(2);
        let expired = net.tracker.reevaluate_expiry(later);
        net.publish(expired, HashSet::new());
        assert!(net.tracker.peer_db().get(&id).unwrap().1.expired);

        let rotated_row = Node {
            node_key: key(8),
            node_key_expiry: Some(later + TimeDelta::hours(1)),
            ..peer
        };
        let (upserts, deletions) =
            net.install_at(ts_control::PeerUpdate::Full(vec![rotated_row]), later);
        let rotated = net.id(1);
        assert_eq!((upserts, deletions), ([rotated].into(), [id].into()));
        assert!(!net.tracker.peer_db().get(&rotated).unwrap().1.expired);
        assert_eq!(net.tunnel_key(rotated), Some(key(8)));
    }

    /// Expiry on the timer that leaves the key bytes as they were (control sent a key already in
    /// the broken shape) is the same endpoint, as in Go: its disco state stays, in the tracker and
    /// in the db alike.
    #[tokio::test]
    async fn expiry_that_keeps_the_key_bytes_keeps_the_disco_state() {
        let mut net = Harness::new();
        let now = local_now();
        let marked = ts_keys::node_public_with_bad_old_prefix(key(7));
        let mut peer = row(1, "a", 7, 1, 1);
        (peer.node_key, peer.node_key_expiry) = (marked, Some(now + TimeDelta::hours(1)));
        net.install_at(ts_control::PeerUpdate::Full(vec![peer]), now);
        let id = net.id(1);
        let (control, tsmp) = (
            DiscoPublicKey::from([1; 32]),
            DiscoPublicKey::from([0x55; 32]),
        );
        assert!(net.tracker.learn_disco_key(id, tsmp));
        assert!(net.tracker.observe_disco_key(id, control));

        net.tracker.reevaluate_expiry(now + TimeDelta::hours(2));
        let db = &net.tracker.peer_db();
        assert!(db.get(&id).unwrap().1.expired);
        assert!(
            matches!(db.peer_by_known_disco_key(&tsmp), Some((p, _, DiscoKeyMatch::Inactive)) if p == id)
        );
        assert!(
            !net.tracker.learn_disco_key(id, tsmp),
            "the TSMP key is still held"
        );
    }

    /// A whole map that gives a control ID a new node key retires the old row for a new one. The
    /// retired `PeerId` is published only as a deletion.
    #[tokio::test]
    async fn a_control_id_listed_twice_publishes_the_retired_row_only_as_a_deletion() {
        let mut net = Harness::new();
        net.full(vec![row(1, "a", 7, 1, 1)]);
        let before = net.id(1);
        let (upserts, deletions) = net.full(vec![row(1, "a", 8, 1, 1)]);
        assert!(
            upserts.is_disjoint(&deletions),
            "full: upserts {upserts:?}, deletions {deletions:?}"
        );
        assert_eq!(upserts, [net.id(1)].into());
        assert_eq!(deletions, [before].into());
    }

    /// Expiry on the timer breaks the key in place, so the peer keeps its `PeerId` but is a new
    /// endpoint: its disco state starts again from control's key, and neither a TSMP-learned key
    /// nor its inactive key resolves to it any more.
    #[tokio::test]
    async fn expiry_on_the_timer_starts_the_disco_state_afresh() {
        let mut net = Harness::new();
        let now = local_now();
        let mut peer = row(1, "a", 7, 1, 1);
        peer.node_key_expiry = Some(now + TimeDelta::hours(1));
        net.install_at(ts_control::PeerUpdate::Full(vec![peer]), now);
        let id = net.id(1);
        let (control, tsmp) = (
            DiscoPublicKey::from([1; 32]),
            DiscoPublicKey::from([0x55; 32]),
        );
        assert!(net.tracker.learn_disco_key(id, tsmp));
        assert!(net.tracker.observe_disco_key(id, control));
        let db = &net.tracker.peer_db();
        assert!(
            matches!(db.peer_by_known_disco_key(&tsmp), Some((p, _, DiscoKeyMatch::Inactive)) if p == id)
        );

        net.tracker.reevaluate_expiry(now + TimeDelta::hours(2));
        let db = &net.tracker.peer_db();
        assert_eq!(db.get(&id).unwrap().1.disco_key, Some(control));
        assert!(db.peer_by_known_disco_key(&tsmp).is_none());
        assert!(
            net.tracker.learn_disco_key(id, tsmp),
            "no TSMP key is held any more"
        );
    }

    /// A row held broken for expiry and restated as it is (a TSMP disco key, a whole set restating
    /// it) keeps its `PeerId` and the key control sent: neither changes the identity, so a later
    /// extension still finds the same peer.
    #[tokio::test]
    async fn a_row_held_broken_for_expiry_keeps_its_peer_id_when_restated() {
        let mut net = Harness::new();
        let now = local_now();
        let mut peer = row(1, "a", 7, 1, 1);
        peer.node_key_expiry = Some(now + TimeDelta::hours(1));
        net.install_at(ts_control::PeerUpdate::Full(vec![peer.clone()]), now);
        let id = net.id(1);
        let later = now + TimeDelta::hours(2);
        net.install_at(ts_control::PeerUpdate::Full(vec![peer.clone()]), later);
        assert!(net.tracker.peer_db().get(&id).unwrap().1.expired);

        assert!(
            net.tracker
                .learn_disco_key(id, DiscoPublicKey::from([0x55; 32]))
        );
        let (_, deletions) =
            net.install_at(ts_control::PeerUpdate::Full(vec![peer.clone()]), later);
        assert_eq!(deletions, HashSet::new());
        assert_eq!(net.id(1), id);

        peer.node_key_expiry = Some(later + TimeDelta::hours(1));
        net.install_at(ts_control::PeerUpdate::Full(vec![peer]), later);
        assert_eq!(net.id(1), id);
        assert_eq!(net.tunnel_key(id), Some(key(7)));
    }

    /// A row removed and added again, same control ID and key, is a new peer: a `PeerId`
    /// is never used twice.
    #[tokio::test]
    async fn a_row_removed_and_added_again_gets_a_fresh_peer_id() {
        let mut net = Harness::new();
        net.full(vec![row(1, "a", 7, 1, 1)]);
        let first = net.id(1);
        net.full(vec![]);
        assert_eq!(net.tunnel_key(first), None);
        net.full(vec![row(1, "a", 7, 1, 1)]);
        let second = net.id(1);
        assert_ne!(second, first);
        assert_eq!(net.tunnel_key(second), Some(key(7)));
    }

    /// A row's identity is the key control sent, never the key this node broke for expiry: a key
    /// whose bytes are another key's broken form is a new key, live or flagged expired by control,
    /// as Go compares node keys as they are (`magicsock.go:3280,3332`). Each whole set deletes the
    /// old `PeerId`.
    #[tokio::test]
    async fn a_key_shaped_like_a_broken_key_is_a_new_peer() {
        let marked = ts_keys::node_public_with_bad_old_prefix(key(7));
        let live = Node {
            node_key: marked,
            ..row(1, "a", 7, 1, 1)
        };

        // Control flags the row expired and sends the marked bytes as its key.
        let flagged = Node {
            expired: true,
            ..live.clone()
        };
        for (path, next) in [("full", &live), ("full, control-expired", &flagged)] {
            let mut net = Harness::new();
            net.full(vec![row(1, "a", 7, 1, 1)]);
            let first = net.id(1);
            let (upserts, deletions) = net.full(vec![next.clone()]);
            let second = net.id(1);
            assert_ne!(second, first, "{path}");
            assert_eq!(
                (upserts, deletions),
                ([second].into(), [first].into()),
                "{path}"
            );
            let held = (!next.expired).then_some(marked);
            assert_eq!(
                (net.tunnel_key(first), net.tunnel_key(second)),
                (None, held),
                "{path}"
            );
        }

        // A whole set from control's marked, expired key to the key it is the mark of.
        let mut net = Harness::new();
        net.full(vec![flagged.clone()]);
        let first = net.id(1);
        let (upserts, deletions) = net.full(vec![Node {
            node_key: key(7),
            ..flagged.clone()
        }]);
        let second = net.id(1);
        assert_ne!(second, first, "a whole set to the unmarked key");
        assert_eq!((upserts, deletions), ([second].into(), [first].into()));

        // Two keys that only differ where expiry marks them, each past its expiry: the second is
        // a new key, although both are held as the same bytes.
        let now = local_now();
        let mut first_key = row(1, "a", 7, 1, 1);
        first_key.node_key_expiry = Some(now - TimeDelta::hours(1));
        let mut bytes = [7u8; 32];
        bytes[..6].fill(9);
        let second_key = Node {
            node_key: NodePublicKey::from(bytes),
            ..first_key.clone()
        };
        let mut net = Harness::new();
        net.install_at(ts_control::PeerUpdate::Full(vec![first_key]), now);
        let first = net.id(1);
        let (upserts, deletions) =
            net.install_at(ts_control::PeerUpdate::Full(vec![second_key]), now);
        let second = net.id(1);
        assert_ne!(second, first, "two expired keys with one marked form");
        assert_eq!((upserts, deletions), ([second].into(), [first].into()));
    }

    /// P6: a disco key the old node advertised over TSMP stays with it when its node key moves to
    /// another control ID: the new peer holds only the disco key control gave it, and a frame
    /// under the old TSMP key resolves to no peer.
    #[tokio::test]
    async fn a_tsmp_disco_key_does_not_follow_a_node_key_to_another_node() {
        let mut net = Harness::new();
        net.full(vec![row(1, "a", 7, 1, 1)]);
        let tsmp = DiscoPublicKey::from([0x55; 32]);
        assert!(net.tracker.learn_disco_key(net.id(1), tsmp));
        assert_eq!(
            net.tracker.peer_db().get(&net.id(1)).unwrap().1.disco_key,
            Some(tsmp)
        );

        net.full(vec![row(2, "b", 7, 2, 1)]);
        let new = net.id(2);
        let control = DiscoPublicKey::from([2; 32]);
        assert_eq!(
            net.tracker.peer_db().get(&new).unwrap().1.disco_key,
            Some(control)
        );
        assert!(
            net.tracker
                .peer_db()
                .peer_by_known_disco_key(&tsmp)
                .is_none()
        );
        assert_eq!(net.tracker.endpoint_disco.len(), 1);
    }

    /// The TSMP-learned disco key stays with the endpoint that learned it. A node key
    /// rotation, or this node breaking the key at expiry, starts the new endpoint from control's
    /// disco key alone, as Go's fresh magicsock endpoint does.
    #[tokio::test]
    async fn a_tsmp_disco_key_does_not_survive_a_new_or_broken_node_key() {
        let tsmp = DiscoPublicKey::from([0x55; 32]);
        let control = DiscoPublicKey::from([1; 32]);
        let now = local_now();
        let mut peer = row(1, "a", 7, 1, 1);
        peer.node_key_expiry = Some(now + TimeDelta::hours(1));
        let mut rotated = peer.clone();
        rotated.node_key = key(8);

        for (next, at) in [(rotated, now), (peer.clone(), now + TimeDelta::hours(2))] {
            let mut net = Harness::new();
            net.install_at(ts_control::PeerUpdate::Full(vec![peer.clone()]), now);
            assert!(net.tracker.learn_disco_key(net.id(1), tsmp));
            net.install_at(ts_control::PeerUpdate::Full(vec![next]), at);
            let (_, node) = net.tracker.peer_db().get(&net.id(1)).unwrap();
            assert_eq!(node.disco_key, Some(control));
            assert!(
                net.tracker
                    .peer_db()
                    .peer_by_known_disco_key(&tsmp)
                    .is_none()
            );
        }
    }

    /// Go `node_backend_test.go:815` `TestNodeBackendIndexReuseEviction`, through the whole peer
    /// sets the control runner sends, with the tunnel alongside: a peer's address, name and key
    /// lookups survive the removal or re-addressing of the peer whose address it took.
    #[tokio::test]
    async fn go_node_backend_index_reuse_eviction() {
        let addr = IpAddr::from([192, 0, 2, 1]);
        let fqdn = "runner.example.ts.net";
        let owner = |net: &Harness, ip: IpAddr| net.tracker.peer_db().get(&ip).map(|(_, n)| n.id);

        // remove-after-reuse
        let mut net = Harness::new();
        net.full(vec![row(1, "stable1", 1, 1, 1)]);
        net.full(vec![row(1, "stable1", 1, 1, 1), row(2, "stable2", 2, 2, 1)]);
        net.full(vec![row(2, "stable2", 2, 2, 1)]);
        assert_eq!(owner(&net, addr), Some(2));
        assert_eq!(net.tracker.peer_db().get(&fqdn).map(|(_, n)| n.id), Some(2));
        assert_eq!(net.tracker.peer_db().has(&key(2)), Some(net.id(2)));
        assert_eq!(net.tracker.peer_db().has(&key(1)), None);
        assert_eq!(net.wg.peer_id(key(2)), Some(ts_tunnel::PeerId(net.id(2).0)));
        assert_eq!(net.wg.peer_id(key(1)), None);
        net.full(vec![]);
        assert_eq!(owner(&net, addr), None);
        assert_eq!(net.wg.peer_id(key(2)), None);

        // single-response-sort-order
        let mut net = Harness::new();
        net.full(vec![row(10, "stable10", 10, 10, 1)]);
        net.full(vec![row(2, "stable2", 2, 2, 1)]);
        assert_eq!(owner(&net, addr), Some(2));
        assert_eq!(net.wg.peer_id(key(10)), None);

        // upsert-eviction
        let mut net = Harness::new();
        net.full(vec![row(1, "stable1", 1, 1, 1)]);
        net.full(vec![row(1, "stable1", 1, 1, 1), row(2, "stable2", 2, 2, 1)]);
        net.full(vec![row(1, "stable1", 1, 1, 9), row(2, "stable2", 2, 2, 1)]);
        assert_eq!(owner(&net, addr), Some(2));
        assert_eq!(owner(&net, IpAddr::from([192, 0, 2, 9])), Some(1));
        assert_eq!(net.wg.peer_id(key(1)), Some(ts_tunnel::PeerId(net.id(1).0)));
    }

    /// How B leaves the inactive disco key it shares with A, in
    /// [`an_inactive_disco_key_returns_to_its_remaining_holder`].
    #[derive(Debug, Clone, Copy)]
    enum Leave {
        /// B's node key rotates in a whole set that lists B's row first.
        RotatedBeforeA,
        /// The same, with A's row first. A whole map installs rows in control-ID order, so the
        /// test also runs each case with A's and B's control IDs swapped.
        RotatedAfterA,
        /// B's key expires on the timer.
        ExpiredOnTheTimer,
        /// A whole set that omits B removes it.
        Removed,
    }

    /// A and B hold disco key X as their inactive key, and B claimed it last. However B lets it
    /// go, X then resolves to A, whatever the row order, as Go's `nodesOfDisco` is a set and B's
    /// departure removes only B (`wgengine/magicsock/peermap.go:233-276`).
    ///
    /// X is control's key for A. For the rotation and the removal it is control's key for B too.
    /// For the timer, B's key from control is another one, Y, and B holds X from TSMP: an expired
    /// B starts again from Y, so it lets X go rather than taking it as its active key.
    #[tokio::test]
    async fn an_inactive_disco_key_returns_to_its_remaining_holder() {
        let shared = DiscoPublicKey::from([9; 32]);
        let now = local_now();
        // B claims X last in every case (its TSMP key below comes after A's); its control ID is the
        // higher one or the lower one, so a whole map installs it after A or before.
        let cases = [
            Leave::RotatedBeforeA,
            Leave::RotatedAfterA,
            Leave::ExpiredOnTheTimer,
            Leave::Removed,
        ]
        .into_iter()
        .flat_map(|leave| [(leave, 1, 2), (leave, 2, 1)]);
        for (leave, a_id, b_id) in cases {
            let mut net = Harness::new();
            let a_row = row(a_id, "a", 7, 9, 1);
            let timer = matches!(leave, Leave::ExpiredOnTheTimer);
            let mut b_row = row(b_id, "b", 8, if timer { 10 } else { 9 }, 2);
            b_row.node_key_expiry = Some(now + TimeDelta::hours(1));
            net.install_at(
                ts_control::PeerUpdate::Full(vec![a_row.clone(), b_row]),
                now,
            );
            let (a, b) = (net.id(a_id), net.id(b_id));
            assert!(
                net.tracker
                    .learn_disco_key(a, DiscoPublicKey::from([0x55; 32]))
            );
            if timer {
                assert!(net.tracker.learn_disco_key(b, shared));
                assert!(
                    net.tracker
                        .observe_disco_key(b, DiscoPublicKey::from([10; 32]))
                );
            } else {
                assert!(
                    net.tracker
                        .learn_disco_key(b, DiscoPublicKey::from([0x66; 32]))
                );
            }
            let known = |net: &Harness| {
                let found = net.tracker.peer_db().peer_by_known_disco_key(&shared);
                found.map(|(id, _, matched)| (id, matched))
            };
            assert_eq!(
                known(&net),
                Some((b, DiscoKeyMatch::Inactive)),
                "{leave:?}, A {a_id}, B {b_id}"
            );

            let b_rotated = row(b_id, "b", 18, 19, 2);
            match leave {
                Leave::RotatedBeforeA => {
                    net.install_at(ts_control::PeerUpdate::Full(vec![b_rotated, a_row]), now);
                }
                Leave::RotatedAfterA => {
                    net.install_at(ts_control::PeerUpdate::Full(vec![a_row, b_rotated]), now);
                }
                Leave::ExpiredOnTheTimer => {
                    net.tracker.reevaluate_expiry(now + TimeDelta::hours(2));
                }
                Leave::Removed => {
                    net.install_at(ts_control::PeerUpdate::Full(vec![a_row]), now);
                }
            }
            assert_eq!(
                known(&net),
                Some((a, DiscoKeyMatch::Inactive)),
                "{leave:?}, A {a_id}, B {b_id}"
            );
        }
    }

    /// Go `magicsock_test.go:1805` `TestSetNetworkMapChangingNodeKey`: node 1 with key 1 is
    /// replaced, three times over, by node 2 with key 2 and the same disco key. One peer is left,
    /// under key 2 with that disco key, nothing answers for key 1, and the tunnel agrees.
    #[tokio::test]
    async fn go_set_network_map_changing_node_key() {
        let mut net = Harness::new();
        net.full(vec![row(1, "n1", 1, 0x31, 1)]);
        let old = net.id(1);
        for _ in 0..3 {
            net.full(vec![row(2, "n2", 2, 0x31, 1)]);
        }
        let new = net.id(2);
        let (_, node) = net
            .tracker
            .peer_db()
            .get(&key(2))
            .expect("node 2 under key 2");
        assert_eq!(node.disco_key, Some(DiscoPublicKey::from([0x31; 32])));
        assert!(net.tracker.peer_db().get(&key(1)).is_none());
        assert_eq!(net.tracker.peer_db().peers().len(), 1);
        assert_eq!(
            net.tracker.endpoint_disco.keys().collect::<Vec<_>>(),
            vec![&new]
        );
        assert_eq!(
            (net.tunnel_key(old), net.tunnel_key(new)),
            (None, Some(key(2)))
        );
    }

    /// Who resolves for an inbound disco frame under `[byte; 32]`, and through which slot.
    fn disco_owner(net: &Harness, byte: u8) -> Option<(PeerId, DiscoKeyMatch)> {
        let found = net
            .tracker
            .peer_db()
            .peer_by_known_disco_key(&DiscoPublicKey::from([byte; 32]));
        found.map(|(id, _, matched)| (id, matched))
    }

    /// CodeRabbit on #770: A and B both hold inactive disco key 9 and B registered it last. A
    /// whole map restates A as it is, then rekeys B, which retires B's row and its claim. A still
    /// holds 9, so ingress under 9 resolves to A, without waiting for A to be restated again.
    #[tokio::test]
    async fn a_rekey_later_in_a_map_leaves_a_shared_inactive_key_to_the_peer_still_holding_it() {
        let mut net = Harness::new();
        net.full(vec![row(1, "a", 7, 9, 1), row(2, "b", 8, 9, 2)]);
        let (a, b) = (net.id(1), net.id(2));
        assert!(
            net.tracker
                .learn_disco_key(a, DiscoPublicKey::from([0x55; 32]))
        );
        assert!(
            net.tracker
                .learn_disco_key(b, DiscoPublicKey::from([0x66; 32]))
        );
        assert_eq!(disco_owner(&net, 9), Some((b, DiscoKeyMatch::Inactive)));

        let (_, deletions) = net.full(vec![row(1, "a", 7, 9, 1), row(2, "b", 18, 19, 2)]);
        assert_eq!(deletions, [b].into());
        assert_eq!(net.id(1), a);
        assert_eq!(disco_owner(&net, 9), Some((a, DiscoKeyMatch::Inactive)));
    }

    /// CodeRabbit on #770: a second control ID briefly shares the first row's stable ID, node
    /// key, disco key, addresses and name, and is written last, so it resolves for all of them.
    /// When the next map drops only the second row, the first row, restated unchanged, still
    /// resolves for each of them: direct ingress, whois and MagicDNS do not lose it.
    #[tokio::test]
    async fn a_departing_twin_row_leaves_its_shared_keys_and_addresses_to_the_row_that_stays() {
        let mut net = Harness::new();
        net.full(vec![row(1, "a", 7, 1, 1)]);
        let a = net.id(1);
        net.full(vec![row(1, "a", 7, 1, 1), row(2, "a", 7, 1, 1)]);
        let b = net.id(2);
        assert_eq!(disco_owner(&net, 1), Some((b, DiscoKeyMatch::Active)));
        let ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        // While both rows hold the address and the names, the latest claim (the new row) wins.
        let db = &net.tracker.peer_db();
        assert_eq!(db.has(&ip), Some(b));
        assert_eq!(db.has(&"runner.example.ts.net"), Some(b));
        assert_eq!(db.has(&"runner"), Some(b));

        let (_, deletions) = net.full(vec![row(1, "a", 7, 1, 1)]);
        assert_eq!(deletions, [b].into());
        assert_eq!(net.id(1), a);
        assert_eq!(disco_owner(&net, 1), Some((a, DiscoKeyMatch::Active)));
        let db = &net.tracker.peer_db();
        assert_eq!(db.has(&ip), Some(a));
        assert_eq!(db.has(&"runner.example.ts.net"), Some(a));
        assert_eq!(db.has(&"runner"), Some(a));
    }

    /// A row that moves to a new tailnet address and hostname stops resolving under the old ones:
    /// the update retracts the old address and names before it indexes the new ones.
    #[tokio::test]
    async fn a_row_that_changes_its_address_and_name_no_longer_resolves_the_old_ones() {
        let mut net = Harness::new();
        net.full(vec![row(1, "a", 7, 1, 1)]);
        let a = net.id(1);
        let mut moved = row(1, "a", 7, 1, 2);
        moved.hostname = "builder".to_string();
        net.full(vec![moved]);
        assert_eq!(net.id(1), a);

        let db = &net.tracker.peer_db();
        let old_ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let new_ip: std::net::IpAddr = "192.0.2.2".parse().unwrap();
        assert_eq!(db.has(&old_ip), None);
        assert_eq!(db.has(&"runner"), None);
        assert_eq!(db.has(&"runner.example.ts.net"), None);
        assert_eq!(db.has(&new_ip), Some(a));
        assert_eq!(db.has(&"builder"), Some(a));
        assert_eq!(db.has(&"builder.example.ts.net"), Some(a));
        let old_ip6: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        let new_ip6: std::net::IpAddr = "2001:db8::2".parse().unwrap();
        assert_eq!(db.has(&old_ip6), None);
        assert_eq!(db.has(&new_ip6), Some(a));
    }

    /// Two live rows share a stable ID, a node key and a tailnet IP, and the lower control ID
    /// claims them last. The tunnel gives the key and the IP to the higher control ID, so whois
    /// names that row and its user, not the row that claimed the IP last.
    #[tokio::test]
    async fn whois_names_the_row_the_tunnel_gives_a_shared_key_and_ip_to() {
        let mut net = Harness::new();
        let mut high = row(2, "s", 7, 1, 1);
        high.user_id = 20;
        let mut low = row(1, "s", 7, 2, 1);
        low.user_id = 10;
        // A second whole map restates the higher row unchanged and adds the lower one, which
        // claims last.
        net.full(vec![high.clone()]);
        net.full(vec![high, low.clone()]);
        let elected = net.id(2);
        assert_eq!(net.tunnel_key(elected), Some(key(7)));
        assert_eq!(net.tunnel_key(net.id(1)), None);
        for user_id in [10, 20] {
            net.tracker
                .accumulate_user_profiles(&[ts_control::UserProfile {
                    id: user_id,
                    login_name: format!("user{user_id}@example.com"),
                    display_name: None,
                    profile_pic_url: None,
                    groups: Vec::new(),
                }]);
        }

        for ip in ["192.0.2.1", "2001:db8::1"] {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            assert_eq!(net.tracker.peer_db().has(&ip), Some(elected), "{ip}");
            let whois = net
                .tracker
                .whois_opt(std::net::SocketAddr::new(ip, 0))
                .expect("the IP is held");
            assert_eq!(whois.node.id, 2, "{ip}");
            assert_eq!(
                whois.user_profile.map(|profile| profile.login_name),
                Some("user20@example.com".to_string()),
                "{ip}"
            );
        }

        // Once the elected row leaves, the IP resolves to the row that still claims it.
        net.full(vec![low]);
        let ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(net.tracker.peer_db().has(&ip), Some(net.id(1)));
    }

    /// CodeRabbit on #765: two rows share a stable ID, a node key, a disco key and a tailnet IP,
    /// and the row that claimed them last expires on the timer, which breaks its key in its view.
    /// The tunnel gives the key to the live row. Whois names that row, and an inbound disco frame
    /// under the shared key resolves to it with the shared node key, so a ping that claims that
    /// key passes the binding check. Before, both resolved to the expired row.
    #[tokio::test]
    async fn an_expired_latest_claimant_leaves_a_shared_ip_and_disco_key_to_the_live_row() {
        for latest in [1, 2] {
            let mut net = Harness::new();
            let now = local_now();
            let other = 3 - latest;
            let mut expiring = row(latest, "s", 7, 1, 1);
            expiring.node_key_expiry = Some(now + TimeDelta::hours(1));
            net.install_at(
                ts_control::PeerUpdate::Full(vec![row(other, "s", 7, 1, 1)]),
                now,
            );
            // The next whole map restates the other row unchanged and adds this one, which claims
            // last.
            net.install_at(
                ts_control::PeerUpdate::Full(vec![row(other, "s", 7, 1, 1), expiring]),
                now,
            );
            let (expired, live) = (net.id(latest), net.id(other));

            let flagged = net.tracker.reevaluate_expiry(now + TimeDelta::hours(2));
            net.publish(flagged.clone(), HashSet::new());
            assert_eq!(flagged, [expired].into(), "row {latest} expires");
            assert_eq!(net.tunnel_key(live), Some(key(7)), "row {latest}");
            assert_eq!(net.tunnel_key(expired), None, "row {latest}");

            for ip in ["192.0.2.1", "2001:db8::1"] {
                let ip: std::net::IpAddr = ip.parse().unwrap();
                assert_eq!(
                    net.tracker.peer_db().has(&ip),
                    Some(live),
                    "row {latest}: {ip}"
                );
            }
            let (id, node, matched) = net
                .tracker
                .peer_db()
                .peer_by_known_disco_key(&DiscoPublicKey::from([1; 32]))
                .expect("the disco key is held");
            assert_eq!(
                (id, node.node_key, matched),
                (live, key(7), DiscoKeyMatch::Active),
                "row {latest}"
            );
            assert_eq!(
                net.tracker.peer_db().has(&DiscoPublicKey::from([1; 32])),
                Some(live),
                "row {latest}"
            );
        }
    }

    /// Two rows share a node key, and the tunnel gives it to row 2. Only row 1 claims tailnet IP
    /// 192.0.2.1 and disco key 1. Both still resolve to row 1: the row the shared key elects wins
    /// only a value it claims too.
    #[tokio::test]
    async fn a_value_only_the_unelected_row_of_a_shared_key_claims_resolves_to_that_row() {
        let mut net = Harness::new();
        net.full(vec![row(1, "s", 7, 1, 1), row(2, "s", 7, 2, 2)]);
        let (claimant, elected) = (net.id(1), net.id(2));
        assert_eq!(net.tunnel_key(elected), Some(key(7)));
        assert_eq!(net.tunnel_key(claimant), None);

        let db = &net.tracker.peer_db();
        for ip in ["192.0.2.1", "2001:db8::1"] {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            assert_eq!(db.has(&ip), Some(claimant), "{ip}");
        }
        let disco = DiscoPublicKey::from([1; 32]);
        assert_eq!(db.has(&disco), Some(claimant));
        let (id, _, matched) = db
            .peer_by_known_disco_key(&disco)
            .expect("the disco key is held");
        assert_eq!((id, matched), (claimant, DiscoKeyMatch::Active));
    }

    /// CodeRabbit on #765: two rows share a stable ID and the one with the higher control ID
    /// expires. A lookup by stable ID answers that expired row whichever row the caller holds, so
    /// a Taildrop send to the live row refreshed through it would fail with `PeerKeyExpired`. The
    /// send refreshes by control node ID, which answers the row the caller holds.
    #[tokio::test]
    async fn a_lookup_by_control_id_answers_the_row_a_shared_stable_id_does_not() {
        let mut net = Harness::new();
        let now = local_now();
        let mut high = row(2, "s", 8, 2, 2);
        high.node_key_expiry = Some(now + TimeDelta::hours(1));
        net.install_at(
            ts_control::PeerUpdate::Full(vec![row(1, "s", 7, 1, 1), high]),
            now,
        );
        let flagged = net.tracker.reevaluate_expiry(now + TimeDelta::hours(2));
        net.publish(flagged, HashSet::new());

        let by_stable = net
            .tracker
            .peer_by_stable_id(ts_control::StableNodeId("s".to_string()))
            .expect("the stable ID is held");
        assert_eq!((by_stable.id, by_stable.expired), (2, true));

        let by_control = net
            .tracker
            .peer_by_control_id(1)
            .expect("the control ID is held");
        assert_eq!(
            (by_control.id, by_control.expired, by_control.node_key),
            (1, false, key(7))
        );
        assert_eq!(net.tracker.peer_by_control_id(3), None);
    }

    /// CodeRabbit on #770: two rows share stable ID S and both expire on the timer. Control then
    /// extends each one's expiry in a whole map. Each row gets back its own key, endpoints and home
    /// DERP: the first extension does not take the other row's memo.
    #[tokio::test]
    async fn two_expired_rows_with_one_stable_id_each_recover_their_own_key() {
        let mut net = Harness::new();
        let now = local_now();
        let rows = [row(1, "s", 7, 1, 1), row(2, "s", 8, 2, 2)].map(|mut peer| {
            peer.node_key_expiry = Some(now + TimeDelta::hours(1));
            peer
        });
        net.install_at(ts_control::PeerUpdate::Full(rows.to_vec()), now);
        let (a, b) = (net.id(1), net.id(2));
        let later = now + TimeDelta::hours(2);
        let expired = net.tracker.reevaluate_expiry(later);
        net.publish(expired.clone(), HashSet::new());
        assert_eq!(expired, [a, b].into());

        let until = later + TimeDelta::hours(1);
        let extended = rows.map(|mut peer| {
            peer.node_key_expiry = Some(until);
            peer
        });
        let (_, deletions) = net.install_at(ts_control::PeerUpdate::Full(extended.to_vec()), later);
        assert_eq!(deletions, HashSet::new());
        for (id, byte) in [(a, 7), (b, 8)] {
            assert!(!net.tracker.peer_db().get(&id).unwrap().1.expired);
            assert_eq!(net.tunnel_key(id), Some(key(byte)));
        }
    }

    /// The expiry memo puts back only the key control sent for the row. A row whose key expired
    /// on the timer, sent again with a later expiry under a key whose bytes are the broken form of
    /// the old key, installs the key control sent: it is a new key, not this node's rewrite.
    #[tokio::test]
    async fn a_wire_key_with_the_broken_bytes_of_an_expired_key_is_not_restored() {
        let mut net = Harness::new();
        let now = local_now();
        let mut peer = row(1, "a", 7, 1, 1);
        peer.node_key_expiry = Some(now + TimeDelta::hours(1));
        net.install_at(ts_control::PeerUpdate::Full(vec![peer.clone()]), now);
        let later = now + TimeDelta::hours(2);
        let expired = net.tracker.reevaluate_expiry(later);
        net.publish(expired, HashSet::new());

        let marked = ts_keys::node_public_with_bad_old_prefix(key(7));
        (peer.node_key, peer.node_key_expiry) = (marked, Some(later + TimeDelta::hours(1)));
        net.install_at(ts_control::PeerUpdate::Full(vec![peer]), later);
        let (_, stored) = net.tracker.peer_db().get(&net.id(1)).unwrap();
        assert_eq!(stored.node_key, marked);
        assert!(!stored.expired);
    }
}

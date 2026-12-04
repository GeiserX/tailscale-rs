//! DERP relay fan-out: one underlay-transport task per DERP region from the control derp map.
//!
//! [`Multiderp`] spawns a connection task per region, keeps the home region always-on, and lets the
//! others idle out after a grace period. It also demuxes disco frames (e.g. `CallMeMaybe`) relayed
//! over DERP into the magicsock so a relay-only peer can still open a direct path, and sends back
//! the pong the magicsock seals for a disco ping relayed over DERP.
//!
//! Anti-leak: STUN server collection ([`stun_servers_from_regions`]) emits only `FixedAddr` v4
//! servers — never `UseDns` — so probing never triggers a second DNS-resolution egress path.

use core::net::{SocketAddr, SocketAddrV4};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use kameo::{
    actor::ActorRef,
    error::SendError,
    message::{Context, Message},
};
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
};
use ts_control::DerpRegion;
use ts_derp::RegionId;
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_magicsock::{DerpSource, MagicSock, RelayedDisco};
use ts_transport::{
    BatchRecvIter, PeerId, UnderlayTransport, UnderlayTransportExt, UnderlayTransportId,
};

use crate::{
    Env, Error,
    dataplane::{DataplaneActor, NewUnderlayTransport, UnderlayFromDataplane, UnderlayToDataplane},
    derp_latency::DerpLatencyMeasurement,
    peer_tracker::{PeerDb, PeerState},
};

/// Reconnect backoff for a DERP region task, mirroring Go's `util/backoff` (the schedule magicsock
/// uses for its DERP readers): the delay grows as `n²·10ms`, is capped at [`DERP_BACKOFF_MAX`], and
/// is jittered to a uniform `[0.5×, 1.5×)` to avoid a thundering herd of clients reconnecting in
/// lock-step. `n` increments on each consecutive failure and resets to 0 on a clean run, so a flaky
/// or restarting region is retried with increasing spacing instead of the old flat 2 Hz storm.
#[derive(Debug, Default)]
struct DerpBackoff {
    n: u32,
}

/// Cap on the DERP reconnect backoff delay (Go magicsock passes `5*time.Second` to `NewBackoff`).
const DERP_BACKOFF_MAX: Duration = Duration::from_secs(5);

impl DerpBackoff {
    /// Reset the backoff after a successful (non-error) region run, so the next failure starts from
    /// the bottom of the schedule again.
    fn reset(&mut self) {
        self.n = 0;
    }

    /// The next backoff delay, advancing the counter. `n²·10ms` capped at [`DERP_BACKOFF_MAX`], then
    /// scaled by a random factor in `[0.5, 1.5)` (matching Go's `rand.Float64()+0.5`).
    fn next_delay(&mut self, rng: &mut impl rand::RngExt) -> Duration {
        // n² growth on a 10ms base, saturating so a long outage can't overflow the multiply.
        let base_ms = u64::from(self.n)
            .saturating_mul(u64::from(self.n))
            .saturating_mul(10);
        let capped = Duration::from_millis(base_ms).min(DERP_BACKOFF_MAX);
        self.n = self.n.saturating_add(1);
        let factor = rng.random::<f64>() + 0.5;
        capped.mul_f64(factor)
    }
}

/// Consumes derp map updates and spawns a task per region that runs an underlay transport.
/// Also consumes home derp indications (for this node) to notify the relevant task that it
/// should keep the transport awake even if there is no traffic.
///
/// Other than the home task (which is always kept alive to receive packets), the transport
/// tasks keep the connection alive as long as there is traffic sent or received, and for a
/// short grace period afterward. Connections are otherwise closed not in use.
pub struct Multiderp {
    env: Env,
    dataplane: ActorRef<DataplaneActor>,
    derps: HashMap<RegionId, RegionEntry>,
    /// Cached region info from the last derp map, so a `send_disco` to a not-yet-connected
    /// region can re-enter [`Multiderp::ensure_region`] with the region's servers.
    regions: HashMap<RegionId, DerpRegion>,
    current_home_derp: Option<RegionId>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    /// Observed DERP routes: the region we last *received* a frame from each peer on. Mirrors Go
    /// magicsock's `c.derpRoute` (`wgengine/magicsock/derp.go`), whose doc says it lets a node
    /// "learn the DERP home upon getting the first connection … help nodes from a slow or
    /// misbehaving control plane." When the netmap carries no home region for a peer (common on a
    /// self-hosted control plane that doesn't echo `preferred_derp`), [`RouteUpdater`] consults this
    /// so a peer that has reached us over some region becomes reachable on that same region — the
    /// rendezvous holds because the peer is demonstrably listening there. Region runners write it
    /// live (each knows its own region + the inbound peer id); pruned to the live netmap on each
    /// peer-state update so a departed peer's route can't pin a stale region forever.
    observed_routes: Arc<RwLock<HashMap<PeerId, RegionId>>>,
    /// The direct underlay socket, installed by [`crate::direct::DirectManager`] once it binds.
    ///
    /// A live handle (shared `RwLock`) so a disco frame (e.g. a `CallMeMaybe`) relayed to us over
    /// DERP can be demuxed and routed into the magicsock — letting it learn a peer's candidate
    /// endpoints and open a direct path even when the peer can only reach us over the relay. `None`
    /// until the direct manager binds (or permanently if its bind failed, in which case relayed
    /// disco frames are simply forwarded to the dataplane as before — they decode as junk there
    /// and are dropped). Region tasks read it live, so regions spawned before the sock is set pick
    /// it up once available.
    direct_sock: Arc<RwLock<Option<Arc<MagicSock>>>>,
    tasks: JoinSet<()>,
}

struct RegionEntry {
    transport_id: UnderlayTransportId,
    home_derp: watch::Sender<bool>,
    /// Sender for raw sealed disco frames (e.g. CallMeMaybe) to relay through this region's
    /// DERP client, keyed by the destination peer's node public key. Bounded; a dropped frame
    /// is retried on the next CallMeMaybe cadence.
    disco_tx: mpsc::Sender<(NodePublicKey, Vec<u8>)>,
}

impl Multiderp {
    #[tracing::instrument(skip_all, fields(region_id = %id))]
    async fn ensure_region(
        &mut self,
        id: RegionId,
        region: &DerpRegion,
        mut shutdown: watch::Receiver<bool>,
    ) {
        // TODO(npry): update if region info changes

        if self.derps.contains_key(&id) {
            tracing::trace!("region already existed");
            return;
        }

        let region = region.clone();
        // `.clone()`: `node_keys` is no longer `Copy`, so own a clone for the spawned task (the
        // shared `self.env` keypair stays put and zeroizes on its own drop).
        let keys = self.env.keys.node_keys.clone();

        let (transport_id, mut up, down) = match self.dataplane.ask(NewUnderlayTransport).await {
            Ok(val) => val,
            Err(SendError::ActorNotRunning(..) | SendError::ActorStopped) => {
                if !*shutdown.borrow() {
                    panic!("dataplane has stopped but we're not shutting down");
                }

                return;
            }
            // A transient mailbox-full / timeout (or handler) error must degrade a single region
            // rather than abort DERP setup for the whole node. Skip this region; it is re-attempted
            // on the next derp-map update or send_disco.
            Err(e) => {
                tracing::error!(error = %e, "multiderp: failed to set up DERP region; skipping");
                return;
            }
        };
        let (home_derp_tx, mut home_derp_rx) = watch::channel(false);
        let (disco_tx, mut disco_rx) = mpsc::channel::<(NodePublicKey, Vec<u8>)>(8);

        let peer_db = self.peer_db.clone();
        let direct_sock = self.direct_sock.clone();
        let observed_routes = self.observed_routes.clone();

        self.tasks.spawn(async move {
            let mut backoff = DerpBackoff::default();
            while !*shutdown.borrow() {
                tokio::select! {
                    _ = shutdown.changed() => {
                        break;
                    },
                    ret = run_derp_once(
                        id,
                        &region,
                        // `run_derp_once` consumes the keypair and this is a reconnect loop, so
                        // clone per attempt (the key is no longer `Copy`).
                        keys.clone(),
                        &down,
                        &mut up,
                        &mut home_derp_rx,
                        &mut disco_rx,
                        &peer_db,
                        &direct_sock,
                        &observed_routes,
                    ) => match ret {
                        // A clean return (e.g. the connection closed without error) resets the
                        // backoff so the next failure starts from the bottom of the schedule.
                        Ok(()) => backoff.reset(),
                        // On error, wait a jittered, n²-growing delay (capped at 5s) before
                        // reconnecting — Go magicsock's `util/backoff` schedule — rather than the
                        // old flat 500ms, which hammered a down/restarting region at a steady 2 Hz.
                        Err(e) => {
                            let delay = backoff.next_delay(&mut rand::rng());
                            tracing::error!(
                                error = %e,
                                region_id = %id,
                                backoff_ms = delay.as_millis() as u64,
                                "running derp client",
                            );
                            tokio::time::sleep(delay).await;
                        }
                    },
                }

                if up.is_closed() {
                    tracing::warn!(region_id = %id, "underlay up channel closed!");
                    break;
                }

                if down.is_closed() {
                    tracing::warn!(region_id = %id, "underlay down channel closed!");
                    break;
                }
            }
        });

        self.derps.insert(
            id,
            RegionEntry {
                transport_id,
                home_derp: home_derp_tx,
                disco_tx,
            },
        );
    }
}

#[kameo::messages]
impl Multiderp {
    #[message]
    pub fn transport_id_for_region(&self, id: RegionId) -> Option<UnderlayTransportId> {
        Some(self.derps.get(&id)?.transport_id)
    }

    /// The relay region to reach `peer` on when the netmap carried no home region for it.
    ///
    /// Resolution order (mirrors Go's netmap-home → `derpRoute` learned route, plus a bounded
    /// last resort): an **observed** route (a region we have actually received a frame from this
    /// peer on — the peer is demonstrably listening there), else our **own current home region**
    /// as a last resort. The home-region fallback is a deliberate, interop-safe divergence from
    /// strict Go (which returns no route): it rendezvouses a *co-regional* peer — the dominant
    /// geo-close / same-tailnet deployment — even when a self-hosted control plane never echoes the
    /// peer's `preferred_derp`. If the peer is not connected to that region the DERP server simply
    /// drops the relayed frame (no host dial, no leak); it is strictly better than dropping the peer
    /// outright, and self-heals to the peer's real region the moment one is observed or the netmap
    /// supplies it. `None` only if we have learned no route *and* have no home region yet.
    #[message]
    pub fn region_for_peer(&self, peer: PeerId) -> Option<RegionId> {
        let observed = poisoned_read(&self.observed_routes).get(&peer).copied();
        resolve_region_for_peer(observed, self.current_home_derp, |r| {
            self.derps.contains_key(&r)
        })
    }

    /// Like [`Multiderp::region_for_peer`] but keyed by node public key, for callers (the
    /// CallMeMaybe relay loop) that hold a `NodePublicKey` rather than a `PeerId`. Resolves the key
    /// to a `PeerId` via the peer db, then applies the same observed-route → home-region inference.
    /// `None` if the key isn't a current netmap member, or if no live region can be inferred.
    #[message]
    pub fn region_for_node(&self, node: NodePublicKey) -> Option<RegionId> {
        let peer = {
            let db = poisoned_read(&self.peer_db);
            let (id, _) = db.as_ref()?.get(&node)?;
            id
        };
        let observed = poisoned_read(&self.observed_routes).get(&peer).copied();
        resolve_region_for_peer(observed, self.current_home_derp, |r| {
            self.derps.contains_key(&r)
        })
    }

    /// Resolve each of the given peers to the DERP region **code** it relays through (Go
    /// `tailcfg.DERPRegion.RegionCode`, surfaced as `ipnstate.PeerStatus.Relay`). For each peer the
    /// home/observed region is inferred exactly as [`region_for_peer`](Self::region_for_peer), then
    /// mapped to its region code from the current derp map. A peer with no inferable region, or whose
    /// region has no known code, is omitted. Batched so a status snapshot resolves every relayed
    /// peer's code in one round-trip rather than one ask per peer.
    #[message]
    pub fn relay_codes_for_peers(&self, ids: Vec<PeerId>) -> HashMap<PeerId, String> {
        let observed = poisoned_read(&self.observed_routes);
        relay_codes_for_peers(
            &ids,
            |id| observed.get(&id).copied(),
            self.current_home_derp,
            |r| self.derps.contains_key(&r),
            |r| self.regions.get(&r).map(|reg| reg.info.code.clone()),
        )
    }

    /// v4 STUN server addresses from the current derp map, for leak-safe single-socket STUN.
    /// Only FixedAddr v4 STUN nodes are returned; UseDns nodes are skipped (resolving them
    /// would be a second egress / DNS-leak path). May be empty (then we fall back to pong-harvest).
    #[message]
    pub fn stun_servers_v4(&self) -> (Vec<SocketAddr>,) {
        (stun_servers_from_regions(self.regions.values()),)
    }

    /// Install the direct underlay socket so disco frames (e.g. a `CallMeMaybe`) relayed to us
    /// over DERP can be demuxed into the magicsock (see [`Multiderp::direct_sock`]).
    ///
    /// Sent once by [`crate::direct::DirectManager`] after it binds. Region tasks read the handle
    /// live, so this takes effect on regions already running as well as ones spawned later.
    #[message]
    pub fn set_direct_sock(&mut self, sock: Arc<MagicSock>) {
        *poisoned_write(&self.direct_sock) = Some(sock);
    }

    /// Relay a raw sealed disco frame (e.g. a CallMeMaybe) to `peer` through DERP region `region`.
    ///
    /// Wakes the region's connection if it is not currently established (the queued frame counts
    /// as activity). If the region is unknown (not in the last derp map) the frame is dropped with
    /// a warning. A full per-region queue also drops the frame; it is retried on the next cadence.
    #[message]
    pub async fn send_disco(&mut self, peer: NodePublicKey, region: RegionId, frame: Vec<u8>) {
        let Some(region_info) = self.regions.get(&region).cloned() else {
            tracing::warn!(region_id = %region, "no derp region info, dropping disco frame");
            return;
        };

        self.ensure_region(region, &region_info, self.env.shutdown.clone())
            .await;

        let Some(entry) = self.derps.get(&region) else {
            tracing::warn!(region_id = %region, "region not established, dropping disco frame");
            return;
        };

        if let Err(e) = entry.disco_tx.try_send((peer, frame)) {
            tracing::trace!(error = %e, region_id = %region, "disco relay queue full or closed, dropping frame");
        }
    }
}

/// Collect the v4 STUN server addresses from a set of derp regions, for leak-safe single-socket
/// STUN.
///
/// **Anti-leak gate — do not loosen.** Only [`ts_derp::IpUsage::FixedAddr`] v4 servers with a
/// `stun_port` are emitted. `UseDns` (and `Disable`) servers are deliberately skipped: resolving a
/// STUN server hostname would be a DNS query and a second egress path, defeating the whole point of
/// probing from the one bound underlay socket. A future reader must not "fix" this to include
/// `UseDns` servers — that would reintroduce the DNS-leak path. Extracted as a free function so the
/// filtering can be unit-tested directly against `ServerConnInfo` fixtures.
fn stun_servers_from_regions<'a>(
    regions: impl IntoIterator<Item = &'a DerpRegion>,
) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for region in regions {
        for srv in &region.servers {
            let Some(stun_port) = srv.stun_port else {
                continue;
            };
            if let ts_derp::IpUsage::FixedAddr(v4) = srv.ipv4 {
                servers.push(SocketAddr::V4(SocketAddrV4::new(v4, stun_port)));
            }
        }
    }
    servers
}

/// Read a [`RwLock`], recovering from poisoning rather than propagating the panic.
///
/// These locks guard a wholesale-replaced snapshot (the peer db, or the direct socket handle) with
/// no cross-field invariant a mid-write panic could leave half-applied. Recovering (rather than
/// `.unwrap()`) keeps a single panicking task from poisoning the lock and cascade-killing every
/// region runner that reads it — that would collapse all DERP relaying instead of failing closed.
fn poisoned_read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Write-lock counterpart of [`poisoned_read`]; same poison-recovery rationale.
fn poisoned_write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The relay region to reach a peer whose netmap entry carried no home region: prefer an `observed`
/// route (a region we've received a frame from this peer on — it's listening there), else our own
/// `home` region as a last resort. Only a region with a live transport task (`region_is_live`) is
/// returned — a region whose `ensure_region` hasn't run yet has no `transport_id` for the route
/// updater to map, so offering it would just produce a no-route drop a step later; skipping it lets
/// the caller fall through cleanly (and the periodic recompute retries once the task is up).
/// Extracted as a pure function so the resolution order is unit-testable without the actor/lock
/// machinery. See [`Multiderp::region_for_peer`] for the full rationale (Go `derpRoute` parity + the
/// bounded home-region divergence).
fn resolve_region_for_peer(
    observed: Option<RegionId>,
    home: Option<RegionId>,
    region_is_live: impl Fn(RegionId) -> bool,
) -> Option<RegionId> {
    observed.or(home).filter(|r| region_is_live(*r))
}

/// Resolve each peer to the DERP region **code** it relays through, composing
/// [`resolve_region_for_peer`] (peer → region) with a region → code lookup. A peer with no inferable
/// live region, or whose region has no known code, is omitted. Extracted as a pure function (the
/// closures supply the observed-route, home-region, liveness, and code lookups) so the composition is
/// unit-testable without standing up the actor + its locks. Backs `ipnstate.PeerStatus.Relay`.
fn relay_codes_for_peers(
    ids: &[PeerId],
    observed: impl Fn(PeerId) -> Option<RegionId>,
    home: Option<RegionId>,
    region_is_live: impl Fn(RegionId) -> bool,
    region_code: impl Fn(RegionId) -> Option<String>,
) -> HashMap<PeerId, String> {
    ids.iter()
        .filter_map(|&id| {
            let region = resolve_region_for_peer(observed(id), home, &region_is_live)?;
            Some((id, region_code(region)?))
        })
        .collect()
}

/// Record that a frame from `peer` arrived on region `region` (Go `derpRoute` learning), updating
/// `routes` only when the mapping actually changes — so a steady stream of frames from a peer on its
/// established region doesn't churn the write lock. Returns `true` iff the map was modified (the
/// caller logs on a genuine change). Extracted from `run_derp_once` so the learn→resolve round-trip
/// is unit-testable without the async DERP runner: a recorded route is exactly what
/// [`resolve_region_for_peer`]'s `observed` arm later consumes.
fn record_observed_route(
    routes: &RwLock<HashMap<PeerId, RegionId>>,
    peer: PeerId,
    region: RegionId,
) -> bool {
    if poisoned_read(routes).get(&peer) == Some(&region) {
        return false;
    }
    poisoned_write(routes).insert(peer, region);
    true
}

/// The node key of the peer a DERP frame arrived from — Go's `derpNodeSrc`.
///
/// The DERP transport is wrapped in [`PeerDbLookup`], so a received batch names its sender as a
/// [`PeerId`]; this maps that back to the node key the relay actually delivered it under. Extracted
/// as a free function (rather than going through the `PeerLookup` impl inline) so the relayed-disco
/// demux reads as "resolve the DERP sender", which is what it is.
///
/// `None` means the peer is not in the current netmap snapshot, which is exactly Go's zero
/// `derpNodeSrc`: an unnameable sender. There is nobody to bind its call-me-maybes to and nobody
/// to address a pong to, so its batch skips the magicsock entirely.
fn node_key_for_peer(peer_db: &RwLock<Option<Arc<PeerDb>>>, id: PeerId) -> Option<NodePublicKey> {
    ts_transport::PeerLookup::<PeerId, NodePublicKey>::lookup_key(&PeerDbLookup(peer_db), id)
}

struct PeerDbLookup<'a>(&'a RwLock<Option<Arc<PeerDb>>>);

impl ts_transport::PeerLookup<PeerId, NodePublicKey> for PeerDbLookup<'_> {
    fn lookup_key(&self, id: PeerId) -> Option<NodePublicKey> {
        let db = poisoned_read(self.0);
        let db = db.as_ref()?;

        let (_, node) = db.get(&id)?;
        Some(node.node_key)
    }
}

impl ts_transport::PeerLookup<NodePublicKey, PeerId> for PeerDbLookup<'_> {
    fn lookup_key(&self, key: NodePublicKey) -> Option<PeerId> {
        let db = poisoned_read(self.0);
        let db = db.as_ref()?;

        let (id, _) = db.get(&key)?;

        Some(id)
    }
}

#[tracing::instrument(skip_all, fields(region_id = %id), name = "derp runner")]
async fn run_derp_once(
    id: RegionId,
    region: &DerpRegion,
    keys: NodeKeyPair,
    to_dataplane: &UnderlayToDataplane,
    from_dataplane: &mut UnderlayFromDataplane,
    home_derp_rx: &mut watch::Receiver<bool>,
    disco_rx: &mut mpsc::Receiver<(NodePublicKey, Vec<u8>)>,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    direct_sock: &RwLock<Option<Arc<MagicSock>>>,
    observed_routes: &RwLock<HashMap<PeerId, RegionId>>,
) -> Result<(), ts_derp::Error> {
    // A non-home DERP connection is closed after this long without activity, matching wireguard-go's
    // `derpInactiveCleanupTime = 60 * time.Second` (wgengine/magicsock/derp.go). A shorter value tears
    // down + re-dials a non-home relay carrying bursty/intermittent traffic (gaps of 10-60s — idle
    // SSH, heartbeats, slow interactive sessions), adding reconnect latency on the next packet and a
    // distinguishable on-wire teardown cadence vs a stock client that holds for 60s. The home region
    // is never subject to this (the timeout is only armed when `!home_derp`).
    const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(60);

    loop {
        let mut pending = None;
        let mut pending_disco = None;

        tracing::trace!("waiting for packet activity or for this to become home derp");

        while !*home_derp_rx.borrow_and_update() {
            tokio::select! {
                _ = home_derp_rx.changed() => {
                    tracing::trace!(is_home_derp = *home_derp_rx.borrow());
                },

                from_net = from_dataplane.recv() => {
                    tracing::trace!("received packet to send");
                    pending = from_net;
                    break;
                }

                disco = disco_rx.recv() => {
                    tracing::trace!("received disco frame to relay, waking connection");
                    pending_disco = disco;
                    break;
                }
            }
        }

        tracing::trace!("establishing derp connection");

        // Hold the client in an `Arc` so we can both wrap a clone with the PeerId<->NodeKey
        // lookup (for dataplane traffic) and keep a raw handle for `send_one` (disco frames
        // addressed directly by node public key, bypassing the PeerId mapping).
        let client = Arc::new(ts_derp::DefaultClient::connect(&region.servers, &keys).await?);
        let transport = client.clone().with_key_lookup(PeerDbLookup(peer_db));

        if let Some(pending) = pending {
            tracing::trace!("sending queued packet");
            transport.send([pending]).await?;
        }

        if let Some((node_key, frame)) = pending_disco {
            tracing::trace!("relaying queued disco frame");
            client.send_one(node_key, &frame).await?;
        }

        let mut last_activity = Instant::now();

        loop {
            let span = tracing::trace_span!("derp_loop");

            let inactivity_timeout =
                (!*home_derp_rx.borrow()).then(|| last_activity + INACTIVITY_TIMEOUT);

            tokio::select! {
                from_derp = transport.recv() => {
                    last_activity = Instant::now();

                    // Inbound disco-over-DERP demux (npts-C2). A peer that can only reach us over
                    // the relay (e.g. symmetric NAT on both sides) sends its CallMeMaybe over DERP;
                    // it arrives here interleaved with WireGuard data. Route disco frames into the
                    // magicsock so it can learn the peer's candidate endpoints and open a direct
                    // path; everything else goes to the dataplane unchanged.
                    //
                    // Anti-leak: a relayed frame has no real UDP source, so nothing is ever learned
                    // from or sent to an address here. CallMeMaybe / CallMeMaybeVia are acted on,
                    // and a Ping is answered with a pong sent back to the peer's node key on this
                    // same DERP connection (see `MagicSock::handle_relayed_disco`). If the direct
                    // socket isn't bound yet (or its bind failed), disco frames fall through to the
                    // dataplane as before, where they decode as junk and are dropped. That startup
                    // window self-heals: the peer re-sends CallMeMaybe on its own advertise cadence,
                    // so a dropped frame here is recovered on the next round, not a lost hole-punch.
                    // Snapshot the direct-sock handle once for the whole batch (it changes at most
                    // once, when the direct manager installs it). See `demux_relayed_disco` for the
                    // filtering this feeds.
                    let sock = poisoned_read(direct_sock).clone();
                    for ret in from_derp.batch_iter() {
                        let (peer_id, pkts) = ret?;

                        // The node key of the DERP connection this batch arrived on — Go's
                        // `derpNodeSrc`. `transport` mapped it down to a `PeerId` on the way in;
                        // map it back, because a CallMeMaybe{Via} carries no node key of its own
                        // and the relay source is the only thing its sealing disco key can be
                        // bound to — and because a pong has to be addressed to it. `None` (the
                        // peer left the netmap between the frame arriving and this lookup) is Go's
                        // zero `derpNodeSrc`: there is nobody to answer or to learn from, so the
                        // batch skips the magicsock entirely, as it does when no direct socket is
                        // installed, and nothing is sent back.
                        let derp_node_src = node_key_for_peer(peer_db, peer_id);

                        // Observed-route learning (Go `derpRoute` parity): a frame reached us from
                        // this peer on region `id`, so the peer is listening there. Record it (any
                        // frame counts — disco or WG data) so [`Multiderp::region_for_peer`] can
                        // relay back to a peer whose netmap home region we never learned. The helper
                        // writes only on an actual change, to avoid churning the lock on every batch.
                        if record_observed_route(observed_routes, peer_id, id) {
                            tracing::trace!(parent: &span, %peer_id, region_id = %id, "learned observed derp route for peer");
                        }

                        let RelayedDemux { data, replies } = match derp_node_src {
                            Some(node_key) => {
                                let src = DerpSource { node_key, region_id: id.0.get() };
                                demux_relayed_disco(pkts, sock.as_deref(), src).await
                            }
                            None => RelayedDemux {
                                data: pkts.into_iter().collect(),
                                replies: Vec::new(),
                            },
                        };

                        // Replies (pongs to relayed pings) go back on this region's connection,
                        // the one the ping arrived on — upstream answers on the same DERP address.
                        for (to, frame) in replies {
                            tracing::trace!(parent: &span, %peer_id, "relaying disco reply over derp");
                            client.send_one(to, &frame).await?;
                        }

                        if data.is_empty() {
                            continue;
                        }

                        tracing::trace!(parent: &span, %peer_id, len = data.len(), "packet from derp server");

                        let Ok(()) = to_dataplane.send((peer_id, data)) else {
                            tracing::error!(parent: &span, "underlay receive channel closed");
                            break;
                        };
                    }
                },

                disco = disco_rx.recv() => {
                    last_activity = Instant::now();

                    let Some((node_key, frame)) = disco else {
                        tracing::warn!(parent: &span, "disco relay queue closed");
                        break;
                    };

                    tracing::trace!(parent: &span, "relaying disco frame over derp");
                    client.send_one(node_key, &frame).await?;
                },

                from_net = from_dataplane.recv() => {
                    last_activity = Instant::now();

                    let Some(from_net) = from_net else {
                        tracing::warn!(parent: &span, "transport queue closed");
                        break;
                    };

                    tracing::trace!(parent: &span, peer = %from_net.0, packets = from_net.1.len(), "packets to derp server");

                    transport.send([from_net]).await?;
                },

                _ = option_timeout(inactivity_timeout) => {
                    if !*home_derp_rx.borrow_and_update() {
                        tracing::trace!(parent: &span, "timed out and not home derp, closing derp conn");
                        break;
                    }
                },

                _ = home_derp_rx.changed() => {
                    tracing::trace!(is_home_derp = *home_derp_rx.borrow());
                },
            }
        }
    }
}

/// What [`demux_relayed_disco`] split a DERP batch into.
struct RelayedDemux {
    /// Frames for the dataplane.
    data: Vec<ts_packet::PacketMut>,
    /// Sealed disco frames to send back over the same DERP connection, with their destination.
    replies: Vec<(NodePublicKey, Vec<u8>)>,
}

/// Demux a batch of frames received from a DERP server (all from `src`), routing relayed disco
/// frames into the direct socket and returning the remaining (WireGuard data) frames to forward to
/// the dataplane, plus any disco replies to send back on this region.
///
/// A peer reachable only over the relay (e.g. symmetric NAT on both ends) sends its `CallMeMaybe`
/// — or, when it has a UDP relay server to offer, its `CallMeMaybeVia` — over DERP; both are
/// interleaved with WireGuard data on this path, as is the disco ping of a peer's `tailscale ping`
/// while the two nodes are on DERP. Each frame that [`ts_magicsock::looks_like_disco`] is handed
/// to [`MagicSock::handle_relayed_disco`] and dropped from the data stream (the magicsock learns
/// the peer's candidate endpoints, starts a peer-relay bind handshake, or seals a pong). Everything
/// else — and *all* frames when no direct socket is installed — is returned unchanged for the
/// dataplane.
///
/// A Geneve-encapsulated disco frame does not start with the disco magic, so it is never handed to
/// the magicsock and goes to the dataplane like any non-disco frame. That is upstream's
/// `processDERPReadResult`, which only passes a frame to `handleDiscoMessage` when it is disco and
/// not Geneve-encapsulated ("We should never receive Geneve-encapsulated disco over DERP"); it is
/// also why a Geneve-framed ping over DERP is never ponged.
///
/// `src` names the peer whose DERP connection delivered this batch (Go's `derpNodeSrc`) and the
/// region it came in on. It is carried down rather than discarded because a CallMeMaybe{Via}
/// carries no node key of its own: the relay source is the only identity the message's sealing
/// disco key can be bound to, and the only handle on the sender's capability version. A pong is
/// addressed to the same key.
///
/// Anti-leak: a relayed frame has no real UDP source, so no reply ever goes to an address — a
/// pong goes to the source node key, over DERP.
async fn demux_relayed_disco(
    pkts: impl IntoIterator<Item = ts_packet::PacketMut>,
    sock: Option<&MagicSock>,
    src: DerpSource,
) -> RelayedDemux {
    let mut demux = RelayedDemux {
        data: Vec::new(),
        replies: Vec::new(),
    };
    for mut pkt in pkts {
        if ts_magicsock::looks_like_disco(pkt.as_ref())
            && let Some(sock) = sock
        {
            // Consumed as a relayed disco frame; keep it off the dataplane.
            match sock.handle_relayed_disco(pkt.as_mut(), src).await {
                RelayedDisco::Consumed => {}
                RelayedDisco::Reply { to, frame } => demux.replies.push((to, frame)),
            }
            continue;
        }
        demux.data.push(pkt);
    }
    demux
}

async fn option_timeout(duration: Option<Instant>) {
    match duration {
        Some(dur) => tokio::time::sleep_until(dur.into()).await,
        None => core::future::pending().await,
    }
}

impl kameo::Actor for Multiderp {
    // The third arg is the home-region cell the control runner writes (the smoothed
    // `report.PreferredDERP`). The runner is the single home authority; we react to its selection
    // rather than picking home off the raw DERP-latency measurement (Go drives both the control
    // advertisement and the local DERP connection from the same smoothed value).
    type Args = (
        Env,
        ActorRef<DataplaneActor>,
        watch::Receiver<Option<RegionId>>,
    );
    type Error = Error;

    async fn on_start(
        (env, dataplane, home_region_rx): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<DerpLatencyMeasurement>(&slf).await?;

        // Bridge the home-region watch cell onto a `SetHomeRegion` message. A `watch` carries no
        // self-delivery, so a small task forwards each change to this actor; it ends when the cell's
        // sender (the control runner) drops, and is held in `tasks` so it cannot outlive the actor.
        let mut tasks = JoinSet::new();
        tasks.spawn({
            let slf = slf.clone();
            let mut rx = home_region_rx;
            async move {
                // Deliver the initial value, then every subsequent change.
                loop {
                    let home = *rx.borrow_and_update();
                    if slf.tell(SetHomeRegion(home)).await.is_err() {
                        break; // actor gone
                    }
                    if rx.changed().await.is_err() {
                        break; // control runner (sender) dropped
                    }
                }
            }
        });

        Ok(Self {
            env,
            dataplane,
            peer_db: Default::default(),
            direct_sock: Default::default(),
            observed_routes: Default::default(),
            derps: Default::default(),
            regions: Default::default(),
            tasks,
            current_home_derp: None,
        })
    }
}

impl Message<Arc<ts_control::StateUpdate>> for Multiderp {
    type Reply = ();

    #[tracing::instrument(skip_all, name = "multiderp map update")]
    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(derp_map) = &msg.derp else {
            return;
        };

        for (id, region) in derp_map {
            self.regions.insert(*id, region.clone());
            self.ensure_region(*id, region, self.env.shutdown.clone())
                .await;

            // If this is the home region and it was just started, it needs to be notified that it's
            // the home region.
            if let Some(home_derp) = self.current_home_derp
                && *id == home_derp
            {
                self.derps
                    .get_mut(&home_derp)
                    .unwrap()
                    .home_derp
                    .send_replace(true);
            }
        }
    }
}

impl Message<Arc<PeerState>> for Multiderp {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        // Prune observed routes for peers that left the netmap, so a departed/reassigned peer can't
        // pin a stale region forever (bounds the map to the live peer set). Done before swapping the
        // db so the retain reads the incoming snapshot.
        poisoned_write(&self.observed_routes)
            .retain(|peer_id, _| msg.peers.peers().contains_key(peer_id));

        let mut db = poisoned_write(&self.peer_db);
        *db = Some(msg.peers.clone());
    }
}

/// The home-DERP transition implied by a newly-selected home region, given the current home.
#[derive(Debug, PartialEq, Eq)]
enum HomeTransition {
    /// The selection is the region that is already home — leave the always-on connection untouched
    /// (sticky). Demoting and re-promoting here would briefly clear the home flag and arm the
    /// inactivity timeout.
    Unchanged,
    /// The home region changed. `demote` is the previous home to turn off (`None` on the first
    /// selection); the new home is promoted by the caller.
    Changed { demote: Option<RegionId> },
}

/// Decide the home-DERP transition for a newly-selected `selected` home region against the
/// `current` home. Pure (no I/O) so the stickiness rule is unit-testable: a re-selection of the
/// same region must be `Unchanged` (Go magicsock keeps the home connection always-on across
/// same-region re-selection), and only a genuine change demotes the old home.
fn home_transition(current: Option<RegionId>, selected: RegionId) -> HomeTransition {
    if current == Some(selected) {
        HomeTransition::Unchanged
    } else {
        HomeTransition::Changed { demote: current }
    }
}

/// Control-runner-selected home DERP region (Go `report.PreferredDERP`). Delivered from the
/// `home_region` watch cell via the bridge task spawned in [`Multiderp`]'s `on_start`. `None` means
/// "no home selected yet" (no measurements); `Some(id)` is the smoothed home the control runner also
/// advertised to the control plane, so the local relay and the advertised home always agree.
#[derive(Debug, Clone, Copy)]
struct SetHomeRegion(Option<RegionId>);

impl Message<SetHomeRegion> for Multiderp {
    type Reply = ();

    async fn handle(&mut self, msg: SetHomeRegion, _ctx: &mut Context<Self, Self::Reply>) {
        let Some(id) = msg.0 else {
            // No home selected (e.g. measurements went empty). Leave the current home connection as
            // it is rather than tearing it down — Go likewise keeps the last home until a new one is
            // chosen, and a transient empty measurement must not drop the relay.
            return;
        };

        match home_transition(self.current_home_derp, id) {
            // Re-selecting the *same* home region is a no-op: the existing always-on connection must
            // stay sticky. (A same-region re-selection that demoted then re-promoted would leave the
            // home flag `false` mid-cycle and arm the inactivity timeout — dropping the home DERP
            // connection. Go's magicsock keeps the selected home connection always-on across
            // re-selection of the same region.)
            HomeTransition::Unchanged => {}
            HomeTransition::Changed { demote } => {
                // Demote the previous home (if any) before promoting the new one.
                if let Some(old) = demote
                    && let Some(derp) = self.derps.get_mut(&old)
                {
                    derp.home_derp.send_replace(false);
                }

                self.current_home_derp = Some(id);
                if let Some(derp) = self.derps.get_mut(&id) {
                    derp.home_derp.send_replace(true);
                } else if let Some(region) = self.regions.get(&id).cloned() {
                    // The home region has no runner yet (its measurement may not have opened one, or
                    // the home arrived before the derp map). Open it, then flag it home: a freshly
                    // `ensure_region`'d runner starts with `home_derp = false` (it does NOT read
                    // `current_home_derp`), so without this follow-up the new home would arm the
                    // non-home inactivity timeout and could drop the connection while idle.
                    self.ensure_region(id, &region, self.env.shutdown.clone())
                        .await;
                    if let Some(derp) = self.derps.get_mut(&id) {
                        derp.home_derp.send_replace(true);
                    }
                }

                tracing::info!(region_id = %id, "new home derp region selected (from control runner)");
            }
        }
    }
}

impl Message<DerpLatencyMeasurement> for Multiderp {
    type Reply = ();

    async fn handle(&mut self, msg: DerpLatencyMeasurement, _ctx: &mut Context<Self, Self::Reply>) {
        // The measurement no longer selects the home region — that is the control runner's job (it
        // applies the netcheck `bestRecent` + hysteresis smoothing and publishes the chosen region
        // via the `home_region` watch cell, handled by `SetHomeRegion` above). Mirrors Go, where the
        // single smoothed `report.PreferredDERP` drives BOTH the control advertisement and the local
        // DERP connection; picking home off the raw per-cycle `measurement.first()` here let the
        // relay flap on jitter and disagree with the home advertised to control.
        //
        // We still ensure a region runner exists for every measured region (cached in `regions` from
        // the derp map) so a region later selected as home — or needed for a peer — already has, or
        // can lazily open, its connection.
        for result in msg.measurement.as_ref() {
            if let Some(region) = self.regions.get(&result.id).cloned() {
                self.ensure_region(result.id, &region, self.env.shutdown.clone())
                    .await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ts_keys::DiscoPrivateKey;
    use ts_packet::PacketMut;

    use super::*;

    fn localhost() -> std::net::SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    fn region_id(n: u32) -> RegionId {
        RegionId(core::num::NonZeroU32::new(n).unwrap())
    }

    /// Regression for `tsr-fv5`: re-measuring the *same* closest region must NOT demote the home
    /// DERP. The old code demoted unconditionally and re-promoted only on change, so a same-region
    /// re-measurement left the home flag `false` → inactivity timeout → idle home disconnect.
    #[test]
    fn same_region_remeasurement_keeps_home_sticky() {
        // Re-selecting the current home is a no-op (no demote, no flag churn).
        assert_eq!(
            home_transition(Some(region_id(1)), region_id(1)),
            HomeTransition::Unchanged
        );
    }

    /// The first-ever selection promotes with nothing to demote; a genuine change demotes the prior
    /// home and promotes the new one.
    #[test]
    fn home_transition_changes_demote_the_old_home() {
        assert_eq!(
            home_transition(None, region_id(1)),
            HomeTransition::Changed { demote: None }
        );
        assert_eq!(
            home_transition(Some(region_id(1)), region_id(2)),
            HomeTransition::Changed {
                demote: Some(region_id(1))
            }
        );
    }

    /// A binding verifier accepting every disco frame. The demux tests are not exercising the
    /// netmap-membership check (covered in `direct::tests` and `ts_magicsock`), so they install
    /// this to keep the now-fail-closed relayed-CallMeMaybe handler learning endpoints.
    fn allow_all() -> ts_magicsock::BindingVerifier {
        Arc::new(|_: &ts_keys::DiscoPublicKey, _: Option<&NodePublicKey>| true)
    }

    /// A minimal netmap peer carrying `node_key`, for the `PeerId` → node-key round trip.
    fn relay_peer(node_key: NodePublicKey) -> ts_control::Node {
        ts_control::Node {
            id: 1,
            stable_id: ts_control::StableNodeId("relayed".to_string()),
            hostname: "peer".to_string(),
            user_id: 0,
            tailnet: Some("ts.net".to_string()),
            tags: vec![],
            addresses: vec![
                "100.64.0.9/32".parse().unwrap(),
                "fd7a::9/128".parse().unwrap(),
            ],
            tailnet_address: ts_control::TailnetAddress {
                ipv4: "100.64.0.9/32".parse().unwrap(),
                ipv6: "fd7a::9/128".parse().unwrap(),
            },
            node_key,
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
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            stable_tailnet_id: None,
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
        }
    }

    /// The demux carries the DERP source node key through to the magicsock, rather than dropping it
    /// on the floor as the `PeerId` mapping would.
    ///
    /// The verifier here is the discriminating kind the production route layer installs: it binds
    /// one disco key to one node key. The same sealed `CallMeMaybe` is demuxed twice — once under
    /// the sender's own node key, once under another peer's — and only the first learns an
    /// endpoint. If `derp_node_src` were not threaded through, both runs would look identical from
    /// inside `handle_relayed_disco` and this could not fail.
    #[tokio::test]
    async fn demux_passes_the_derp_source_node_key_to_the_magicsock() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let peer_disco = DiscoPrivateKey::random();
        let peer_node = ts_keys::NodePrivateKey::random().public_key();
        let other_node = ts_keys::NodePrivateKey::random().public_key();

        let peer_pub = peer_disco.public_key();
        let verifier: ts_magicsock::BindingVerifier = Arc::new(
            move |disco: &ts_keys::DiscoPublicKey, claimed: Option<&NodePublicKey>| {
                *disco == peer_pub && claimed == Some(&peer_node)
            },
        );
        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap()
            .with_binding_verifier(verifier);

        let peer_ep: std::net::SocketAddr = "203.0.113.9:41641".parse().unwrap();
        let cmm =
            ts_magicsock::seal_call_me_maybe(&peer_disco, &our_disco.public_key(), &[peer_ep])
                .unwrap();

        // Delivered on the wrong peer's DERP connection: consumed, but nothing learned.
        let out = demux_relayed_disco(
            vec![PacketMut::from(&cmm[..])],
            Some(&sock),
            derp_src(other_node),
        )
        .await
        .data;
        assert!(out.is_empty(), "the CallMeMaybe is consumed either way");
        assert!(
            sock.candidate_addrs(&peer_pub).is_empty(),
            "a CallMeMaybe delivered under another peer's node key must learn nothing"
        );

        // The same bytes on the sender's own DERP connection: learned.
        let out = demux_relayed_disco(
            vec![PacketMut::from(&cmm[..])],
            Some(&sock),
            derp_src(peer_node),
        )
        .await
        .data;
        assert!(out.is_empty(), "the CallMeMaybe is consumed either way");
        assert_eq!(
            sock.candidate_addrs(&peer_pub),
            vec![peer_ep],
            "the same frame from the sender's own node key is learned"
        );
    }

    /// [`node_key_for_peer`] is the inverse of the `PeerId` mapping the DERP transport applies on
    /// the way in: it returns the node key the relay actually delivered under, and `None` for a
    /// peer id the current netmap snapshot does not know (Go's zero `derpNodeSrc`).
    #[test]
    fn node_key_for_peer_resolves_the_derp_sender() {
        let node_key = ts_keys::NodePrivateKey::random().public_key();
        let mut db = PeerDb::default();
        let id = db.upsert(&relay_peer(node_key));
        let peer_db: RwLock<Option<Arc<PeerDb>>> = RwLock::new(Some(Arc::new(db)));

        assert_eq!(
            node_key_for_peer(&peer_db, id),
            Some(node_key),
            "a known peer id resolves to the node key the relay named"
        );
        assert_eq!(
            node_key_for_peer(&peer_db, PeerId(u32::MAX)),
            None,
            "an unknown peer id is Go's zero derpNodeSrc"
        );
        assert_eq!(
            node_key_for_peer(&RwLock::new(None), id),
            None,
            "and so is every peer id before a netmap is loaded"
        );
    }

    /// A `CallMeMaybe` relayed to us over DERP is routed into the magicsock (its endpoints are
    /// learned via `add_peer_endpoints`) and is *not* returned for the dataplane, while an
    /// interleaved WireGuard data frame still reaches the dataplane unchanged. This is the
    /// npts-C2 inbound disco-over-DERP demux.
    #[tokio::test]
    async fn relayed_call_me_maybe_is_demuxed_not_forwarded() {
        // Our direct socket; the relayed CallMeMaybe is sealed *to* its disco key.
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all());

        // A remote peer's CallMeMaybe carrying a public (pingable) candidate endpoint, delivered
        // on that peer's own DERP connection (Go `derpNodeSrc`).
        let peer_disco = DiscoPrivateKey::random();
        let peer_node = ts_keys::NodePrivateKey::random().public_key();
        let peer_ep: std::net::SocketAddr = "203.0.113.7:41641".parse().unwrap();
        let cmm =
            ts_magicsock::seal_call_me_maybe(&peer_disco, &our_disco.public_key(), &[peer_ep])
                .unwrap();

        // A normal WireGuard data frame (type byte 0x04, never the disco magic prefix).
        let wg = PacketMut::from(&[0x04u8, 0, 0, 0, 1, 2, 3, 4][..]);

        let batch = vec![PacketMut::from(&cmm[..]), wg];
        let to_dataplane = demux_relayed_disco(batch, Some(&sock), derp_src(peer_node))
            .await
            .data;

        // The CallMeMaybe was consumed; only the data frame is forwarded.
        assert_eq!(
            to_dataplane.len(),
            1,
            "only the data frame reaches the dataplane"
        );
        assert_eq!(to_dataplane[0].as_ref(), &[0x04u8, 0, 0, 0, 1, 2, 3, 4]);

        // The peer's candidate endpoint was learned by the magicsock.
        assert_eq!(
            sock.candidate_addrs(&peer_disco.public_key()),
            vec![peer_ep],
            "the relayed CallMeMaybe's endpoint should be learned"
        );
    }

    /// With no direct socket installed (bind failed, or before the direct manager binds), every
    /// frame — disco or not — is forwarded to the dataplane unchanged (the prior behavior).
    #[tokio::test]
    async fn without_direct_sock_all_frames_forwarded() {
        let our_disco = DiscoPrivateKey::random();
        let peer_disco = DiscoPrivateKey::random();
        let peer_node = ts_keys::NodePrivateKey::random().public_key();
        let cmm = ts_magicsock::seal_call_me_maybe(
            &peer_disco,
            &our_disco.public_key(),
            &["203.0.113.7:41641".parse().unwrap()],
        )
        .unwrap();
        let wg = PacketMut::from(&[0x04u8, 9, 9][..]);

        let batch = vec![PacketMut::from(&cmm[..]), wg];
        let out = demux_relayed_disco(batch, None, derp_src(peer_node))
            .await
            .data;

        assert_eq!(
            out.len(),
            2,
            "no demux without a direct socket; all frames pass through"
        );
    }

    /// A DERP source fixture (Go `derpNodeSrc`) for a frame delivered on `node_key`'s own
    /// connection, the way a real peer's frames arrive. The sender is load-bearing: the
    /// call-me-maybe arms bind the sealing disco key to it, and a pong is addressed to it.
    fn derp_src(node_key: NodePublicKey) -> DerpSource {
        DerpSource {
            node_key,
            region_id: 1,
        }
    }

    /// A verifier that binds exactly one disco key to exactly one node key, the way the netmap
    /// does: a Ping is admitted only for that pair, a call-me-maybe for that disco key.
    fn bind_only(
        disco: ts_keys::DiscoPublicKey,
        node: NodePublicKey,
    ) -> ts_magicsock::BindingVerifier {
        Arc::new(
            move |d: &ts_keys::DiscoPublicKey, nk: Option<&NodePublicKey>| {
                *d == disco && nk.is_none_or(|nk| *nk == node)
            },
        )
    }

    /// A peer (`peer_disco` bound to `peer_node`), a socket that knows only that binding, and a
    /// sealed disco ping from the peer to the socket.
    async fn ping_fixture() -> (
        MagicSock,
        DiscoPrivateKey,
        NodePublicKey,
        ts_magicsock::TxId,
        Vec<u8>,
    ) {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let peer_disco = DiscoPrivateKey::random();
        let peer_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap()
            .with_binding_verifier(bind_only(peer_disco.public_key(), peer_node));

        let tx = ts_magicsock::random_tx_id();
        let ping =
            ts_magicsock::seal_ping(&peer_disco, peer_node, &our_disco.public_key(), tx).unwrap();
        (sock, peer_disco, peer_node, tx, ping)
    }

    /// A disco *Ping* relayed over DERP from a bound peer is answered the way upstream's
    /// `handlePingLocked` answers one with a non-zero `derpNodeSrc`: a pong to the source node key,
    /// echoing the ping's tx id, with `Src` set to `127.3.3.40:<region it arrived on>`. The ping is
    /// kept off the dataplane and learns no candidate path — a DERP frame has no UDP source.
    #[tokio::test]
    async fn relayed_ping_is_ponged_to_derp_source() {
        let (sock, peer_disco, peer_node, tx, ping) = ping_fixture().await;
        let src = DerpSource {
            node_key: peer_node,
            region_id: 7,
        };

        let out = demux_relayed_disco(vec![PacketMut::from(&ping[..])], Some(&sock), src).await;

        assert!(
            out.data.is_empty(),
            "a relayed disco Ping is consumed (kept off the dataplane)"
        );
        assert_eq!(out.replies.len(), 1, "exactly one pong");
        let (to, mut frame) = out.replies.into_iter().next().unwrap();
        assert_eq!(to, peer_node, "the pong goes to the DERP source node key");
        match ts_magicsock::open(&peer_disco, &mut frame).expect("the peer can open the pong") {
            ts_magicsock::Inbound::Pong {
                tx_id,
                src: pong_src,
                ..
            } => {
                assert_eq!(tx_id, tx, "the pong echoes the ping's tx id");
                assert_eq!(
                    pong_src,
                    "127.3.3.40:7".parse::<std::net::SocketAddr>().unwrap(),
                    "Src is the DERP magic address of the region the ping arrived on"
                );
            }
            other => panic!("expected a pong, got {other:?}"),
        }
        assert!(
            sock.candidate_addrs(&peer_disco.public_key()).is_empty(),
            "a relayed Ping must not learn a candidate path"
        );
    }

    /// A relayed Ping whose DERP source node key is not bound to the sender's disco key gets no
    /// pong — even though the ping itself claims the bound node key. Admission is checked against
    /// the DERP source, the key the DERP server authenticated (upstream
    /// `unambiguousNodeKeyOfPingLocked` trusts it first, and pongs only a known peer).
    #[tokio::test]
    async fn relayed_ping_from_node_key_not_a_peer_is_not_ponged() {
        let (sock, peer_disco, _, _, ping) = ping_fixture().await;

        let stranger = ts_keys::NodePrivateKey::random().public_key();
        let out = demux_relayed_disco(
            vec![PacketMut::from(&ping[..])],
            Some(&sock),
            derp_src(stranger),
        )
        .await;

        assert!(out.data.is_empty(), "still consumed, never dataplane data");
        assert!(
            out.replies.is_empty(),
            "no pong for a node key that is not a peer"
        );
        assert!(sock.candidate_addrs(&peer_disco.public_key()).is_empty());
    }

    /// A Geneve-encapsulated Ping over DERP gets no pong: upstream `processDERPReadResult` never
    /// hands Geneve-encapsulated disco to the disco handler (and `handlePingLocked` refuses one
    /// over DERP). It passes through to the dataplane untouched, as upstream passes it on.
    #[tokio::test]
    async fn geneve_framed_relayed_ping_is_not_ponged() {
        let (sock, peer_disco, peer_node, _, ping) = ping_fixture().await;
        let framed = ts_magicsock::geneve_encap_disco(42, false, &ping);
        let src = DerpSource {
            node_key: peer_node,
            region_id: 7,
        };

        let out = demux_relayed_disco(vec![PacketMut::from(&framed[..])], Some(&sock), src).await;

        assert!(
            out.replies.is_empty(),
            "no pong for a Geneve-framed ping over DERP"
        );
        assert_eq!(out.data.len(), 1);
        assert_eq!(out.data[0].as_ref(), &framed[..]);
        assert!(sock.candidate_addrs(&peer_disco.public_key()).is_empty());
    }

    /// A relayed `CallMeMaybe` advertising a forbidden candidate (loopback) has that endpoint
    /// filtered by `is_learnable_candidate` before it can become a host-sourced ping target; the
    /// private and public candidates offered alongside it are learned, as in Go.
    #[tokio::test]
    async fn relayed_call_me_maybe_forbidden_endpoints_filtered() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = MagicSock::bind(localhost(), our_disco.clone(), our_node)
            .await
            .unwrap()
            .with_binding_verifier(allow_all());

        let peer_disco = DiscoPrivateKey::random();
        let peer_node = ts_keys::NodePrivateKey::random().public_key();
        let loopback: std::net::SocketAddr = "127.0.0.1:41641".parse().unwrap();
        let private: std::net::SocketAddr = "10.1.2.3:41641".parse().unwrap();
        let public: std::net::SocketAddr = "203.0.113.50:41641".parse().unwrap();
        let cmm = ts_magicsock::seal_call_me_maybe(
            &peer_disco,
            &our_disco.public_key(),
            &[loopback, private, public],
        )
        .unwrap();

        let out = demux_relayed_disco(
            vec![PacketMut::from(&cmm[..])],
            Some(&sock),
            derp_src(peer_node),
        )
        .await
        .data;
        assert!(out.is_empty(), "the CallMeMaybe is consumed, not forwarded");

        let mut learned = sock.candidate_addrs(&peer_disco.public_key());
        learned.sort();
        assert_eq!(
            learned,
            vec![private, public],
            "only the loopback candidate is filtered"
        );
    }

    /// Build a [`ServerConnInfo`] fixture with the given v4 usage and STUN port; other fields are
    /// fixed placeholders the STUN filter never reads.
    fn server(
        ipv4: ts_derp::IpUsage<core::net::Ipv4Addr>,
        stun_port: Option<u16>,
    ) -> ts_derp::ServerConnInfo {
        ts_derp::ServerConnInfo {
            hostname: "derp.example".to_string(),
            ipv4,
            ipv6: ts_derp::IpUsage::Disable,
            tls_validation_config: ts_derp::TlsValidationConfig::CommonName {
                common_name: "derp.example".to_string(),
            },
            https_port: 443,
            stun_port,
            stun_only: false,
            supports_port_80: false,
        }
    }

    fn region(servers: Vec<ts_derp::ServerConnInfo>) -> DerpRegion {
        DerpRegion {
            info: ts_derp::RegionInfo {
                name: "r".to_string(),
                code: "r".to_string(),
                no_measure_no_home: false,
            },
            servers,
        }
    }

    /// The anti-DNS-leak gate: only FixedAddr-v4 servers with a STUN port are returned. A `UseDns`
    /// server (would require a DNS lookup = second egress) is skipped, a `Disable` server is
    /// skipped, and a FixedAddr server with no `stun_port` is skipped. A future change that lets
    /// `UseDns` through would reintroduce the DNS-leak path this test guards.
    #[test]
    fn stun_servers_from_regions_returns_only_fixed_v4_with_port() {
        let fixed = core::net::Ipv4Addr::new(203, 0, 113, 5);
        let r = region(vec![
            // Kept: FixedAddr v4 with a STUN port.
            server(ts_derp::IpUsage::FixedAddr(fixed), Some(3478)),
            // Skipped: UseDns (resolving it would be a DNS leak / second egress).
            server(ts_derp::IpUsage::UseDns, Some(3478)),
            // Skipped: explicitly disabled v4.
            server(ts_derp::IpUsage::Disable, Some(3478)),
            // Skipped: FixedAddr but STUN disabled (no stun_port).
            server(
                ts_derp::IpUsage::FixedAddr(core::net::Ipv4Addr::new(198, 51, 100, 9)),
                None,
            ),
        ]);

        let got = stun_servers_from_regions([&r]);
        assert_eq!(
            got,
            vec![SocketAddr::V4(SocketAddrV4::new(fixed, 3478))],
            "only the FixedAddr-v4-with-port server must be probed (UseDns/Disable/no-port skipped)"
        );
    }

    /// A derp map with no FixedAddr-v4 STUN servers yields an empty list (the prober then falls back
    /// to pong-harvest) rather than panicking or fabricating an address.
    #[test]
    fn stun_servers_from_regions_empty_when_no_fixed_v4() {
        let r = region(vec![
            server(ts_derp::IpUsage::UseDns, Some(3478)),
            server(ts_derp::IpUsage::Disable, None),
        ]);
        assert!(
            stun_servers_from_regions([&r]).is_empty(),
            "no FixedAddr-v4 STUN server => empty probe list"
        );
    }

    fn rid(n: u32) -> RegionId {
        RegionId(core::num::NonZeroU32::new(n).unwrap())
    }

    /// The relay-region resolution order for a peer whose netmap carried no home region:
    /// an observed route wins; absent that, our own home region is the last resort; absent both,
    /// there is no route (the peer is dropped, as before — the floor can't be lowered with no relay
    /// to offer). This is issue #24's connectivity floor.
    #[test]
    fn resolve_region_prefers_observed_then_home() {
        // All regions live for this case.
        let live = |_: RegionId| true;
        // Observed route wins even when a home region exists (the peer is provably listening there).
        assert_eq!(
            resolve_region_for_peer(Some(rid(7)), Some(rid(19)), live),
            Some(rid(7)),
            "an observed route must win over the home-region fallback"
        );
        // No observed route => fall back to our own home region.
        assert_eq!(
            resolve_region_for_peer(None, Some(rid(19)), live),
            Some(rid(19)),
            "with no observed route, relay via our own home region"
        );
        // Observed route, no home region yet => still routable.
        assert_eq!(
            resolve_region_for_peer(Some(rid(7)), None, live),
            Some(rid(7)),
            "an observed route is usable even before a home region is known"
        );
        // Neither => no route (unchanged drop behavior; nothing to relay through).
        assert_eq!(
            resolve_region_for_peer(None, None, live),
            None,
            "with neither an observed route nor a home region there is no relay route"
        );
    }

    /// A region with no live transport task is not offered: returning it would only produce a
    /// no-route drop a step later (the route updater's `TransportIdForRegion` would miss). The
    /// caller falls through and the periodic recompute retries once the region's task is up.
    #[test]
    fn resolve_region_skips_region_without_live_transport() {
        // Home region 19 is resolved but has no live transport task → not offered.
        assert_eq!(
            resolve_region_for_peer(None, Some(rid(19)), |_| false),
            None,
            "a home region with no live transport must not be returned"
        );
        // Even an observed route is gated on liveness (a region whose task died/not-yet-spawned).
        assert_eq!(
            resolve_region_for_peer(Some(rid(7)), Some(rid(19)), |r| r == rid(19)),
            None,
            "an observed region without a live transport is skipped even if home is live-but-not-chosen"
        );
        // The observed route is returned when it is the live one.
        assert_eq!(
            resolve_region_for_peer(Some(rid(7)), Some(rid(19)), |r| r == rid(7)),
            Some(rid(7)),
            "the observed route is returned when its transport is live"
        );
    }

    /// `relay_codes_for_peers` composes peer→region (resolve_region_for_peer) with region→code: a
    /// relayed peer gets its DERP region CODE (Go `PeerStatus.Relay`); a peer with no inferable live
    /// region, or whose region has no code, is omitted. Backs the Status relay field.
    #[test]
    fn relay_codes_for_peers_maps_peer_to_region_code() {
        use ts_transport::PeerId;

        let p_observed = PeerId(1); // has an observed route to a live, coded region
        let p_home = PeerId(2); // falls back to the home region
        let p_dead_region = PeerId(3); // observes a region whose transport isn't live → omitted
        let p_no_code = PeerId(4); // resolves a live region, but that region has no code → omitted

        let home = Some(rid(50)); // the home region (coded "home")
        let observed = |id: PeerId| match id {
            id if id == p_observed => Some(rid(7)),
            id if id == p_dead_region => Some(rid(8)), // region 8 is NOT live (see `live`)
            id if id == p_no_code => Some(rid(99)),
            _ => None,
        };
        // Regions 7, 50, 99 are live; region 8 is NOT (so p_dead_region's observed route is skipped,
        // and with no home fallback distinct from it, it resolves to nothing). Only 7 and 50 have codes.
        let live = |r: RegionId| r == rid(7) || r == rid(50) || r == rid(99);
        let code = |r: RegionId| match r {
            r if r == rid(7) => Some("nyc".to_string()),
            r if r == rid(50) => Some("home".to_string()),
            _ => None, // region 99 has no code
        };

        let got = relay_codes_for_peers(
            &[p_observed, p_home, p_dead_region, p_no_code],
            observed,
            home,
            live,
            code,
        );

        assert_eq!(got.get(&p_observed).map(String::as_str), Some("nyc"));
        assert_eq!(
            got.get(&p_home).map(String::as_str),
            Some("home"),
            "a peer with no observed route falls back to the home region's code"
        );
        assert!(
            !got.contains_key(&p_dead_region),
            "an observed region with no live transport → omitted"
        );
        assert!(
            !got.contains_key(&p_no_code),
            "region without a code → omitted"
        );
        assert_eq!(got.len(), 2);
    }

    /// Observed routes are pruned to the live peer set: a peer that left the netmap must not keep
    /// pinning a stale region. Exercises the retain in the `PeerState` handler against a plain map
    /// (the handler's prune logic, independent of the actor).
    #[test]
    fn observed_routes_prune_to_live_peers() {
        let mut routes: HashMap<PeerId, RegionId> = HashMap::new();
        routes.insert(PeerId(1), rid(19));
        routes.insert(PeerId(2), rid(7));
        routes.insert(PeerId(3), rid(19));

        // Only peers 1 and 3 remain in the netmap.
        let live: std::collections::HashSet<PeerId> = [PeerId(1), PeerId(3)].into_iter().collect();
        routes.retain(|peer_id, _| live.contains(peer_id));

        assert_eq!(routes.get(&PeerId(1)), Some(&rid(19)), "live peer kept");
        assert_eq!(routes.get(&PeerId(3)), Some(&rid(19)), "live peer kept");
        assert!(
            !routes.contains_key(&PeerId(2)),
            "a peer no longer in the netmap must have its observed route pruned"
        );
    }

    /// Observed-route LEARNING (`record_observed_route`, the logic `run_derp_once` runs on each
    /// inbound DERP frame): a first frame records the route and returns `true`; a repeat frame from
    /// the same peer on the same region is a no-op returning `false` (no lock churn); a frame on a
    /// *different* region updates the route and returns `true` (a peer that moved regions). This is
    /// the producer side of issue #24's observed-route mechanism — previously only the resolver was
    /// tested.
    #[test]
    fn record_observed_route_learns_and_dedups() {
        let routes: RwLock<HashMap<PeerId, RegionId>> = RwLock::new(HashMap::new());

        // First frame from peer 1 on region 19 → learned.
        assert!(
            record_observed_route(&routes, PeerId(1), rid(19)),
            "first frame learns the route (returns changed=true)"
        );
        assert_eq!(poisoned_read(&routes).get(&PeerId(1)), Some(&rid(19)));

        // Repeat frame, same region → no change.
        assert!(
            !record_observed_route(&routes, PeerId(1), rid(19)),
            "a repeat frame on the same region is a no-op (returns changed=false, no lock write)"
        );

        // Frame on a different region → peer moved, route updated.
        assert!(
            record_observed_route(&routes, PeerId(1), rid(7)),
            "a frame on a new region updates the route (returns changed=true)"
        );
        assert_eq!(
            poisoned_read(&routes).get(&PeerId(1)),
            Some(&rid(7)),
            "the observed route follows the peer to its new region"
        );
    }

    /// The full observed-route round-trip: learning a route via `record_observed_route` makes
    /// `resolve_region_for_peer` (the consumer) return exactly that region for the peer — even with
    /// NO netmap home region and no own-home fallback. This pins issue #24's core promise (a peer we
    /// have heard from over DERP becomes reachable on that region) across the producer→consumer seam,
    /// which the two helpers' isolated tests don't cover together.
    #[test]
    fn observed_route_learn_then_resolve_round_trip() {
        let routes: RwLock<HashMap<PeerId, RegionId>> = RwLock::new(HashMap::new());
        let peer = PeerId(42);

        // Before any frame: no observed route, no home region → unreachable.
        let observed_before = poisoned_read(&routes).get(&peer).copied();
        assert_eq!(
            resolve_region_for_peer(observed_before, None, |_| true),
            None,
            "with neither an observed route nor a home region the peer has no relay route"
        );

        // A frame from the peer arrives on region 5 → learned.
        assert!(record_observed_route(&routes, peer, rid(5)));

        // Now the resolver returns region 5 from the observed route alone (home = None), provided
        // that region has a live transport.
        let observed_after = poisoned_read(&routes).get(&peer).copied();
        assert_eq!(
            resolve_region_for_peer(observed_after, None, |r| r == rid(5)),
            Some(rid(5)),
            "a learned observed route makes the peer reachable on that region with no netmap home"
        );
    }

    /// The DERP reconnect backoff follows Go's `util/backoff` schedule: `n²·10ms`, capped at 5s,
    /// jittered to `[0.5×, 1.5×)`. Over many draws every delay must stay within the jitter band of
    /// the (capped) n² base, and the counter must keep advancing (monotone non-decreasing base).
    #[test]
    fn derp_backoff_follows_n_squared_capped_jittered_schedule() {
        let mut bo = DerpBackoff::default();
        let mut rng = rand::rng();
        let mut last_base = Duration::ZERO;
        for n in 0..40u64 {
            let base_ms = n.saturating_mul(n).saturating_mul(10);
            let base = Duration::from_millis(base_ms).min(DERP_BACKOFF_MAX);
            // Draw several samples at this n by reconstructing the same n (fresh backoff each time)
            // so we isolate the jitter band for a known base.
            for _ in 0..16 {
                let mut probe = DerpBackoff { n: n as u32 };
                let d = probe.next_delay(&mut rng);
                // Jitter is [0.5, 1.5): delay ∈ [0.5×base, 1.5×base]. (At base 0, all draws are 0.)
                assert!(
                    d >= base.mul_f64(0.5) && d <= base.mul_f64(1.5),
                    "n={n}: delay {d:?} outside [0.5,1.5)×base {base:?}"
                );
                assert!(
                    d <= DERP_BACKOFF_MAX.mul_f64(1.5),
                    "delay must respect the cap+jitter"
                );
            }
            // The advancing real backoff bumps its counter each call.
            let _ = bo.next_delay(&mut rng);
            assert!(
                base >= last_base,
                "base must be monotone non-decreasing up to the cap"
            );
            last_base = base;
        }
    }

    /// A successful (non-error) region run resets the backoff to the bottom of the schedule.
    #[test]
    fn derp_backoff_reset_returns_to_floor() {
        let mut bo = DerpBackoff::default();
        let mut rng = rand::rng();
        // Advance several steps, then reset.
        for _ in 0..5 {
            let _ = bo.next_delay(&mut rng);
        }
        bo.reset();
        // After reset, the next delay is drawn at n=0 → exactly zero (0²·10ms × jitter = 0).
        assert_eq!(
            bo.next_delay(&mut rng),
            Duration::ZERO,
            "reset must return the schedule to its zero-delay floor"
        );
    }
}

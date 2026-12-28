//! DERP relay fan-out: one underlay-transport task per DERP region from the control derp map.
//!
//! [`Multiderp`] spawns a connection task per region, keeps the home region always-on, and lets the
//! others idle out after a grace period. It also demuxes disco frames (e.g. `CallMeMaybe`) relayed
//! over DERP into the magicsock so a relay-only peer can still open a direct path, and sends back
//! the pong the magicsock seals for a disco ping relayed over DERP.
//!
//! Anti-leak: STUN server collection ([`stun_servers_from_regions`]) emits only `FixedAddr` v4
//! servers — never `UseDns` — so probing never triggers a second DNS-resolution egress path.

use core::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::{
    collections::HashMap,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use kameo::{
    actor::ActorRef,
    error::SendError,
    message::{Context, Message},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
    task::{JoinHandle, JoinSet},
};
use ts_control::DerpRegion;
use ts_dataplane::drop_oldest::{self, Stamp};
use ts_derp::RegionId;
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_magicsock::{DerpSource, MagicSock, RelayedDisco};
use ts_transport::{PeerId, UnderlayTransport, UnderlayTransportId};

use crate::{
    Env, Error,
    dataplane::{
        DataplaneActor, Intake, NewDerpTransport, UnderlayFromDataplane, UnderlayToDataplane,
    },
    derp_latency::DerpLatencyMeasurement,
    peer_tracker::{PeerDb, PeerState},
};

/// Reconnect backoff for a DERP region task, mirroring Go's `util/backoff` (the schedule magicsock
/// uses for its DERP readers): the delay grows as `n²·10ms`, is capped at [`DERP_BACKOFF_MAX`], and
/// is jittered to a uniform `[0.5×, 1.5×)` to avoid a thundering herd of clients reconnecting in
/// lock-step. `n` increments on each consecutive failure and resets to 0 once a connection works
/// (its DERP handshake completed, Go `runDerpReader`'s reset on a received frame) or the run ends
/// cleanly, so a flaky or restarting region is retried with increasing spacing instead of the old
/// flat 2 Hz storm, and one that dropped after working is retried promptly.
#[derive(Debug, Default)]
struct DerpBackoff {
    n: u32,
}

/// Cap on the DERP reconnect backoff delay (Go magicsock passes `5*time.Second` to `NewBackoff`).
const DERP_BACKOFF_MAX: Duration = Duration::from_secs(5);

impl DerpBackoff {
    /// Reset the backoff after a connection that worked, so the next failure starts from the
    /// bottom of the schedule again.
    fn reset(&mut self) {
        self.n = 0;
    }

    /// The next backoff delay, advancing the counter. `n²·10ms` capped at [`DERP_BACKOFF_MAX`], then
    /// scaled by a random factor in `[0.5, 1.5)` (matching Go's `rand.Float64()+0.5`).
    fn next_delay(&mut self, rng: &mut impl rand::RngExt) -> Duration {
        // Go counts this failure before computing the delay (util/backoff/backoff.go:82-92).
        self.n = self.n.saturating_add(1);
        // n² growth on a 10ms base, saturating so a long outage can't overflow the multiply.
        let base_ms = u64::from(self.n)
            .saturating_mul(u64::from(self.n))
            .saturating_mul(10);
        let capped = Duration::from_millis(base_ms).min(DERP_BACKOFF_MAX);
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
    /// The node key regions authenticate with: the start-up key until
    /// [`set_node_key`](Self::set_node_key) replaces it.
    keys: Arc<NodeKeyPair>,
    dataplane: ActorRef<DataplaneActor>,
    derps: HashMap<RegionId, RegionEntry>,
    /// Regions a later DERP map no longer has (Go's `SetDERPMap` closes their connections). Their
    /// tasks are parked here, out of every lookup: a parked task has closed its connection, dials
    /// nothing, and drops whatever a stale route still queues on its transport, until a map that
    /// restores the region moves the entry back with the region's current servers (review 88
    /// R2-H3). The task and its underlay transport are not torn down: the dataplane has no way yet
    /// to retire a transport (the DERP seam of design §2d.4, S3b-1/S4b). A parked task holds no
    /// connection, only its channels, and there is at most one per region id a map has named, as
    /// `derps` already allowed before.
    withdrawn: HashMap<RegionId, RegionEntry>,
    /// Cached region info from the last derp map, so a `send_disco` to a not-yet-connected
    /// region can re-enter [`Multiderp::ensure_region`] with the region's servers.
    regions: HashMap<RegionId, DerpRegion>,
    current_home_derp: Option<RegionId>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    /// Observed DERP routes: the region we last *received* a frame from each peer on. Mirrors Go
    /// magicsock's `c.derpRoute` (`wgengine/magicsock/derp.go`), whose doc says it lets a node
    /// "learn the DERP home upon getting the first connection … help nodes from a slow or
    /// misbehaving control plane." When the netmap carries no home region for a peer (common on a
    /// self-hosted control plane that omits `HomeDERP`), [`RouteUpdater`] consults this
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
    /// Broadcast signal fired on a network rebind so active DERP region tasks close connections
    /// whose local IP left the default-route interface and ping the rest (Go v1.106.0
    /// `maybeCloseDERPsOnRebind`, wgengine/magicsock/derp.go:915-942).
    rebind_check: watch::Sender<RebindSignal>,
    /// Whether the host currently has any usable network interface (`LinkState.up`), mirroring
    /// Go's `Conn.networkUp` (`wgengine/magicsock/magicsock.go:243-246`). Defaults to `true`
    /// until the network monitor or the embedder reports `LinkState { up: false }`.
    network_up: watch::Sender<Link>,
    tasks: JoinSet<()>,
}

/// The state of the host's network, from [`LinkState`](crate::control_runner::LinkState).
#[derive(Clone, Copy, Debug, PartialEq)]
struct Link {
    /// Whether any network interface is usable.
    up: bool,
    /// When the network was last lost.
    lost_at: Option<Stamp>,
    /// When the network last came back.
    back_at: Option<Stamp>,
}

impl Link {
    /// The state before anything was reported.
    const UP: Self = Self {
        up: true,
        lost_at: None,
        back_at: None,
    };

    /// Take a report. Returns whether it changed anything.
    fn update(&mut self, up: bool) -> bool {
        if self.up == up {
            return false;
        }
        self.up = up;
        let now = Some(Stamp::now());
        if up {
            self.back_at = now;
        } else {
            self.lost_at = now;
        }
        true
    }
}

/// Wait for the network to be lost or to come back, or pend forever if the sender was dropped.
async fn link_changed(rx: &mut watch::Receiver<Link>) {
    if rx.changed().await.is_err() {
        std::future::pending().await
    }
}

/// One rebind check broadcast from [`Multiderp::rebind_check`] to every active region task.
#[derive(Clone, Debug, Default)]
struct RebindSignal {
    /// When the rebind happened, `None` before the first one.
    at: Option<Stamp>,
    local_ips: Option<Vec<IpAddr>>,
}

impl RebindSignal {
    /// A rebind that happens now.
    fn now(local_ips: Option<Vec<IpAddr>>) -> Self {
        Self {
            at: Some(Stamp::now()),
            local_ips,
        }
    }
}

/// How long a surviving DERP connection gets to answer a post-rebind `Ping` before it is closed
/// (Go v1.106.0 `maybeCloseDERPsOnRebind`, wgengine/magicsock/derp.go:930).
const REBIND_PING_TIMEOUT: Duration = Duration::from_secs(3);

/// Aborts the wrapped `JoinHandle` on drop so an in-flight post-rebind ping never outlives the
/// connection or region task that spawned it.
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Wait for the next rebind signal, or pend forever if the sender was dropped, so a closed watch
/// channel never busy-spins in the session loop or short-circuits a reconnect backoff sleep.
async fn next_rebind_signal(rx: &mut watch::Receiver<RebindSignal>) -> Option<Vec<IpAddr>> {
    if rx.changed().await.is_ok() {
        rx.borrow_and_update().local_ips.clone()
    } else {
        std::future::pending().await
    }
}

/// Report whether a DERP connection bound to `local_addr` must be closed immediately on rebind
/// without waiting for a ping (Go v1.106.0 `maybeCloseDERPsOnRebind`,
/// wgengine/magicsock/derp.go:919-927).
///
/// When `okay_local_ips` is `None` or empty (interface state unavailable), returns `false` so the
/// caller falls back to the 3 s ping check instead of tearing down healthy connections.
fn should_close_immediately(
    local_addr: Option<SocketAddr>,
    okay_local_ips: Option<&[IpAddr]>,
) -> bool {
    let Some(ips) = okay_local_ips.filter(|ips| !ips.is_empty()) else {
        return false;
    };
    let Some(local_addr) = local_addr else {
        return true;
    };
    let local_ip = local_addr.ip().to_canonical();
    !ips.iter().any(|ip| ip.to_canonical() == local_ip)
}

struct RegionEntry {
    transport_id: UnderlayTransportId,
    /// The region's current configuration. The task connects with the servers here, reconnects
    /// when they change, and is parked while the region is withdrawn.
    config: watch::Sender<RegionConfig>,
    home_derp: watch::Sender<bool>,
    /// Sender for raw sealed disco frames (e.g. CallMeMaybe) to relay through this region's
    /// DERP client, keyed by the destination peer's node public key. Bounded; a dropped frame
    /// is retried on the next CallMeMaybe cadence.
    disco_tx: drop_oldest::Sender<NodePublicKey, Vec<u8>>,
    /// Whether the region has a connection as Go counts one (`activeDerp`,
    /// wgengine/magicsock/derp.go:391-437): from the moment one is wanted until it closes for lack
    /// of traffic. An attempt that failed and its backoff are part of it
    /// (wgengine/magicsock/derp.go:562-599), so only a task that waits for traffic clears this.
    connected: Arc<AtomicBool>,
}

/// The disco frames a region keeps queued while it cannot send; the oldest is dropped for a new one.
const DISCO_QUEUE_FRAMES: usize = 8;

impl Multiderp {
    /// Start the region's task, or bring a withdrawn one back, with `region`'s servers; a running
    /// task whose servers changed reconnects with the new ones. Returns whether the region was
    /// withdrawn until now, so routes through it may need refreshing.
    #[tracing::instrument(skip_all, fields(region_id = %id))]
    async fn ensure_region(
        &mut self,
        id: RegionId,
        region: &DerpRegion,
        shutdown: watch::Receiver<bool>,
    ) -> bool {
        let configure = |entry: &RegionEntry| configure_region(&entry.config, region);
        if let Some(entry) = self.derps.get(&id) {
            if configure(entry) {
                tracing::debug!("the region's servers changed; reconnecting with the new ones");
            }
            return false;
        }
        if let Some(entry) = self.withdrawn.remove(&id) {
            tracing::debug!("a withdrawn region is back in the DERP map");
            configure(&entry);
            self.derps.insert(id, entry);
            return true;
        }

        let (transport_id, up, down) = match self.dataplane.ask(NewDerpTransport).await {
            Ok(val) => val,
            Err(SendError::ActorNotRunning(..) | SendError::ActorStopped) => {
                if !*shutdown.borrow() {
                    panic!("dataplane has stopped but we're not shutting down");
                }

                return false;
            }
            // A transient mailbox-full / timeout (or handler) error must degrade a single region
            // rather than abort DERP setup for the whole node. Skip this region; it is re-attempted
            // on the next derp-map update or send_disco.
            Err(e) => {
                tracing::error!(error = %e, "multiderp: failed to set up DERP region; skipping");
                return false;
            }
        };
        let initial = RegionConfig {
            region: Some(region.clone()),
            withdrawals: 0,
            keys: self.keys.clone(),
            changed_at: None,
        };
        let spawned_after = initial.withdrawals;
        let (config_tx, config_rx) = watch::channel(initial);
        let (home_derp_tx, home_derp_rx) = watch::channel(false);
        let (disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);

        let peer_db = self.peer_db.clone();
        let direct_sock = self.direct_sock.clone();
        let observed_routes = self.observed_routes.clone();
        let connected = Arc::new(AtomicBool::new(false));
        let task_connected = connected.clone();
        let recv_error_env = Some(self.env.clone());
        let dial_env = self.env.clone();
        let rebind_check = self.rebind_check.subscribe();
        let network_up = self.network_up.subscribe();

        self.tasks.spawn(region_worker(
            id,
            RegionQueues {
                config: config_rx,
                spawned_after,
                shutdown,
                up,
                down,
                home_derp: home_derp_rx,
                disco: disco_rx,
                recv_error_env,
                rebind_check,
                network_up,
                ever_connected: false,
                redial: Redial::default(),
            },
            async move |region, keys, queues| {
                run_derp_once(
                    id,
                    region,
                    keys,
                    &queues.down,
                    &mut queues.up,
                    &mut queues.home_derp,
                    &mut queues.disco,
                    &mut queues.rebind_check,
                    &mut queues.network_up,
                    &mut queues.ever_connected,
                    &mut queues.redial,
                    &peer_db,
                    &direct_sock,
                    &observed_routes,
                    &task_connected,
                    || dial_env.prefer_ipv6(),
                    &dial_env.derp_activity,
                )
                .await
            },
        ));

        self.derps.insert(
            id,
            RegionEntry {
                transport_id,
                config: config_tx,
                home_derp: home_derp_tx,
                disco_tx,
                connected,
            },
        );
        false
    }
}

/// A region task's configuration.
#[derive(Clone, Debug, PartialEq)]
struct RegionConfig {
    /// The region's servers, `None` while the region is withdrawn.
    region: Option<DerpRegion>,
    /// How many times the region has been withdrawn. A withdrawal and the restore after it can
    /// reach the task as one change of the watch; the count is what the withdrawal leaves behind,
    /// so the task still drops what was queued before it reconnects (review 88 R3-H3).
    withdrawals: u64,
    /// The node key the region authenticates with. A change drops the connection like new servers
    /// do, and the task reconnects under the new key. It survives a withdrawal, so a restored
    /// region connects with the current key.
    keys: Arc<NodeKeyPair>,
    /// When the servers or the key last changed. What was queued before was for the old connection.
    changed_at: Option<Stamp>,
}

/// Give the region `region`'s servers, restoring it if it was withdrawn. Returns whether the
/// configuration changed.
fn configure_region(config: &watch::Sender<RegionConfig>, region: &DerpRegion) -> bool {
    config.send_if_modified(|current| {
        let changed = current.region.as_ref() != Some(region);
        if changed {
            current.region = Some(region.clone());
            current.changed_at = Some(Stamp::now());
        }
        changed
    })
}

/// Give the region `keys` to authenticate with, withdrawn or not. Returns whether they changed.
fn rekey_region(config: &watch::Sender<RegionConfig>, keys: &Arc<NodeKeyPair>) -> bool {
    config.send_if_modified(|current| {
        let changed = current.keys != *keys;
        if changed {
            current.keys = keys.clone();
            current.changed_at = Some(Stamp::now());
        }
        changed
    })
}

/// Withdraw the region: its task drops the connection and parks.
fn withdraw_region(config: &watch::Sender<RegionConfig>) {
    config.send_modify(|current| {
        current.region = None;
        current.withdrawals += 1;
    });
}

/// The channels one region's task runs on.
struct RegionQueues {
    /// The region's configuration.
    config: watch::Receiver<RegionConfig>,
    /// The withdrawal count of the configuration the task was spawned with, taken when the
    /// channel was made, not when the task first runs: a withdrawal and restore before its first
    /// poll still count (review 89 R1-H2).
    spawned_after: u64,
    shutdown: watch::Receiver<bool>,
    /// Packets the dataplane routes to the region.
    up: UnderlayFromDataplane,
    /// Packets received from the region.
    down: UnderlayToDataplane,
    /// Whether the region is this node's home, which keeps its connection up while idle.
    home_derp: watch::Receiver<bool>,
    /// Disco frames to relay through the region.
    disco: drop_oldest::Receiver<NodePublicKey, Vec<u8>>,
    /// Runtime bus used to publish [`DerpRecvError`] when a DERP dial or connection fails
    /// (Go v1.106.0 `c.ReSTUN("derp-recv-error")`, wgengine/magicsock/derp.go:586-588,
    /// derp/derphttp/derphttp_client.go:1195-1199).
    recv_error_env: Option<Env>,
    /// Broadcast signal fired on a network rebind.
    rebind_check: watch::Receiver<RebindSignal>,
    /// Whether the host currently has any usable network interface (`LinkState.up`), used to
    /// suppress ReSTUN and pause retries while the network is down (Go v1.106.0 `c.networkDown()`,
    /// wgengine/magicsock/derp.go:574-577).
    network_up: watch::Receiver<Link>,
    /// Sticky for the current `connect` run: set once any dial in this run completes a DERP
    /// handshake (which reads the server's `ServerInfo` frame; Go resets backoff on every received
    /// frame, `runDerpReader`, wgengine/magicsock/derp.go:599). Reset before each run by
    /// `region_worker`, and never cleared across inner-loop redials (rebind or inactivity close),
    /// so if an earlier connection in this run worked and a later redial fails, `region_worker`
    /// still resets the reconnect backoff to the bottom of the schedule.
    ever_connected: bool,
    /// What decides when the region is dialed again.
    redial: Redial,
}

impl RegionQueues {
    /// Forget that the region was in use before `event`, which closed it on purpose as Go does
    /// (`closeDerpLocked`), so only home, or a send after `event`, dials it again. What was queued
    /// before for a region that is not home goes with it.
    fn forget_use_before(&mut self, event: Option<Stamp>) {
        let Some(event) = event else { return };
        if !*self.home_derp.borrow() {
            self.up.discard_queued_before(event);
            self.disco.discard_before(event);
        }
        self.redial.forget_before(event);
    }

    /// Forget the sends from before the network was last lost: Go closes every region then, and
    /// only home, or a new send, dials again (`SetNetworkUp`,
    /// `wgengine/magicsock/magicsock.go:2841-2859`).
    fn forget_use_before_network_loss(&mut self) {
        let Some(lost_at) = self.network_up.borrow().lost_at else {
            return;
        };
        self.up.discard_queued_before(lost_at);
        self.disco.discard_before(lost_at);
        self.redial.forget_before(lost_at);
    }
}

/// Wait until something queued after `after` (anything, if `None`) waits to be sent through the
/// region, or until the dataplane is gone.
async fn queued_after(
    up: &mut UnderlayFromDataplane,
    disco: &mut drop_oldest::Receiver<NodePublicKey, Vec<u8>>,
    after: Option<Stamp>,
) {
    tokio::select! {
        _ = up.queued_after(after) => {}
        true = disco.queued_after(after) => {}
    }
}

/// What decides when a region is dialed again.
#[derive(Debug, Default)]
struct Redial {
    /// When this node last sent something through the region: Go's `activeDerp.lastWrite`
    /// (`wgengine/magicsock/derp.go:413-430`), the time a packet was queued, not the time it was
    /// taken from the queue. It outlives a failed dial or a lost connection, so a region that is
    /// not home keeps redialing until [`DERP_INACTIVE_CLEANUP`] has passed since. `None` when no
    /// connection is wanted: nothing was sent yet, or the last one was closed on purpose (idle, a
    /// rebind, a configuration change) or with the network, which in Go forgets the region.
    last_write: Option<Stamp>,
    /// When the last dial started.
    last_dial: Option<Stamp>,
    /// When the last dial connected, `None` if it did not.
    connected_at: Option<tokio::time::Instant>,
}

impl Redial {
    /// Something was sent through the region, queued at `at`.
    fn wrote(&mut self, at: Stamp) {
        self.last_write = self.last_write.max(Some(at));
    }

    /// Forget a send from before `event`.
    fn forget_before(&mut self, event: Stamp) {
        self.last_write = self.last_write.filter(|at| *at >= event);
    }

    /// Whether the region was sent through within [`DERP_INACTIVE_CLEANUP`].
    fn in_use(&self) -> bool {
        self.last_write.is_some_and(|at| !expired(at))
    }
}

/// When the newest frame for the region was queued, sent or not: Go's `activeDerp.lastWrite`, which
/// a send sets before the frame waits for the writer (`wgengine/magicsock/derp.go:363,378`).
fn last_queued(
    redial: &Redial,
    from_dataplane: &UnderlayFromDataplane,
    disco_rx: &drop_oldest::Receiver<NodePublicKey, Vec<u8>>,
) -> Option<Stamp> {
    redial
        .last_write
        .max(from_dataplane.newest_queued())
        .max(disco_rx.newest())
}

/// Whether something queued at `at` has waited too long to be sent, or to keep a region in use.
fn expired(at: Stamp) -> bool {
    at.at.elapsed() >= DERP_INACTIVE_CLEANUP
}

/// The least time between two dials of a region when a send, or the loss of a connection that
/// worked, asks for the next one.
///
/// Go has no such floor. A send dials at once (`derp/derphttp/derphttp_client.go:1008-1015`), and a
/// connection that worked starts the backoff over, so a server that closes right after the handshake
/// is dialed about a hundred times a second.
const DERP_REDIAL_FLOOR: Duration = Duration::from_millis(500);

/// How long a region that is not home keeps its connection, or keeps redialing, after the last
/// send through it (Go `derpInactiveCleanupTime`, `wgengine/magicsock/derp.go:1077-1080`).
///
/// A shorter value tears down and redials a relay that carries bursty traffic (idle SSH,
/// heartbeats), which delays the next packet and differs on the wire from a stock client.
const DERP_INACTIVE_CLEANUP: Duration = Duration::from_secs(60);

/// One region's task: runs `connect` (one connection's lifetime, [`run_derp_once`]) with the
/// region's current servers, reconnecting with backoff, until shutdown or until the dataplane goes.
///
/// A change of servers drops the connection and reconnects with the new ones. A withdrawal drops
/// the connection and parks the task: it dials nothing, and drops every packet and disco frame
/// queued for the region, so a route that still names the region's transport carries no traffic,
/// until the region is restored (review 88 R2-H3). A restored task first drops whatever is still
/// queued, so nothing routed to the region while it was withdrawn goes out on the new connection,
/// however soon the restore followed (review 88 R3-H3); a packet routed after the restore but
/// before the task ran is dropped with them, as a lost packet. A configuration change also cuts a
/// reconnect backoff short.
async fn region_worker(
    id: RegionId,
    mut queues: RegionQueues,
    mut connect: impl AsyncFnMut(
        &DerpRegion,
        &NodeKeyPair,
        &mut RegionQueues,
    ) -> Result<(), ts_derp::Error>,
) {
    let mut backoff = DerpBackoff::default();
    // The withdrawals counted when the task last connected, or was spawned.
    let mut connected_after = queues.spawned_after;
    while !*queues.shutdown.borrow() {
        let current = queues.config.borrow_and_update().clone();
        if current.region.is_some() && current.withdrawals != connected_after {
            // Withdrawn since the last connection, and restored, perhaps in the same change: the
            // traffic queued meanwhile was routed to a withdrawn region.
            // What is queued now, no more: the drain cannot be held by a busy producer.
            let packets = queues.up.discard_queued();
            let frames = queues.disco.discard_all();
            tracing::debug!(
                region_id = %id,
                packets,
                frames,
                "a restored DERP region drops what was queued while it was withdrawn"
            );
            connected_after = current.withdrawals;
        }
        let Some(region) = current.region else {
            tokio::select! {
                biased;
                _ = queues.shutdown.changed() => break,
                changed = queues.config.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    backoff.reset();
                }
                packets = queues.up.recv() => {
                    let Some((peer, _)) = packets else {
                        break;
                    };
                    tracing::trace!(region_id = %id, ?peer, "dropping a packet for a withdrawn DERP region");
                }
                frame = queues.disco.recv() => {
                    if frame.is_none() {
                        break;
                    }
                    tracing::trace!(region_id = %id, "dropping a disco frame for a withdrawn DERP region");
                }
            }
            continue;
        };

        // A changed region that is not home waits for its next send, as Go forgets a redefined
        // region and, on a new key, every region. That send may already be queued.
        queues.forget_use_before(current.changed_at);
        queues.forget_use_before_network_loss();
        let mut config = queues.config.clone();
        let mut shutdown = queues.shutdown.clone();
        queues.ever_connected = false;
        // A withdrawal or a change of servers takes effect before any traffic queued with it.
        let ret = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            changed = config.changed() => {
                if changed.is_err() {
                    break;
                }
                // Withdrawn or given new servers: drop this connection and start again from the
                // current configuration.
                backoff.reset();
                continue;
            }
            ret = connect(&region, &current.keys, &mut queues) => ret,
        };
        match ret {
            // A clean return (e.g. the connection closed without error) resets the backoff so the
            // next failure starts from the bottom of the schedule.
            Ok(()) => backoff.reset(),
            // On error, wait a jittered, n²-growing delay (capped at 5s) before reconnecting — Go
            // magicsock's `util/backoff` schedule — rather than the old flat 500ms, which hammered
            // a down/restarting region at a steady 2 Hz. A run whose connection worked before it
            // failed starts that schedule again from the bottom, as Go does.
            Err(e) => {
                if queues.ever_connected {
                    backoff.reset();
                }
                // Go v1.106.0 `runDerpReader` (wgengine/magicsock/derp.go:571-588) skips ReSTUN
                // in exactly three cases before calling `c.ReSTUN("derp-recv-error")`:
                // 1. `err == derphttp.ErrClientClosed` (client/underlay channels closed);
                // 2. `c.networkDown()` (`LinkState { up: false }`);
                // 3. `ctx.Done()` (shutdown or concurrent region config change / withdrawal).
                if queues.up.is_closed() || queues.down.is_closed() {
                    tracing::warn!(region_id = %id, "underlay channel closed; skipping ReSTUN");
                    break;
                }
                if *queues.shutdown.borrow() {
                    break;
                }
                if queues.config.has_changed().unwrap_or(true) {
                    backoff.reset();
                    continue;
                }
                if !queues.network_up.borrow().up {
                    tracing::debug!(
                        error = %e,
                        region_id = %id,
                        "derp error while network is down; skipping ReSTUN until link returns",
                    );
                    backoff.reset();
                    // Unlike Go — where `runDerpReader` returns for good (derp.go:574-577),
                    // `SetNetworkUp(false)` closes every DERP connection, and `SetNetworkUp(true)`
                    // reconnects only home while other regions wait for a write
                    // (magicsock.go:2841-2859) — ours pauses the region worker until `LinkState`
                    // reports the link up (draining queued packets like Go's `derp.go:340`) and
                    // leaves any already-healthy connection open while the link is reported down.
                    // As in Go, a region that is not home then waits for a new send.
                    queues.redial.last_write = None;
                    let mut exit = false;
                    while !queues.network_up.borrow_and_update().up {
                        tokio::select! {
                            biased;
                            _ = queues.shutdown.changed() => {
                                exit = true;
                                break;
                            }
                            changed = queues.config.changed() => {
                                if changed.is_err() {
                                    exit = true;
                                }
                                break;
                            }
                            changed = queues.network_up.changed() => {
                                if changed.is_err() {
                                    exit = true;
                                    break;
                                }
                            }
                            packets = queues.up.recv() => {
                                let Some((peer, _)) = packets else {
                                    exit = true;
                                    break;
                                };
                                tracing::trace!(region_id = %id, ?peer, "dropping a packet while network is down");
                            }
                            frame = queues.disco.recv() => {
                                if frame.is_none() {
                                    exit = true;
                                    break;
                                }
                                tracing::trace!(region_id = %id, "dropping a disco frame while network is down");
                            }
                        }
                    }
                    if exit {
                        break;
                    }
                    // The select above looks at the link first, so what was queued just before the
                    // link came back is still here.
                    if let Some(back_at) = queues.network_up.borrow().back_at {
                        queues.up.discard_queued_before(back_at);
                        queues.disco.discard_before(back_at);
                    }
                    continue;
                }
                // A failed DERP dial or a broken DERP connection may mean our network conditions
                // changed: ask DirectManager for a ReSTUN + latency re-measure (Go v1.106.0
                // derp/derphttp/derphttp_client.go:1195-1199, wgengine/magicsock/derp.go:586-588).
                // Do not clear `derp_activity`: Go keeps the home region for 8 s after its last
                // received frame so a brief blip does not churn the home relay
                // (`health/health.go:808-827`, `net/netcheck/netcheck.go:1487-1522`).
                if let Some(env) = &queues.recv_error_env
                    && let Err(pub_err) = env.publish(DerpRecvError { region: id }).await
                {
                    tracing::trace!(
                        error = %pub_err,
                        region_id = %id,
                        "publishing derp receive error for ReSTUN",
                    );
                }
                let now = tokio::time::Instant::now();
                let last_dial = queues.redial.last_dial.unwrap_or_else(Stamp::now);
                let connected_at = queues.redial.connected_at;
                let floor = connected_at.unwrap_or(last_dial.at) + DERP_REDIAL_FLOOR;
                let mut retry_at = now + backoff.next_delay(&mut rand::rng());
                if connected_at.is_some() {
                    retry_at = retry_at.max(floor);
                }
                let delay = retry_at.duration_since(now);
                tracing::error!(
                    error = %e,
                    region_id = %id,
                    backoff_ms = delay.as_millis() as u64,
                    "running derp client",
                );
                tokio::select! {
                    _ = queues.shutdown.changed() => break,
                    // A withdrawal or new servers: act on them now, not after the backoff.
                    changed = queues.config.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        backoff.reset();
                    }
                    // A network rebind: reset backoff and redial at once rather than waiting out
                    // failures accumulated on the old network. Only home redials: Go closes a
                    // region with no local address and reconnects it only if it is home
                    // (`maybeCloseDERPsOnRebind`, wgengine/magicsock/derp.go:915-956).
                    _ = next_rebind_signal(&mut queues.rebind_check) => {
                        let rebound_at = queues.rebind_check.borrow().at;
                        queues.forget_use_before(rebound_at);
                        backoff.reset();
                    }
                    // The network was lost, so the next turn forgets the sends from before, or it
                    // is back.
                    _ = link_changed(&mut queues.network_up) => backoff.reset(),
                    // A new send dials at once in Go, whatever the backoff.
                    _ = async {
                        queued_after(&mut queues.up, &mut queues.disco, Some(last_dial)).await;
                        tokio::time::sleep_until(floor).await;
                    } => {}
                    _ = tokio::time::sleep_until(retry_at) => {}
                }
            }
        }

        if queues.up.is_closed() {
            tracing::warn!(region_id = %id, "underlay up channel closed!");
            break;
        }

        if queues.down.is_closed() {
            tracing::warn!(region_id = %id, "underlay down channel closed!");
            break;
        }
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
    /// geo-close / same-tailnet deployment — even when a self-hosted control plane omits the
    /// peer's `HomeDERP`. If the peer is not connected to that region the DERP server simply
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

    /// The short region code (e.g. `"nyc"`, `"lhr"`) for DERP region `id` from the last DERP map,
    /// as Go's `Conn.derpRegionCodeLocked` reports in `PingResult.DERPRegionCode`
    /// (`wgengine/magicsock/magicsock.go:1239-1241`).
    #[message]
    pub fn region_code(&self, id: RegionId) -> Option<String> {
        self.regions.get(&id).map(|reg| reg.info.code.clone())
    }

    /// How many DERP connections there are (Go `Conn.DERPs`, wgengine/magicsock/derp.go:1043-1049):
    /// the home region's and every other region's from its dial until it closes, also between two
    /// attempts to reach them.
    #[message]
    pub fn live_connections(&self) -> usize {
        self.derps
            .values()
            .filter(|entry| *entry.home_derp.borrow() || entry.connected.load(Ordering::Relaxed))
            .count()
    }

    /// v4 STUN server addresses from the current derp map, for leak-safe single-socket STUN.
    /// Only FixedAddr v4 STUN nodes are returned; UseDns nodes are skipped (resolving them
    /// would be a second egress / DNS-leak path). May be empty (then we fall back to pong-harvest).
    #[message]
    pub fn stun_servers_v4(&self) -> (Vec<SocketAddr>,) {
        (stun_servers_from_regions(self.regions.values()),)
    }

    /// Switch every region to authenticate with `keys` (the DERP step of a node-key handoff, Go
    /// `Conn.SetPrivateKey`): the key is stored for regions started later, and written to every
    /// region's configuration, withdrawn ones included. Each running task drops its connection at its
    /// next poll and reconnects under the new key; nothing is joined, so this replies before the old
    /// writers have stopped, and the transports keep their ids.
    #[message]
    pub fn set_node_key(&mut self, keys: Arc<NodeKeyPair>) {
        self.keys = keys;
        for entry in self.derps.values().chain(self.withdrawn.values()) {
            rekey_region(&entry.config, &self.keys);
        }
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
    /// a warning. A full per-region queue drops its oldest frame; it is retried on the next cadence.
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

        match entry.disco_tx.send((peer, vec![frame])) {
            Ok(0) => {}
            Ok(_) => {
                tracing::trace!(region_id = %region, "disco relay queue full, dropped its oldest frame");
            }
            Err(_) => {
                tracing::trace!(region_id = %region, "disco relay queue closed, dropping frame");
            }
        }
    }

    /// Check every active DERP connection after a network rebind (Go v1.106.0
    /// `maybeCloseDERPsOnRebind`, wgengine/magicsock/derp.go:915-942).
    ///
    /// When `local_ips` is `Some` and non-empty, connections whose local TCP IP is missing or not
    /// in `local_ips` are closed immediately (the home region redials at once) and surviving
    /// connections are probed with a 3 s DERP ping. When `local_ips` is `None` or empty, every
    /// active connection is probed with a 3 s DERP ping and closed if it does not answer.
    #[message]
    pub fn rebind_check(&self, local_ips: Option<Vec<IpAddr>>) {
        self.rebind_check
            .send_modify(|sig| *sig = RebindSignal::now(local_ips));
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

/// Remove the observed DERP route for `peer` iff it currently points at `region` (Go v1.106.0
/// `removeDerpPeerRoute`, wgengine/magicsock/derp.go:53-60).
///
/// Leaving entries for other regions untouched ensures a late `PeerGone` from a peer's previous
/// region cannot clobber a newer observed route on another region.
fn remove_observed_route(
    routes: &RwLock<HashMap<PeerId, RegionId>>,
    peer: PeerId,
    region: RegionId,
) -> bool {
    let mut guard = poisoned_write(routes);
    if guard.get(&peer) == Some(&region) {
        guard.remove(&peer);
        true
    } else {
        false
    }
}

/// Resolve a DERP peer's node public key to its current netmap [`PeerId`].
fn peer_id_for_node_key(
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    key: NodePublicKey,
) -> Option<PeerId> {
    ts_transport::PeerLookup::<NodePublicKey, PeerId>::lookup_key(&PeerDbLookup(peer_db), key)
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
#[cfg(test)]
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

/// Wait until a connection is wanted: at once for the home region, which stays up, and for one
/// sent through within [`DERP_INACTIVE_CLEANUP`], else for the first packets or disco frames to
/// relay. Go dials the home region when it rekeys (`startDerpHomeConnectLocked`) and the others on
/// their next send, and then redials either after a failure for as long as the region is in
/// `activeDerp` (`runDerpReader`, `wgengine/magicsock/derp.go:535-600`).
///
/// What is queued counts from the time it was queued. It stays queued for the connection, unless it
/// is older than that window. While the network is down nothing is dialed and what is queued is
/// dropped, as Go refuses the sends (`derpWriteChanForRegion`,
/// `wgengine/magicsock/derp.go:339-342`).
///
/// `connected` says that a connection is wanted: it is cleared only while this waits. Also returns
/// when the dataplane is gone.
async fn wait_to_dial(
    home_derp_rx: &mut watch::Receiver<bool>,
    from_dataplane: &mut UnderlayFromDataplane,
    disco_rx: &mut drop_oldest::Receiver<NodePublicKey, Vec<u8>>,
    network_up: &mut watch::Receiver<Link>,
    redial: &mut Redial,
    connected: &AtomicBool,
) {
    tracing::trace!("waiting for packet activity or for this to become home derp");
    loop {
        let link = *network_up.borrow_and_update();
        if link.up {
            // The network can be back before this runs. What was queued without it is still refused.
            if let Some(back_at) = link.back_at {
                from_dataplane.discard_queued_before(back_at);
                disco_rx.discard_before(back_at);
            }
            discard_expired(from_dataplane, disco_rx);
            from_dataplane.note_queued(redial.last_dial);
            if let Some(at) = from_dataplane.newest_queued().max(disco_rx.newest()) {
                redial.wrote(at);
            }
            if *home_derp_rx.borrow_and_update() || redial.in_use() {
                break;
            }
        } else {
            from_dataplane.discard_queued();
            disco_rx.discard_all();
            redial.last_write = None;
        }
        if from_dataplane.is_closed() {
            break;
        }
        connected.store(false, Ordering::Relaxed);
        tokio::select! {
            _ = home_derp_rx.changed() => {
                tracing::trace!(is_home_derp = *home_derp_rx.borrow());
            }
            _ = link_changed(network_up) => {}
            _ = queued_after(from_dataplane, disco_rx, None) => {}
        }
    }
    connected.store(true, Ordering::Relaxed);
    let now = Stamp::now();
    // Go stamps a region when it starts it, home included.
    redial.last_write.get_or_insert(now);
    redial.last_dial = Some(now);
    redial.connected_at = None;
}

/// Drop what has waited too long to be sent.
fn discard_expired(
    from_dataplane: &mut UnderlayFromDataplane,
    disco_rx: &mut drop_oldest::Receiver<NodePublicKey, Vec<u8>>,
) {
    from_dataplane.discard_queued_older(DERP_INACTIVE_CLEANUP);
    disco_rx.discard_older(DERP_INACTIVE_CLEANUP);
}

#[tracing::instrument(skip_all, fields(region_id = %id), name = "derp runner")]
#[allow(clippy::too_many_arguments)]
async fn run_derp_once(
    id: RegionId,
    region: &DerpRegion,
    keys: &NodeKeyPair,
    to_dataplane: &UnderlayToDataplane,
    from_dataplane: &mut UnderlayFromDataplane,
    home_derp_rx: &mut watch::Receiver<bool>,
    disco_rx: &mut drop_oldest::Receiver<NodePublicKey, Vec<u8>>,
    rebind_check: &mut watch::Receiver<RebindSignal>,
    network_up: &mut watch::Receiver<Link>,
    ever_connected: &mut bool,
    redial: &mut Redial,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    direct_sock: &RwLock<Option<Arc<MagicSock>>>,
    observed_routes: &RwLock<HashMap<PeerId, RegionId>>,
    connected: &AtomicBool,
    mut prefer_ipv6: impl FnMut() -> bool,
    activity: &crate::derp_latency::DerpActivity,
) -> Result<(), ts_derp::Error> {
    run_derp_once_with(
        id,
        to_dataplane,
        from_dataplane,
        home_derp_rx,
        disco_rx,
        rebind_check,
        network_up,
        ever_connected,
        redial,
        peer_db,
        direct_sock,
        observed_routes,
        connected,
        // Evaluate `prefer_ipv6` freshly on every dial attempt, matching Go v1.106.0
        // `derpAddrFamSelector.PreferIPv6` (wgengine/magicsock/derp.go:424,1070-1075,
        // derp/derphttp/derphttp_client.go:855).
        || {
            let dial =
                ts_derp::DefaultClient::connect_prefer_ipv6(&region.servers, keys, prefer_ipv6());
            async move {
                let client = dial.await?;
                activity.connected(id, client.last_frame());
                Ok(client)
            }
        },
    )
    .await
}

/// Minimal session surface [`run_derp_once_with`] needs on top of [`UnderlayTransport`], so tests
/// can substitute an offline fake DERP client without a real TCP/TLS server.
trait DerpSession:
    UnderlayTransport<PeerKey = NodePublicKey, Error = ts_derp::Error> + Send + Sync + 'static
{
    fn local_addr(&self) -> Option<SocketAddr>;
    fn ping(&self, timeout: Duration) -> impl Future<Output = Result<(), ts_derp::Error>> + Send;
    fn note_preferred(
        &self,
        preferred: bool,
    ) -> impl Future<Output = Result<(), ts_derp::Error>> + Send;
    fn recv_event(&self)
    -> impl Future<Output = Result<ts_derp::RecvEvent, ts_derp::Error>> + Send;
    fn send_one(
        &self,
        node_key: NodePublicKey,
        msg: &[u8],
    ) -> impl Future<Output = Result<(), ts_derp::Error>> + Send;
    fn send_pong(
        &self,
        payload: [u8; 8],
    ) -> impl Future<Output = Result<(), ts_derp::Error>> + Send;
}

impl<Io> DerpSession for ts_derp::Client<Io>
where
    Io: AsyncRead + AsyncWrite + Send + 'static,
{
    fn local_addr(&self) -> Option<SocketAddr> {
        ts_derp::Client::local_addr(self)
    }

    fn ping(&self, timeout: Duration) -> impl Future<Output = Result<(), ts_derp::Error>> + Send {
        ts_derp::Client::ping(self, timeout)
    }

    fn note_preferred(
        &self,
        preferred: bool,
    ) -> impl Future<Output = Result<(), ts_derp::Error>> + Send {
        ts_derp::Client::note_preferred(self, preferred)
    }

    fn recv_event(
        &self,
    ) -> impl Future<Output = Result<ts_derp::RecvEvent, ts_derp::Error>> + Send {
        ts_derp::Client::recv_event(self)
    }

    fn send_one(
        &self,
        node_key: NodePublicKey,
        msg: &[u8],
    ) -> impl Future<Output = Result<(), ts_derp::Error>> + Send {
        ts_derp::Client::send_one(self, node_key, msg)
    }

    fn send_pong(
        &self,
        payload: [u8; 8],
    ) -> impl Future<Output = Result<(), ts_derp::Error>> + Send {
        ts_derp::Client::send_pong(self, payload)
    }
}

/// How many relayed disco pong replies wait on one connection. When it is full, the oldest one goes,
/// whoever it is for, as in Go's queue of the region (`wgengine/magicsock/derp.go:329`,
/// `wgengine/magicsock/magicsock.go:1772-1793`).
const DERP_REPLY_QUEUE: usize = 32;

/// How many pings of the server wait for their answer while a write is stuck. Go answers each one,
/// with no limit (`wgengine/magicsock/derp.go:640-648`). This limit is not reached in practice: a
/// server sends something to an idle client about once a minute (`derp/derp.go:41-44`), and a stuck
/// write ends after [`DERP_WRITE_TIMEOUT`]. Go's own server sends keep-alives for that, no pings.
const DERP_PONG_QUEUE: usize = 32;

/// Maximum time a single DERP write may block before the writer task fails the connection so it
/// can be closed and redialled even if the server keeps sending KeepAlive frames. A connection
/// whose write timed out is never reused (avoiding partial frames on a live stream).
const DERP_WRITE_TIMEOUT: Duration = Duration::from_secs(120);

/// Outbound work handed from the region loop to its dedicated writer task, one item in flight at a
/// time so unsent packets and disco frames remain in the existing drop-oldest queues across stalls
/// and reconnects (Go `wgengine/magicsock/magicsock.go:1773`, `derp.go:683-709`).
enum DerpWriteCmd {
    Packets(Stamp, NodePublicKey, Vec<ts_packet::PacketMut>),
    Disco(Stamp, NodePublicKey, Vec<Vec<u8>>),
}

async fn write_with_timeout(
    fut: impl Future<Output = Result<(), ts_derp::Error>>,
) -> Result<(), ts_derp::Error> {
    tokio::time::timeout(DERP_WRITE_TIMEOUT, fut)
        .await
        .map_err(|_| {
            ts_derp::Error::IoFailure(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "DERP write timed out",
            ))
        })?
}

#[allow(clippy::too_many_arguments)]
async fn run_derp_once_with<C, Fut>(
    id: RegionId,
    to_dataplane: &UnderlayToDataplane,
    from_dataplane: &mut UnderlayFromDataplane,
    home_derp_rx: &mut watch::Receiver<bool>,
    disco_rx: &mut drop_oldest::Receiver<NodePublicKey, Vec<u8>>,
    rebind_check: &mut watch::Receiver<RebindSignal>,
    network_up: &mut watch::Receiver<Link>,
    ever_connected: &mut bool,
    redial: &mut Redial,
    peer_db: &RwLock<Option<Arc<PeerDb>>>,
    direct_sock: &RwLock<Option<Arc<MagicSock>>>,
    observed_routes: &RwLock<HashMap<PeerId, RegionId>>,
    connected: &AtomicBool,
    mut dial: impl FnMut() -> Fut,
) -> Result<(), ts_derp::Error>
where
    C: DerpSession,
    Fut: Future<Output = Result<C, ts_derp::Error>>,
{
    loop {
        wait_to_dial(
            home_derp_rx,
            from_dataplane,
            disco_rx,
            network_up,
            redial,
            connected,
        )
        .await;
        if from_dataplane.is_closed() {
            return Ok(());
        }

        // Mark the last rebind as seen before dialing: a rebind that arrives *during*
        // the dial will still fire `rebind_check.changed()` once we enter the session loop so a
        // socket opened on the old interface is checked right away, whereas an earlier rebind
        // while parked in `wait_to_dial` does not trigger a spurious check on a fresh connection.
        drop(rebind_check.borrow_and_update());

        tracing::trace!("establishing derp connection");

        // Hold the client in an `Arc` so reads, the dedicated writer task (Go `runDerpReader` +
        // `runDerpWriter`), and post-rebind pings can run concurrently without a stalled write
        // blocking the 120 s read deadline or rebind handling.
        let client = Arc::new(dial().await?);
        // The handshake read the server's first frame: this run worked, so the next failure backs
        // off from the bottom of the schedule even if a later inner-loop redial fails (Go
        // derp.go:599).
        *ever_connected = true;
        redial.connected_at = Some(tokio::time::Instant::now());
        let mut is_home = *home_derp_rx.borrow_and_update();

        // Dedicated writer task aborted automatically on drop (whether this function exits on
        // read timeout, rebind close, writer error, or shutdown cancellation).
        //
        // At most one packet/disco batch is in flight to the writer task (`writer_ready`); all
        // remaining outbound frames stay in `from_dataplane` and `disco_rx`, which drop the oldest
        // under backpressure and survive reconnects. `NotePreferred` has a `watch` slot and the
        // answers to server pings a short queue, so neither blocks the read loop or waits behind
        // data.
        let (preferred_tx, mut preferred_rx) = watch::channel(is_home.then_some(true));
        let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<[u8; 8]>(DERP_PONG_QUEUE);
        let (writer_tx, mut writer_rx) = tokio::sync::mpsc::channel::<DerpWriteCmd>(1);
        let (done_tx, mut done_rx) = tokio::sync::mpsc::channel::<()>(1);
        let writer_client = client.clone();
        let mut writer_task = AbortOnDrop(tokio::spawn(async move {
            // Go v1.106.0 derp/derphttp/derphttp_client.go:482-487,643-648:
            // inform the server right after handshake when this region is our preferred home.
            let initial_pref = *preferred_rx.borrow_and_update();
            if let Some(pref) = initial_pref {
                write_with_timeout(writer_client.note_preferred(pref)).await?;
            }
            loop {
                tokio::select! {
                    biased;
                    changed = preferred_rx.changed() => {
                        if changed.is_err() {
                            return Ok(());
                        }
                        let next_pref = *preferred_rx.borrow_and_update();
                        if let Some(pref) = next_pref {
                            write_with_timeout(writer_client.note_preferred(pref)).await?;
                        }
                    }
                    payload = pong_rx.recv() => {
                        let Some(payload) = payload else {
                            return Ok(());
                        };
                        write_with_timeout(writer_client.send_pong(payload)).await?;
                    }
                    cmd = writer_rx.recv() => {
                        let Some(cmd) = cmd else {
                            return Ok(());
                        };
                        match cmd {
                            DerpWriteCmd::Packets(at, key, pkts) => {
                                if !expired(at) {
                                    write_with_timeout(writer_client.send([(key, pkts)])).await?;
                                }
                            }
                            DerpWriteCmd::Disco(at, key, frames) => {
                                if !expired(at) {
                                    for frame in frames {
                                        write_with_timeout(writer_client.send_one(key, &frame)).await?;
                                    }
                                }
                            }
                        }
                        let _ = done_tx.try_send(());
                    }
                }
            }
        }));
        let mut writer_ready = true;
        let mut write_turn = WriteTurn::Data;
        let mut pending_replies = ReplyQueue::default();

        let mut intake = Intake::new(to_dataplane.clone());
        let mut rebind_ping: Option<AbortOnDrop<Result<(), ts_derp::Error>>> = None;
        let mut rebind_ping_needed = false;

        loop {
            let span = tracing::trace_span!("derp_loop");

            // Only sends count, as in Go's `cleanStaleDerp`: what a peer sends us through a region
            // does not keep this node connected to it (wgengine/magicsock/derp.go:997-1027).
            // The handshake can take that long too: then this closes at once, unless something newer
            // is queued.
            let has_reply = !pending_replies.is_empty();
            let has_disco = disco_rx.newest().is_some();
            let has_data = from_dataplane.newest_queued().is_some();
            // As in Go, the time counts from when a frame was queued, also for one that waits
            // behind a stuck write: the region closes then, and does not wait for the write.
            let inactivity_timeout = last_queued(redial, from_dataplane, disco_rx)
                .filter(|_| !*home_derp_rx.borrow())
                .map(|at| at.at + DERP_INACTIVE_CLEANUP);

            let allow_reply = writer_ready
                && allow_write(WriteTurn::Reply, write_turn, has_reply, has_disco, has_data);
            let allow_disco = writer_ready
                && allow_write(WriteTurn::Disco, write_turn, has_reply, has_disco, has_data);
            let allow_data = writer_ready
                && allow_write(WriteTurn::Data, write_turn, has_reply, has_disco, has_data);

            tokio::select! {
                // While the dataplane has no room this reads nothing, so the server and its TCP
                // connection hold what comes, control frames included, as in Go
                // (wgengine/magicsock/derp.go:629-639). Everything else here goes on.
                event = intake.read(client.recv_event()) => {
                    let Some(event) = event else {
                        tracing::error!(parent: &span, "underlay receive channel closed");
                        break;
                    };
                    match event? {
                        ts_derp::RecvEvent::PeerGone { peer, reason } => {
                            // Go v1.106.0 wgengine/magicsock/derp.go:652-666: log according to
                            // reason and remove any observed route for this peer on this region.
                            match reason {
                                ts_derp::frame::PeerGoneReason::Disconnected => {
                                    tracing::debug!(
                                        parent: &span,
                                        %peer,
                                        "peer disconnected from derp server"
                                    );
                                }
                                ts_derp::frame::PeerGoneReason::NotHere => {
                                    tracing::info!(
                                        parent: &span,
                                        %peer,
                                        "derp server does not know about peer, removing route"
                                    );
                                }
                                other => {
                                    tracing::warn!(
                                        parent: &span,
                                        %peer,
                                        reason = %other,
                                        "unexpected peer-gone reason from derp server, removing route"
                                    );
                                }
                            }
                            if let Some(peer_id) = peer_id_for_node_key(peer_db, peer)
                                && remove_observed_route(observed_routes, peer_id, id)
                            {
                                tracing::debug!(
                                    parent: &span,
                                    %peer_id,
                                    region_id = %id,
                                    "removed observed derp route after PeerGone"
                                );
                            }
                        }
                        ts_derp::RecvEvent::Ping(payload) => {
                            // Best effort, as in Go (wgengine/magicsock/derp.go:640-648).
                            if pong_tx.try_send(payload).is_err() {
                                tracing::debug!(parent: &span, "too many server pings to answer");
                            }
                        }
                        ts_derp::RecvEvent::Packet(derp_node_src, pkt) => {
                            let Some(peer_id) = peer_id_for_node_key(peer_db, derp_node_src) else {
                                continue;
                            };

                            // Observed-route learning (Go `derpRoute` parity): a frame reached us
                            // from this peer on region `id`, so the peer is listening there.
                            // Record it (any frame counts — disco or WG data) so
                            // [`Multiderp::region_for_peer`] can relay back to a peer whose netmap
                            // home region we never learned. The helper writes only on an actual
                            // change, to avoid churning the lock on every batch.
                            if record_observed_route(observed_routes, peer_id, id) {
                                tracing::trace!(parent: &span, %peer_id, region_id = %id, "learned observed derp route for peer");
                            }

                            // Inbound disco-over-DERP demux (npts-C2). Route disco frames into the
                            // magicsock so it can learn candidate endpoints and open a direct path;
                            // everything else goes to the dataplane unchanged.
                            let sock = poisoned_read(direct_sock).clone();
                            let src = DerpSource {
                                node_key: derp_node_src,
                                region_id: id.0.get(),
                            };
                            let RelayedDemux { data, replies } =
                                demux_relayed_disco([pkt], sock.as_deref(), src).await;

                            // Replies (pongs to relayed pings) go back on this region's connection,
                            // the one the ping arrived on — upstream answers on the same DERP address.
                            for (to, frame) in replies {
                                tracing::trace!(parent: &span, %peer_id, "relaying disco reply over derp");
                                let now = Stamp::now();
                                redial.wrote(now);
                                pending_replies.push(now, to, frame);
                            }

                            if data.is_empty() {
                                continue;
                            }

                            tracing::trace!(parent: &span, %peer_id, len = data.len(), "packet from derp server");

                            if !intake.push((peer_id, None, data)) {
                                tracing::error!(parent: &span, "underlay receive channel closed");
                                break;
                            }
                        }
                    }
                },

                done = done_rx.recv(), if !writer_ready => {
                    if done.is_some() {
                        writer_ready = true;
                    }
                },

                () = std::future::ready(()), if allow_reply => {
                    if let Some((at, to, frame)) = pending_replies.pop()
                        && !expired(at)
                    {
                        writer_ready = false;
                        write_turn = WriteTurn::Reply.next();
                        drop(writer_tx.try_send(DerpWriteCmd::Disco(at, to, vec![frame])));
                    }
                },

                disco = disco_rx.recv_queued(), if allow_disco => {
                    let Some((at, (node_key, frames))) = disco else {
                        tracing::warn!(parent: &span, "disco relay queue closed");
                        break;
                    };

                    if expired(at) {
                        continue;
                    }
                    tracing::trace!(parent: &span, "relaying disco frame over derp");
                    redial.wrote(at);
                    writer_ready = false;
                    write_turn = WriteTurn::Disco.next();
                    drop(writer_tx.try_send(DerpWriteCmd::Disco(at, node_key, frames)));
                },

                from_net = from_dataplane.recv_queued(), if allow_data => {
                    let Some((at, (peer_id, pkts))) = from_net else {
                        tracing::warn!(parent: &span, "transport queue closed");
                        break;
                    };

                    if expired(at) {
                        continue;
                    }
                    tracing::trace!(parent: &span, peer = %peer_id, packets = pkts.len(), "packets to derp server");

                    from_dataplane.note_sent(peer_id, &pkts);
                    redial.wrote(at);
                    if let Some(key) = ts_transport::PeerLookup::<PeerId, NodePublicKey>::lookup_key(&PeerDbLookup(peer_db), peer_id) {
                        writer_ready = false;
                        write_turn = WriteTurn::Data.next();
                        drop(writer_tx.try_send(DerpWriteCmd::Packets(at, key, pkts)));
                    }
                },

                _ = option_timeout(inactivity_timeout) => {
                    // A frame queued during the wait moves the deadline.
                    if !*home_derp_rx.borrow()
                        && last_queued(redial, from_dataplane, disco_rx).is_none_or(expired)
                    {
                        tracing::trace!(parent: &span, "timed out and not home derp, closing derp conn");
                        break;
                    }
                },

                _ = home_derp_rx.changed() => {
                    let new_home = *home_derp_rx.borrow_and_update();
                    tracing::trace!(is_home_derp = new_home);
                    if new_home != is_home {
                        is_home = new_home;
                        // Go v1.106.0 wgengine/magicsock/derp.go:291-293,
                        // derp/derphttp/derphttp_client.go:1154-1169.
                        preferred_tx.send_replace(Some(is_home));
                    }
                },

                writer_res = &mut writer_task.0 => {
                    match writer_res {
                        Ok(Ok(())) => break,
                        Ok(Err(e)) => return Err(e),
                        Err(e) => {
                            return Err(ts_derp::Error::IoFailure(std::io::Error::other(format!(
                                "derp writer task failed: {e}"
                            ))));
                        }
                    }
                },

                local_ips = next_rebind_signal(rebind_check) => {
                    if should_close_immediately(client.local_addr(), local_ips.as_deref()) {
                        tracing::info!(
                            parent: &span,
                            local_addr = ?client.local_addr(),
                            "closing derp connection on rebind (local IP left default route)"
                        );
                        break;
                    }
                    // Local IP is still on the default-route interface (or interface state is
                    // unavailable): verify liveness with a 3 s DERP ping (Go v1.106.0
                    // derp.go:928-939). The branch above reads the answer. As in Go, a connection
                    // that waits for the dataplane all that time closes too. A ping already in
                    // flight from an earlier rebind is kept, not restarted, so a burst of rebinds
                    // never pushes a dead connection's close past 3 s after the first one; record
                    // that a newer rebind arrived so we probe again if the earlier ping succeeds.
                    if rebind_ping.is_some() {
                        rebind_ping_needed = true;
                    } else {
                        rebind_ping_needed = false;
                        let ping_client = client.clone();
                        rebind_ping = Some(AbortOnDrop(tokio::spawn(async move {
                            ping_client.ping(REBIND_PING_TIMEOUT).await
                        })));
                    }
                },

                ping_res = async {
                    (&mut rebind_ping.as_mut().expect("guarded by is_some").0).await
                }, if rebind_ping.is_some() => {
                    rebind_ping = None;
                    match ping_res {
                        Ok(Ok(())) => {
                            if rebind_ping_needed {
                                rebind_ping_needed = false;
                                tracing::debug!(
                                    parent: &span,
                                    "post-rebind ping okay; re-probing for newer rebind"
                                );
                                let ping_client = client.clone();
                                rebind_ping = Some(AbortOnDrop(tokio::spawn(async move {
                                    ping_client.ping(REBIND_PING_TIMEOUT).await
                                })));
                            } else {
                                tracing::debug!(parent: &span, "post-rebind ping of DERP region okay");
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::info!(
                                parent: &span,
                                error = %e,
                                "closing derp connection after failed post-rebind ping"
                            );
                            break;
                        }
                        Err(e) => {
                            tracing::warn!(
                                parent: &span,
                                error = %e,
                                "closing derp connection after post-rebind ping task error"
                            );
                            break;
                        }
                    }
                },
            }
        }
        // Every way out of the session loop above closes the connection on purpose. Go then forgets
        // the region (`closeDerpLocked`), so only home, or a new send, dials it again. A lost
        // connection returns an error instead and keeps `last_write`.
        redial.last_write = None;
    }
}

/// Which of the three outbound write sources gets the next turn when more than one has work
/// queued, so neither relayed disco replies nor our own outbound disco frames can crowd out relay
/// data.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteTurn {
    Reply,
    Disco,
    Data,
}

impl WriteTurn {
    fn next(self) -> Self {
        match self {
            Self::Reply => Self::Disco,
            Self::Disco => Self::Data,
            Self::Data => Self::Reply,
        }
    }
}

/// Whether `kind` may take the free writer slot this iteration.
///
/// When none of the three queues currently holds work, both async receivers (`Disco` and `Data`)
/// stay enabled in `select!`. When at least one queue holds work, the first ready kind in cyclic
/// order starting from `next` takes the slot.
fn allow_write(
    kind: WriteTurn,
    next: WriteTurn,
    has_reply: bool,
    has_disco: bool,
    has_data: bool,
) -> bool {
    if !has_reply && !has_disco && !has_data {
        return kind != WriteTurn::Reply;
    }
    let ready = |k: WriteTurn| match k {
        WriteTurn::Reply => has_reply,
        WriteTurn::Disco => has_disco,
        WriteTurn::Data => has_data,
    };
    let winner = [next, next.next(), next.next().next()]
        .into_iter()
        .find(|&k| ready(k));
    winner == Some(kind)
}

/// The relayed disco pong replies that wait for their turn on one connection.
#[derive(Default)]
struct ReplyQueue {
    entries: std::collections::VecDeque<(Stamp, NodePublicKey, Vec<u8>)>,
}

impl ReplyQueue {
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn push(&mut self, at: Stamp, to: NodePublicKey, frame: Vec<u8>) {
        if self.entries.len() >= DERP_REPLY_QUEUE {
            self.entries.pop_front();
        }
        self.entries.push_back((at, to, frame));
    }

    fn pop(&mut self) -> Option<(Stamp, NodePublicKey, Vec<u8>)> {
        self.entries.pop_front()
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

async fn option_timeout(duration: Option<tokio::time::Instant>) {
    match duration {
        Some(dur) => tokio::time::sleep_until(dur).await,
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
        env.subscribe::<crate::control_runner::LinkState>(&slf)
            .await?;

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

        let (rebind_check, _) = watch::channel(RebindSignal::default());
        // A report published before the subscription above is only in the cell.
        let mut link = Link::UP;
        link.update(env.network_up().await);
        let (network_up, _) = watch::channel(link);

        Ok(Self {
            keys: Arc::new(env.keys.node_keys.clone()),
            env,
            dataplane,
            peer_db: Default::default(),
            direct_sock: Default::default(),
            observed_routes: Default::default(),
            derps: Default::default(),
            withdrawn: Default::default(),
            regions: Default::default(),
            rebind_check,
            network_up,
            tasks,
            current_home_derp: None,
        })
    }

    /// The region workers own the DERP connections.
    async fn on_stop(
        &mut self,
        _: kameo::actor::WeakActorRef<Self>,
        _: kameo::error::ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.tasks.shutdown().await;
        Ok(())
    }
}

impl Message<crate::control_runner::LinkState> for Multiderp {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: crate::control_runner::LinkState,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.network_up.send_if_modified(|link| link.update(msg.up));
    }
}

/// Whether the DERP regions may dial: the host's network counts as up.
#[cfg(test)]
pub(crate) struct NetworkUp;

#[cfg(test)]
impl Message<NetworkUp> for Multiderp {
    type Reply = bool;

    async fn handle(&mut self, _: NetworkUp, _: &mut Context<Self, Self::Reply>) -> bool {
        self.network_up.borrow().up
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

        let changed = derp_map.len() != self.regions.len()
            || derp_map
                .iter()
                .any(|(id, r)| self.regions.get(id) != Some(r));

        // A region the new map does not have is withdrawn (an empty map withdraws every one):
        // nothing is routed or relayed through it any more.
        let mut routes_changed = false;
        let gone: Vec<RegionId> = self
            .derps
            .keys()
            .chain(self.regions.keys())
            .filter(|id| !derp_map.contains_key(id))
            .copied()
            .collect();
        for id in gone {
            self.regions.remove(&id);
            if let Some(entry) = self.derps.remove(&id) {
                tracing::info!(region_id = %id, "DERP region withdrawn from the map");
                entry.home_derp.send_replace(false);
                withdraw_region(&entry.config);
                self.withdrawn.insert(id, entry);
                routes_changed = true;
            }
        }

        for (id, region) in derp_map {
            self.regions.insert(*id, region.clone());
            routes_changed |= self
                .ensure_region(*id, region, self.env.shutdown.clone())
                .await;

            // If this is the home region and it was just started, it needs to be notified that it's
            // the home region.
            if let Some(home_derp) = self.current_home_derp
                && *id == home_derp
                && let Some(entry) = self.derps.get(&home_derp)
            {
                entry.home_derp.send_replace(true);
            }
        }

        // Routes resolved through a region that left or came back are stale: the route updater
        // resolves them again against the regions as they are now.
        if routes_changed && let Err(e) = self.env.publish(DerpRoutesChanged).await {
            tracing::error!(error = %e, "publishing a DERP region withdrawal");
        }
        if changed && let Err(e) = self.env.publish(DerpMapChanged).await {
            tracing::error!(error = %e, "publishing a DERP map change");
        }
    }
}

/// A DERP map withdrew or restored a region, so peer routes resolved through it are stale (review
/// 88 R2-H3). Published by [`Multiderp`] once its region set is updated; the route updater resolves
/// every peer's route again.
#[derive(Debug, Clone, Copy)]
pub struct DerpRoutesChanged;

/// The DERP map is not the one before, and [`Multiderp`] has taken it over. The new map can name
/// other STUN servers, so [`DirectManager`](crate::direct::DirectManager) asks them at once (Go
/// v1.106.0 `c.ReSTUN("derp-map-update")`, wgengine/magicsock/derp.go:850-883).
#[derive(Debug, Clone, Copy)]
pub(crate) struct DerpMapChanged;

/// A DERP dial or connection failed; our network conditions may have changed, so
/// [`DirectManager`](crate::direct::DirectManager) triggers an immediate STUN sweep (Go v1.106.0
/// `c.ReSTUN("derp-recv-error")`, derp/derphttp/derphttp_client.go:1195-1199,
/// wgengine/magicsock/derp.go:586-588).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DerpRecvError {
    pub(crate) region: RegionId,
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
    use tokio::sync::mpsc;
    use ts_keys::DiscoPrivateKey;
    use ts_packet::PacketMut;
    use ts_transport::BatchRecvIter;

    use super::*;

    /// No network from the start.
    const OFFLINE: Link = Link {
        up: false,
        lost_at: None,
        back_at: None,
    };

    /// Review 88 H7 (design §2d.5, the DERP clear): a DERP map that no longer has a region
    /// withdraws it, an empty map withdraws every one, and a later map that restores it brings the
    /// same region back. Before, the handler only ever inserted, so a cleared region stayed
    /// routable. The non-home region tasks here never connect: they dial only on traffic.
    #[tokio::test]
    async fn a_withdrawn_region_is_no_longer_routable() {
        use kameo::actor::Spawn as _;

        let env = crate::peer_tracker::tka_tests::test_env();
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane, home_rx));
        let with = |regions: &str| {
            let folded = ts_control::FoldedMap::default()
                .with_response(format!(r#"{{"DERPMap": {{"Regions": {{{regions}}}}}}}"#).as_bytes())
                .expect("a map");
            let mut update = folded.state_update();
            update.derp = Some(
                folded
                    .derp_regions()
                    .map(|r| (**r).clone())
                    .unwrap_or_default(),
            );
            Arc::new(update)
        };
        let region = |id: u32| {
            format!(
                r#""{id}": {{"RegionID": {id}, "RegionCode": "r{id}", "RegionName": "R",
                    "Nodes": [{{"Name": "{id}a", "RegionID": {id}, "HostName": "derp.example.com",
                    "IPv4": "192.0.2.{id}"}}]}}"#
            )
        };
        let transport = async |id: u32| {
            multiderp
                .ask(TransportIdForRegion { id: region_id(id) })
                .await
                .expect("multiderp up")
        };

        multiderp
            .tell(with(&format!("{}, {}", region(7), region(8))))
            .await
            .unwrap();
        let seven = transport(7).await.expect("region 7 is up");
        assert!(transport(8).await.is_some());

        multiderp.tell(with(&region(8))).await.unwrap();
        assert_eq!(
            transport(7).await,
            None,
            "a region the map dropped is withdrawn"
        );
        assert!(transport(8).await.is_some());

        multiderp.tell(with("")).await.unwrap();
        assert_eq!(
            transport(8).await,
            None,
            "an empty map withdraws every region"
        );

        multiderp.tell(with(&region(7))).await.unwrap();
        assert_eq!(
            transport(7).await,
            Some(seven),
            "a restored region comes back"
        );
    }

    /// A region `id` whose one server is `host`.
    fn region_on(id: u32, host: &str) -> DerpRegion {
        let folded = ts_control::FoldedMap::default()
            .with_response(
                format!(
                    r#"{{"DERPMap": {{"Regions": {{"{id}": {{"RegionID": {id}, "RegionCode": "r{id}",
                    "RegionName": "R", "Nodes": [{{"Name": "{id}a", "RegionID": {id},
                    "HostName": "{host}", "IPv4": "192.0.2.{id}"}}]}}}}}}}}"#
                )
                .as_bytes(),
            )
            .expect("a map");
        folded.derp_regions().expect("a DERP map")[&region_id(id)].clone()
    }

    /// A region task for region 7 on `host`, with a fake connection that reports each dial and
    /// each packet it sends, as `(server, peer)`.
    struct TestWorker {
        config: watch::Sender<RegionConfig>,
        home: watch::Sender<bool>,
        route: drop_oldest::Sender<PeerId, PacketMut>,
        dials: mpsc::UnboundedReceiver<String>,
        sent: mpsc::UnboundedReceiver<(String, PeerId)>,
        _shutdown: watch::Sender<bool>,
        _disco: drop_oldest::Sender<NodePublicKey, Vec<u8>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl TestWorker {
        fn spawn(host: &str) -> Self {
            let (config, config_rx) = watch::channel(RegionConfig {
                region: Some(region_on(7, host)),
                withdrawals: 0,
                keys: Arc::new(NodeKeyPair::new()),
                changed_at: None,
            });
            let spawned_after = config_rx.borrow().withdrawals;
            let (home, home_rx) = watch::channel(true);
            let (shutdown, shutdown_rx) = watch::channel(false);
            let activity = crate::dataplane::PeerActivity::default();
            let (up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
            let (down, _received) = UnderlayToDataplane::for_test(activity);
            let (disco, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
            let (dial_tx, dials) = mpsc::unbounded_channel::<String>();
            let (sent_tx, sent) = mpsc::unbounded_channel::<(String, PeerId)>();
            let task = tokio::spawn(region_worker(
                region_id(7),
                RegionQueues {
                    config: config_rx,
                    spawned_after,
                    shutdown: shutdown_rx,
                    up,
                    down,
                    home_derp: home_rx,
                    disco: disco_rx,
                    recv_error_env: None,
                    rebind_check: watch::channel(RebindSignal::default()).1,
                    network_up: watch::channel(Link::UP).1,
                    ever_connected: false,
                    redial: Redial::default(),
                },
                async move |region: &DerpRegion, _keys: &NodeKeyPair, queues: &mut RegionQueues| {
                    let host = region.servers[0].hostname.clone();
                    dial_tx.send(host.clone()).ok();
                    while let Some((peer, _)) = queues.up.recv().await {
                        sent_tx.send((host.clone(), peer)).ok();
                    }
                    Ok(())
                },
            ));
            Self {
                config,
                home,
                route,
                dials,
                sent,
                _shutdown: shutdown,
                _disco: disco,
                task,
            }
        }

        fn send(&self, peer: PeerId) {
            self.route
                .send((peer, vec![PacketMut::from(&[0u8; 4][..])]))
                .unwrap();
        }

        /// Withdrawn, as the actor does it: no longer home, no configuration.
        fn withdraw(&self) {
            self.home.send_replace(false);
            withdraw_region(&self.config);
        }
    }

    /// Review 88 R2-H3, the region task: a home region with a live route connects on its servers
    /// and carries the route's packets. Withdrawn, it drops the connection, dials nothing, and drops
    /// the packets a stale route still queues on its transport. Restored with different servers,
    /// it connects to the new ones. Before the fix a withdrawn task kept sending, and a restored one
    /// kept the servers it was spawned with.
    #[tokio::test]
    async fn a_withdrawn_region_task_parks_and_returns_with_the_current_servers() {
        let mut worker = TestWorker::spawn("old.example.com");
        let (peer, stale) = (PeerId(1), PeerId(2));

        assert_eq!(
            worker.dials.recv().await.as_deref(),
            Some("old.example.com")
        );
        worker.send(peer);
        assert_eq!(
            worker.sent.recv().await,
            Some(("old.example.com".into(), peer))
        );

        worker.withdraw();
        tokio::task::yield_now().await;
        worker.send(stale);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            worker.sent.try_recv().is_err(),
            "a withdrawn region sends nothing"
        );
        assert!(worker.dials.try_recv().is_err(), "and dials nothing");

        configure_region(&worker.config, &region_on(7, "new.example.com"));
        assert_eq!(
            worker.dials.recv().await.as_deref(),
            Some("new.example.com"),
            "a restored region connects to its current servers"
        );
        worker.send(peer);
        assert_eq!(
            worker.sent.recv().await,
            Some(("new.example.com".into(), peer)),
            "the packet queued while withdrawn was dropped, not sent on restore"
        );
        worker.task.abort();
    }

    /// Review 88 R3-H3: a restore that follows the withdrawal before the task gets a turn. In the
    /// first case the task never sees the withdrawal on its own (the watch shows it only the
    /// restore); in the second it has parked, and the restore is ready together with a packet
    /// queued while it was withdrawn. Either way that packet is dropped, and the first packet
    /// routed after the restore is the first one sent to the new servers. Before the fix the
    /// stale packet went out first.
    #[tokio::test]
    async fn a_rapid_restore_drops_what_was_queued_while_withdrawn() {
        let (peer, stale) = (PeerId(1), PeerId(2));
        for parked_first in [false, true] {
            let mut worker = TestWorker::spawn("old.example.com");
            assert_eq!(
                worker.dials.recv().await.as_deref(),
                Some("old.example.com")
            );
            worker.send(peer);
            assert_eq!(
                worker.sent.recv().await,
                Some(("old.example.com".into(), peer))
            );

            worker.withdraw();
            if parked_first {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            worker.send(stale);
            configure_region(&worker.config, &region_on(7, "new.example.com"));
            assert_eq!(
                worker.dials.recv().await.as_deref(),
                Some("new.example.com"),
                "parked first: {parked_first}"
            );
            worker.send(peer);
            assert_eq!(
                worker.sent.recv().await,
                Some(("new.example.com".into(), peer)),
                "parked first: {parked_first}: the stale packet is not sent on restore"
            );
            worker.task.abort();
        }
    }

    /// Review 89 R1-H2: the region is withdrawn, a stale route queues a packet, and the region is
    /// restored, all before its new task first runs. The task still drops that packet: the first
    /// packet sent to the restored servers is the one routed after the restore. Before the fix
    /// the task read its starting withdrawal count when it first ran, saw the restored count, and
    /// sent the stale packet first.
    #[tokio::test]
    async fn a_withdrawal_before_the_task_first_runs_still_drops_its_queue() {
        let mut worker = TestWorker::spawn("old.example.com");
        let (live, stale) = (PeerId(1), PeerId(2));
        worker.withdraw();
        worker.send(stale);
        configure_region(&worker.config, &region_on(7, "new.example.com"));
        assert_eq!(
            worker.dials.recv().await.as_deref(),
            Some("new.example.com")
        );
        worker.send(live);
        assert_eq!(
            worker.sent.recv().await,
            Some(("new.example.com".into(), live)),
            "the stale packet is not sent on restore"
        );
        worker.task.abort();
    }

    /// The region task's configuration and home flag, and whether it is withdrawn, for a test.
    struct RegionStatus(RegionId);

    impl Message<RegionStatus> for Multiderp {
        type Reply = Option<(Option<String>, bool, bool)>;

        async fn handle(
            &mut self,
            msg: RegionStatus,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            let (entry, withdrawn) = match self.derps.get(&msg.0) {
                Some(entry) => (entry, false),
                None => (self.withdrawn.get(&msg.0)?, true),
            };
            let host = entry
                .config
                .borrow()
                .region
                .as_ref()
                .map(|region| region.servers[0].hostname.clone());
            Some((host, *entry.home_derp.borrow(), withdrawn))
        }
    }

    /// Counts [`DerpRoutesChanged`] on the bus.
    struct RoutesTap(Arc<std::sync::atomic::AtomicUsize>);

    impl kameo::Actor for RoutesTap {
        type Args = Arc<std::sync::atomic::AtomicUsize>;
        type Error = kameo::error::Infallible;
        async fn on_start(seen: Self::Args, _s: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(Self(seen))
        }
    }

    impl Message<DerpRoutesChanged> for RoutesTap {
        type Reply = ();
        async fn handle(&mut self, _m: DerpRoutesChanged, _c: &mut Context<Self, Self::Reply>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// A delivery barrier: the bus delivers to each subscriber in order, so once the tap has
    /// seen this, it has seen everything published before it.
    #[derive(Clone)]
    struct TapBarrier(Arc<tokio::sync::Notify>);

    impl Message<TapBarrier> for RoutesTap {
        type Reply = ();
        async fn handle(&mut self, m: TapBarrier, _c: &mut Context<Self, Self::Reply>) {
            m.0.notify_one();
        }
    }

    /// Review 88 R2-H3, the actor: withdrawing the home region clears its home flag and parks its
    /// task, and tells the route updater to resolve routes again; restoring it with different
    /// servers hands the task the new servers and tells the route updater again. A map that only
    /// changes a live region's servers reconfigures it without a route refresh.
    #[tokio::test]
    async fn a_withdrawn_home_region_parks_and_refreshes_routes() {
        use kameo::actor::Spawn as _;

        let env = crate::peer_tracker::tka_tests::test_env();
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane, home_rx));
        let refreshes: Arc<std::sync::atomic::AtomicUsize> = Default::default();
        let tap = RoutesTap::spawn(refreshes.clone());
        env.subscribe::<DerpRoutesChanged>(&tap).await.unwrap();
        env.subscribe::<TapBarrier>(&tap).await.unwrap();
        let with = |regions: Vec<DerpRegion>| {
            let mut update = ts_control::FoldedMap::default().state_update();
            update.derp = Some(
                regions
                    .into_iter()
                    .map(|region| (region_id(7), region))
                    .collect(),
            );
            Arc::new(update)
        };
        let status = async || multiderp.ask(RegionStatus(region_id(7))).await.unwrap();
        let refreshed = async || {
            // One ask round trip settles the actor, so what it published is on the bus; the
            // barrier then reaches the tap after it.
            multiderp.ask(RegionStatus(region_id(7))).await.unwrap();
            let delivered = Arc::new(tokio::sync::Notify::new());
            env.publish(TapBarrier(delivered.clone())).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), delivered.notified())
                .await
                .expect("the tap sees the barrier");
            refreshes.load(std::sync::atomic::Ordering::SeqCst)
        };

        multiderp
            .tell(with(vec![region_on(7, "old.example.com")]))
            .await
            .unwrap();
        // Acknowledged, unlike the watch bridge. The bridge's own first value, `None`, changes
        // nothing.
        multiderp
            .ask(SetHomeRegion(Some(region_id(7))))
            .await
            .unwrap();
        assert_eq!(
            status().await,
            Some((Some("old.example.com".into()), true, false)),
            "region 7 is home"
        );

        multiderp.tell(with(Vec::new())).await.unwrap();
        assert_eq!(
            status().await,
            Some((None, false, true)),
            "withdrawn: parked and no longer home"
        );
        assert_eq!(refreshed().await, 1, "routes through it are resolved again");

        multiderp
            .tell(with(vec![region_on(7, "new.example.com")]))
            .await
            .unwrap();
        assert_eq!(
            status().await,
            Some((Some("new.example.com".into()), true, false)),
            "restored with the current servers, home again"
        );
        assert_eq!(refreshed().await, 2);

        multiderp
            .tell(with(vec![region_on(7, "newer.example.com")]))
            .await
            .unwrap();
        assert_eq!(
            status().await,
            Some((Some("newer.example.com".into()), true, false))
        );
        assert_eq!(
            refreshed().await,
            2,
            "a live region's new servers move no route"
        );
    }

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
            extra: Default::default(),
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
                avoid: false,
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

    /// Seed a learned route for each of the given peers, as a frame from it on region 1 would.
    struct SeedRoutes(Vec<PeerId>);

    impl Message<SeedRoutes> for Multiderp {
        type Reply = ();

        async fn handle(&mut self, msg: SeedRoutes, _ctx: &mut Context<Self, Self::Reply>) {
            for peer in msg.0 {
                record_observed_route(&self.observed_routes, peer, rid(1));
            }
        }
    }

    /// The learned routes, for a test.
    struct LearnedRoutes;

    impl Message<LearnedRoutes> for Multiderp {
        type Reply = HashMap<PeerId, RegionId>;

        async fn handle(
            &mut self,
            _msg: LearnedRoutes,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            poisoned_read(&self.observed_routes).clone()
        }
    }

    /// Go `TestPeerDERPStateCleanup` (`wgengine/magicsock/magicsock_test.go:2534`): a learned route
    /// survives a peer update only for a peer still present under the same node ID with the same
    /// node key. Go deletes the key's `derpRoute` when the node ID is gone or its key changed
    /// (`Conn.updateNodes`, `magicsock.go:3278-3285`), so also when a key moves to a new node ID;
    /// here each of those is a new `PeerId`. Go's two update paths (full and incremental) are one
    /// `PeerState` here; the extra `move-A-key` step is the node-ID move.
    #[tokio::test]
    async fn go_peer_derp_state_cleanup() {
        use kameo::actor::Spawn as _;

        let env = crate::peer_tracker::tka_tests::test_env();
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane, home_rx));
        let key = |byte: u8| NodePublicKey::from([byte; 32]);
        let peer = |id: i64, node_key| {
            let (ipv4, ipv6) = (format!("192.0.2.{id}/32"), format!("2001:db8::{id}/128"));
            ts_control::Node {
                id,
                stable_id: ts_control::StableNodeId(format!("n{id}")),
                addresses: vec![ipv4.parse().unwrap(), ipv6.parse().unwrap()],
                tailnet_address: ts_control::TailnetAddress {
                    ipv4: ipv4.parse().unwrap(),
                    ipv6: ipv6.parse().unwrap(),
                },
                ..relay_peer(node_key)
            }
        };
        // A live key with the bytes of key 3 as this node breaks it on expiry is still a new key.
        let marked = ts_keys::node_public_with_bad_old_prefix(key(3));

        let steps: [(&str, Vec<ts_control::Node>); 6] = [
            ("initial", vec![peer(1, key(1)), peer(2, key(2))]),
            ("rotate-A-key", vec![peer(1, key(3)), peer(2, key(2))]),
            ("move-A-key", vec![peer(3, key(3)), peer(2, key(2))]),
            (
                "rotate-A-key-to-a-marked-shape",
                vec![peer(3, marked), peer(2, key(2))],
            ),
            ("remove-B", vec![peer(3, marked)]),
            ("remove-all", vec![]),
        ];
        let mut db = PeerDb::default();
        let mut prev_key_by_id: HashMap<i64, NodePublicKey> = HashMap::new();
        for (name, peers) in steps {
            for node in &peers {
                db.upsert(node);
            }
            db.retain(|_, node| peers.iter().any(|p| p.id == node.id));
            multiderp
                .tell(Arc::new(PeerState {
                    upserts: Default::default(),
                    withdrawn: false,
                    self_key: None,
                    deletions: Default::default(),
                    peers: Arc::new(db.clone()),
                    silent_disco: false,
                    map: None,
                }))
                .await
                .unwrap();

            let want: std::collections::HashSet<PeerId> = db
                .peers()
                .iter()
                .filter(|(_, n)| prev_key_by_id.get(&n.id) == Some(&n.node_key))
                .map(|(id, _)| *id)
                .collect();
            let got = multiderp.ask(LearnedRoutes).await.unwrap();
            assert_eq!(
                got.keys()
                    .copied()
                    .collect::<std::collections::HashSet<_>>(),
                want,
                "step {name}"
            );

            prev_key_by_id = peers.iter().map(|n| (n.id, n.node_key)).collect();
            let seed = db.peers().keys().copied().collect();
            multiderp.ask(SeedRoutes(seed)).await.unwrap();
        }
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
        for n in 1..=40u64 {
            let base_ms = n.saturating_mul(n).saturating_mul(10);
            let base = Duration::from_millis(base_ms).min(DERP_BACKOFF_MAX);
            // Draw several samples at this n by reconstructing the same n (fresh backoff each time)
            // so we isolate the jitter band for a known base.
            for _ in 0..16 {
                let mut probe = DerpBackoff { n: (n - 1) as u32 };
                let d = probe.next_delay(&mut rng);
                // Jitter is [0.5, 1.5): delay ∈ [0.5×base, 1.5×base].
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
        // Go increments before computing the delay (util/backoff/backoff.go:82-92).
        let delay = bo.next_delay(&mut rng);
        assert!(
            (Duration::from_millis(5)..=Duration::from_millis(15)).contains(&delay),
            "the first failure after reset must use n=1, got {delay:?}"
        );
    }

    /// A connection that worked resets the reconnect backoff when it drops, as Go's
    /// `runDerpReader` does on every frame it receives (wgengine/magicsock/derp.go:599,
    /// util/backoff/backoff.go:72-76). Eight failed dials push the schedule to about 0.6 s; a
    /// dial that then connects and drops restarts the schedule with n=1.
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_worked_resets_the_reconnect_backoff() {
        const FAILED_DIALS: usize = 8;
        let (_config, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(7, "derp.example.com")),
            withdrawals: 0,
            keys: Arc::new(NodeKeyPair::new()),
            changed_at: None,
        });
        let (_home, home_rx) = watch::channel(true);
        let (_shutdown, shutdown_rx) = watch::channel(false);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_disco, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        // When each run of `connect` started, and when each failed run ended.
        let (starts_tx, mut starts) = mpsc::unbounded_channel::<tokio::time::Instant>();
        let (ends_tx, mut ends) = mpsc::unbounded_channel::<tokio::time::Instant>();
        let mut run = 0;
        let task = tokio::spawn(region_worker(
            region_id(7),
            RegionQueues {
                config: config_rx,
                spawned_after: 0,
                shutdown: shutdown_rx,
                up,
                down,
                home_derp: home_rx,
                disco: disco_rx,
                recv_error_env: None,
                rebind_check: watch::channel(RebindSignal::default()).1,
                network_up: watch::channel(Link::UP).1,
                ever_connected: false,
                redial: Redial::default(),
            },
            async move |_region: &DerpRegion, _keys: &NodeKeyPair, queues: &mut RegionQueues| {
                starts_tx.send(tokio::time::Instant::now()).ok();
                run += 1;
                if run == FAILED_DIALS + 1 {
                    // This one connects, carries traffic for a while, then drops.
                    queues.ever_connected = true;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                } else if run == FAILED_DIALS + 3 {
                    std::future::pending::<()>().await;
                }
                ends_tx.send(tokio::time::Instant::now()).ok();
                Err(ts_derp::Error::IoFailure(std::io::Error::other(
                    "derp dropped",
                )))
            },
        ));

        async fn next(
            rx: &mut mpsc::UnboundedReceiver<tokio::time::Instant>,
        ) -> tokio::time::Instant {
            tokio::time::timeout(Duration::from_secs(120), rx.recv())
                .await
                .expect("the region must keep redialing")
                .unwrap()
        }
        // The gap between each failed run's end and the next run's start: the backoff it waited.
        let mut waits = Vec::new();
        next(&mut starts).await;
        for _ in 0..FAILED_DIALS + 2 {
            let end = next(&mut ends).await;
            waits.push(next(&mut starts).await - end);
        }
        // The eighth failure waits at least 0.5 × 8² × 10 ms.
        assert!(
            waits[FAILED_DIALS - 1] >= Duration::from_millis(320),
            "the failed dials must have grown the backoff, got {waits:?}"
        );
        // After reset the next two delays have bases of 10 ms and 40 ms, jittered by ±50%.
        for (delay, base_ms) in [(waits[FAILED_DIALS], 10), (waits[FAILED_DIALS + 1], 40)] {
            let base = Duration::from_millis(base_ms);
            assert!(
                (base / 2..=base * 3 / 2).contains(&delay),
                "expected jitter around {base:?} after reset, got {waits:?}"
            );
        }
        task.abort();
    }

    /// Go `Conn.SetPrivateKey`: the handler writes the key into every region's configuration,
    /// live and withdrawn, replies at once (it joins no task), and a region started or restored
    /// later takes the current key, not the start-up one in `env.keys`.
    #[tokio::test]
    async fn set_node_key_rekeys_every_region_and_replies_without_joining() {
        use kameo::actor::Spawn as _;

        let (env, _shutdown) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let startup = env.keys.node_keys.public;
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane, home_rx));
        let with = test_support::derp_update;
        let key_of = async |id: u32| {
            multiderp
                .ask(test_support::RegionKey(region_id(id)))
                .await
                .expect("multiderp up")
        };

        multiderp.tell(with(&[7, 8])).await.unwrap();
        multiderp.tell(with(&[7])).await.unwrap();
        assert_eq!(key_of(7).await, Some(startup));
        assert_eq!(key_of(8).await, Some(startup), "withdrawn");

        let new = Arc::new(NodeKeyPair::new());
        tokio::time::timeout(
            Duration::from_secs(5),
            multiderp.ask(SetNodeKey { keys: new.clone() }),
        )
        .await
        .expect("the handler replies without waiting for any task")
        .expect("multiderp up");
        assert_eq!(key_of(7).await, Some(new.public), "a live region");
        assert_eq!(key_of(8).await, Some(new.public), "a withdrawn region");

        // A region restored from the withdrawn set, and one started now.
        multiderp.tell(with(&[7, 8, 9])).await.unwrap();
        assert_eq!(key_of(8).await, Some(new.public), "restored");
        assert_eq!(key_of(9).await, Some(new.public), "started later");
    }

    /// A region task whose connection is mid-batch when the key changes. The handler's write
    /// returns before the old writer has exited; the task's next poll drops the old writer without
    /// polling it again, so the batch it held is lost, as `closeAllDerpLocked` allows; a batch
    /// still unread goes out on the connection under the new key; a region restored later connects
    /// with the key written while it was withdrawn.
    #[tokio::test]
    async fn a_rekeyed_region_drops_the_old_writer_and_sends_the_unread_batch_under_the_new_key() {
        /// Each expected event within a bound, so a stopped reconnect fails instead of hanging.
        async fn within<T>(what: &str, event: impl Future<Output = T>) -> T {
            tokio::time::timeout(Duration::from_secs(5), event)
                .await
                .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
        }
        struct Dropped(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let old = Arc::new(NodeKeyPair::new());
        let (config, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(7, "derp.example.com")),
            withdrawals: 0,
            keys: old.clone(),
            changed_at: None,
        });
        let spawned_after = config_rx.borrow().withdrawals;
        let (_home, home_rx) = watch::channel(true);
        let (_shutdown, shutdown_rx) = watch::channel(false);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_disco, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        // `(key, peer)` for each batch a connection took off the queue, and for each it sent.
        let (dial_tx, mut dials) = mpsc::unbounded_channel::<NodePublicKey>();
        let (taken_tx, mut taken) = mpsc::unbounded_channel::<(NodePublicKey, PeerId)>();
        let (sent_tx, mut sent) = mpsc::unbounded_channel::<(NodePublicKey, PeerId)>();
        let gate = Arc::new(tokio::sync::Notify::new());
        let writer_gone = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task = tokio::spawn(region_worker(
            region_id(7),
            RegionQueues {
                config: config_rx,
                spawned_after,
                shutdown: shutdown_rx,
                up,
                down,
                home_derp: home_rx,
                disco: disco_rx,
                recv_error_env: None,
                rebind_check: watch::channel(RebindSignal::default()).1,
                network_up: watch::channel(Link::UP).1,
                ever_connected: false,
                redial: Redial::default(),
            },
            {
                let (gate, writer_gone) = (gate.clone(), writer_gone.clone());
                async move |_region: &DerpRegion, keys: &NodeKeyPair, queues: &mut RegionQueues| {
                    let _guard = Dropped(writer_gone.clone());
                    writer_gone.store(false, std::sync::atomic::Ordering::SeqCst);
                    dial_tx.send(keys.public).ok();
                    while let Some((peer, _)) = queues.up.recv().await {
                        taken_tx.send((keys.public, peer)).ok();
                        // Mid-batch: the connection waits here before it writes the batch.
                        gate.notified().await;
                        sent_tx.send((keys.public, peer)).ok();
                    }
                    Ok(())
                }
            },
        ));
        let send = |peer: PeerId| {
            route
                .send((peer, vec![PacketMut::from(&[0u8; 4][..])]))
                .unwrap()
        };
        let (parked, unread) = (PeerId(1), PeerId(2));

        assert_eq!(
            within("the first dial", dials.recv()).await,
            Some(old.public)
        );
        send(parked);
        assert_eq!(
            within("the parked batch", taken.recv()).await,
            Some((old.public, parked))
        );
        send(unread);

        // The handler's write, then the parked writer is released before the task polls again: a
        // writer polled once more would write the batch under the old key.
        let new = Arc::new(NodeKeyPair::new());
        assert!(rekey_region(&config, &new));
        gate.notify_one();
        assert!(
            !writer_gone.load(std::sync::atomic::Ordering::SeqCst),
            "the write returns before the old writer has exited"
        );

        assert_eq!(
            within("the unread batch", taken.recv()).await,
            Some((new.public, unread)),
            "the unread batch is taken by the connection under the new key"
        );
        assert_eq!(
            within("the reconnect", dials.recv()).await,
            Some(new.public),
            "the reconnect"
        );
        // The release the old writer never used lets the new connection write its batch.
        assert_eq!(
            within("the first write under the new key", sent.recv()).await,
            Some((new.public, unread)),
            "the first write after the change is under the new key"
        );
        assert!(
            sent.try_recv().is_err(),
            "the parked batch was lost, not sent"
        );

        // Withdrawn, rekeyed, restored: the connection uses the key written meanwhile.
        withdraw_region(&config);
        let newer = Arc::new(NodeKeyPair::new());
        assert!(rekey_region(&config, &newer));
        configure_region(&config, &region_on(7, "derp.example.com"));
        assert_eq!(
            within("the restored region's dial", dials.recv()).await,
            Some(newer.public),
            "the restored region"
        );
        task.abort();
    }

    /// One region's worker on the seam. Its connection is [`wait_to_dial`], the wait the real
    /// connection makes before it dials, then reports `(key, whether a frame woke it)` and parks.
    struct SeamRegion {
        config: watch::Sender<RegionConfig>,
        route: drop_oldest::Sender<PeerId, ts_packet::PacketMut>,
        dials: mpsc::UnboundedReceiver<(NodePublicKey, bool)>,
        _home: watch::Sender<bool>,
        _disco: drop_oldest::Sender<NodePublicKey, Vec<u8>>,
        _shutdown: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
    }

    fn seam_region(keys: &Arc<NodeKeyPair>, home: bool) -> SeamRegion {
        let (config, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(7, "derp.example.com")),
            withdrawals: 0,
            keys: keys.clone(),
            changed_at: None,
        });
        let (home_tx, home_rx) = watch::channel(home);
        let (shutdown, shutdown_rx) = watch::channel(false);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (disco, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (dial_tx, dials) = mpsc::unbounded_channel();
        let task = tokio::spawn(region_worker(
            region_id(7),
            RegionQueues {
                spawned_after: 0,
                config: config_rx,
                shutdown: shutdown_rx,
                up,
                down,
                home_derp: home_rx,
                disco: disco_rx,
                recv_error_env: None,
                rebind_check: watch::channel(RebindSignal::default()).1,
                network_up: watch::channel(Link::UP).1,
                ever_connected: false,
                redial: Redial::default(),
            },
            async move |_region: &DerpRegion, keys: &NodeKeyPair, queues: &mut RegionQueues| {
                wait_to_dial(
                    &mut queues.home_derp,
                    &mut queues.up,
                    &mut queues.disco,
                    &mut queues.network_up,
                    &mut queues.redial,
                    &AtomicBool::new(false),
                )
                .await;
                let queued = queues.up.newest_queued().is_some() || queues.disco.newest().is_some();
                dial_tx.send((keys.public, queued)).ok();
                std::future::pending().await
            },
        ));
        SeamRegion {
            config,
            route,
            dials,
            _home: home_tx,
            _disco: disco,
            _shutdown: shutdown,
            task,
        }
    }

    async fn dial_within(region: &mut SeamRegion, what: &str) -> (NodePublicKey, bool) {
        tokio::time::timeout(Duration::from_secs(5), region.dials.recv())
            .await
            .unwrap_or_else(|_| panic!("no dial: {what}"))
            .expect("worker up")
    }

    /// Go `closeAllDerpLocked` then `startDerpHomeConnectLocked`: after a key change the home
    /// region reconnects under the new key with no traffic, and an idle non-home region does not
    /// dial until its next outbound frame, which then goes out on a connection under the new key.
    #[tokio::test]
    async fn a_rekey_redials_home_at_once_and_other_regions_on_their_next_send() {
        let old = Arc::new(NodeKeyPair::new());
        let new = Arc::new(NodeKeyPair::new());
        let mut home = seam_region(&old, true);
        let mut other = seam_region(&old, false);

        assert_eq!(
            dial_within(&mut home, "home at start").await,
            (old.public, false)
        );
        other
            .route
            .send((PeerId(1), vec![ts_packet::PacketMut::from(&[0u8; 4][..])]))
            .unwrap();
        assert_eq!(
            dial_within(&mut other, "first frame").await,
            (old.public, true)
        );

        assert!(rekey_region(&home.config, &new));
        assert!(rekey_region(&other.config, &new));

        assert_eq!(
            dial_within(&mut home, "the home region redials without traffic").await,
            (new.public, false)
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(300), other.dials.recv())
                .await
                .is_err(),
            "an idle non-home region does not dial on a rekey"
        );
        other
            .route
            .send((PeerId(2), vec![ts_packet::PacketMut::from(&[0u8; 4][..])]))
            .unwrap();
        assert_eq!(
            dial_within(&mut other, "the next outbound frame").await,
            (new.public, true)
        );
        home.task.abort();
        other.task.abort();
    }

    /// The real `SetNodeKey` ask returns while a region's writer is parked mid-batch, with the
    /// shutdown sender alive, so no task is exiting: the handler joins nothing, and the region then
    /// reconnects under the new key.
    #[tokio::test]
    async fn the_set_node_key_ask_replies_while_a_region_writer_is_parked() {
        use kameo::actor::Spawn as _;

        let (env, _shutdown) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let old = env.keys.node_keys.clone();
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let (transport_id, _up, _down) = dataplane.ask(NewDerpTransport).await.unwrap();
        let activity = crate::dataplane::PeerActivity::default();
        let (up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);

        let (config, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(7, "derp.example.com")),
            withdrawals: 0,
            keys: Arc::new(old.clone()),
            changed_at: None,
        });
        let (home_tx, home_derp) = watch::channel(true);
        let (disco_tx, disco) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (taken_tx, mut taken) = mpsc::unbounded_channel::<NodePublicKey>();
        let (dial_tx, mut dials) = mpsc::unbounded_channel::<NodePublicKey>();
        let gate = Arc::new(tokio::sync::Notify::new());
        let worker = region_worker(
            region_id(7),
            RegionQueues {
                spawned_after: 0,
                config: config_rx,
                shutdown: env.shutdown.clone(),
                up,
                down,
                home_derp,
                disco,
                recv_error_env: None,
                rebind_check: watch::channel(RebindSignal::default()).1,
                network_up: watch::channel(Link::UP).1,
                ever_connected: false,
                redial: Redial::default(),
            },
            {
                let gate = gate.clone();
                async move |_region: &DerpRegion, keys: &NodeKeyPair, queues: &mut RegionQueues| {
                    dial_tx.send(keys.public).ok();
                    while queues.up.recv().await.is_some() {
                        taken_tx.send(keys.public).ok();
                        gate.notified().await;
                    }
                    Ok(())
                }
            },
        );
        multiderp
            .tell(test_support::Install {
                id: region_id(7),
                entry: RegionEntry {
                    transport_id,
                    config,
                    home_derp: home_tx,
                    disco_tx,
                    connected: Arc::default(),
                },
                worker: Box::pin(worker),
            })
            .await
            .unwrap();

        let within = Duration::from_secs(5);
        assert_eq!(
            tokio::time::timeout(within, dials.recv())
                .await
                .expect("first dial"),
            Some(old.public)
        );
        // Park the writer mid-batch: the dataplane routes a packet to the transport.
        route
            .send((PeerId(1), vec![ts_packet::PacketMut::from(&[0u8; 4][..])]))
            .unwrap();
        assert_eq!(
            tokio::time::timeout(within, taken.recv())
                .await
                .expect("batch taken"),
            Some(old.public)
        );

        let new = Arc::new(NodeKeyPair::new());
        tokio::time::timeout(within, multiderp.ask(SetNodeKey { keys: new.clone() }))
            .await
            .expect("the ask replies while the writer is parked")
            .expect("multiderp up");
        gate.notify_one();
        assert_eq!(
            tokio::time::timeout(within, dials.recv())
                .await
                .expect("redial"),
            Some(new.public)
        );
    }

    /// Both a failed DERP dial and a broken established connection publish [`DerpRecvError`] so
    /// `DirectManager` runs a ReSTUN, matching Go v1.106.0 where `derphttp.Client.RecvDetail`
    /// dials inside the reader and `runDerpReader` calls `c.ReSTUN("derp-recv-error")` on every
    /// non-excluded error (derp/derphttp/derphttp_client.go:1195-1199,
    /// wgengine/magicsock/derp.go:563-597).
    #[tokio::test(start_paused = true)]
    async fn derp_recv_error_publishes_restun_on_dial_and_established_failures() {
        struct RecvErrSink(mpsc::UnboundedSender<DerpRecvError>);
        impl kameo::Actor for RecvErrSink {
            type Args = mpsc::UnboundedSender<DerpRecvError>;
            type Error = crate::Error;
            async fn on_start(args: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Self::Error> {
                Ok(Self(args))
            }
        }
        impl Message<DerpRecvError> for RecvErrSink {
            type Reply = ();
            async fn handle(&mut self, msg: DerpRecvError, _ctx: &mut Context<Self, Self::Reply>) {
                let _ = self.0.send(msg);
            }
        }

        let (env, shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let (err_tx, mut err_rx) = mpsc::unbounded_channel();
        use kameo::actor::Spawn as _;
        let sink = RecvErrSink::spawn(err_tx);
        env.subscribe::<DerpRecvError>(&sink).await.unwrap();

        let (_config_tx, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(9, "a.example")),
            withdrawals: 0,
            keys: Arc::new(NodeKeyPair::new()),
            changed_at: None,
        });
        let (_home_tx, home_rx) = watch::channel(true);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);

        let mut run = 0u32;
        let task = tokio::spawn(region_worker(
            region_id(9),
            RegionQueues {
                config: config_rx,
                spawned_after: 0,
                shutdown: env.shutdown.clone(),
                up,
                down,
                home_derp: home_rx,
                disco: disco_rx,
                recv_error_env: Some(env),
                rebind_check: watch::channel(RebindSignal::default()).1,
                network_up: watch::channel(Link::UP).1,
                ever_connected: false,
                redial: Redial::default(),
            },
            async move |_region: &DerpRegion, _keys: &NodeKeyPair, queues: &mut RegionQueues| {
                run += 1;
                if run <= 3 {
                    // Runs 1..=3: failed dials -> each must publish DerpRecvError with backoff.
                    return Err(ts_derp::Error::IoFailure(std::io::Error::other(
                        "dial failed",
                    )));
                }
                if run == 4 {
                    // Run 4: connected, then broke -> must also publish DerpRecvError.
                    queues.ever_connected = true;
                    return Err(ts_derp::Error::IoFailure(std::io::Error::other(
                        "recv failed",
                    )));
                }
                std::future::pending().await
            },
        ));

        for expected in 1..=4 {
            let got = tokio::time::timeout(Duration::from_secs(5), err_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("run {expected} must publish DerpRecvError"))
                .expect("channel open");
            assert_eq!(
                got,
                DerpRecvError {
                    region: region_id(9)
                }
            );
        }
        assert!(err_rx.try_recv().is_err());

        shutdown_tx.send(true).unwrap();
        task.await.unwrap();
    }

    /// A session for the redial tests: receives one packet every 10 s, or fails its first read.
    struct ChattySession {
        lost: bool,
        /// How long a send takes.
        send: Duration,
        sent: mpsc::UnboundedSender<Sent>,
        closed: mpsc::UnboundedSender<tokio::time::Instant>,
    }

    /// What [`ChattySession`] sent: the first byte of a packet or of a disco frame.
    #[derive(Debug, PartialEq)]
    enum Sent {
        Packet(u8),
        Disco(u8),
    }

    impl Drop for ChattySession {
        fn drop(&mut self) {
            self.closed.send(tokio::time::Instant::now()).ok();
        }
    }

    impl UnderlayTransport for ChattySession {
        type PeerKey = NodePublicKey;
        type Error = ts_derp::Error;

        async fn send(
            &self,
            packet_batch: impl ts_transport::BatchSendIter<Self::PeerKey>,
        ) -> Result<(), Self::Error> {
            tokio::time::sleep(self.send).await;
            for (_, packets) in packet_batch.batch_iter() {
                for packet in packets {
                    self.sent.send(Sent::Packet(packet.as_ref()[0])).ok();
                }
            }
            Ok(())
        }

        async fn recv(&self) -> impl BatchRecvIter<Self::PeerKey, Error = Self::Error> {
            std::future::pending::<
                [Result<(NodePublicKey, [ts_packet::PacketMut; 0]), ts_derp::Error>; 0],
            >()
            .await
        }
    }

    impl DerpSession for ChattySession {
        fn local_addr(&self) -> Option<SocketAddr> {
            None
        }

        async fn ping(&self, _timeout: Duration) -> Result<(), ts_derp::Error> {
            Ok(())
        }

        async fn send_one(&self, _to: NodePublicKey, msg: &[u8]) -> Result<(), ts_derp::Error> {
            self.sent.send(Sent::Disco(msg[0])).ok();
            Ok(())
        }

        async fn note_preferred(&self, _preferred: bool) -> Result<(), ts_derp::Error> {
            Ok(())
        }

        async fn recv_event(&self) -> Result<ts_derp::RecvEvent, ts_derp::Error> {
            if self.lost {
                return Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into());
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok(ts_derp::RecvEvent::Packet(
                NodeKeyPair::new().public,
                ts_packet::PacketMut::from(&[4u8; 32][..]),
            ))
        }

        async fn send_pong(&self, _payload: [u8; 8]) -> Result<(), ts_derp::Error> {
            Ok(())
        }
    }

    /// What a dial of [`redial_region`] does.
    #[derive(Clone, Copy)]
    enum Dial {
        Refused,
        LostAtOnce,
        StaysUp,
        /// The handshake takes this long, then it stays up.
        Slow(Duration),
        /// It stays up, and each send takes this long.
        SlowSends(Duration),
    }

    /// A region that is not home, run by the real [`region_worker`] and [`run_derp_once_with`].
    struct RedialRegion {
        config: watch::Sender<RegionConfig>,
        route: drop_oldest::Sender<PeerId, ts_packet::PacketMut>,
        dials: mpsc::UnboundedReceiver<tokio::time::Instant>,
        closes: mpsc::UnboundedReceiver<tokio::time::Instant>,
        /// The peer that packets go to.
        peer: PeerId,
        sent: mpsc::UnboundedReceiver<Sent>,
        rebind: watch::Sender<RebindSignal>,
        link: watch::Sender<Link>,
        home: watch::Sender<bool>,
        disco: drop_oldest::Sender<NodePublicKey, Vec<u8>>,
        activity: crate::dataplane::PeerActivity,
        _shutdown: watch::Sender<bool>,
        _tasks: JoinSet<()>,
    }

    impl RedialRegion {
        fn send(&self) {
            self.queue(Sent::Packet(0));
        }

        fn queue(&self, what: Sent) {
            match what {
                Sent::Packet(n) => {
                    let packet = PacketMut::from(&[n][..]);
                    self.route.send((self.peer, vec![packet])).unwrap();
                }
                Sent::Disco(n) => {
                    let to = NodeKeyPair::new().public;
                    self.disco.send((to, vec![vec![n]])).unwrap();
                }
            }
        }

        /// What was sent until now.
        fn sent(&mut self) -> Vec<Sent> {
            std::iter::from_fn(|| self.sent.try_recv().ok()).collect()
        }

        /// The dials made in the next `span` of (paused) time.
        async fn dials_within(&mut self, span: Duration) -> Vec<tokio::time::Instant> {
            tokio::time::sleep(span).await;
            std::iter::from_fn(|| self.dials.try_recv().ok()).collect()
        }
    }

    /// A server that always has another frame of 512 KiB for us, up to 100, and says when a session
    /// ends.
    struct FloodSession {
        frames: Arc<std::sync::atomic::AtomicUsize>,
        from: NodePublicKey,
        chatty: ChattySession,
    }

    const FLOOD_FRAME: usize = 512 * 1024;

    impl UnderlayTransport for FloodSession {
        type PeerKey = NodePublicKey;
        type Error = ts_derp::Error;

        async fn send(
            &self,
            packet_batch: impl ts_transport::BatchSendIter<Self::PeerKey>,
        ) -> Result<(), Self::Error> {
            self.chatty.send(packet_batch).await
        }

        async fn recv(&self) -> impl BatchRecvIter<Self::PeerKey, Error = Self::Error> {
            self.chatty.recv().await
        }
    }

    impl DerpSession for FloodSession {
        fn local_addr(&self) -> Option<SocketAddr> {
            None
        }

        /// The next frame that is read brings the answer.
        async fn ping(&self, timeout: Duration) -> Result<(), ts_derp::Error> {
            let read = || self.frames.load(std::sync::atomic::Ordering::SeqCst);
            let before = read();
            tokio::time::timeout(timeout, async {
                while read() == before {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .map_err(|_| ts_derp::Error::IoFailure(std::io::ErrorKind::TimedOut.into()))
        }

        async fn send_one(&self, to: NodePublicKey, msg: &[u8]) -> Result<(), ts_derp::Error> {
            self.chatty.send_one(to, msg).await
        }

        async fn send_pong(&self, _: [u8; 8]) -> Result<(), ts_derp::Error> {
            Ok(())
        }

        async fn note_preferred(&self, _preferred: bool) -> Result<(), ts_derp::Error> {
            Ok(())
        }

        async fn recv_event(&self) -> Result<ts_derp::RecvEvent, ts_derp::Error> {
            let n = self
                .frames
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n >= 100 {
                std::future::pending::<()>().await;
            }
            let mut frame = vec![4u8; FLOOD_FRAME];
            frame[8..16].copy_from_slice(&n.to_be_bytes());
            Ok(ts_derp::RecvEvent::Packet(self.from, frame.into()))
        }
    }

    /// While the dataplane takes nothing, a connection reads no frames past the limit, so its server
    /// has to wait. It goes on sending packets and disco frames, and it can be closed. All that it
    /// read arrives in order when the dataplane is back, and then it reads on. What waited holds
    /// nothing once the connection is gone.
    #[tokio::test(start_paused = true)]
    async fn a_derp_connection_waits_for_the_dataplane_and_still_sends() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let activity = crate::dataplane::PeerActivity::default();
        let (mut up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, mut received) = UnderlayToDataplane::for_test(activity);
        let (_home, mut home_rx) = watch::channel(true);
        let (rebind, mut rebind_rx) = watch::channel(RebindSignal::default());
        let (_link, mut link_rx) = watch::channel(Link::UP);
        let (disco, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (sent_tx, mut sent) = mpsc::unbounded_channel();
        let (closed, mut closes) = mpsc::unbounded_channel();
        let from = NodeKeyPair::new().public;
        let mut peer_db = PeerDb::default();
        let peer = peer_db.upsert(&relay_peer(from));
        let frames = Arc::new(AtomicUsize::new(0));
        let read = frames.clone();
        let task = tokio::spawn(async move {
            run_derp_once_with(
                region_id(7),
                &down,
                &mut up,
                &mut home_rx,
                &mut disco_rx,
                &mut rebind_rx,
                &mut link_rx,
                &mut false,
                &mut Redial::default(),
                &RwLock::new(Some(Arc::new(peer_db))),
                &RwLock::new(None),
                &RwLock::new(HashMap::new()),
                &AtomicBool::new(false),
                || {
                    let session = FloodSession {
                        frames: frames.clone(),
                        from,
                        chatty: ChattySession {
                            lost: false,
                            send: Duration::ZERO,
                            sent: sent_tx.clone(),
                            closed: closed.clone(),
                        },
                    };
                    async move { Ok(session) }
                },
            )
            .await
        });
        let settle = async || tokio::time::sleep(Duration::from_secs(1)).await;
        let fits = ts_dataplane::async_tokio::UNDERLAY_INPUT_BYTES / FLOOD_FRAME;

        settle().await;
        assert_eq!(read.load(Ordering::SeqCst), fits + 1);
        for n in 0..3 {
            let packet = PacketMut::from(&[n][..]);
            route.send((peer, vec![packet])).unwrap();
            disco.send((from, vec![vec![n]])).unwrap();
            settle().await;
            let sent: Vec<_> = std::iter::from_fn(|| sent.try_recv().ok()).collect();
            assert_eq!(sent.len(), 2);
            assert!(sent.contains(&Sent::Packet(n)) && sent.contains(&Sent::Disco(n)));
        }
        assert_eq!(read.load(Ordering::SeqCst), fits + 1);

        for expected in 0..5 * fits {
            let (from, _, packets) = received.recv().await.unwrap();
            let n = usize::from_be_bytes(packets[0][8..16].try_into().unwrap());
            assert_eq!((from, packets.len(), n), (peer, 1, expected));
        }
        settle().await;
        assert_eq!(read.load(Ordering::SeqCst), 6 * fits + 1);

        // A ping after a network change needs the reader for its answer. The connection stays if the
        // dataplane takes a packet in time. If it takes none for 3 s, the connection closes, as in Go.
        rebind.send_replace(RebindSignal::now(None));
        settle().await;
        received.recv().await.unwrap();
        tokio::time::sleep(2 * REBIND_PING_TIMEOUT).await;
        assert!(closes.try_recv().is_err());
        rebind.send_replace(RebindSignal::now(None));
        tokio::time::sleep(REBIND_PING_TIMEOUT - Duration::from_millis(100)).await;
        assert!(closes.try_recv().is_err());
        settle().await;
        assert!(closes.try_recv().is_ok());

        // The network is gone from under the connection, which waits: it closes and a new one reads.
        assert!(closes.try_recv().is_err());
        rebind.send_replace(RebindSignal::now(Some(vec!["192.0.2.1".parse().unwrap()])));
        settle().await;
        assert!(closes.try_recv().is_ok());

        task.abort();
        let mut left = 0;
        while received.recv().await.is_some() {
            left += 1;
        }
        assert_eq!(left, fits);
    }

    fn redial_region(dial: Dial) -> RedialRegion {
        let (config, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(7, "derp.example.com")),
            withdrawals: 0,
            keys: Arc::new(NodeKeyPair::new()),
            changed_at: None,
        });
        let (home, home_rx) = watch::channel(false);
        let (shutdown, shutdown_rx) = watch::channel(false);
        let (rebind, rebind_rx) = watch::channel(RebindSignal::default());
        let (link, link_rx) = watch::channel(Link::UP);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, received) = UnderlayToDataplane::for_test(activity.clone());
        let (disco, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (dial_tx, dials) = mpsc::unbounded_channel();
        let (closed, closes) = mpsc::unbounded_channel();
        let (sent_tx, sent) = mpsc::unbounded_channel();
        let mut peer_db = PeerDb::default();
        let peer = peer_db.upsert(&relay_peer(NodeKeyPair::new().public));
        let peer_db = RwLock::new(Some(Arc::new(peer_db)));
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            // Kept so the worker sees its receive channel open.
            let _received = received;
            region_worker(
                region_id(7),
                RegionQueues {
                    spawned_after: 0,
                    config: config_rx,
                    shutdown: shutdown_rx,
                    up,
                    down,
                    home_derp: home_rx,
                    disco: disco_rx,
                    recv_error_env: None,
                    rebind_check: rebind_rx,
                    network_up: link_rx,
                    ever_connected: false,
                    redial: Redial::default(),
                },
                async move |_: &DerpRegion, _: &NodeKeyPair, queues: &mut RegionQueues| {
                    run_derp_once_with(
                        region_id(7),
                        &queues.down,
                        &mut queues.up,
                        &mut queues.home_derp,
                        &mut queues.disco,
                        &mut queues.rebind_check,
                        &mut queues.network_up,
                        &mut queues.ever_connected,
                        &mut queues.redial,
                        &peer_db,
                        &RwLock::new(None),
                        &RwLock::new(HashMap::new()),
                        &AtomicBool::new(false),
                        || {
                            dial_tx.send(tokio::time::Instant::now()).ok();
                            let mut session = ChattySession {
                                lost: false,
                                send: Duration::ZERO,
                                sent: sent_tx.clone(),
                                closed: closed.clone(),
                            };
                            async move {
                                match dial {
                                    Dial::Refused => {
                                        return Err(std::io::Error::from(
                                            std::io::ErrorKind::ConnectionRefused,
                                        )
                                        .into());
                                    }
                                    Dial::LostAtOnce => session.lost = true,
                                    Dial::StaysUp => {}
                                    Dial::Slow(handshake) => tokio::time::sleep(handshake).await,
                                    Dial::SlowSends(send) => session.send = send,
                                }
                                Ok(session)
                            }
                        },
                    )
                    .await
                },
            )
            .await;
        });
        RedialRegion {
            config,
            route,
            dials,
            closes,
            peer,
            sent,
            rebind,
            link,
            home,
            disco,
            activity,
            _shutdown: shutdown,
            _tasks: tasks,
        }
    }

    /// Go keeps a region in `activeDerp`, and its reader redialing, until 60 s after the last send
    /// (`runDerpReader` and `cleanStaleDerp`, `wgengine/magicsock/derp.go:535-600,997-1027`).
    #[tokio::test(start_paused = true)]
    async fn a_region_that_is_not_home_redials_for_a_minute_after_the_last_send() {
        for dial in [Dial::Refused, Dial::LostAtOnce] {
            let mut region = redial_region(dial);
            let quiet = region.dials_within(Duration::from_secs(300)).await;
            assert!(quiet.is_empty(), "nothing to send, nothing to dial");

            let sent = tokio::time::Instant::now();
            region.send();
            let dials = region.dials_within(Duration::from_secs(300)).await;
            assert!(
                dials.len() > 5,
                "one packet must keep it redialing, got {} dials",
                dials.len()
            );
            let last = dials.last().unwrap().duration_since(sent);
            assert!(
                last > Duration::from_secs(50) && last < DERP_INACTIVE_CLEANUP,
                "it stops a minute after the send, not {last:?} after"
            );
        }
    }

    /// What a peer sends us does not hold the connection open; what we send does.
    #[tokio::test(start_paused = true)]
    async fn only_sends_keep_a_region_that_is_not_home_connected() {
        let mut region = redial_region(Dial::StaysUp);
        region.send();
        let first = region.dials.recv().await.unwrap();
        tokio::time::sleep(Duration::from_secs(40)).await;
        region.send();
        let closed = tokio::time::timeout(Duration::from_secs(300), region.closes.recv())
            .await
            .expect("received packets alone do not hold it open")
            .unwrap();
        assert_eq!(closed.duration_since(first), Duration::from_secs(100));
        assert!(
            region
                .dials_within(Duration::from_secs(300))
                .await
                .is_empty(),
            "an idle close is not a lost connection"
        );
    }

    /// Go closes the region and forgets its last send when its servers change, and on a rebind
    /// reconnects home only (`wgengine/magicsock/derp.go:915-956`).
    #[tokio::test(start_paused = true)]
    async fn a_config_change_or_a_rebind_ends_the_redials() {
        for rebind in [false, true] {
            let mut region = redial_region(Dial::Refused);
            region.send();
            assert!(
                !region
                    .dials_within(Duration::from_secs(20))
                    .await
                    .is_empty()
            );
            if rebind {
                region.rebind.send_replace(RebindSignal::now(None));
            } else {
                assert!(configure_region(
                    &region.config,
                    &region_on(7, "derp2.example.com")
                ));
            }
            assert!(
                region
                    .dials_within(Duration::from_secs(300))
                    .await
                    .is_empty(),
                "rebind = {rebind}"
            );
            region.send();
            assert!(!region.dials_within(Duration::from_secs(1)).await.is_empty());
        }
    }

    /// A send that follows a change at once, before the region's task has run, belongs to the new
    /// connection: it dials and is sent. What was queued before the change is not. In Go both take
    /// the magicsock lock, so the send gets the new write queue
    /// (`wgengine/magicsock/derp.go:339-346,860-872`).
    #[tokio::test(start_paused = true)]
    async fn a_send_right_after_a_change_is_not_lost() {
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Change {
            Key,
            Servers,
            Rebind,
            NetworkBack,
        }
        for change in [
            Change::Key,
            Change::Servers,
            Change::Rebind,
            Change::NetworkBack,
        ] {
            for dial in [Dial::StaysUp, Dial::Refused] {
                // A connection that is up outlives these two.
                if matches!(dial, Dial::StaysUp)
                    && matches!(change, Change::Rebind | Change::NetworkBack)
                {
                    continue;
                }
                for what in [Sent::Packet as fn(u8) -> Sent, Sent::Disco] {
                    let mut region = redial_region(dial);
                    region.queue(what(1));
                    let before = region.dials_within(Duration::from_secs(20)).await;
                    assert!(!before.is_empty());
                    region.sent();

                    region.queue(what(2));
                    match change {
                        Change::Key => {
                            assert!(rekey_region(&region.config, &Arc::new(NodeKeyPair::new())));
                        }
                        Change::Servers => assert!(configure_region(
                            &region.config,
                            &region_on(7, "derp2.example.com")
                        )),
                        Change::Rebind => {
                            region.rebind.send_replace(RebindSignal::now(None));
                        }
                        Change::NetworkBack => region.link.send_modify(|link| {
                            assert!(link.update(false));
                            assert!(link.update(true));
                        }),
                    }
                    let changed = tokio::time::Instant::now();
                    region.queue(what(3));

                    let case = format!("{change:?} {:?}", what(3));
                    let dials = region.dials_within(Duration::from_secs(300)).await;
                    let first = dials.first().unwrap_or_else(|| panic!("{case}: no dial"));
                    assert!(*first - changed <= DERP_REDIAL_FLOOR, "{case}");
                    if matches!(dial, Dial::StaysUp) {
                        assert_eq!(region.sent(), [what(3)], "{case}");
                    }
                }
            }
        }
    }

    /// A handshake can outlast what waits for it. The region then closes without sending the old
    /// packets, unless something newer waits.
    #[tokio::test(start_paused = true)]
    async fn a_slow_handshake_does_not_send_what_expired_meanwhile() {
        let handshake = Duration::from_secs(90);
        for what in [Sent::Packet as fn(u8) -> Sent, Sent::Disco] {
            for fresh in [false, true] {
                // The task waits for traffic already, or first runs with the packet queued.
                for parked in [false, true] {
                    let mut region = redial_region(Dial::Slow(handshake));
                    if parked {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    let start = tokio::time::Instant::now();
                    region.queue(what(1));
                    tokio::time::sleep(Duration::from_secs(50)).await;
                    if fresh {
                        region.queue(what(2));
                    }
                    let dials = region.dials_within(Duration::from_secs(300)).await;
                    assert_eq!(dials.len(), 1, "fresh = {fresh}, parked = {parked}");
                    let expected = if fresh { vec![what(2)] } else { vec![] };
                    assert_eq!(region.sent(), expected, "parked = {parked}");
                    let closed = region.closes.try_recv().expect("closed") - start;
                    let kept = if fresh {
                        Duration::from_secs(50) + DERP_INACTIVE_CLEANUP
                    } else {
                        handshake
                    };
                    assert_eq!(closed, kept, "parked = {parked}");
                }
            }
        }
    }

    /// A packet that expired before it could be sent is not traffic with its peer. One that is sent
    /// is.
    #[tokio::test(start_paused = true)]
    async fn only_what_is_sent_counts_as_traffic() {
        let soon = Duration::from_secs(1);
        let data = |region: &RedialRegion| {
            let packet = PacketMut::from(&[4u8; 40][..]);
            region.route.send((region.peer, vec![packet])).unwrap();
        };
        let region = redial_region(Dial::Slow(Duration::from_secs(90)));
        data(&region);
        let queued = tokio::time::timeout(soon, region.activity.next()).await;
        assert_eq!(queued.unwrap(), [region.peer], "a peer that is dialed for");
        let expired = tokio::time::timeout(Duration::from_secs(120), region.activity.next()).await;
        assert!(expired.is_err(), "{expired:?}");

        let region = redial_region(Dial::StaysUp);
        for _ in 0..2 {
            data(&region);
            let sent = tokio::time::timeout(soon, region.activity.next()).await;
            assert_eq!(sent.unwrap(), [region.peer]);
            tokio::time::sleep(2 * soon).await;
        }
    }

    /// The same for a connection whose writes are stuck.
    #[tokio::test(start_paused = true)]
    async fn a_stuck_connection_does_not_send_what_expired_meanwhile() {
        let mut region = redial_region(Dial::SlowSends(Duration::from_secs(70)));
        region.home.send_replace(true);
        region.queue(Sent::Packet(1));
        tokio::time::sleep(Duration::from_secs(1)).await;
        region.queue(Sent::Packet(2));
        region.queue(Sent::Disco(3));
        tokio::time::sleep(Duration::from_secs(60)).await;
        region.queue(Sent::Packet(4));
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert_eq!(region.sent(), [Sent::Packet(1), Sent::Packet(4)]);
    }

    /// Go refuses a send while the network is down (`wgengine/magicsock/derp.go:339-342`), and
    /// dials nothing until it is back.
    #[tokio::test(start_paused = true)]
    async fn nothing_is_dialed_while_the_network_is_down() {
        for what in [Sent::Packet as fn(u8) -> Sent, Sent::Disco] {
            let mut region = redial_region(Dial::StaysUp);
            tokio::time::sleep(Duration::from_secs(1)).await;
            region.link.send_modify(|link| assert!(link.update(false)));
            tokio::time::sleep(Duration::from_secs(2)).await;
            region.queue(what(1));
            region.home.send_replace(true);
            let dials = region.dials_within(Duration::from_secs(30)).await;
            assert!(dials.is_empty(), "{:?}: {} dials", what(1), dials.len());

            region.home.send_replace(false);
            region.link.send_modify(|link| assert!(link.update(true)));
            let dials = region.dials_within(Duration::from_secs(30)).await;
            assert!(dials.is_empty(), "the send was refused, not kept");
            region.queue(what(2));
            assert_eq!(region.dials_within(Duration::from_secs(1)).await.len(), 1);
            assert_eq!(region.sent(), [what(2)]);

            // Also when the network is back before the task sees what was queued.
            let mut region = redial_region(Dial::StaysUp);
            tokio::time::sleep(Duration::from_secs(1)).await;
            region.link.send_modify(|link| assert!(link.update(false)));
            tokio::time::sleep(Duration::from_secs(2)).await;
            region.queue(what(1));
            region.link.send_modify(|link| assert!(link.update(true)));
            let dials = region.dials_within(Duration::from_secs(30)).await;
            assert!(dials.is_empty(), "{:?}: {} dials", what(1), dials.len());

            // Home is dialed as soon as the network is back.
            let mut region = redial_region(Dial::StaysUp);
            region.link.send_modify(|link| assert!(link.update(false)));
            region.home.send_replace(true);
            assert!(
                region
                    .dials_within(Duration::from_secs(30))
                    .await
                    .is_empty()
            );
            region.link.send_modify(|link| assert!(link.update(true)));
            assert_eq!(region.dials_within(Duration::from_secs(1)).await.len(), 1);
        }
    }

    /// Packets queued while the region cannot be dialed count from the time they were queued, so
    /// the redials end a minute after the last send however many are waiting. In between, a send
    /// ends the backoff, as it dials at once in Go, but never sooner than the floor: a server that
    /// closes right after the handshake is not dialed for every packet.
    #[tokio::test(start_paused = true)]
    async fn a_busy_sender_to_a_region_that_fails_is_bounded() {
        for dial in [Dial::Refused, Dial::LostAtOnce] {
            let mut region = redial_region(dial);
            let start = tokio::time::Instant::now();
            for _ in 0..6000 {
                region.send();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let last_send = tokio::time::Instant::now();
            let dials = region.dials_within(Duration::from_secs(1200)).await;
            let gaps: Vec<_> = dials.windows(2).map(|d| d[1] - d[0]).collect();
            let busy = dials.iter().filter(|at| **at <= last_send).count();
            // A refused dial has the backoff's own spacing, which starts lower.
            if matches!(dial, Dial::LostAtOnce) {
                assert!(
                    gaps.iter().all(|gap| *gap >= DERP_REDIAL_FLOOR),
                    "dials closer than the floor: {:?}",
                    gaps.iter().min()
                );
            }
            assert!(
                (100..=130).contains(&busy),
                "a send ends the backoff: {busy} dials in a minute"
            );
            let last = *dials.last().unwrap();
            assert!(
                last < last_send + DERP_INACTIVE_CLEANUP,
                "the last dial came {:?} after the start and {:?} after the last send",
                last - start,
                last - last_send
            );
        }
    }

    /// What waited longer than a minute is not sent on the connection that comes at last.
    #[tokio::test(start_paused = true)]
    async fn packets_older_than_the_window_are_not_sent() {
        let (home, mut home_rx) = watch::channel(true);
        let (mut up, route) = UnderlayFromDataplane::derp_for_test(Default::default());
        let (disco, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let packet = |n: u8| (PeerId(n.into()), vec![PacketMut::from(&[n][..])]);
        let key = NodeKeyPair::new().public;
        route.send(packet(1)).unwrap();
        disco.send((key, vec![vec![1]])).unwrap();
        tokio::time::advance(Duration::from_secs(30)).await;
        route.send(packet(2)).unwrap();
        disco.send((key, vec![vec![2]])).unwrap();
        tokio::time::advance(Duration::from_secs(31)).await;

        let mut redial = Redial::default();
        wait_to_dial(
            &mut home_rx,
            &mut up,
            &mut disco_rx,
            &mut watch::channel(Link::UP).1,
            &mut redial,
            &AtomicBool::new(false),
        )
        .await;
        assert_eq!(
            redial.last_write.unwrap().at.elapsed(),
            Duration::from_secs(31),
            "counted from the time it was queued"
        );
        drop((route, disco, home));
        assert_eq!(up.recv().await, Some(packet(2)));
        assert_eq!(up.recv().await, None);
        assert_eq!(disco_rx.recv().await, Some((key, vec![vec![2]])));
        assert_eq!(disco_rx.recv().await, None);
    }

    /// Go closes every region when the network is lost and reconnects home only
    /// (`SetNetworkUp`, `wgengine/magicsock/magicsock.go:2841-2859`).
    #[tokio::test(start_paused = true)]
    async fn losing_the_network_ends_the_redials() {
        // Lost during the backoff for good, or back before the worker could notice.
        for back in [false, true] {
            for dial in [Dial::Refused, Dial::LostAtOnce] {
                let mut region = redial_region(dial);
                region.send();
                let before = region.dials_within(Duration::from_secs(20)).await;
                assert!(!before.is_empty());
                region.send();
                region.link.send_modify(|link| assert!(link.update(false)));
                if back {
                    region.link.send_modify(|link| assert!(link.update(true)));
                }
                let after = region.dials_within(Duration::from_secs(300)).await;
                assert!(after.is_empty(), "back = {back}: {} dials", after.len());
                if !back {
                    region.link.send_modify(|link| assert!(link.update(true)));
                }
                assert!(
                    region
                        .dials_within(Duration::from_secs(300))
                        .await
                        .is_empty(),
                    "the network is back, but nothing was sent"
                );
                region.send();
                assert!(!region.dials_within(Duration::from_secs(1)).await.is_empty());
            }
        }
    }

    #[derive(Clone, Copy)]
    enum FakePing {
        Answer,
        Hang,
        AnswerFirstAfterThenHang(Duration),
    }

    struct FakeDerpSession {
        local_addr: Option<SocketAddr>,
        ping: FakePing,
        pings: Arc<std::sync::atomic::AtomicUsize>,
        closed: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Drop for FakeDerpSession {
        fn drop(&mut self) {
            self.closed
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl UnderlayTransport for FakeDerpSession {
        type PeerKey = NodePublicKey;
        type Error = ts_derp::Error;

        async fn send(
            &self,
            _packet_batch: impl ts_transport::BatchSendIter<Self::PeerKey>,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        async fn recv(&self) -> impl BatchRecvIter<Self::PeerKey, Error = Self::Error> {
            std::future::pending::<
                [Result<(NodePublicKey, [ts_packet::PacketMut; 0]), ts_derp::Error>; 0],
            >()
            .await
        }
    }

    impl DerpSession for FakeDerpSession {
        fn local_addr(&self) -> Option<SocketAddr> {
            self.local_addr
        }

        async fn ping(&self, timeout: Duration) -> Result<(), ts_derp::Error> {
            let n = self.pings.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            match self.ping {
                FakePing::Answer => Ok(()),
                FakePing::AnswerFirstAfterThenHang(delay) if n == 1 => {
                    tokio::time::sleep(delay).await;
                    Ok(())
                }
                FakePing::Hang | FakePing::AnswerFirstAfterThenHang(_) => {
                    tokio::time::sleep(timeout).await;
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "fake derp ping timed out",
                    )
                    .into())
                }
            }
        }

        async fn send_one(
            &self,
            _node_key: NodePublicKey,
            _msg: &[u8],
        ) -> Result<(), ts_derp::Error> {
            Ok(())
        }

        async fn note_preferred(&self, _preferred: bool) -> Result<(), ts_derp::Error> {
            Ok(())
        }

        async fn recv_event(&self) -> Result<ts_derp::RecvEvent, ts_derp::Error> {
            std::future::pending().await
        }

        async fn send_pong(&self, _payload: [u8; 8]) -> Result<(), ts_derp::Error> {
            Ok(())
        }
    }

    /// Go v1.106.0 `maybeCloseDERPsOnRebind` + `closeOrReconnectDERPLocked`
    /// (wgengine/magicsock/derp.go:915-957): when a connection's local IP is no longer on the
    /// default-route interface, it closes immediately without waiting for a ping, and the home
    /// region redials at once.
    #[tokio::test(start_paused = true)]
    async fn rebind_check_closes_and_redials_home_when_local_ip_is_gone() {
        let activity = crate::dataplane::PeerActivity::default();
        let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_home_tx, mut home_rx) = watch::channel(true);
        let (_disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
        let peer_db = Arc::new(RwLock::new(None));
        let direct_sock = Arc::new(RwLock::new(None));
        let observed_routes = Arc::new(RwLock::new(HashMap::new()));

        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (dial_tx, mut dial_rx) = mpsc::unbounded_channel::<usize>();

        let task = tokio::spawn({
            let dials = dials.clone();
            let pings = pings.clone();
            let closed = closed.clone();
            async move {
                let mut ever_connected = false;
                drop(
                    run_derp_once_with(
                        region_id(1),
                        &down,
                        &mut up,
                        &mut home_rx,
                        &mut disco_rx,
                        &mut rebind_rx,
                        &mut watch::channel(Link::UP).1,
                        &mut ever_connected,
                        &mut Redial::default(),
                        &peer_db,
                        &direct_sock,
                        &observed_routes,
                        &AtomicBool::new(false),
                        move || {
                            let n = dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                            let _ = dial_tx.send(n);
                            let session = FakeDerpSession {
                                local_addr: Some("192.0.2.1:50000".parse().unwrap()),
                                ping: FakePing::Hang,
                                pings: pings.clone(),
                                closed: closed.clone(),
                            };
                            async move { Ok(session) }
                        },
                    )
                    .await,
                );
            }
        });

        assert_eq!(dial_rx.recv().await, Some(1));

        // Default-route interface moved to 198.51.100.2: old connection must close at once
        // without pinging, and home must redial immediately.
        let before = tokio::time::Instant::now();
        rebind_tx.send_modify(|sig| {
            sig.at = Some(Stamp::now());
            sig.local_ips = Some(vec!["198.51.100.2".parse().unwrap()]);
        });

        assert_eq!(dial_rx.recv().await, Some(2));
        assert_eq!(before.elapsed(), Duration::ZERO);
        assert_eq!(closed.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(pings.load(std::sync::atomic::Ordering::SeqCst), 0);
        task.abort();
    }

    /// A non-home region whose local IP left the default-route interface closes immediately on
    /// rebind and does NOT redial while idle (Go `closeOrReconnectDERPLocked`, derp.go:951-956).
    #[tokio::test(start_paused = true)]
    async fn rebind_check_closes_non_home_without_redialing_when_local_ip_is_gone() {
        let activity = crate::dataplane::PeerActivity::default();
        let (mut up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_home_tx, mut home_rx) = watch::channel(false);
        let (_disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
        let peer_db = Arc::new(RwLock::new(None));
        let direct_sock = Arc::new(RwLock::new(None));
        let observed_routes = Arc::new(RwLock::new(HashMap::new()));

        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (dial_tx, mut dial_rx) = mpsc::unbounded_channel::<usize>();

        let task = tokio::spawn({
            let dials = dials.clone();
            let pings = pings.clone();
            let closed = closed.clone();
            async move {
                let mut ever_connected = false;
                drop(
                    run_derp_once_with(
                        region_id(2),
                        &down,
                        &mut up,
                        &mut home_rx,
                        &mut disco_rx,
                        &mut rebind_rx,
                        &mut watch::channel(Link::UP).1,
                        &mut ever_connected,
                        &mut Redial::default(),
                        &peer_db,
                        &direct_sock,
                        &observed_routes,
                        &AtomicBool::new(false),
                        move || {
                            let n = dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                            let _ = dial_tx.send(n);
                            let session = FakeDerpSession {
                                local_addr: Some("192.0.2.1:50000".parse().unwrap()),
                                ping: FakePing::Hang,
                                pings: pings.clone(),
                                closed: closed.clone(),
                            };
                            async move { Ok(session) }
                        },
                    )
                    .await,
                );
            }
        });

        // Wake the non-home region with one packet.
        route
            .send((PeerId(1), vec![ts_packet::PacketMut::from(&[0u8; 4][..])]))
            .unwrap();
        assert_eq!(dial_rx.recv().await, Some(1));

        rebind_tx.send_modify(|sig| {
            sig.at = Some(Stamp::now());
            sig.local_ips = Some(vec!["198.51.100.2".parse().unwrap()]);
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(5)).await;

        assert_eq!(closed.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(dial_rx.try_recv().is_err());
        task.abort();
    }

    /// Go's `Conn.DERPs` (wgengine/magicsock/derp.go:1043-1049) counts a region from the start of
    /// its dial until its connection closes, also while it backs off after an attempt that failed
    /// (wgengine/magicsock/derp.go:562-599), and always the home region.
    #[tokio::test(start_paused = true)]
    async fn a_region_counts_from_its_dial_until_it_closes() {
        use kameo::actor::Spawn as _;

        let env = crate::peer_tracker::tka_tests::test_env();
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_no_home_tx, no_home) = watch::channel(None);
        let multiderp = Multiderp::spawn((env, dataplane.clone(), no_home));
        let (transport_id, _up, _down) = dataplane.ask(NewDerpTransport).await.unwrap();

        let activity = crate::dataplane::PeerActivity::default();
        let (up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (home_tx, home_rx) = watch::channel(false);
        let (disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let config = watch::Sender::new(RegionConfig {
            region: Some(region_on(1, "a.example")),
            withdrawals: 0,
            keys: Arc::new(NodeKeyPair::new()),
            changed_at: None,
        });
        let shutdown = watch::Sender::new(false);
        let queues = RegionQueues {
            config: config.subscribe(),
            spawned_after: 0,
            shutdown: shutdown.subscribe(),
            up,
            down,
            home_derp: home_rx,
            disco: disco_rx,
            recv_error_env: None,
            rebind_check: watch::channel(RebindSignal::default()).1,
            network_up: watch::channel(Link::UP).1,
            ever_connected: false,
            redial: Redial::default(),
        };
        let connected = Arc::new(AtomicBool::new(false));
        let (dial_tx, mut dial_rx) = mpsc::unbounded_channel();
        // Each dial waits here for its result: whether it connects.
        let (accept, accepts) = mpsc::unbounded_channel::<bool>();
        let accepts = Arc::new(tokio::sync::Mutex::new(accepts));
        let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (task_connected, task_closed) = (connected.clone(), closed.clone());
        let worker = region_worker(
            region_id(1),
            queues,
            async move |_region: &DerpRegion, _keys: &NodeKeyPair, queues: &mut RegionQueues| {
                run_derp_once_with(
                    region_id(1),
                    &queues.down,
                    &mut queues.up,
                    &mut queues.home_derp,
                    &mut queues.disco,
                    &mut queues.rebind_check,
                    &mut queues.network_up,
                    &mut queues.ever_connected,
                    &mut queues.redial,
                    &RwLock::new(None),
                    &RwLock::new(None),
                    &RwLock::new(HashMap::new()),
                    &task_connected,
                    || {
                        dial_tx.send("dialing").unwrap();
                        let (accepts, dial_tx) = (accepts.clone(), dial_tx.clone());
                        let closed = task_closed.clone();
                        async move {
                            if accepts.lock().await.recv().await != Some(true) {
                                dial_tx.send("failed").unwrap();
                                return Err(std::io::Error::other("dial failed").into());
                            }
                            Ok(FakeDerpSession {
                                local_addr: None,
                                ping: FakePing::Answer,
                                pings: Arc::default(),
                                closed,
                            })
                        }
                    },
                )
                .await
            },
        );
        let entry = RegionEntry {
            transport_id,
            config,
            home_derp: home_tx.clone(),
            disco_tx,
            connected,
        };
        let install = test_support::Install {
            id: region_id(1),
            entry,
            worker: Box::pin(worker),
        };
        multiderp.tell(install).await.unwrap();
        let live = async || multiderp.ask(LiveConnections).await.unwrap();
        assert_eq!(live().await, 0, "nothing to send: no connection");

        let send = || {
            route
                .send((PeerId(1), vec![ts_packet::PacketMut::from(&[0u8; 4][..])]))
                .unwrap();
        };
        send();
        assert_eq!(dial_rx.recv().await, Some("dialing"));
        assert_eq!(live().await, 1, "dialing");
        // The clock is paused, so the backoff cannot end while this test has work to do.
        accept.send(false).unwrap();
        assert_eq!(dial_rx.recv().await, Some("failed"));
        assert_eq!(live().await, 1, "waiting to dial again");
        send();
        assert_eq!(dial_rx.recv().await, Some("dialing"));
        accept.send(true).unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(live().await, 1, "connected");
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        assert_eq!(live().await, 0, "closed after 60 s with no traffic");

        // The home region counts, connected or between two attempts.
        home_tx.send_replace(true);
        assert_eq!(live().await, 1);
    }

    /// When a connection's local IP is still on the default-route interface (or `local_ips` is
    /// unavailable), `RebindCheck` pings it with a 3 s timeout: a live connection that answers
    /// stays open; a silent one is closed at 3 s and home redials at once (Go derp.go:928-939).
    #[tokio::test(start_paused = true)]
    async fn rebind_check_pings_surviving_or_unknown_local_ip_and_closes_silent_at_3s() {
        // Case A: server answers the ping -> connection stays open.
        {
            let activity = crate::dataplane::PeerActivity::default();
            let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
            let (down, _received) = UnderlayToDataplane::for_test(activity);
            let (_home_tx, mut home_rx) = watch::channel(true);
            let (_disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
            let (rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
            let peer_db = Arc::new(RwLock::new(None));
            let direct_sock = Arc::new(RwLock::new(None));
            let observed_routes = Arc::new(RwLock::new(HashMap::new()));

            let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (dial_tx, mut dial_rx) = mpsc::unbounded_channel::<usize>();

            let task = tokio::spawn({
                let dials = dials.clone();
                let pings = pings.clone();
                let closed = closed.clone();
                async move {
                    let mut ever_connected = false;
                    drop(
                        run_derp_once_with(
                            region_id(1),
                            &down,
                            &mut up,
                            &mut home_rx,
                            &mut disco_rx,
                            &mut rebind_rx,
                            &mut watch::channel(Link::UP).1,
                            &mut ever_connected,
                            &mut Redial::default(),
                            &peer_db,
                            &direct_sock,
                            &observed_routes,
                            &AtomicBool::new(false),
                            move || {
                                let n = dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                                let _ = dial_tx.send(n);
                                let session = FakeDerpSession {
                                    local_addr: Some("192.0.2.1:50000".parse().unwrap()),
                                    ping: FakePing::Answer,
                                    pings: pings.clone(),
                                    closed: closed.clone(),
                                };
                                async move { Ok(session) }
                            },
                        )
                        .await,
                    );
                }
            });

            assert_eq!(dial_rx.recv().await, Some(1));
            rebind_tx.send_modify(|sig| {
                sig.at = Some(Stamp::now());
                sig.local_ips = Some(vec!["192.0.2.1".parse().unwrap()]);
            });
            tokio::time::advance(Duration::from_secs(5)).await;

            assert_eq!(pings.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert_eq!(closed.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 1);
            task.abort();
        }

        // Case A2: a newer rebind arrives while ping 1 is in flight; when ping 1 succeeds,
        // a follow-up ping is spawned for the newer rebind, and when that ping times out the
        // connection closes and redials.
        {
            let activity = crate::dataplane::PeerActivity::default();
            let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
            let (down, _received) = UnderlayToDataplane::for_test(activity);
            let (_home_tx, mut home_rx) = watch::channel(true);
            let (_disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
            let (rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
            let peer_db = Arc::new(RwLock::new(None));
            let direct_sock = Arc::new(RwLock::new(None));
            let observed_routes = Arc::new(RwLock::new(HashMap::new()));

            let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (dial_tx, mut dial_rx) = mpsc::unbounded_channel::<usize>();

            let task = tokio::spawn({
                let dials = dials.clone();
                let pings = pings.clone();
                let closed = closed.clone();
                async move {
                    let mut ever_connected = false;
                    drop(
                        run_derp_once_with(
                            region_id(1),
                            &down,
                            &mut up,
                            &mut home_rx,
                            &mut disco_rx,
                            &mut rebind_rx,
                            &mut watch::channel(Link::UP).1,
                            &mut ever_connected,
                            &mut Redial::default(),
                            &peer_db,
                            &direct_sock,
                            &observed_routes,
                            &AtomicBool::new(false),
                            move || {
                                let n = dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                                let _ = dial_tx.send(n);
                                let session = FakeDerpSession {
                                    local_addr: Some("192.0.2.1:50000".parse().unwrap()),
                                    ping: FakePing::AnswerFirstAfterThenHang(Duration::from_secs(
                                        1,
                                    )),
                                    pings: pings.clone(),
                                    closed: closed.clone(),
                                };
                                async move { Ok(session) }
                            },
                        )
                        .await,
                    );
                }
            });

            assert_eq!(dial_rx.recv().await, Some(1));
            // Rebind 1 starts ping 1 (answers after 1 s).
            rebind_tx.send_modify(|sig| {
                sig.at = Some(Stamp::now());
                sig.local_ips = Some(vec!["192.0.2.1".parse().unwrap()]);
            });
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert_eq!(pings.load(std::sync::atomic::Ordering::SeqCst), 1);

            tokio::time::advance(Duration::from_millis(500)).await;
            // Rebind 2 arrives while ping 1 is still in flight.
            rebind_tx.send_modify(|sig| {
                sig.at = Some(Stamp::now());
                sig.local_ips = Some(vec!["192.0.2.1".parse().unwrap()]);
            });
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert_eq!(pings.load(std::sync::atomic::Ordering::SeqCst), 1);

            // Ping 1 succeeds at t = 1 s -> triggers ping 2 immediately.
            tokio::time::advance(Duration::from_millis(500)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert_eq!(pings.load(std::sync::atomic::Ordering::SeqCst), 2);
            assert_eq!(closed.load(std::sync::atomic::Ordering::SeqCst), 0);

            // Ping 2 hangs and times out at 3 s -> closes and redials.
            tokio::time::advance(Duration::from_secs(3)).await;
            assert_eq!(dial_rx.recv().await, Some(2));
            assert_eq!(closed.load(std::sync::atomic::Ordering::SeqCst), 1);
            task.abort();
        }

        // Case B: `local_ips` is None (interface state unavailable) and server is silent ->
        // ping times out at 3 s, connection closes, and home redials at once.
        {
            let activity = crate::dataplane::PeerActivity::default();
            let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
            let (down, _received) = UnderlayToDataplane::for_test(activity);
            let (_home_tx, mut home_rx) = watch::channel(true);
            let (_disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
            let (rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
            let peer_db = Arc::new(RwLock::new(None));
            let direct_sock = Arc::new(RwLock::new(None));
            let observed_routes = Arc::new(RwLock::new(HashMap::new()));

            let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (dial_tx, mut dial_rx) = mpsc::unbounded_channel::<usize>();

            let task = tokio::spawn({
                let dials = dials.clone();
                let pings = pings.clone();
                let closed = closed.clone();
                async move {
                    let mut ever_connected = false;
                    drop(
                        run_derp_once_with(
                            region_id(1),
                            &down,
                            &mut up,
                            &mut home_rx,
                            &mut disco_rx,
                            &mut rebind_rx,
                            &mut watch::channel(Link::UP).1,
                            &mut ever_connected,
                            &mut Redial::default(),
                            &peer_db,
                            &direct_sock,
                            &observed_routes,
                            &AtomicBool::new(false),
                            move || {
                                let n = dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                                let _ = dial_tx.send(n);
                                let session = FakeDerpSession {
                                    local_addr: Some("192.0.2.1:50000".parse().unwrap()),
                                    ping: FakePing::Hang,
                                    pings: pings.clone(),
                                    closed: closed.clone(),
                                };
                                async move { Ok(session) }
                            },
                        )
                        .await,
                    );
                }
            });

            assert_eq!(dial_rx.recv().await, Some(1));
            let before = tokio::time::Instant::now();
            rebind_tx.send_modify(|sig| {
                sig.at = Some(Stamp::now());
                sig.local_ips = None;
            });

            assert_eq!(dial_rx.recv().await, Some(2));
            assert_eq!(before.elapsed(), REBIND_PING_TIMEOUT);
            assert_eq!(pings.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert_eq!(closed.load(std::sync::atomic::Ordering::SeqCst), 1);
            task.abort();
        }
    }

    /// A second rebind while a post-rebind ping is in flight keeps that ping: a silent connection
    /// still closes 3 s after the first rebind, not 3 s after the last one. Go starts one ping per
    /// rebind and the first failure closes the connection (wgengine/magicsock/derp.go:928-936).
    #[tokio::test(start_paused = true)]
    async fn rebind_burst_keeps_the_first_ping_deadline() {
        let activity = crate::dataplane::PeerActivity::default();
        let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_home_tx, mut home_rx) = watch::channel(true);
        let (_disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
        let peer_db = Arc::new(RwLock::new(None));
        let direct_sock = Arc::new(RwLock::new(None));
        let observed_routes = Arc::new(RwLock::new(HashMap::new()));

        let pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (dial_tx, mut dial_rx) = mpsc::unbounded_channel::<usize>();

        let task = tokio::spawn({
            let pings = pings.clone();
            let closed = closed.clone();
            async move {
                let mut ever_connected = false;
                let mut dials = 0;
                drop(
                    run_derp_once_with(
                        region_id(1),
                        &down,
                        &mut up,
                        &mut home_rx,
                        &mut disco_rx,
                        &mut rebind_rx,
                        &mut watch::channel(Link::UP).1,
                        &mut ever_connected,
                        &mut Redial::default(),
                        &peer_db,
                        &direct_sock,
                        &observed_routes,
                        &AtomicBool::new(false),
                        move || {
                            dials += 1;
                            let _ = dial_tx.send(dials);
                            let session = FakeDerpSession {
                                local_addr: Some("192.0.2.1:50000".parse().unwrap()),
                                ping: FakePing::Hang,
                                pings: pings.clone(),
                                closed: closed.clone(),
                            };
                            async move { Ok(session) }
                        },
                    )
                    .await,
                );
            }
        });

        assert_eq!(dial_rx.recv().await, Some(1));
        let before = tokio::time::Instant::now();
        rebind_tx.send_modify(|sig| sig.at = Some(Stamp::now()));
        // Let the session start its ping at t = 0 before the clock moves.
        while pings.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        rebind_tx.send_modify(|sig| sig.at = Some(Stamp::now()));

        assert_eq!(dial_rx.recv().await, Some(2));
        assert_eq!(before.elapsed(), REBIND_PING_TIMEOUT);
        assert_eq!(pings.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(closed.load(std::sync::atomic::Ordering::SeqCst), 1);
        task.abort();
    }

    /// A rebind-driven close followed by a failed home redial publishes [`DerpRecvError`] for the
    /// failed redial (matching Go v1.106.0 `closeOrReconnectDERPLocked` -> `startDerpHomeConnectLocked`
    /// -> `runDerpReader` -> `RecvDetail` dial error -> `c.ReSTUN("derp-recv-error")`,
    /// wgengine/magicsock/derp.go:586-588,946-957, derp/derphttp/derphttp_client.go:1195-1199).
    #[tokio::test(start_paused = true)]
    async fn rebind_close_then_failed_redial_publishes_derp_recv_error() {
        struct RecvErrSink(mpsc::UnboundedSender<DerpRecvError>);
        impl kameo::Actor for RecvErrSink {
            type Args = mpsc::UnboundedSender<DerpRecvError>;
            type Error = crate::Error;
            async fn on_start(args: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Self::Error> {
                Ok(Self(args))
            }
        }
        impl Message<DerpRecvError> for RecvErrSink {
            type Reply = ();
            async fn handle(&mut self, msg: DerpRecvError, _ctx: &mut Context<Self, Self::Reply>) {
                let _ = self.0.send(msg);
            }
        }

        let (env, shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let (err_tx, mut err_rx) = mpsc::unbounded_channel();
        use kameo::actor::Spawn as _;
        let sink = RecvErrSink::spawn(err_tx);
        env.subscribe::<DerpRecvError>(&sink).await.unwrap();

        let (_config_tx, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(9, "a.example")),
            withdrawals: 0,
            keys: Arc::new(NodeKeyPair::new()),
            changed_at: None,
        });
        let (_home_tx, home_rx) = watch::channel(true);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (rebind_tx, rebind_rx) = watch::channel(RebindSignal::default());

        let peer_db = Arc::new(RwLock::new(None));
        let direct_sock = Arc::new(RwLock::new(None));
        let observed_routes = Arc::new(RwLock::new(HashMap::new()));
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (dial_tx, mut dial_rx) = mpsc::unbounded_channel::<usize>();

        let task = tokio::spawn(region_worker(
            region_id(9),
            RegionQueues {
                config: config_rx,
                spawned_after: 0,
                shutdown: env.shutdown.clone(),
                up,
                down,
                home_derp: home_rx,
                disco: disco_rx,
                recv_error_env: Some(env),
                rebind_check: rebind_rx,
                network_up: watch::channel(Link::UP).1,
                ever_connected: false,
                redial: Redial::default(),
            },
            async move |_region: &DerpRegion, _keys: &NodeKeyPair, queues: &mut RegionQueues| {
                let dials = dials.clone();
                let pings = pings.clone();
                let closed = closed.clone();
                let dial_tx = dial_tx.clone();
                run_derp_once_with(
                    region_id(9),
                    &queues.down,
                    &mut queues.up,
                    &mut queues.home_derp,
                    &mut queues.disco,
                    &mut queues.rebind_check,
                    &mut queues.network_up,
                    &mut queues.ever_connected,
                    &mut queues.redial,
                    &peer_db,
                    &direct_sock,
                    &observed_routes,
                    &AtomicBool::new(false),
                    move || {
                        let n = dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                        let _ = dial_tx.send(n);
                        let pings = pings.clone();
                        let closed = closed.clone();
                        async move {
                            if n == 1 {
                                Ok(FakeDerpSession {
                                    local_addr: Some("192.0.2.1:50000".parse().unwrap()),
                                    ping: FakePing::Answer,
                                    pings,
                                    closed,
                                })
                            } else {
                                Err(ts_derp::Error::IoFailure(std::io::Error::other(
                                    "redial failed after rebind",
                                )))
                            }
                        }
                    },
                )
                .await
            },
        ));

        // Dial 1 connects cleanly.
        assert_eq!(dial_rx.recv().await, Some(1));

        // Rebind moves the default route off 192.0.2.1: closes session 1 and redials.
        rebind_tx.send_modify(|sig| {
            sig.at = Some(Stamp::now());
            sig.local_ips = Some(vec!["198.51.100.2".parse().unwrap()]);
        });

        // Dial 2 runs immediately and fails -> publishes DerpRecvError.
        assert_eq!(dial_rx.recv().await, Some(2));
        let got = tokio::time::timeout(Duration::from_secs(1), err_rx.recv())
            .await
            .expect("failed redial after rebind must publish DerpRecvError")
            .expect("channel open");
        assert_eq!(
            got,
            DerpRecvError {
                region: region_id(9)
            }
        );

        shutdown_tx.send(true).unwrap();
        task.await.unwrap();
    }

    struct FakeEventSession {
        preferred_tx: mpsc::UnboundedSender<bool>,
        events_rx:
            tokio::sync::Mutex<mpsc::UnboundedReceiver<Result<ts_derp::RecvEvent, ts_derp::Error>>>,
    }

    impl UnderlayTransport for FakeEventSession {
        type PeerKey = NodePublicKey;
        type Error = ts_derp::Error;

        async fn send(
            &self,
            _packet_batch: impl ts_transport::BatchSendIter<Self::PeerKey>,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        async fn recv(&self) -> impl BatchRecvIter<Self::PeerKey, Error = Self::Error> {
            std::future::pending::<
                [Result<(NodePublicKey, [ts_packet::PacketMut; 0]), ts_derp::Error>; 0],
            >()
            .await
        }
    }

    impl DerpSession for FakeEventSession {
        fn local_addr(&self) -> Option<SocketAddr> {
            None
        }

        async fn ping(&self, _timeout: Duration) -> Result<(), ts_derp::Error> {
            Ok(())
        }

        async fn note_preferred(&self, preferred: bool) -> Result<(), ts_derp::Error> {
            let _ = self.preferred_tx.send(preferred);
            Ok(())
        }

        async fn recv_event(&self) -> Result<ts_derp::RecvEvent, ts_derp::Error> {
            match self.events_rx.lock().await.recv().await {
                Some(ev) => ev,
                None => std::future::pending().await,
            }
        }

        async fn send_one(
            &self,
            _node_key: NodePublicKey,
            _msg: &[u8],
        ) -> Result<(), ts_derp::Error> {
            Ok(())
        }

        async fn send_pong(&self, _payload: [u8; 8]) -> Result<(), ts_derp::Error> {
            Ok(())
        }
    }

    /// Connecting as home sends `NotePreferred(true)` right after handshake, and subsequent
    /// home-region transitions send `NotePreferred(false)` / `NotePreferred(true)` (Go v1.106.0
    /// `derp/derphttp/derphttp_client.go:483,644,1154-1169`, `wgengine/magicsock/derp.go:291-293`).
    #[tokio::test(start_paused = true)]
    async fn run_derp_sends_note_preferred_on_home_connect_and_transitions() {
        let activity = crate::dataplane::PeerActivity::default();
        let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (home_tx, mut home_rx) = watch::channel(true);
        let (_disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (_rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
        let peer_db = Arc::new(RwLock::new(None));
        let direct_sock = Arc::new(RwLock::new(None));
        let observed_routes = Arc::new(RwLock::new(HashMap::new()));

        let (pref_tx, mut pref_rx) = mpsc::unbounded_channel();
        let (_ev_tx, ev_rx) = mpsc::unbounded_channel();
        let mut ev_rx = Some(ev_rx);

        let task = tokio::spawn(async move {
            let mut ever_connected = false;
            drop(
                run_derp_once_with(
                    region_id(1),
                    &down,
                    &mut up,
                    &mut home_rx,
                    &mut disco_rx,
                    &mut rebind_rx,
                    &mut watch::channel(Link::UP).1,
                    &mut ever_connected,
                    &mut Redial::default(),
                    &peer_db,
                    &direct_sock,
                    &observed_routes,
                    &AtomicBool::new(false),
                    move || {
                        let pref_tx = pref_tx.clone();
                        let rx = ev_rx.take().expect("single dial");
                        async move {
                            Ok(FakeEventSession {
                                preferred_tx: pref_tx,
                                events_rx: tokio::sync::Mutex::new(rx),
                            })
                        }
                    },
                )
                .await,
            );
        });

        // Initial connect while home=true must send NotePreferred(true).
        assert_eq!(pref_rx.recv().await, Some(true));

        // Redundant same-value notification must not re-send.
        home_tx.send(true).unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(pref_rx.try_recv().is_err());

        // Demoting from home sends NotePreferred(false).
        home_tx.send(false).unwrap();
        assert_eq!(pref_rx.recv().await, Some(false));

        // Promoting back to home sends NotePreferred(true).
        home_tx.send(true).unwrap();
        assert_eq!(pref_rx.recv().await, Some(true));

        task.abort();
    }

    /// Connecting as a non-home region (woken by outbound traffic) does NOT send
    /// `NotePreferred(false)` on initial connect, matching Go `if c.preferred { NotePreferred(true) }`
    /// (derp/derphttp/derphttp_client.go:643-648).
    #[tokio::test(start_paused = true)]
    async fn non_home_connect_does_not_send_initial_note_preferred() {
        let activity = crate::dataplane::PeerActivity::default();
        let (mut up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (home_tx, mut home_rx) = watch::channel(false);
        let (_disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (_rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
        let peer_db = Arc::new(RwLock::new(None));
        let direct_sock = Arc::new(RwLock::new(None));
        let observed_routes = Arc::new(RwLock::new(HashMap::new()));

        let (pref_tx, mut pref_rx) = mpsc::unbounded_channel();
        let (_ev_tx, ev_rx) = mpsc::unbounded_channel();
        let mut ev_rx = Some(ev_rx);

        let task = tokio::spawn(async move {
            let mut ever_connected = false;
            drop(
                run_derp_once_with(
                    region_id(2),
                    &down,
                    &mut up,
                    &mut home_rx,
                    &mut disco_rx,
                    &mut rebind_rx,
                    &mut watch::channel(Link::UP).1,
                    &mut ever_connected,
                    &mut Redial::default(),
                    &peer_db,
                    &direct_sock,
                    &observed_routes,
                    &AtomicBool::new(false),
                    move || {
                        let pref_tx = pref_tx.clone();
                        let rx = ev_rx.take().expect("single dial");
                        async move {
                            Ok(FakeEventSession {
                                preferred_tx: pref_tx,
                                events_rx: tokio::sync::Mutex::new(rx),
                            })
                        }
                    },
                )
                .await,
            );
        });

        // Wake the non-home region with a packet.
        route
            .send((PeerId(1), vec![ts_packet::PacketMut::from(&[0u8; 4][..])]))
            .unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            pref_rx.try_recv().is_err(),
            "non-home connect must not send NotePreferred(false)"
        );

        // Promoting later sends NotePreferred(true).
        home_tx.send(true).unwrap();
        assert_eq!(pref_rx.recv().await, Some(true));

        task.abort();
    }

    /// Receiving `PeerGone` removes the peer's observed DERP route for that region, while leaving
    /// routes pointing at other regions intact (Go v1.106.0 `removeDerpPeerRoute` / `runDerpReader`,
    /// wgengine/magicsock/derp.go:53-60,652-666).
    #[tokio::test(start_paused = true)]
    async fn peer_gone_removes_observed_route_only_for_matching_region() {
        let peer_a = NodeKeyPair::new().public;
        let peer_b = NodeKeyPair::new().public;
        let mut db = PeerDb::default();
        let mut node_a = relay_peer(peer_a);
        node_a.id = 1;
        node_a.stable_id = ts_control::StableNodeId("node-1".to_string());
        let mut node_b = relay_peer(peer_b);
        node_b.id = 2;
        node_b.stable_id = ts_control::StableNodeId("node-2".to_string());
        let peer_a_id = db.upsert(&node_a);
        let peer_b_id = db.upsert(&node_b);

        let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));
        let direct_sock = Arc::new(RwLock::new(None));
        let observed_routes = Arc::new(RwLock::new(HashMap::from([
            (peer_a_id, region_id(1)),
            (peer_b_id, region_id(2)),
        ])));

        let activity = crate::dataplane::PeerActivity::default();
        let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_home_tx, mut home_rx) = watch::channel(true);
        let (_disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (_rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());

        let (pref_tx, _pref_rx) = mpsc::unbounded_channel();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let mut ev_rx = Some(ev_rx);

        let task = tokio::spawn({
            let peer_db = peer_db.clone();
            let observed_routes = observed_routes.clone();
            async move {
                let mut ever_connected = false;
                drop(
                    run_derp_once_with(
                        region_id(1),
                        &down,
                        &mut up,
                        &mut home_rx,
                        &mut disco_rx,
                        &mut rebind_rx,
                        &mut watch::channel(Link::UP).1,
                        &mut ever_connected,
                        &mut Redial::default(),
                        &peer_db,
                        &direct_sock,
                        &observed_routes,
                        &AtomicBool::new(false),
                        move || {
                            let pref_tx = pref_tx.clone();
                            let rx = ev_rx.take().expect("single dial");
                            async move {
                                Ok(FakeEventSession {
                                    preferred_tx: pref_tx,
                                    events_rx: tokio::sync::Mutex::new(rx),
                                })
                            }
                        },
                    )
                    .await,
                );
            }
        });

        // PeerGone for peer_a (currently routed to region 1) removes its observed route.
        ev_tx
            .send(Ok(ts_derp::RecvEvent::PeerGone {
                peer: peer_a,
                reason: ts_derp::frame::PeerGoneReason::NotHere,
            }))
            .unwrap();
        // PeerGone for peer_b on region 1 must NOT remove peer_b's route on region 2.
        ev_tx
            .send(Ok(ts_derp::RecvEvent::PeerGone {
                peer: peer_b,
                reason: ts_derp::frame::PeerGoneReason::Disconnected,
            }))
            .unwrap();

        for _ in 0..16 {
            tokio::task::yield_now().await;
        }

        let routes = observed_routes.read().unwrap();
        assert_eq!(
            routes.get(&peer_a_id),
            None,
            "PeerGone on region 1 must remove peer_a's observed route on region 1"
        );
        assert_eq!(
            routes.get(&peer_b_id),
            Some(&region_id(2)),
            "PeerGone on region 1 must not clobber peer_b's observed route on region 2"
        );
        task.abort();
    }

    /// Issue #954 follow-up: if earlier failed dials raised the backoff, a subsequent connection
    /// that works, closes cleanly on rebind, and then fails its inner-loop redial must still reset
    /// the backoff to the bottom of the schedule (Go v1.106.0 `runDerpReader`,
    /// wgengine/magicsock/derp.go:571-599).
    #[tokio::test(start_paused = true)]
    async fn rebind_close_then_failed_redial_resets_backoff() {
        struct RecvErrSink(mpsc::UnboundedSender<DerpRecvError>);
        impl kameo::Actor for RecvErrSink {
            type Args = mpsc::UnboundedSender<DerpRecvError>;
            type Error = crate::Error;
            async fn on_start(args: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Self::Error> {
                Ok(Self(args))
            }
        }
        impl Message<DerpRecvError> for RecvErrSink {
            type Reply = ();
            async fn handle(&mut self, msg: DerpRecvError, _ctx: &mut Context<Self, Self::Reply>) {
                let _ = self.0.send(msg);
            }
        }

        const FAILED_DIALS: usize = 8;
        let (env, shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let (err_tx, mut err_rx) = mpsc::unbounded_channel();
        use kameo::actor::Spawn as _;
        let sink = RecvErrSink::spawn(err_tx);
        env.subscribe::<DerpRecvError>(&sink).await.unwrap();

        let (_config_tx, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(9, "a.example")),
            withdrawals: 0,
            keys: Arc::new(NodeKeyPair::new()),
            changed_at: None,
        });
        let (_home_tx, home_rx) = watch::channel(true);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (rebind_tx, rebind_rx) = watch::channel(RebindSignal::default());

        let peer_db = Arc::new(RwLock::new(None));
        let direct_sock = Arc::new(RwLock::new(None));
        let observed_routes = Arc::new(RwLock::new(HashMap::new()));
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (dial_tx, mut dial_rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();

        let task = tokio::spawn(region_worker(
            region_id(9),
            RegionQueues {
                config: config_rx,
                spawned_after: 0,
                shutdown: env.shutdown.clone(),
                up,
                down,
                home_derp: home_rx,
                disco: disco_rx,
                recv_error_env: Some(env),
                rebind_check: rebind_rx,
                network_up: watch::channel(Link::UP).1,
                ever_connected: false,
                redial: Redial::default(),
            },
            async move |_region: &DerpRegion, _keys: &NodeKeyPair, queues: &mut RegionQueues| {
                let dials = dials.clone();
                let pings = pings.clone();
                let closed = closed.clone();
                let dial_tx = dial_tx.clone();
                run_derp_once_with(
                    region_id(9),
                    &queues.down,
                    &mut queues.up,
                    &mut queues.home_derp,
                    &mut queues.disco,
                    &mut queues.rebind_check,
                    &mut queues.network_up,
                    &mut queues.ever_connected,
                    &mut queues.redial,
                    &peer_db,
                    &direct_sock,
                    &observed_routes,
                    &AtomicBool::new(false),
                    move || {
                        let n = dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                        let _ = dial_tx.send((n, tokio::time::Instant::now()));
                        let pings = pings.clone();
                        let closed = closed.clone();
                        async move {
                            if n == FAILED_DIALS + 1 {
                                Ok(FakeDerpSession {
                                    local_addr: Some("192.0.2.1:50000".parse().unwrap()),
                                    ping: FakePing::Answer,
                                    pings,
                                    closed,
                                })
                            } else if n > FAILED_DIALS + 2 {
                                std::future::pending().await
                            } else {
                                Err(ts_derp::Error::IoFailure(std::io::Error::other(
                                    "dial failed",
                                )))
                            }
                        }
                    },
                )
                .await
            },
        ));

        // Let the first 8 dials fail so backoff grows to >= 320 ms, then dial 9 connects cleanly.
        let mut prev_t = None;
        let mut eighth_wait = Duration::ZERO;
        for expected in 1..=(FAILED_DIALS + 1) {
            let (n, t) = tokio::time::timeout(Duration::from_secs(60), dial_rx.recv())
                .await
                .expect("dial must arrive")
                .unwrap();
            assert_eq!(n, expected);
            if expected == FAILED_DIALS + 1 {
                eighth_wait = t - prev_t.unwrap();
            }
            prev_t = Some(t);
        }
        assert!(
            eighth_wait >= Duration::from_millis(320),
            "8th failure must have raised backoff, got {eighth_wait:?}"
        );

        // Rebind moves the default route off 192.0.2.1: closes dial 9 cleanly and immediately
        // runs dial 10, which fails.
        rebind_tx.send_modify(|sig| {
            sig.at = Some(Stamp::now());
            sig.local_ips = Some(vec!["198.51.100.2".parse().unwrap()]);
        });
        let (n10, t10) = dial_rx.recv().await.unwrap();
        assert_eq!(n10, FAILED_DIALS + 2);

        // Dial 11 must start after a reset backoff (base 10 ms, jittered [5 ms, 15 ms]), not the
        // raised 9th-step backoff (>= 405 ms).
        let (n11, t11) = tokio::time::timeout(Duration::from_secs(10), dial_rx.recv())
            .await
            .expect("redial must arrive")
            .unwrap();
        assert_eq!(n11, FAILED_DIALS + 3);
        let reset_wait = t11 - t10;
        assert!(
            reset_wait <= Duration::from_millis(20),
            "backoff must reset after a clean close even when the inner redial fails; waited {reset_wait:?}"
        );
        // The 8 initial failed dials + dial 10's failed redial each published DerpRecvError.
        for _ in 0..(FAILED_DIALS + 1) {
            assert_eq!(
                err_rx.try_recv().ok(),
                Some(DerpRecvError {
                    region: region_id(9)
                })
            );
        }
        assert!(err_rx.try_recv().is_err());

        shutdown_tx.send(true).unwrap();
        task.await.unwrap();
    }

    struct FakeFailSession {
        fail_send: bool,
        fail_note_preferred: bool,
        fail_recv: bool,
    }

    impl UnderlayTransport for FakeFailSession {
        type PeerKey = NodePublicKey;
        type Error = ts_derp::Error;

        async fn send(
            &self,
            _packet_batch: impl ts_transport::BatchSendIter<Self::PeerKey>,
        ) -> Result<(), Self::Error> {
            if self.fail_send {
                Err(ts_derp::Error::IoFailure(std::io::Error::other(
                    "send failed",
                )))
            } else {
                Ok(())
            }
        }

        async fn recv(&self) -> impl BatchRecvIter<Self::PeerKey, Error = Self::Error> {
            std::future::pending::<
                [Result<(NodePublicKey, [ts_packet::PacketMut; 0]), ts_derp::Error>; 0],
            >()
            .await
        }
    }

    impl DerpSession for FakeFailSession {
        fn local_addr(&self) -> Option<SocketAddr> {
            None
        }

        async fn ping(&self, _timeout: Duration) -> Result<(), ts_derp::Error> {
            Ok(())
        }

        async fn note_preferred(&self, _preferred: bool) -> Result<(), ts_derp::Error> {
            if self.fail_note_preferred {
                Err(ts_derp::Error::IoFailure(std::io::Error::other(
                    "note_preferred failed",
                )))
            } else {
                Ok(())
            }
        }

        async fn recv_event(&self) -> Result<ts_derp::RecvEvent, ts_derp::Error> {
            if self.fail_recv {
                Err(ts_derp::Error::IoFailure(std::io::Error::other(
                    "recv failed",
                )))
            } else {
                std::future::pending().await
            }
        }

        async fn send_one(
            &self,
            _node_key: NodePublicKey,
            _msg: &[u8],
        ) -> Result<(), ts_derp::Error> {
            if self.fail_send {
                Err(ts_derp::Error::IoFailure(std::io::Error::other(
                    "send_one failed",
                )))
            } else {
                Ok(())
            }
        }

        async fn send_pong(&self, _payload: [u8; 8]) -> Result<(), ts_derp::Error> {
            Ok(())
        }
    }

    /// Losing an established connection publishes `DerpRecvError` (ReSTUN) whichever operation
    /// noticed it: a `NotePreferred` write, a send or a receive. Go's failed writes close the
    /// socket, so its reader fails and requests the ReSTUN (Go v1.106.0
    /// derp/derphttp/derphttp_client.go:1008-1017,1154-1169, wgengine/magicsock/derp.go:586-588).
    #[tokio::test(start_paused = true)]
    async fn every_failure_of_an_established_connection_publishes_derp_recv_error() {
        struct RecvErrSink(mpsc::UnboundedSender<DerpRecvError>);
        impl kameo::Actor for RecvErrSink {
            type Args = mpsc::UnboundedSender<DerpRecvError>;
            type Error = crate::Error;
            async fn on_start(args: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Self::Error> {
                Ok(Self(args))
            }
        }
        impl Message<DerpRecvError> for RecvErrSink {
            type Reply = ();
            async fn handle(&mut self, msg: DerpRecvError, _ctx: &mut Context<Self, Self::Reply>) {
                let _ = self.0.send(msg);
            }
        }

        let (env, shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let (err_tx, mut err_rx) = mpsc::unbounded_channel();
        use kameo::actor::Spawn as _;
        let sink = RecvErrSink::spawn(err_tx);
        env.subscribe::<DerpRecvError>(&sink).await.unwrap();

        let (_config_tx, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(9, "a.example")),
            withdrawals: 0,
            keys: Arc::new(NodeKeyPair::new()),
            changed_at: None,
        });
        let (_home_tx, home_rx) = watch::channel(true);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);

        let peer_db = Arc::new(RwLock::new(None));
        let direct_sock = Arc::new(RwLock::new(None));
        let observed_routes = Arc::new(RwLock::new(HashMap::new()));
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (dial_tx, mut dial_rx) = mpsc::unbounded_channel::<usize>();

        let task = tokio::spawn(region_worker(
            region_id(9),
            RegionQueues {
                config: config_rx,
                spawned_after: 0,
                shutdown: env.shutdown.clone(),
                up,
                down,
                home_derp: home_rx,
                disco: disco_rx,
                recv_error_env: Some(env),
                rebind_check: watch::channel(RebindSignal::default()).1,
                network_up: watch::channel(Link::UP).1,
                ever_connected: false,
                redial: Redial::default(),
            },
            async move |_region: &DerpRegion, _keys: &NodeKeyPair, queues: &mut RegionQueues| {
                let dials = dials.clone();
                let dial_tx = dial_tx.clone();
                run_derp_once_with(
                    region_id(9),
                    &queues.down,
                    &mut queues.up,
                    &mut queues.home_derp,
                    &mut queues.disco,
                    &mut queues.rebind_check,
                    &mut queues.network_up,
                    &mut queues.ever_connected,
                    &mut queues.redial,
                    &peer_db,
                    &direct_sock,
                    &observed_routes,
                    &AtomicBool::new(false),
                    move || {
                        let n = dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                        let _ = dial_tx.send(n);
                        async move {
                            match n {
                                1 => Ok(FakeFailSession {
                                    fail_send: false,
                                    fail_note_preferred: true,
                                    fail_recv: false,
                                }),
                                2 => Ok(FakeFailSession {
                                    fail_send: true,
                                    fail_note_preferred: false,
                                    fail_recv: false,
                                }),
                                3 => Ok(FakeFailSession {
                                    fail_send: false,
                                    fail_note_preferred: false,
                                    fail_recv: true,
                                }),
                                _ => std::future::pending().await,
                            }
                        }
                    },
                )
                .await
            },
        ));

        // Run 1 fails on the initial NotePreferred(true), run 2 on send_one, run 3 on recv_event.
        // Each publishes exactly one DerpRecvError.
        for run in 1..=3 {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), dial_rx.recv())
                    .await
                    .expect("the run must start"),
                Some(run)
            );
            if run == 2 {
                assert!(err_rx.try_recv().is_err(), "one publish per failure");
                disco_tx
                    .send((NodeKeyPair::new().public, vec![vec![1, 2, 3]]))
                    .unwrap();
            }
            let got = tokio::time::timeout(Duration::from_secs(1), err_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("run {run} must publish DerpRecvError"))
                .expect("channel open");
            assert_eq!(
                got,
                DerpRecvError {
                    region: region_id(9)
                }
            );
        }
        // Run 4 dials forever: nothing more is published.
        assert_eq!(dial_rx.recv().await, Some(4));
        assert!(err_rx.try_recv().is_err());

        shutdown_tx.send(true).unwrap();
        task.await.unwrap();
    }

    /// Handling a `PeerGone` frame removes the observed route and a subsequent receive error on
    /// the same connection still publishes [`DerpRecvError`] for ReSTUN.
    #[tokio::test(start_paused = true)]
    async fn peer_gone_then_recv_error_removes_route_and_publishes_restun() {
        struct RecvErrSink(mpsc::UnboundedSender<DerpRecvError>);
        impl kameo::Actor for RecvErrSink {
            type Args = mpsc::UnboundedSender<DerpRecvError>;
            type Error = crate::Error;
            async fn on_start(args: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Self::Error> {
                Ok(Self(args))
            }
        }
        impl Message<DerpRecvError> for RecvErrSink {
            type Reply = ();
            async fn handle(&mut self, msg: DerpRecvError, _ctx: &mut Context<Self, Self::Reply>) {
                let _ = self.0.send(msg);
            }
        }

        let peer = NodeKeyPair::new().public;
        let mut db = PeerDb::default();
        let peer_id = db.upsert(&relay_peer(peer));
        let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));
        let direct_sock = Arc::new(RwLock::new(None));
        let observed_routes = Arc::new(RwLock::new(HashMap::from([(peer_id, region_id(1))])));

        let (env, shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let (err_tx, mut err_rx) = mpsc::unbounded_channel();
        use kameo::actor::Spawn as _;
        let sink = RecvErrSink::spawn(err_tx);
        env.subscribe::<DerpRecvError>(&sink).await.unwrap();

        let (_config_tx, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(1, "a.example")),
            withdrawals: 0,
            keys: Arc::new(NodeKeyPair::new()),
            changed_at: None,
        });
        let (_home_tx, home_rx) = watch::channel(true);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);

        let (pref_tx, _pref_rx) = mpsc::unbounded_channel();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let ev_rx = Arc::new(std::sync::Mutex::new(Some(ev_rx)));

        let task = tokio::spawn(region_worker(
            region_id(1),
            RegionQueues {
                config: config_rx,
                spawned_after: 0,
                shutdown: env.shutdown.clone(),
                up,
                down,
                home_derp: home_rx,
                disco: disco_rx,
                recv_error_env: Some(env),
                rebind_check: watch::channel(RebindSignal::default()).1,
                network_up: watch::channel(Link::UP).1,
                ever_connected: false,
                redial: Redial::default(),
            },
            {
                let observed_routes = observed_routes.clone();
                async move |_region: &DerpRegion, _keys: &NodeKeyPair, queues: &mut RegionQueues| {
                    let pref_tx = pref_tx.clone();
                    let ev_rx = ev_rx.clone();
                    run_derp_once_with(
                        region_id(1),
                        &queues.down,
                        &mut queues.up,
                        &mut queues.home_derp,
                        &mut queues.disco,
                        &mut queues.rebind_check,
                        &mut queues.network_up,
                        &mut queues.ever_connected,
                        &mut queues.redial,
                        &peer_db,
                        &direct_sock,
                        &observed_routes,
                        &AtomicBool::new(false),
                        move || {
                            let pref_tx = pref_tx.clone();
                            let rx = ev_rx.lock().unwrap().take();
                            async move {
                                match rx {
                                    Some(rx) => Ok(FakeEventSession {
                                        preferred_tx: pref_tx,
                                        events_rx: tokio::sync::Mutex::new(rx),
                                    }),
                                    None => std::future::pending().await,
                                }
                            }
                        },
                    )
                    .await
                }
            },
        ));

        ev_tx
            .send(Ok(ts_derp::RecvEvent::PeerGone {
                peer,
                reason: ts_derp::frame::PeerGoneReason::NotHere,
            }))
            .unwrap();
        ev_tx
            .send(Err(ts_derp::Error::IoFailure(std::io::Error::other(
                "stream broke after PeerGone",
            ))))
            .unwrap();

        let got = tokio::time::timeout(Duration::from_secs(1), err_rx.recv())
            .await
            .expect("recv error after PeerGone must publish DerpRecvError")
            .expect("channel open");
        assert_eq!(
            got,
            DerpRecvError {
                region: region_id(1)
            }
        );
        assert_eq!(
            observed_routes.read().unwrap().get(&peer_id),
            None,
            "PeerGone must still have removed the observed route before the recv error"
        );

        shutdown_tx.send(true).unwrap();
        task.await.unwrap();
    }

    /// Every DERP dial through [`Multiderp::ensure_region`] -> [`run_derp_once`] ->
    /// `DefaultClient::connect_prefer_ipv6` honors the live netcheck `Env::prefer_ipv6()` signal
    /// (Go v1.106.0 `derpAddrFamSelector.PreferIPv6`, wgengine/magicsock/derp.go:424,1070-1075,
    /// derp/derphttp/derphttp_client.go:855):
    /// - With an IPv6 netcheck report in `Env`, the IPv6 loopback listener gets the connection and
    ///   the IPv4 loopback listener gets none (IPv4 is held back by 200 ms and canceled once IPv6
    ///   connects).
    /// - Without an IPv6 report in `Env`, IPv4 is dialed. That it starts without the delay is tested
    ///   on paused time in `ts_derp` (`without_prefer_ipv6_ipv4_starts_immediately`).
    #[tokio::test]
    async fn multiderp_dials_prefer_ipv6_from_live_netcheck_report() {
        use kameo::actor::Spawn as _;

        async fn bind_dual_stack_loopback()
        -> Option<(tokio::net::TcpListener, tokio::net::TcpListener, u16)> {
            for _ in 0..8 {
                let v6 = match tokio::net::TcpListener::bind((core::net::Ipv6Addr::LOCALHOST, 0))
                    .await
                {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!(
                            "skipping multiderp_dials_prefer_ipv6_from_live_netcheck_report: IPv6 loopback unavailable ({e})"
                        );
                        return None;
                    }
                };
                let port = v6.local_addr().unwrap().port();
                if let Ok(v4) =
                    tokio::net::TcpListener::bind((core::net::Ipv4Addr::LOCALHOST, port)).await
                {
                    return Some((v4, v6, port));
                }
            }
            panic!("could not bind matching ephemeral port on both 127.0.0.1 and ::1");
        }

        let dual_stack_update = |port: u16| {
            let folded = ts_control::FoldedMap::default()
                .with_response(
                    format!(
                        r#"{{"DERPMap": {{"Regions": {{"1": {{"RegionID": 1, "RegionCode": "lo",
                        "RegionName": "Loopback", "Nodes": [{{"Name": "1a", "RegionID": 1,
                        "HostName": "derp.example.com", "IPv4": "127.0.0.1", "IPv6": "::1",
                        "DERPPort": {port}}}]}}}}}}}}"#
                    )
                    .as_bytes(),
                )
                .expect("a DERP map");
            let mut update = folded.state_update();
            update.derp = Some(
                folded
                    .derp_regions()
                    .map(|r| (**r).clone())
                    .unwrap_or_default(),
            );
            Arc::new(update)
        };

        // Case 1: with an IPv6 netcheck report in Env, IPv6 wins and IPv4 is never dialed.
        {
            let Some((v4_listener, v6_listener, port)) = bind_dual_stack_loopback().await else {
                return;
            };
            let (env, shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
            env.set_last_netcheck_report(Arc::new(ts_netcheck::Report {
                ipv6: true,
                ..Default::default()
            }));
            let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
            let (_home_tx, home_rx) = watch::channel(Some(region_id(1)));
            let multiderp = Multiderp::spawn((env, dataplane, home_rx));

            multiderp.tell(dual_stack_update(port)).await.unwrap();

            // Keep the accepted IPv6 socket open (stalled in TLS) so region_worker does not redial
            // while we confirm IPv4 received no connection past the 200 ms delay window.
            let (_v6_conn, _) = tokio::time::timeout(Duration::from_secs(2), v6_listener.accept())
                .await
                .expect("IPv6 listener must receive the DERP TCP connection")
                .expect("accept on IPv6 loopback");

            assert!(
                tokio::time::timeout(Duration::from_millis(300), v4_listener.accept())
                    .await
                    .is_err(),
                "IPv4 listener must receive no connection when Env::prefer_ipv6() is true"
            );

            shutdown_tx.send(true).unwrap();
        }

        // Case 2: without an IPv6 report in Env, IPv4 is dialed.
        {
            let Some((v4_listener, v6_listener, port)) = bind_dual_stack_loopback().await else {
                return;
            };
            // Drop the IPv6 listener so only IPv4 can accept.
            drop(v6_listener);

            let (env, shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
            let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
            let (_home_tx, home_rx) = watch::channel(Some(region_id(1)));
            let multiderp = Multiderp::spawn((env, dataplane, home_rx));

            multiderp.tell(dual_stack_update(port)).await.unwrap();

            let (_v4_conn, _) = tokio::time::timeout(Duration::from_secs(2), v4_listener.accept())
                .await
                .expect("IPv4 listener must receive the DERP TCP connection")
                .expect("accept on IPv4 loopback");

            shutdown_tx.send(true).unwrap();
        }
    }

    /// Go v1.106.0 `runDerpReader` exception 1 (`err == derphttp.ErrClientClosed`,
    /// wgengine/magicsock/derp.go:571-573): when the underlay client channels are closed, a failed
    /// dial/connection must NOT publish [`DerpRecvError`] and the worker exits cleanly.
    #[tokio::test(start_paused = true)]
    async fn derp_error_skips_restun_when_client_closed() {
        struct RecvErrSink(mpsc::UnboundedSender<DerpRecvError>);
        impl kameo::Actor for RecvErrSink {
            type Args = mpsc::UnboundedSender<DerpRecvError>;
            type Error = crate::Error;
            async fn on_start(args: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Self::Error> {
                Ok(Self(args))
            }
        }
        impl Message<DerpRecvError> for RecvErrSink {
            type Reply = ();
            async fn handle(&mut self, msg: DerpRecvError, _ctx: &mut Context<Self, Self::Reply>) {
                let _ = self.0.send(msg);
            }
        }

        let (env, _shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let (err_tx, mut err_rx) = mpsc::unbounded_channel();
        use kameo::actor::Spawn as _;
        let sink = RecvErrSink::spawn(err_tx);
        env.subscribe::<DerpRecvError>(&sink).await.unwrap();

        let (_config_tx, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(9, "a.example")),
            withdrawals: 0,
            keys: Arc::new(NodeKeyPair::new()),
            changed_at: None,
        });
        let (_home_tx, home_rx) = watch::channel(true);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);

        // Close the underlay channel before the error returns.
        drop(route);

        let task = tokio::spawn(region_worker(
            region_id(9),
            RegionQueues {
                config: config_rx,
                spawned_after: 0,
                shutdown: env.shutdown.clone(),
                up,
                down,
                home_derp: home_rx,
                disco: disco_rx,
                recv_error_env: Some(env),
                rebind_check: watch::channel(RebindSignal::default()).1,
                network_up: watch::channel(Link::UP).1,
                ever_connected: false,
                redial: Redial::default(),
            },
            async move |_region: &DerpRegion, _keys: &NodeKeyPair, _queues: &mut RegionQueues| {
                Err(ts_derp::Error::IoFailure(std::io::Error::other(
                    "client closed",
                )))
            },
        ));

        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("worker must exit when underlay channel is closed")
            .unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            err_rx.try_recv().is_err(),
            "error on a closed client must not publish DerpRecvError"
        );
    }

    /// Go v1.106.0 `runDerpReader` exception 2 (`c.networkDown()`,
    /// wgengine/magicsock/derp.go:574-577): when `LinkState { up: false }` reports the network is
    /// down, a failed DERP dial must NOT publish [`DerpRecvError`] and must pause retries until
    /// `LinkState { up: true }` returns.
    #[tokio::test(start_paused = true)]
    async fn derp_error_skips_restun_when_network_down() {
        struct RecvErrSink(mpsc::UnboundedSender<DerpRecvError>);
        impl kameo::Actor for RecvErrSink {
            type Args = mpsc::UnboundedSender<DerpRecvError>;
            type Error = crate::Error;
            async fn on_start(args: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Self::Error> {
                Ok(Self(args))
            }
        }
        impl Message<DerpRecvError> for RecvErrSink {
            type Reply = ();
            async fn handle(&mut self, msg: DerpRecvError, _ctx: &mut Context<Self, Self::Reply>) {
                let _ = self.0.send(msg);
            }
        }

        let (env, shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let (err_tx, mut err_rx) = mpsc::unbounded_channel();
        use kameo::actor::Spawn as _;
        let sink = RecvErrSink::spawn(err_tx);
        env.subscribe::<DerpRecvError>(&sink).await.unwrap();

        let (_config_tx, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(9, "a.example")),
            withdrawals: 0,
            keys: Arc::new(NodeKeyPair::new()),
            changed_at: None,
        });
        let (_home_tx, home_rx) = watch::channel(true);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (net_tx, net_rx) = watch::channel(OFFLINE);
        let (attempt_tx, mut attempt_rx) = mpsc::unbounded_channel::<usize>();

        let mut run = 0usize;
        let task = tokio::spawn(region_worker(
            region_id(9),
            RegionQueues {
                config: config_rx,
                spawned_after: 0,
                shutdown: env.shutdown.clone(),
                up,
                down,
                home_derp: home_rx,
                disco: disco_rx,
                recv_error_env: Some(env),
                rebind_check: watch::channel(RebindSignal::default()).1,
                network_up: net_rx,
                ever_connected: false,
                redial: Redial::default(),
            },
            async move |_region: &DerpRegion, _keys: &NodeKeyPair, _queues: &mut RegionQueues| {
                run += 1;
                let _ = attempt_tx.send(run);
                if run <= 2 {
                    Err(ts_derp::Error::IoFailure(std::io::Error::other(
                        "network unreachable",
                    )))
                } else {
                    std::future::pending().await
                }
            },
        ));

        // Attempt 1 fails while network_up == false -> no ReSTUN and no retry while offline.
        assert_eq!(attempt_rx.recv().await, Some(1));
        tokio::time::advance(Duration::from_secs(30)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            err_rx.try_recv().is_err(),
            "dial failure while network is down must not publish DerpRecvError"
        );
        assert!(
            attempt_rx.try_recv().is_err(),
            "worker must stay paused while network is down"
        );

        // Once the link returns, attempt 2 runs and its failure DOES publish DerpRecvError.
        net_tx.send_modify(|link| assert!(link.update(true)));
        assert_eq!(attempt_rx.recv().await, Some(2));
        let got = tokio::time::timeout(Duration::from_secs(1), err_rx.recv())
            .await
            .expect("dial failure after link returns must publish DerpRecvError")
            .expect("channel open");
        assert_eq!(
            got,
            DerpRecvError {
                region: region_id(9)
            }
        );

        shutdown_tx.send(true).unwrap();
        task.await.unwrap();
    }

    /// Go v1.106.0 `runDerpReader` exception 3 (`ctx.Done()`,
    /// wgengine/magicsock/derp.go:578-582): when shutdown is signalled or the region config
    /// changes concurrently with a dial error returning, the worker must NOT publish
    /// [`DerpRecvError`].
    #[tokio::test(start_paused = true)]
    async fn derp_error_skips_restun_when_shutdown_or_config_changed() {
        struct RecvErrSink(mpsc::UnboundedSender<DerpRecvError>);
        impl kameo::Actor for RecvErrSink {
            type Args = mpsc::UnboundedSender<DerpRecvError>;
            type Error = crate::Error;
            async fn on_start(args: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Self::Error> {
                Ok(Self(args))
            }
        }
        impl Message<DerpRecvError> for RecvErrSink {
            type Reply = ();
            async fn handle(&mut self, msg: DerpRecvError, _ctx: &mut Context<Self, Self::Reply>) {
                let _ = self.0.send(msg);
            }
        }

        // Case A: shutdown flips to true inside the failing connect call -> no DerpRecvError.
        {
            let (env, shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
            let (err_tx, mut err_rx) = mpsc::unbounded_channel();
            use kameo::actor::Spawn as _;
            let sink = RecvErrSink::spawn(err_tx);
            env.subscribe::<DerpRecvError>(&sink).await.unwrap();

            let (_config_tx, config_rx) = watch::channel(RegionConfig {
                region: Some(region_on(9, "a.example")),
                withdrawals: 0,
                keys: Arc::new(NodeKeyPair::new()),
                changed_at: None,
            });
            let (_home_tx, home_rx) = watch::channel(true);
            let activity = crate::dataplane::PeerActivity::default();
            let (up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
            let (down, _received) = UnderlayToDataplane::for_test(activity);
            let (_disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);

            let task = tokio::spawn(region_worker(
                region_id(9),
                RegionQueues {
                    config: config_rx,
                    spawned_after: 0,
                    shutdown: env.shutdown.clone(),
                    up,
                    down,
                    home_derp: home_rx,
                    disco: disco_rx,
                    recv_error_env: Some(env),
                    rebind_check: watch::channel(RebindSignal::default()).1,
                    network_up: watch::channel(Link::UP).1,
                    ever_connected: false,
                    redial: Redial::default(),
                },
                async move |_region: &DerpRegion,
                            _keys: &NodeKeyPair,
                            _queues: &mut RegionQueues| {
                    // Signal shutdown right before returning Err so the connect branch wins the
                    // select and hits the Err(e) arm with shutdown already true.
                    let _ = shutdown_tx.send(true);
                    Err(ts_derp::Error::IoFailure(std::io::Error::other(
                        "cancelled by shutdown",
                    )))
                },
            ));

            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("worker must exit on shutdown")
                .unwrap();
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(
                err_rx.try_recv().is_err(),
                "error racing with shutdown must not publish DerpRecvError"
            );
        }

        // Case B: region is withdrawn inside the failing connect call -> no DerpRecvError.
        {
            let (env, shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
            let (err_tx, mut err_rx) = mpsc::unbounded_channel();
            use kameo::actor::Spawn as _;
            let sink = RecvErrSink::spawn(err_tx);
            env.subscribe::<DerpRecvError>(&sink).await.unwrap();

            let (config_tx, config_rx) = watch::channel(RegionConfig {
                region: Some(region_on(9, "a.example")),
                withdrawals: 0,
                keys: Arc::new(NodeKeyPair::new()),
                changed_at: None,
            });
            let (_home_tx, home_rx) = watch::channel(true);
            let activity = crate::dataplane::PeerActivity::default();
            let (up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
            let (down, _received) = UnderlayToDataplane::for_test(activity);
            let (_disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
            let (done_tx, mut done_rx) = mpsc::unbounded_channel();

            let task = tokio::spawn(region_worker(
                region_id(9),
                RegionQueues {
                    config: config_rx,
                    spawned_after: 0,
                    shutdown: env.shutdown.clone(),
                    up,
                    down,
                    home_derp: home_rx,
                    disco: disco_rx,
                    recv_error_env: Some(env),
                    rebind_check: watch::channel(RebindSignal::default()).1,
                    network_up: watch::channel(Link::UP).1,
                    ever_connected: false,
                    redial: Redial::default(),
                },
                async move |_region: &DerpRegion,
                            _keys: &NodeKeyPair,
                            _queues: &mut RegionQueues| {
                    withdraw_region(&config_tx);
                    let _ = done_tx.send(());
                    Err(ts_derp::Error::IoFailure(std::io::Error::other(
                        "cancelled by withdrawal",
                    )))
                },
            ));

            done_rx.recv().await.unwrap();
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(
                err_rx.try_recv().is_err(),
                "error racing with region withdrawal must not publish DerpRecvError"
            );

            shutdown_tx.send(true).unwrap();
            task.await.unwrap();
        }
    }

    /// Reports made before this actor starts are not lost: it starts with the last one, and the
    /// return of the network still reaches it.
    #[tokio::test]
    async fn a_report_before_the_start_counts_and_the_network_comes_back() {
        use kameo::actor::Spawn as _;
        let (env, _shutdown) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let health = crate::health::HealthTracker::new();
        for up in [true, false] {
            env.report_network(&health, up).await.unwrap();
        }
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home, home_rx) = watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane, home_rx));
        assert!(
            !multiderp.ask(NetworkUp).await.unwrap(),
            "lost before the start"
        );

        env.report_network(&health, true).await.unwrap();
        let back = async { while !multiderp.ask(NetworkUp).await.unwrap() {} };
        let in_time = tokio::time::timeout(Duration::from_secs(5), back).await;
        in_time.expect("the return reaches the actor");
    }

    /// While the network is reported lost, before this actor starts or later, nothing dials the home
    /// region: not its selection, not a new map. One connection goes out when the network is back
    /// (Go's `SetNetworkUp`, `wgengine/magicsock/magicsock.go:2841-2859`).
    #[tokio::test]
    async fn a_lost_network_dials_no_home_region_until_it_is_back() {
        use kameo::actor::Spawn as _;

        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port();
        let map = |code: &str| {
            let map = ts_control::FoldedMap::default()
                .with_response(
                    format!(
                        r#"{{"DERPMap": {{"Regions": {{"7": {{"RegionID": 7, "RegionCode": "{code}",
                        "RegionName": "R", "Nodes": [{{"Name": "7a", "RegionID": 7,
                        "HostName": "derp.example.com", "IPv4": "127.0.0.1", "IPv6": "none",
                        "DERPPort": {port}}}]}}}}}}}}"#
                    )
                    .as_bytes(),
                )
                .expect("a map");
            Arc::new(map.state_update())
        };
        let (env, _shutdown) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let health = crate::health::HealthTracker::new();
        env.report_network(&health, false).await.unwrap();
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home, home_rx) = watch::channel(Some(region_id(7)));
        let multiderp = Multiderp::spawn((env.clone(), dataplane, home_rx));
        for code in ["one", "two"] {
            multiderp.ask(map(code)).await.unwrap();
        }
        let quiet = async || {
            let dial = tokio::time::timeout(Duration::from_millis(300), relay.accept()).await;
            dial.is_err()
        };
        assert!(quiet().await, "dialed before the first report of a network");

        env.report_network(&health, true).await.unwrap();
        let dial = tokio::time::timeout(Duration::from_secs(5), relay.accept()).await;
        let held = dial.expect("the home region is dialed").unwrap();
        env.report_network(&health, false).await.unwrap();
        while multiderp.ask(NetworkUp).await.unwrap() {}
        drop(held);
        multiderp.ask(map("three")).await.unwrap();
        assert!(quiet().await, "redialed without a network");
    }

    /// Publishing `LinkState` on the real [`Env`] bus updates `Multiderp::network_up` and reaches
    /// region workers: `LinkState { up: false }` suppresses `DerpRecvError` and pauses retries;
    /// `LinkState { up: true }` resumes dialing.
    #[tokio::test(start_paused = true)]
    async fn link_state_on_bus_reaches_region_worker() {
        struct RecvErrSink(mpsc::UnboundedSender<DerpRecvError>);
        impl kameo::Actor for RecvErrSink {
            type Args = mpsc::UnboundedSender<DerpRecvError>;
            type Error = crate::Error;
            async fn on_start(args: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Self::Error> {
                Ok(Self(args))
            }
        }
        impl Message<DerpRecvError> for RecvErrSink {
            type Reply = ();
            async fn handle(&mut self, msg: DerpRecvError, _ctx: &mut Context<Self, Self::Reply>) {
                let _ = self.0.send(msg);
            }
        }

        use kameo::actor::Spawn as _;
        let (env, shutdown_tx) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane, home_rx));
        let network_up = multiderp
            .ask(test_support::SubscribeNetworkUp)
            .await
            .expect("multiderp up");

        let (err_tx, mut err_rx) = mpsc::unbounded_channel();
        let sink = RecvErrSink::spawn(err_tx);
        env.subscribe::<DerpRecvError>(&sink).await.unwrap();

        // Publish LinkState { up: false } on the real bus and wait for Multiderp to handle it.
        env.publish(crate::control_runner::LinkState { up: false })
            .await
            .unwrap();
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert!(
            !network_up.borrow().up,
            "Multiderp must propagate LinkState {{ up: false }} from the bus"
        );

        let (_config_tx, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(9, "a.example")),
            withdrawals: 0,
            keys: Arc::new(NodeKeyPair::new()),
            changed_at: None,
        });
        let (_home_tx, home_rx) = watch::channel(true);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (attempt_tx, mut attempt_rx) = mpsc::unbounded_channel::<usize>();

        let mut run = 0usize;
        let task = tokio::spawn(region_worker(
            region_id(9),
            RegionQueues {
                config: config_rx,
                spawned_after: 0,
                shutdown: env.shutdown.clone(),
                up,
                down,
                home_derp: home_rx,
                disco: disco_rx,
                recv_error_env: Some(env.clone()),
                rebind_check: watch::channel(RebindSignal::default()).1,
                network_up,
                ever_connected: false,
                redial: Redial::default(),
            },
            async move |_region: &DerpRegion, _keys: &NodeKeyPair, _queues: &mut RegionQueues| {
                run += 1;
                let _ = attempt_tx.send(run);
                if run <= 2 {
                    Err(ts_derp::Error::IoFailure(std::io::Error::other(
                        "dial failed",
                    )))
                } else {
                    std::future::pending().await
                }
            },
        ));

        assert_eq!(attempt_rx.recv().await, Some(1));
        tokio::time::advance(Duration::from_secs(10)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(err_rx.try_recv().is_err());
        assert!(attempt_rx.try_recv().is_err());

        // Publish LinkState { up: true } on the real bus -> worker resumes and publishes ReSTUN.
        env.publish(crate::control_runner::LinkState { up: true })
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), attempt_rx.recv())
                .await
                .expect("worker must resume after LinkState { up: true }"),
            Some(2)
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), err_rx.recv())
                .await
                .expect("failure after LinkState { up: true } must publish DerpRecvError"),
            Some(DerpRecvError {
                region: region_id(9)
            })
        );

        shutdown_tx.send(true).unwrap();
        task.await.unwrap();
    }

    /// Shutdown arriving while `region_worker` is paused offline exits promptly without retrying
    /// or publishing `DerpRecvError`.
    #[tokio::test(start_paused = true)]
    async fn derp_offline_pause_exits_on_shutdown() {
        let (_config_tx, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(9, "a.example")),
            withdrawals: 0,
            keys: Arc::new(NodeKeyPair::new()),
            changed_at: None,
        });
        let (_home_tx, home_rx) = watch::channel(true);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (_net_tx, net_rx) = watch::channel(OFFLINE);
        let (attempt_tx, mut attempt_rx) = mpsc::unbounded_channel::<usize>();

        let mut run = 0usize;
        let task = tokio::spawn(region_worker(
            region_id(9),
            RegionQueues {
                config: config_rx,
                spawned_after: 0,
                shutdown: shutdown_rx,
                up,
                down,
                home_derp: home_rx,
                disco: disco_rx,
                recv_error_env: None,
                rebind_check: watch::channel(RebindSignal::default()).1,
                network_up: net_rx,
                ever_connected: false,
                redial: Redial::default(),
            },
            async move |_region: &DerpRegion, _keys: &NodeKeyPair, _queues: &mut RegionQueues| {
                run += 1;
                let _ = attempt_tx.send(run);
                Err(ts_derp::Error::IoFailure(std::io::Error::other(
                    "network down",
                )))
            },
        ));

        assert_eq!(attempt_rx.recv().await, Some(1));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("shutdown during offline pause must exit promptly")
            .unwrap();
        assert!(attempt_rx.try_recv().is_err());
    }

    /// A region configuration change arriving while `region_worker` is paused offline exits the
    /// pause immediately to act on the new configuration.
    #[tokio::test(start_paused = true)]
    async fn derp_offline_pause_handles_config_change() {
        let (config_tx, config_rx) = watch::channel(RegionConfig {
            region: Some(region_on(9, "old.example")),
            withdrawals: 0,
            keys: Arc::new(NodeKeyPair::new()),
            changed_at: None,
        });
        let (_home_tx, home_rx) = watch::channel(true);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let activity = crate::dataplane::PeerActivity::default();
        let (up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _received) = UnderlayToDataplane::for_test(activity);
        let (_disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (_net_tx, net_rx) = watch::channel(OFFLINE);
        let (host_tx, mut host_rx) = mpsc::unbounded_channel::<String>();

        let task = tokio::spawn(region_worker(
            region_id(9),
            RegionQueues {
                config: config_rx,
                spawned_after: 0,
                shutdown: shutdown_rx,
                up,
                down,
                home_derp: home_rx,
                disco: disco_rx,
                recv_error_env: None,
                rebind_check: watch::channel(RebindSignal::default()).1,
                network_up: net_rx,
                ever_connected: false,
                redial: Redial::default(),
            },
            async move |region: &DerpRegion, _keys: &NodeKeyPair, _queues: &mut RegionQueues| {
                drop(host_tx.send(region.servers[0].hostname.clone()));
                Err(ts_derp::Error::IoFailure(std::io::Error::other(
                    "network down",
                )))
            },
        ));

        assert_eq!(host_rx.recv().await.as_deref(), Some("old.example"));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(host_rx.try_recv().is_err());

        configure_region(&config_tx, &region_on(9, "new.example"));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), host_rx.recv())
                .await
                .expect("config change must break out of offline pause")
                .as_deref(),
            Some("new.example")
        );

        shutdown_tx.send(true).unwrap();
        task.await.unwrap();
    }

    /// While paused offline, `region_worker` drains packets and disco frames (so stale traffic
    /// queued offline is never sent once the link returns, while traffic queued after recovery is
    /// sent) and exits promptly if the dataplane closes the underlay queue.
    #[tokio::test(start_paused = true)]
    async fn derp_offline_pause_drains_queues_and_exits_when_dataplane_closes() {
        // Part A: stale offline packets and disco frames are dropped; post-recovery ones are sent.
        {
            let (_config_tx, config_rx) = watch::channel(RegionConfig {
                region: Some(region_on(9, "a.example")),
                withdrawals: 0,
                keys: Arc::new(NodeKeyPair::new()),
                changed_at: None,
            });
            let (_home_tx, home_rx) = watch::channel(true);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let activity = crate::dataplane::PeerActivity::default();
            let (up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
            let (down, _received) = UnderlayToDataplane::for_test(activity);
            let (disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
            let (net_tx, net_rx) = watch::channel(OFFLINE);
            let (attempt_tx, mut attempt_rx) = mpsc::unbounded_channel::<usize>();
            let (sent_pkt_tx, mut sent_pkt_rx) = mpsc::unbounded_channel::<PeerId>();
            let (sent_disco_tx, mut sent_disco_rx) = mpsc::unbounded_channel::<NodePublicKey>();

            let mut run = 0usize;
            let task = tokio::spawn(region_worker(
                region_id(9),
                RegionQueues {
                    config: config_rx,
                    spawned_after: 0,
                    shutdown: shutdown_rx,
                    up,
                    down,
                    home_derp: home_rx,
                    disco: disco_rx,
                    recv_error_env: None,
                    rebind_check: watch::channel(RebindSignal::default()).1,
                    network_up: net_rx,
                    ever_connected: false,
                    redial: Redial::default(),
                },
                async move |_region: &DerpRegion,
                            _keys: &NodeKeyPair,
                            queues: &mut RegionQueues| {
                    run += 1;
                    let _ = attempt_tx.send(run);
                    if run == 1 {
                        return Err(ts_derp::Error::IoFailure(std::io::Error::other(
                            "network down",
                        )));
                    }
                    loop {
                        tokio::select! {
                            pkt = queues.up.recv() => {
                                let Some((peer, _)) = pkt else { break };
                                let _ = sent_pkt_tx.send(peer);
                            }
                            disco = queues.disco.recv() => {
                                let Some((peer, _)) = disco else { break };
                                let _ = sent_disco_tx.send(peer);
                            }
                        }
                    }
                    Ok(())
                },
            ));

            // Attempt 1 fails while offline -> enters the offline pause.
            assert_eq!(attempt_rx.recv().await, Some(1));
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }

            // Queue a packet and a disco frame during the offline pause: both must be drained.
            let offline_disco = NodeKeyPair::new().public;
            route
                .send((PeerId(1), vec![PacketMut::from(&[1u8; 4][..])]))
                .unwrap();
            disco_tx.send((offline_disco, vec![vec![1, 2, 3]])).unwrap();
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }

            // More traffic, and the link comes back before the worker runs again: still offline
            // traffic, so attempt 2 must not send it.
            route
                .send((PeerId(1), vec![PacketMut::from(&[1u8; 4][..])]))
                .unwrap();
            disco_tx.send((offline_disco, vec![vec![1, 2, 3]])).unwrap();
            // Bring link back up -> attempt 2 runs.
            net_tx.send_modify(|link| assert!(link.update(true)));
            assert_eq!(attempt_rx.recv().await, Some(2));

            // Queue fresh post-recovery traffic -> only this arrives at attempt 2.
            let online_disco = NodeKeyPair::new().public;
            route
                .send((PeerId(2), vec![PacketMut::from(&[2u8; 4][..])]))
                .unwrap();
            disco_tx.send((online_disco, vec![vec![4, 5, 6]])).unwrap();

            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), sent_pkt_rx.recv())
                    .await
                    .expect("post-recovery packet must be sent"),
                Some(PeerId(2)),
                "stale offline packet must have been dropped during the pause"
            );
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), sent_disco_rx.recv())
                    .await
                    .expect("post-recovery disco frame must be sent"),
                Some(online_disco),
                "stale offline disco frame must have been dropped during the pause"
            );

            shutdown_tx.send(true).unwrap();
            task.await.unwrap();
        }

        // Part B: closing the underlay packet queue during the offline pause exits the worker.
        {
            let (_config_tx, config_rx) = watch::channel(RegionConfig {
                region: Some(region_on(9, "a.example")),
                withdrawals: 0,
                keys: Arc::new(NodeKeyPair::new()),
                changed_at: None,
            });
            let (_home_tx, home_rx) = watch::channel(true);
            let (_shutdown_tx, shutdown_rx) = watch::channel(false);
            let activity = crate::dataplane::PeerActivity::default();
            let (up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
            let (down, _received) = UnderlayToDataplane::for_test(activity);
            let (_disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
            let (_net_tx, net_rx) = watch::channel(OFFLINE);
            let (attempt_tx, mut attempt_rx) = mpsc::unbounded_channel::<usize>();

            let task = tokio::spawn(region_worker(
                region_id(9),
                RegionQueues {
                    config: config_rx,
                    spawned_after: 0,
                    shutdown: shutdown_rx,
                    up,
                    down,
                    home_derp: home_rx,
                    disco: disco_rx,
                    recv_error_env: None,
                    rebind_check: watch::channel(RebindSignal::default()).1,
                    network_up: net_rx,
                    ever_connected: false,
                    redial: Redial::default(),
                },
                async move |_region: &DerpRegion,
                            _keys: &NodeKeyPair,
                            _queues: &mut RegionQueues| {
                    let _ = attempt_tx.send(1);
                    Err(ts_derp::Error::IoFailure(std::io::Error::other(
                        "network down",
                    )))
                },
            ));

            assert_eq!(attempt_rx.recv().await, Some(1));
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            drop(route);
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("closing dataplane queue during offline pause must exit worker")
                .unwrap();
        }
    }

    /// A blocked DERP write (simulating a full TCP send buffer to a non-reading server) must not
    /// stall the 120 s read deadline, rebind handling, or clean shutdown (no leaked writer task).
    #[tokio::test(start_paused = true)]
    async fn blocked_derp_write_does_not_stall_read_deadline_rebind_or_shutdown() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct StallingDerp {
            local_addr: Option<SocketAddr>,
            write_started: Arc<tokio::sync::Notify>,
            write_dropped: Arc<AtomicBool>,
        }

        impl UnderlayTransport for StallingDerp {
            type PeerKey = NodePublicKey;
            type Error = ts_derp::Error;

            async fn send(
                &self,
                _packet_batch: impl ts_transport::BatchSendIter<Self::PeerKey>,
            ) -> Result<(), Self::Error> {
                struct DropFlag(Arc<AtomicBool>);
                impl Drop for DropFlag {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _guard = DropFlag(self.write_dropped.clone());
                self.write_started.notify_one();
                std::future::pending().await
            }

            async fn recv(
                &self,
            ) -> impl ts_transport::BatchRecvIter<Self::PeerKey, Error = Self::Error> {
                std::future::pending::<[Result<(NodePublicKey, [PacketMut; 1]), Self::Error>; 1]>()
                    .await
            }
        }

        impl DerpSession for StallingDerp {
            fn local_addr(&self) -> Option<SocketAddr> {
                self.local_addr
            }

            async fn ping(&self, timeout: Duration) -> Result<(), ts_derp::Error> {
                tokio::time::sleep(timeout).await;
                Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "ping timed out").into())
            }

            async fn note_preferred(&self, _preferred: bool) -> Result<(), ts_derp::Error> {
                Ok(())
            }

            async fn recv_event(&self) -> Result<ts_derp::RecvEvent, ts_derp::Error> {
                tokio::time::sleep(Duration::from_secs(120)).await;
                Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "read timed out").into())
            }

            async fn send_one(
                &self,
                _node_key: NodePublicKey,
                _msg: &[u8],
            ) -> Result<(), ts_derp::Error> {
                struct DropFlag(Arc<AtomicBool>);
                impl Drop for DropFlag {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _guard = DropFlag(self.write_dropped.clone());
                self.write_started.notify_one();
                std::future::pending().await
            }

            async fn send_pong(&self, _payload: [u8; 8]) -> Result<(), ts_derp::Error> {
                Ok(())
            }
        }

        // Subtest 1: blocked write does not stall the 120 s read deadline and triggers redial.
        {
            let (_config_tx, config_rx) = watch::channel(RegionConfig {
                region: Some(region_on(9, "a.example")),
                withdrawals: 0,
                keys: Arc::new(NodeKeyPair::new()),
                changed_at: None,
            });
            let (_home_tx, home_rx) = watch::channel(true);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let activity = crate::dataplane::PeerActivity::default();
            let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
            let (down, _down_rx) = UnderlayToDataplane::for_test(activity);
            let (disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
            let (_net_tx, net_rx) = watch::channel(Link {
                up: true,
                back_at: None,
                lost_at: None,
            });
            let peer_db: Arc<RwLock<Option<Arc<PeerDb>>>> = Arc::new(RwLock::new(None));
            let direct_sock: Arc<RwLock<Option<Arc<MagicSock>>>> = Arc::new(RwLock::new(None));
            let observed: Arc<RwLock<HashMap<PeerId, RegionId>>> =
                Arc::new(RwLock::new(HashMap::new()));
            let connected = Arc::new(AtomicBool::new(false));
            let dials = Arc::new(AtomicUsize::new(0));
            let (dial_tx, mut dial_rx) = mpsc::unbounded_channel();
            let write_started = Arc::new(tokio::sync::Notify::new());
            let write_dropped = Arc::new(AtomicBool::new(false));

            // Queue a disco frame so the writer blocks immediately on the first connection.
            drop(disco_tx.send((
                ts_keys::NodePrivateKey::random().public_key(),
                vec![vec![1, 2, 3]],
            )));

            let dials_c = dials.clone();
            let ws_c = write_started.clone();
            let wd_c = write_dropped.clone();
            let task = tokio::spawn(region_worker(
                region_id(9),
                RegionQueues {
                    config: config_rx,
                    spawned_after: 0,
                    shutdown: shutdown_rx,
                    up: {
                        // Move up into RegionQueues.
                        let _ = &mut up;
                        up
                    },
                    down,
                    home_derp: home_rx,
                    disco: disco_rx,
                    recv_error_env: None,
                    rebind_check: watch::channel(RebindSignal::default()).1,
                    network_up: net_rx,
                    ever_connected: false,
                    redial: Redial::default(),
                },
                async move |_region: &DerpRegion,
                            _keys: &NodeKeyPair,
                            queues: &mut RegionQueues| {
                    let n = dials_c.fetch_add(1, Ordering::SeqCst) + 1;
                    let _ = dial_tx.send(n);
                    let ws = ws_c.clone();
                    let wd = wd_c.clone();
                    run_derp_once_with(
                        region_id(9),
                        &queues.down,
                        &mut queues.up,
                        &mut queues.home_derp,
                        &mut queues.disco,
                        &mut queues.rebind_check,
                        &mut queues.network_up,
                        &mut queues.ever_connected,
                        &mut queues.redial,
                        &peer_db,
                        &direct_sock,
                        &observed,
                        &connected,
                        || {
                            let ws = ws.clone();
                            let wd = wd.clone();
                            async move {
                                Ok(StallingDerp {
                                    local_addr: Some("192.0.2.1:50000".parse().unwrap()),
                                    write_started: ws,
                                    write_dropped: wd,
                                })
                            }
                        },
                    )
                    .await
                },
            ));

            assert_eq!(dial_rx.recv().await, Some(1));
            write_started.notified().await;

            // Advance past the 120 s read deadline: the stalled connection must close and redial.
            tokio::time::advance(Duration::from_secs(125)).await;
            let second_dial = tokio::time::timeout(Duration::from_secs(10), dial_rx.recv())
                .await
                .expect("stalled DERP write must not prevent 120 s read timeout and redial");
            assert_eq!(second_dial, Some(2));
            assert!(
                write_dropped.load(Ordering::SeqCst),
                "blocked writer task must be aborted on reconnect"
            );

            shutdown_tx.send(true).unwrap();
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("shutdown must not hang on blocked write")
                .unwrap();
        }

        // Subtest 2: blocked write does not delay rebind close and immediate redial.
        {
            let activity = crate::dataplane::PeerActivity::default();
            let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
            let (down, _down_rx) = UnderlayToDataplane::for_test(activity);
            let (_home_tx, mut home_rx) = watch::channel(true);
            let (disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
            let (rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
            let (_net_tx, mut net_rx) = watch::channel(Link {
                up: true,
                back_at: None,
                lost_at: None,
            });
            let mut ever_connected = false;
            let mut redial = Redial::default();
            let peer_db: RwLock<Option<Arc<PeerDb>>> = RwLock::new(None);
            let direct_sock: RwLock<Option<Arc<MagicSock>>> = RwLock::new(None);
            let observed: RwLock<HashMap<PeerId, RegionId>> = RwLock::new(HashMap::new());
            let connected = AtomicBool::new(false);
            let write_started = Arc::new(tokio::sync::Notify::new());
            let write_dropped = Arc::new(AtomicBool::new(false));
            let dials = Arc::new(AtomicUsize::new(0));
            let (dial_tx, mut dial_rx) = mpsc::unbounded_channel();

            drop(disco_tx.send((
                ts_keys::NodePrivateKey::random().public_key(),
                vec![vec![9, 9]],
            )));

            let ws = write_started.clone();
            let wd = write_dropped.clone();
            let dials_c = dials.clone();
            let run = run_derp_once_with(
                region_id(9),
                &down,
                &mut up,
                &mut home_rx,
                &mut disco_rx,
                &mut rebind_rx,
                &mut net_rx,
                &mut ever_connected,
                &mut redial,
                &peer_db,
                &direct_sock,
                &observed,
                &connected,
                || {
                    let n = dials_c.fetch_add(1, Ordering::SeqCst) + 1;
                    let _ = dial_tx.send(n);
                    let ws = ws.clone();
                    let wd = wd.clone();
                    async move {
                        Ok(StallingDerp {
                            local_addr: Some("192.0.2.1:50000".parse().unwrap()),
                            write_started: ws,
                            write_dropped: wd,
                        })
                    }
                },
            );
            tokio::pin!(run);

            tokio::select! {
                res = &mut run => panic!("run ended before rebind: {res:?}"),
                () = write_started.notified() => {}
            }
            assert_eq!(dial_rx.recv().await, Some(1));

            // Rebind with a different local IP -> must close and redial immediately, not wait 120 s.
            rebind_tx.send_replace(RebindSignal {
                at: Some(Stamp::now()),
                local_ips: Some(vec!["198.51.100.2".parse().unwrap()]),
            });
            let redialed = tokio::select! {
                res = &mut run => panic!("run ended unexpectedly: {res:?}"),
                got = tokio::time::timeout(Duration::from_secs(1), dial_rx.recv()) => {
                    got.expect("rebind signal must close and redial immediately even while write is blocked")
                }
            };
            assert_eq!(redialed, Some(2));
            // Let the aborted writer task run its drop on the executor.
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            assert!(
                write_dropped.load(Ordering::SeqCst),
                "blocked writer task must be aborted on rebind close"
            );
        }
    }

    /// Under a stalled write: (1) pushing 100 disco frames drops the oldest and keeps the newest
    /// (matching Go `magicsock.go:1773`), and (2) pushing 5 frames then resetting the connection
    /// delivers the unsent frames on the next connection (matching Go `derp.go:683-709`).
    #[tokio::test(start_paused = true)]
    async fn stalled_write_keeps_newest_disco_frames_and_preserves_unsent_on_reset() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct GatedDerp {
            gate: Arc<tokio::sync::Notify>,
            block_first: Arc<AtomicBool>,
            started: Arc<tokio::sync::Notify>,
            sent: Arc<std::sync::Mutex<Vec<u8>>>,
            fail_read: Arc<tokio::sync::Notify>,
        }

        impl UnderlayTransport for GatedDerp {
            type PeerKey = NodePublicKey;
            type Error = ts_derp::Error;

            async fn send(
                &self,
                _packet_batch: impl ts_transport::BatchSendIter<Self::PeerKey>,
            ) -> Result<(), Self::Error> {
                Ok(())
            }

            async fn recv(
                &self,
            ) -> impl ts_transport::BatchRecvIter<Self::PeerKey, Error = Self::Error> {
                std::future::pending::<[Result<(NodePublicKey, [PacketMut; 1]), Self::Error>; 1]>()
                    .await
            }
        }

        impl DerpSession for GatedDerp {
            fn local_addr(&self) -> Option<SocketAddr> {
                None
            }

            async fn ping(&self, _timeout: Duration) -> Result<(), ts_derp::Error> {
                Ok(())
            }

            async fn note_preferred(&self, _preferred: bool) -> Result<(), ts_derp::Error> {
                Ok(())
            }

            async fn recv_event(&self) -> Result<ts_derp::RecvEvent, ts_derp::Error> {
                self.fail_read.notified().await;
                Err(std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset").into())
            }

            async fn send_one(
                &self,
                _node_key: NodePublicKey,
                msg: &[u8],
            ) -> Result<(), ts_derp::Error> {
                if self.block_first.swap(false, Ordering::SeqCst) {
                    self.started.notify_one();
                    self.gate.notified().await;
                }
                self.sent.lock().unwrap().push(msg[0]);
                Ok(())
            }

            async fn send_pong(&self, _payload: [u8; 8]) -> Result<(), ts_derp::Error> {
                Ok(())
            }
        }

        // Part 1: 100 disco frames while write is stalled -> drops oldest, keeps newest (100).
        {
            let activity = crate::dataplane::PeerActivity::default();
            let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
            let (down, _down_rx) = UnderlayToDataplane::for_test(activity);
            let (_home_tx, mut home_rx) = watch::channel(true);
            let (disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
            let (_rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
            let (_net_tx, mut net_rx) = watch::channel(Link {
                up: true,
                back_at: None,
                lost_at: None,
            });
            let mut ever_connected = false;
            let mut redial = Redial::default();
            let peer_db: RwLock<Option<Arc<PeerDb>>> = RwLock::new(None);
            let direct_sock: RwLock<Option<Arc<MagicSock>>> = RwLock::new(None);
            let observed: RwLock<HashMap<PeerId, RegionId>> = RwLock::new(HashMap::new());
            let connected = AtomicBool::new(false);
            let gate = Arc::new(tokio::sync::Notify::new());
            let block_first = Arc::new(AtomicBool::new(true));
            let started = Arc::new(tokio::sync::Notify::new());
            let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
            let fail_read = Arc::new(tokio::sync::Notify::new());
            let peer = ts_keys::NodePrivateKey::random().public_key();

            // First frame triggers the stall.
            drop(disco_tx.send((peer, vec![vec![0]])));

            let run = run_derp_once_with(
                region_id(9),
                &down,
                &mut up,
                &mut home_rx,
                &mut disco_rx,
                &mut rebind_rx,
                &mut net_rx,
                &mut ever_connected,
                &mut redial,
                &peer_db,
                &direct_sock,
                &observed,
                &connected,
                || {
                    let g = gate.clone();
                    let bf = block_first.clone();
                    let st = started.clone();
                    let se = sent.clone();
                    let fr = fail_read.clone();
                    async move {
                        Ok(GatedDerp {
                            gate: g,
                            block_first: bf,
                            started: st,
                            sent: se,
                            fail_read: fr,
                        })
                    }
                },
            );
            tokio::pin!(run);

            tokio::select! {
                res = &mut run => panic!("ended early: {res:?}"),
                () = started.notified() => {}
            }

            // Push 100 frames while frame 0 is stalled in the writer.
            for i in 1u8..=100 {
                drop(disco_tx.send((peer, vec![vec![i]])));
            }
            // Let the select loop poll while stalled.
            tokio::select! {
                res = &mut run => panic!("ended early: {res:?}"),
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }

            // Unblock the writer and let queued frames drain.
            gate.notify_one();
            tokio::select! {
                res = &mut run => panic!("ended early: {res:?}"),
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }

            let got = sent.lock().unwrap().clone();
            assert_eq!(
                got.last().copied(),
                Some(100),
                "stalled write must drop oldest and keep the newest disco frame (100), got {got:?}"
            );
        }

        // Part 2: 5 frames then a connection reset -> unsent frames go out on the next connection.
        {
            let activity = crate::dataplane::PeerActivity::default();
            let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
            let (down, _down_rx) = UnderlayToDataplane::for_test(activity);
            let (_home_tx, mut home_rx) = watch::channel(true);
            let (disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
            let (_rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
            let (_net_tx, mut net_rx) = watch::channel(Link {
                up: true,
                back_at: None,
                lost_at: None,
            });
            let mut ever_connected = false;
            let mut redial = Redial::default();
            let peer_db: RwLock<Option<Arc<PeerDb>>> = RwLock::new(None);
            let direct_sock: RwLock<Option<Arc<MagicSock>>> = RwLock::new(None);
            let observed: RwLock<HashMap<PeerId, RegionId>> = RwLock::new(HashMap::new());
            let connected = AtomicBool::new(false);
            let gate = Arc::new(tokio::sync::Notify::new());
            let block_first = Arc::new(AtomicBool::new(true));
            let started = Arc::new(tokio::sync::Notify::new());
            let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
            let fail_read = Arc::new(tokio::sync::Notify::new());
            let dials = Arc::new(AtomicUsize::new(0));
            let peer = ts_keys::NodePrivateKey::random().public_key();

            drop(disco_tx.send((peer, vec![vec![1]])));

            {
                let run = run_derp_once_with(
                    region_id(9),
                    &down,
                    &mut up,
                    &mut home_rx,
                    &mut disco_rx,
                    &mut rebind_rx,
                    &mut net_rx,
                    &mut ever_connected,
                    &mut redial,
                    &peer_db,
                    &direct_sock,
                    &observed,
                    &connected,
                    || {
                        let n = dials.fetch_add(1, Ordering::SeqCst);
                        let g = gate.clone();
                        // Only the first connection blocks.
                        let bf = if n == 0 {
                            block_first.clone()
                        } else {
                            Arc::new(AtomicBool::new(false))
                        };
                        let st = started.clone();
                        let se = sent.clone();
                        let fr = fail_read.clone();
                        async move {
                            Ok(GatedDerp {
                                gate: g,
                                block_first: bf,
                                started: st,
                                sent: se,
                                fail_read: fr,
                            })
                        }
                    },
                );
                tokio::pin!(run);

                tokio::select! {
                    res = &mut run => panic!("ended early: {res:?}"),
                    () = started.notified() => {}
                }

                // Queue frames 2..=5 while frame 1 is stalled on connection 1.
                for i in 2u8..=5 {
                    drop(disco_tx.send((peer, vec![vec![i]])));
                }
                tokio::select! {
                    res = &mut run => panic!("ended early: {res:?}"),
                    () = tokio::time::sleep(Duration::from_millis(50)) => {}
                }

                // Trigger connection 1 reset; run_derp_once_with returns Err(ConnectionReset).
                fail_read.notify_one();
                let err = (&mut run).await;
                assert!(err.is_err(), "connection reset must end run 1");
            }

            // Now dial connection 2 on the same disco_rx: frames 2..=5 must all go out!
            let run2 = run_derp_once_with(
                region_id(9),
                &down,
                &mut up,
                &mut home_rx,
                &mut disco_rx,
                &mut rebind_rx,
                &mut net_rx,
                &mut ever_connected,
                &mut redial,
                &peer_db,
                &direct_sock,
                &observed,
                &connected,
                || {
                    let g = gate.clone();
                    let st = started.clone();
                    let se = sent.clone();
                    let fr = fail_read.clone();
                    async move {
                        Ok(GatedDerp {
                            gate: g,
                            block_first: Arc::new(AtomicBool::new(false)),
                            started: st,
                            sent: se,
                            fail_read: fr,
                        })
                    }
                },
            );
            tokio::pin!(run2);
            tokio::select! {
                res = &mut run2 => panic!("run2 ended early: {res:?}"),
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }

            let got = sent.lock().unwrap().clone();
            assert_eq!(
                got,
                vec![2, 3, 4, 5],
                "unsent frames from connection 1 must be delivered on connection 2"
            );
        }
    }

    /// A connection whose writes wait for a permit of `gate`. It reads the given events, then
    /// nothing, and counts how often the region loop asks for the next one.
    struct GatedWriter {
        gate: Arc<tokio::sync::Semaphore>,
        writes: Arc<std::sync::atomic::AtomicUsize>,
        reads: Arc<std::sync::atomic::AtomicUsize>,
        events: Arc<std::sync::Mutex<std::collections::VecDeque<ts_derp::RecvEvent>>>,
        pongs: Arc<std::sync::Mutex<Vec<[u8; 8]>>>,
    }

    impl UnderlayTransport for GatedWriter {
        type PeerKey = NodePublicKey;
        type Error = ts_derp::Error;

        async fn send(
            &self,
            _packet_batch: impl ts_transport::BatchSendIter<Self::PeerKey>,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        async fn recv(
            &self,
        ) -> impl ts_transport::BatchRecvIter<Self::PeerKey, Error = Self::Error> {
            std::future::pending::<[Result<(NodePublicKey, [PacketMut; 1]), Self::Error>; 1]>()
                .await
        }
    }

    impl DerpSession for GatedWriter {
        fn local_addr(&self) -> Option<SocketAddr> {
            None
        }

        async fn ping(&self, _timeout: Duration) -> Result<(), ts_derp::Error> {
            Ok(())
        }

        async fn note_preferred(&self, _preferred: bool) -> Result<(), ts_derp::Error> {
            Ok(())
        }

        async fn recv_event(&self) -> Result<ts_derp::RecvEvent, ts_derp::Error> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let next = self.events.lock().unwrap().pop_front();
            match next {
                Some(event) => Ok(event),
                None => std::future::pending().await,
            }
        }

        async fn send_one(
            &self,
            _node_key: NodePublicKey,
            _msg: &[u8],
        ) -> Result<(), ts_derp::Error> {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.gate.acquire().await.unwrap().forget();
            Ok(())
        }

        async fn send_pong(&self, payload: [u8; 8]) -> Result<(), ts_derp::Error> {
            self.pongs.lock().unwrap().push(payload);
            Ok(())
        }
    }

    /// Run a region that is not the home and whose first write never ends. A second frame is queued
    /// after 30 s, and with `fed` another one every 30 s from then on. Returns after how many
    /// seconds its connection closed, with the error if it ended with one. Its loop must stay quiet all the time.
    async fn stuck_region(fed: bool) -> (u64, Result<(), ts_derp::Error>) {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let writes = Arc::new(AtomicUsize::new(0));
        let reads = Arc::new(AtomicUsize::new(0));

        let activity = crate::dataplane::PeerActivity::default();
        let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _down_rx) = UnderlayToDataplane::for_test(activity);
        let (_home_tx, mut home_rx) = watch::channel(false);
        let (disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (_rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
        let (_net_tx, mut net_rx) = watch::channel(Link {
            up: true,
            back_at: None,
            lost_at: None,
        });
        let mut ever_connected = false;
        let mut redial = Redial::default();
        let peer_db: RwLock<Option<Arc<PeerDb>>> = RwLock::new(None);
        let direct_sock: RwLock<Option<Arc<MagicSock>>> = RwLock::new(None);
        let observed: RwLock<HashMap<PeerId, RegionId>> = RwLock::new(HashMap::new());
        let connected = AtomicBool::new(false);

        let run = run_derp_once_with(
            region_id(9),
            &down,
            &mut up,
            &mut home_rx,
            &mut disco_rx,
            &mut rebind_rx,
            &mut net_rx,
            &mut ever_connected,
            &mut redial,
            &peer_db,
            &direct_sock,
            &observed,
            &connected,
            async || {
                Ok(GatedWriter {
                    gate: gate.clone(),
                    writes: writes.clone(),
                    reads: reads.clone(),
                    events: Arc::default(),
                    pongs: Arc::default(),
                })
            },
        );
        tokio::pin!(run);

        let queue = || {
            let to = ts_keys::NodePrivateKey::random().public_key();
            drop(disco_tx.send((to, vec![vec![1, 2, 3]])));
        };
        queue();
        while writes.load(Ordering::SeqCst) == 0 {
            tokio::select! {
                biased;
                res = &mut run => panic!("ended early: {res:?}"),
                () = tokio::task::yield_now() => {}
            }
        }

        for second in 1..=300 {
            tokio::time::advance(Duration::from_secs(1)).await;
            if second == 30 || (fed && second % 30 == 0) {
                queue();
            }
            let before = reads.load(Ordering::SeqCst);
            for _ in 0..20 {
                tokio::select! {
                    biased;
                    res = &mut run => return (second, res),
                    () = tokio::task::yield_now() => {}
                }
            }
            // Closed on purpose: the region waits for its next frame, so `run` goes on.
            if !connected.load(Ordering::Relaxed) {
                return (second, Ok(()));
            }
            let turns = reads.load(Ordering::SeqCst) - before;
            assert!(
                turns < 5,
                "{turns} turns in second {second} with nothing to do"
            );
        }
        panic!("the connection never closed");
    }

    /// A stuck write with a frame behind it does not keep the loop busy, and the region closes as
    /// idle 60 s after the last frame was queued, as in Go
    /// (`wgengine/magicsock/derp.go:363,997-1027`).
    #[tokio::test(start_paused = true)]
    async fn an_idle_region_with_a_stuck_write_closes_after_its_last_queued_frame() {
        let (second, res) = stuck_region(false).await;
        assert_eq!(second, 90);
        res.expect("closed on purpose");
    }

    /// While frames keep coming the region is in use, so only the time limit of the write ends it.
    #[tokio::test(start_paused = true)]
    async fn a_region_in_use_with_a_stuck_write_ends_at_the_write_timeout() {
        let (second, res) = stuck_region(true).await;
        assert_eq!(second, DERP_WRITE_TIMEOUT.as_secs());
        res.expect_err("the write timed out");
    }

    /// Each ping of the server gets its own answer, also when several arrive during a stuck write.
    #[tokio::test(start_paused = true)]
    async fn every_server_ping_during_a_stuck_write_is_answered() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let writes = Arc::new(AtomicUsize::new(0));
        let events = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
        let pongs = Arc::new(std::sync::Mutex::new(Vec::new()));

        let activity = crate::dataplane::PeerActivity::default();
        let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _down_rx) = UnderlayToDataplane::for_test(activity);
        let (home_tx, mut home_rx) = watch::channel(true);
        let (disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (_rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
        let (_net_tx, mut net_rx) = watch::channel(Link {
            up: true,
            back_at: None,
            lost_at: None,
        });
        let mut ever_connected = false;
        let mut redial = Redial::default();
        let peer_db: RwLock<Option<Arc<PeerDb>>> = RwLock::new(None);
        let direct_sock: RwLock<Option<Arc<MagicSock>>> = RwLock::new(None);
        let observed: RwLock<HashMap<PeerId, RegionId>> = RwLock::new(HashMap::new());
        let connected = AtomicBool::new(false);

        let run = run_derp_once_with(
            region_id(9),
            &down,
            &mut up,
            &mut home_rx,
            &mut disco_rx,
            &mut rebind_rx,
            &mut net_rx,
            &mut ever_connected,
            &mut redial,
            &peer_db,
            &direct_sock,
            &observed,
            &connected,
            async || {
                Ok(GatedWriter {
                    gate: gate.clone(),
                    writes: writes.clone(),
                    reads: Arc::default(),
                    events: events.clone(),
                    pongs: pongs.clone(),
                })
            },
        );
        tokio::pin!(run);
        let mut turns = async |n: usize| {
            for _ in 0..n {
                tokio::select! {
                    biased;
                    res = &mut run => panic!("ended early: {res:?}"),
                    () = tokio::task::yield_now() => {}
                }
            }
        };

        drop(disco_tx.send((
            ts_keys::NodePrivateKey::random().public_key(),
            vec![vec![1, 2, 3]],
        )));
        turns(20).await;
        assert_eq!(writes.load(Ordering::SeqCst), 1, "the write is stuck");

        let sent: Vec<_> = (1..=3).map(|n| [n; 8]).collect();
        events
            .lock()
            .unwrap()
            .extend(sent.iter().copied().map(ts_derp::RecvEvent::Ping));
        // The loop reads the events after its next turn.
        home_tx.send_replace(true);
        turns(20).await;
        assert!(events.lock().unwrap().is_empty(), "all pings are read");
        assert!(pongs.lock().unwrap().is_empty(), "behind the stuck write");

        gate.add_permits(1);
        turns(20).await;
        assert_eq!(*pongs.lock().unwrap(), sent);
    }

    /// Server `Ping` frames delivered by `recv_event` must trigger `send_pong` with the same
    /// payload, and a write that stalls for 120 s must fail the connection with `TimedOut` even
    /// while reads stay alive (so a timed-out write never leaves a half-sent frame on a live
    /// connection).
    #[tokio::test(start_paused = true)]
    async fn server_ping_sends_pong_and_stalled_write_times_out_at_120s() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct PingAndTimeoutDerp {
            ping_payload: Option<[u8; 8]>,
            ping_sent: AtomicBool,
            pong_tx: mpsc::UnboundedSender<[u8; 8]>,
            stall_send: bool,
            write_started: Arc<tokio::sync::Notify>,
        }

        impl UnderlayTransport for PingAndTimeoutDerp {
            type PeerKey = NodePublicKey;
            type Error = ts_derp::Error;

            async fn send(
                &self,
                _packet_batch: impl ts_transport::BatchSendIter<Self::PeerKey>,
            ) -> Result<(), Self::Error> {
                Ok(())
            }

            async fn recv(
                &self,
            ) -> impl ts_transport::BatchRecvIter<Self::PeerKey, Error = Self::Error> {
                std::future::pending::<[Result<(NodePublicKey, [PacketMut; 1]), Self::Error>; 1]>()
                    .await
            }
        }

        impl DerpSession for PingAndTimeoutDerp {
            fn local_addr(&self) -> Option<SocketAddr> {
                None
            }

            async fn ping(&self, _timeout: Duration) -> Result<(), ts_derp::Error> {
                Ok(())
            }

            async fn note_preferred(&self, _preferred: bool) -> Result<(), ts_derp::Error> {
                Ok(())
            }

            async fn recv_event(&self) -> Result<ts_derp::RecvEvent, ts_derp::Error> {
                if let Some(p) = self.ping_payload
                    && !self.ping_sent.swap(true, Ordering::SeqCst)
                {
                    return Ok(ts_derp::RecvEvent::Ping(p));
                }
                // Keep reads alive forever (simulating server KeepAlives) so only the write
                // timeout can fail the stalled connection.
                std::future::pending().await
            }

            async fn send_one(
                &self,
                _node_key: NodePublicKey,
                _msg: &[u8],
            ) -> Result<(), ts_derp::Error> {
                if self.stall_send {
                    self.write_started.notify_one();
                    std::future::pending().await
                } else {
                    Ok(())
                }
            }

            async fn send_pong(&self, payload: [u8; 8]) -> Result<(), ts_derp::Error> {
                let _ = self.pong_tx.send(payload);
                Ok(())
            }
        }

        let activity = crate::dataplane::PeerActivity::default();
        let (mut up, _route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _down_rx) = UnderlayToDataplane::for_test(activity);
        let (_home_tx, mut home_rx) = watch::channel(true);
        let (disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (_rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
        let (_net_tx, mut net_rx) = watch::channel(Link {
            up: true,
            back_at: None,
            lost_at: None,
        });
        let mut ever_connected = false;
        let mut redial = Redial::default();
        let peer_db: RwLock<Option<Arc<PeerDb>>> = RwLock::new(None);
        let direct_sock: RwLock<Option<Arc<MagicSock>>> = RwLock::new(None);
        let observed: RwLock<HashMap<PeerId, RegionId>> = RwLock::new(HashMap::new());
        let connected = AtomicBool::new(false);
        let (pong_tx, mut pong_rx) = mpsc::unbounded_channel();
        let write_started = Arc::new(tokio::sync::Notify::new());
        let payload = [9, 8, 7, 6, 5, 4, 3, 2];

        let run = run_derp_once_with(
            region_id(9),
            &down,
            &mut up,
            &mut home_rx,
            &mut disco_rx,
            &mut rebind_rx,
            &mut net_rx,
            &mut ever_connected,
            &mut redial,
            &peer_db,
            &direct_sock,
            &observed,
            &connected,
            || {
                let pong_tx = pong_tx.clone();
                let ws = write_started.clone();
                async move {
                    Ok(PingAndTimeoutDerp {
                        ping_payload: Some(payload),
                        ping_sent: AtomicBool::new(false),
                        pong_tx,
                        stall_send: true,
                        write_started: ws,
                    })
                }
            },
        );
        tokio::pin!(run);

        // 1. Server Ping triggers matching Pong reply.
        let got_pong = tokio::select! {
            res = &mut run => panic!("run ended before pong: {res:?}"),
            p = tokio::time::timeout(Duration::from_secs(1), pong_rx.recv()) => {
                p.expect("server Ping must produce a Pong reply")
            }
        };
        assert_eq!(got_pong, Some(payload));

        // 2. Stalled write with live reads fails the connection with TimedOut at 120 s (never
        //    leaving a half-sent frame on a live connection).
        drop(disco_tx.send((
            ts_keys::NodePrivateKey::random().public_key(),
            vec![vec![42]],
        )));
        tokio::select! {
            res = &mut run => panic!("run ended before write started: {res:?}"),
            () = write_started.notified() => {}
        }
        let err = tokio::time::timeout(Duration::from_secs(125), &mut run)
            .await
            .expect("stalled write must time out at 120 s even while reads stay alive")
            .expect_err("write timeout must close the connection with an error");
        assert!(
            matches!(err, ts_derp::Error::IoFailure(ref io) if io.kind() == std::io::ErrorKind::TimedOut),
            "expected TimedOut error, got {err:?}"
        );
    }

    /// With a slow writer, one peer sending relayed disco pings faster than the writer cannot
    /// starve other peers' relay data (data keeps at least a third of write slots).
    #[tokio::test(start_paused = true)]
    async fn slow_writer_shares_slots_fairly_under_ping_flood() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = Arc::new(
            MagicSock::bind(localhost(), our_disco.clone(), our_node)
                .await
                .unwrap()
                .with_binding_verifier(allow_all()),
        );

        let flooder_disco = DiscoPrivateKey::random();
        let flooder_key = ts_keys::NodePrivateKey::random().public_key();
        let data_peer_key = ts_keys::NodePrivateKey::random().public_key();

        let mut db = PeerDb::default();
        let mut n_flood = relay_peer(flooder_key);
        n_flood.id = 1;
        n_flood.stable_id = ts_control::StableNodeId("flooder".to_string());
        db.upsert(&n_flood);
        let mut n_data = relay_peer(data_peer_key);
        n_data.id = 2;
        n_data.stable_id = ts_control::StableNodeId("data-peer".to_string());
        let data_peer_id = db.upsert(&n_data);

        let flood_ping_bytes = ts_magicsock::seal_ping(
            &flooder_disco,
            flooder_key,
            &our_disco.public_key(),
            [2u8; 12],
        )
        .unwrap();

        fn pkt_of(bytes: &[u8]) -> PacketMut {
            let mut p = PacketMut::with_capacity(bytes.len());
            p.extend_from_slice(bytes);
            p
        }

        struct SlowWriterDerp {
            flood_key: NodePublicKey,
            flood_ping: Vec<u8>,
            recv_seq: std::sync::atomic::AtomicUsize,
            data_writes: Arc<std::sync::atomic::AtomicUsize>,
            reply_writes: Arc<std::sync::atomic::AtomicUsize>,
            target_writes: usize,
        }

        impl UnderlayTransport for SlowWriterDerp {
            type PeerKey = NodePublicKey;
            type Error = ts_derp::Error;

            async fn send(
                &self,
                _packet_batch: impl ts_transport::BatchSendIter<Self::PeerKey>,
            ) -> Result<(), Self::Error> {
                tokio::time::sleep(Duration::from_millis(10)).await;
                self.data_writes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            async fn recv(
                &self,
            ) -> impl ts_transport::BatchRecvIter<Self::PeerKey, Error = Self::Error> {
                std::future::pending::<[Result<(NodePublicKey, [PacketMut; 1]), Self::Error>; 1]>()
                    .await
            }
        }

        impl DerpSession for SlowWriterDerp {
            fn local_addr(&self) -> Option<SocketAddr> {
                None
            }

            async fn ping(&self, _timeout: Duration) -> Result<(), ts_derp::Error> {
                Ok(())
            }

            async fn note_preferred(&self, _preferred: bool) -> Result<(), ts_derp::Error> {
                Ok(())
            }

            async fn recv_event(&self) -> Result<ts_derp::RecvEvent, ts_derp::Error> {
                let total = self.data_writes.load(Ordering::SeqCst)
                    + self.reply_writes.load(Ordering::SeqCst);
                if total >= self.target_writes {
                    return Err(ts_derp::Error::IoFailure(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "test finished",
                    )));
                }
                let seq = self.recv_seq.fetch_add(1, Ordering::SeqCst);
                if seq < 45 {
                    // Burst more than DERP_REPLY_QUEUE pings while the first write is still in
                    // progress.
                    return Ok(ts_derp::RecvEvent::Packet(
                        self.flood_key,
                        pkt_of(&self.flood_ping),
                    ));
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
                Ok(ts_derp::RecvEvent::Packet(
                    self.flood_key,
                    pkt_of(&self.flood_ping),
                ))
            }

            async fn send_one(
                &self,
                _node_key: NodePublicKey,
                _msg: &[u8],
            ) -> Result<(), ts_derp::Error> {
                tokio::time::sleep(Duration::from_millis(10)).await;
                self.reply_writes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            async fn send_pong(&self, _payload: [u8; 8]) -> Result<(), ts_derp::Error> {
                Ok(())
            }
        }

        let activity = crate::dataplane::PeerActivity::default();
        let (mut up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _down_rx) = UnderlayToDataplane::for_test(activity);
        let (_home_tx, mut home_rx) = watch::channel(true);
        let (_disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (_rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
        let (_net_tx, mut net_rx) = watch::channel(Link {
            up: true,
            back_at: None,
            lost_at: None,
        });
        let mut ever_connected = false;
        let mut redial = Redial::default();
        let peer_db: RwLock<Option<Arc<PeerDb>>> = RwLock::new(Some(Arc::new(db)));
        let direct_sock: RwLock<Option<Arc<MagicSock>>> = RwLock::new(Some(sock));
        let observed: RwLock<HashMap<PeerId, RegionId>> = RwLock::new(HashMap::new());
        let connected = AtomicBool::new(false);

        let data_writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reply_writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let target_writes = 45;

        // Continuously feed relay data packets for the other peer.
        let feeder = tokio::spawn(async move {
            loop {
                drop(route.send((data_peer_id, vec![pkt_of(&[7u8; 32])])));
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });

        let dw = data_writes.clone();
        let rw = reply_writes.clone();
        drop(
            run_derp_once_with(
                region_id(11),
                &down,
                &mut up,
                &mut home_rx,
                &mut disco_rx,
                &mut rebind_rx,
                &mut net_rx,
                &mut ever_connected,
                &mut redial,
                &peer_db,
                &direct_sock,
                &observed,
                &connected,
                || {
                    let flood_ping = flood_ping_bytes.clone();
                    let dw = dw.clone();
                    let rw = rw.clone();
                    async move {
                        Ok(SlowWriterDerp {
                            flood_key: flooder_key,
                            flood_ping,
                            recv_seq: std::sync::atomic::AtomicUsize::new(0),
                            data_writes: dw,
                            reply_writes: rw,
                            target_writes,
                        })
                    }
                },
            )
            .await,
        );
        feeder.abort();

        let data = data_writes.load(Ordering::SeqCst);
        let replies = reply_writes.load(Ordering::SeqCst);
        let total = data + replies;
        assert!(
            total >= target_writes,
            "expected at least {target_writes} writes, got {total}"
        );
        assert!(
            data * 3 >= total,
            "relay data of other peers must keep at least 1/3 of write slots under ping flood: data={data}, replies={replies}"
        );
    }

    /// Under a slow writer, when relay data, our own outbound disco frames, and inbound disco
    /// replies are all continuously queued, the three kinds take turns so neither our own disco
    /// frames nor inbound replies can crowd out relay data.
    #[tokio::test(start_paused = true)]
    async fn slow_writer_three_way_turns_share_slots_across_data_disco_and_replies() {
        let our_disco = DiscoPrivateKey::random();
        let our_node = ts_keys::NodePrivateKey::random().public_key();
        let sock = Arc::new(
            MagicSock::bind(localhost(), our_disco.clone(), our_node)
                .await
                .unwrap()
                .with_binding_verifier(allow_all()),
        );

        let ping_disco = DiscoPrivateKey::random();
        let ping_key = ts_keys::NodePrivateKey::random().public_key();
        let disco_out_key = ts_keys::NodePrivateKey::random().public_key();
        let data_peer_key = ts_keys::NodePrivateKey::random().public_key();

        let mut db = PeerDb::default();
        let mut n_ping = relay_peer(ping_key);
        n_ping.id = 1;
        n_ping.stable_id = ts_control::StableNodeId("pinger".to_string());
        db.upsert(&n_ping);
        let mut n_data = relay_peer(data_peer_key);
        n_data.id = 2;
        n_data.stable_id = ts_control::StableNodeId("data-peer".to_string());
        let data_peer_id = db.upsert(&n_data);

        let ping_bytes =
            ts_magicsock::seal_ping(&ping_disco, ping_key, &our_disco.public_key(), [3u8; 12])
                .unwrap();

        fn pkt_of(bytes: &[u8]) -> PacketMut {
            let mut p = PacketMut::with_capacity(bytes.len());
            p.extend_from_slice(bytes);
            p
        }

        struct ThreeWaySlowDerp {
            ping_key: NodePublicKey,
            ping_bytes: Vec<u8>,
            disco_out_key: NodePublicKey,
            data_writes: Arc<std::sync::atomic::AtomicUsize>,
            disco_writes: Arc<std::sync::atomic::AtomicUsize>,
            reply_writes: Arc<std::sync::atomic::AtomicUsize>,
            target_writes: usize,
        }

        impl UnderlayTransport for ThreeWaySlowDerp {
            type PeerKey = NodePublicKey;
            type Error = ts_derp::Error;

            async fn send(
                &self,
                _packet_batch: impl ts_transport::BatchSendIter<Self::PeerKey>,
            ) -> Result<(), Self::Error> {
                tokio::time::sleep(Duration::from_millis(10)).await;
                self.data_writes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            async fn recv(
                &self,
            ) -> impl ts_transport::BatchRecvIter<Self::PeerKey, Error = Self::Error> {
                std::future::pending::<[Result<(NodePublicKey, [PacketMut; 1]), Self::Error>; 1]>()
                    .await
            }
        }

        impl DerpSession for ThreeWaySlowDerp {
            fn local_addr(&self) -> Option<SocketAddr> {
                None
            }

            async fn ping(&self, _timeout: Duration) -> Result<(), ts_derp::Error> {
                Ok(())
            }

            async fn note_preferred(&self, _preferred: bool) -> Result<(), ts_derp::Error> {
                Ok(())
            }

            async fn recv_event(&self) -> Result<ts_derp::RecvEvent, ts_derp::Error> {
                let total = self.data_writes.load(Ordering::SeqCst)
                    + self.disco_writes.load(Ordering::SeqCst)
                    + self.reply_writes.load(Ordering::SeqCst);
                if total >= self.target_writes {
                    return Err(ts_derp::Error::IoFailure(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "test finished",
                    )));
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
                Ok(ts_derp::RecvEvent::Packet(
                    self.ping_key,
                    pkt_of(&self.ping_bytes),
                ))
            }

            async fn send_one(
                &self,
                node_key: NodePublicKey,
                _msg: &[u8],
            ) -> Result<(), ts_derp::Error> {
                tokio::time::sleep(Duration::from_millis(10)).await;
                if node_key == self.disco_out_key {
                    self.disco_writes.fetch_add(1, Ordering::SeqCst);
                } else {
                    self.reply_writes.fetch_add(1, Ordering::SeqCst);
                }
                Ok(())
            }

            async fn send_pong(&self, _payload: [u8; 8]) -> Result<(), ts_derp::Error> {
                Ok(())
            }
        }

        let activity = crate::dataplane::PeerActivity::default();
        let (mut up, route) = UnderlayFromDataplane::derp_for_test(activity.clone());
        let (down, _down_rx) = UnderlayToDataplane::for_test(activity);
        let (_home_tx, mut home_rx) = watch::channel(true);
        let (disco_tx, mut disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
        let (_rebind_tx, mut rebind_rx) = watch::channel(RebindSignal::default());
        let (_net_tx, mut net_rx) = watch::channel(Link {
            up: true,
            back_at: None,
            lost_at: None,
        });
        let mut ever_connected = false;
        let mut redial = Redial::default();
        let peer_db: RwLock<Option<Arc<PeerDb>>> = RwLock::new(Some(Arc::new(db)));
        let direct_sock: RwLock<Option<Arc<MagicSock>>> = RwLock::new(Some(sock));
        let observed: RwLock<HashMap<PeerId, RegionId>> = RwLock::new(HashMap::new());
        let connected = AtomicBool::new(false);

        let data_writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let disco_writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reply_writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let target_writes = 60;

        let feeder = tokio::spawn(async move {
            loop {
                drop(route.send((data_peer_id, vec![pkt_of(&[9u8; 32])])));
                drop(disco_tx.send((disco_out_key, vec![vec![5u8; 16]])));
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });

        let dw = data_writes.clone();
        let diw = disco_writes.clone();
        let rw = reply_writes.clone();
        drop(
            run_derp_once_with(
                region_id(12),
                &down,
                &mut up,
                &mut home_rx,
                &mut disco_rx,
                &mut rebind_rx,
                &mut net_rx,
                &mut ever_connected,
                &mut redial,
                &peer_db,
                &direct_sock,
                &observed,
                &connected,
                || {
                    let ping_bytes = ping_bytes.clone();
                    let dw = dw.clone();
                    let diw = diw.clone();
                    let rw = rw.clone();
                    async move {
                        Ok(ThreeWaySlowDerp {
                            ping_key,
                            ping_bytes,
                            disco_out_key,
                            data_writes: dw,
                            disco_writes: diw,
                            reply_writes: rw,
                            target_writes,
                        })
                    }
                },
            )
            .await,
        );
        feeder.abort();

        let data = data_writes.load(Ordering::SeqCst);
        let disco = disco_writes.load(Ordering::SeqCst);
        let replies = reply_writes.load(Ordering::SeqCst);
        assert!(
            data >= 15 && disco >= 15 && replies >= 15,
            "all three write kinds must take turns fairly: data={data}, disco={disco}, replies={replies}"
        );
    }

    /// Each reply to a peer is sent, in order: an answer to an earlier ping is not replaced by the
    /// answer to a later one.
    #[test]
    fn reply_queue_keeps_every_reply_to_a_peer() {
        let mut q = ReplyQueue::default();
        let peer = ts_keys::NodePrivateKey::random().public_key();
        for i in 0u8..3 {
            q.push(Stamp::now(), peer, vec![i]);
        }
        let sent: Vec<_> = std::iter::from_fn(|| q.pop()).map(|(_, _, f)| f).collect();
        assert_eq!(sent, [[0], [1], [2]]);
    }

    /// A full `ReplyQueue` drops its oldest reply, whoever it is for, as in Go.
    #[test]
    fn a_full_reply_queue_drops_the_oldest() {
        let mut q = ReplyQueue::default();
        let first = ts_keys::NodePrivateKey::random().public_key();
        let busy = ts_keys::NodePrivateKey::random().public_key();
        q.push(Stamp::now(), first, vec![0]);
        for i in 1..=u8::try_from(DERP_REPLY_QUEUE).unwrap() {
            q.push(Stamp::now(), busy, vec![i]);
        }
        let sent: Vec<_> = std::iter::from_fn(|| q.pop())
            .map(|(_, _, f)| f[0])
            .collect();
        assert_eq!(sent, Vec::from_iter(1..=32));
    }
}

/// What the runner's handoff tests read off a live [`Multiderp`].
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// Subscribe to [`Multiderp::network_up`] for bus-delivery tests.
    pub(super) struct SubscribeNetworkUp;

    impl Message<SubscribeNetworkUp> for Multiderp {
        type Reply = watch::Receiver<Link>;

        async fn handle(
            &mut self,
            _msg: SubscribeNetworkUp,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.network_up.subscribe()
        }
    }

    /// Run a region's worker under the actor, as `ensure_region` would, so the actor owns its task.
    pub(super) struct Install {
        pub(super) id: RegionId,
        pub(super) entry: RegionEntry,
        pub(super) worker: std::pin::Pin<Box<dyn Future<Output = ()> + Send>>,
    }

    impl Message<Install> for Multiderp {
        type Reply = ();

        async fn handle(&mut self, msg: Install, _ctx: &mut Context<Self, Self::Reply>) {
            self.tasks.spawn(msg.worker);
            self.derps.insert(msg.id, msg.entry);
        }
    }

    /// Take the disco frames sent through a live region, in place of its DERP connection.
    pub(crate) struct TapDisco(pub(crate) RegionId);

    impl Message<TapDisco> for Multiderp {
        type Reply = (drop_oldest::Receiver<NodePublicKey, Vec<u8>>,);

        async fn handle(
            &mut self,
            msg: TapDisco,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            let (disco_tx, disco_rx) = drop_oldest::channel(DISCO_QUEUE_FRAMES);
            self.derps.get_mut(&msg.0).expect("a live region").disco_tx = disco_tx;
            (disco_rx,)
        }
    }

    /// The node key a region task will authenticate with, live or withdrawn.
    pub(crate) struct RegionKey(pub(crate) RegionId);

    impl Message<RegionKey> for Multiderp {
        type Reply = Option<NodePublicKey>;

        async fn handle(
            &mut self,
            msg: RegionKey,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            let entry = self
                .derps
                .get(&msg.0)
                .or_else(|| self.withdrawn.get(&msg.0))?;
            let key = entry.config.borrow().keys.public;
            Some(key)
        }
    }

    /// A DERP map update naming the regions `ids`, all on one documentation-range server.
    pub(crate) fn derp_update(ids: &[u32]) -> Arc<ts_control::StateUpdate> {
        let regions: Vec<String> = ids
            .iter()
            .map(|id| {
                format!(
                    r#""{id}": {{"RegionID": {id}, "RegionCode": "r{id}", "RegionName": "R",
                    "Nodes": [{{"Name": "{id}a", "RegionID": {id}, "HostName": "derp.example.com",
                    "IPv4": "192.0.2.{id}"}}]}}"#
                )
            })
            .collect();
        let folded = ts_control::FoldedMap::default()
            .with_response(
                format!(r#"{{"DERPMap": {{"Regions": {{{}}}}}}}"#, regions.join(",")).as_bytes(),
            )
            .expect("a map");
        let mut update = folded.state_update();
        update.derp = Some(
            folded
                .derp_regions()
                .map(|r| (**r).clone())
                .unwrap_or_default(),
        );
        Arc::new(update)
    }
}

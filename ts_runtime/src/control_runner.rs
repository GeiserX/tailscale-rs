use core::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::Instant,
};

use kameo::{
    actor::{ActorRef, WeakActorRef},
    message::Context,
    prelude::Message,
    reply::ReplySender,
};
use tokio::sync::watch;
use ts_control::{
    AsyncControlClient, AuthKind, ClientVersion, ControlTimeSample, DisplayMessage, Endpoint,
    EndpointType, Epoch, Error as ControlError, FoldedMap, IdTokenError, LoginFlags, LoginGen,
    LogoutError, MapChange, Node, SessionOpen, SetDnsError, Sideband, SshPolicy, StateUpdate,
    Status, StatusReceiver, TkaStatus, TkaSyncError, tka_disable, tka_init_begin, tka_init_finish,
    tka_submit_signature,
};
use ts_magicsock::SelfEndpointType;

use crate::{
    backend::{Backend, LogoutStep, StartupEvent},
    derp_latency::DerpLatencyMeasurement,
    direct::EndpointAdvertisement,
    peer_tracker::{Block, Install, LegacyBits, Reset, local_now},
    reply::Waiting,
    tka_chain::{AuthorityChange, ChainState, SyncKind, SyncOutcome, TkaAuthority, TkaChainStore},
};

/// Latest result of a particular login. Initially empty unless resuming a URL.
/// The sender closes on success, rejection, replacement, logout or shutdown.
pub type LoginProgress = watch::Receiver<Option<AuthKind>>;

/// A login could not be started. No existing login was replaced.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoginError {
    /// The initial registration is still in progress.
    #[error("initial registration is still in progress")]
    Starting,
    /// A login or logout could not be queued.
    #[error("the control command queue is full")]
    Busy,
    /// The device logged out or stopped.
    #[error("the control client is no longer running")]
    Closed,
    /// Unsigned key rotation would prevent communication with locked peers.
    #[error("Tailnet Lock prevents unsigned node key rotation")]
    TailnetLocked,
}

/// Actor responsible for maintaining the connection to control.
///
/// This actor is responsible for proxying the map response stream onto the message bus.
pub struct ControlRunner {
    client: AsyncControlClient,
    /// The backend's lifecycle state (epoch, login goal, start-up phase, auth URL, expiry verdict
    /// and automatic login) and the sole writer of the device-state cell. Declared before
    /// `params`, whose senders close the cells when they drop.
    backend: Backend,
    params: Params,

    self_node: watch::Sender<Option<Node>>,
    /// Latest Tailscale SSH policy pushed by control, or `None` until control sends one. The SSH
    /// server reads this to authorize incoming connections; absent policy means deny-all.
    ssh_policy: watch::Sender<Option<SshPolicy>>,
    /// Latest Tailnet Lock status pushed by control, or `None` until control sends one.
    tka: watch::Sender<Option<TkaStatus>>,
    /// The profile's Tailnet-Lock chain, its store and the one authority task advancing it: opened
    /// at start-up apart from the netmap cache, and changed only by a verified sync whose chain the
    /// store committed (design §2a.8). Mutated only on the actor thread (the netmap handler starts
    /// the sync and the result returns via the [`TkaSynced`] self-message).
    authority: TkaAuthority,
    /// The verified TKA [`Authority`](ts_tka::Authority) the peer tracker **enforces** (Go
    /// `tkaFilterNetmapLocked`). `None` until start-up publishes a verified stored chain or the
    /// first sync succeeds, and reset to `None` when the lock is disabled. This is the SOLE
    /// delivery channel to the peer tracker (which holds the matching `Receiver` and samples it
    /// once for each map it installs and each pass over the installed rows): a `watch` cell, not a
    /// bus message, so the latest value is always readable, never dropped under load, and writes
    /// are strictly ordered by this actor — a disable (`None`) can never be reordered behind or
    /// dropped before a stale `Some`. Written
    /// only on the actor thread, from start-up and from a committed sync. The published `Authority`
    /// has always passed `VerifiedAumChain::verify`, and only a verified disablement clears it
    /// ([`publish_authority_change`]).
    tka_authority: watch::Sender<Option<Arc<ts_tka::Authority>>>,

    /// Latest cert-domain list from control's netmap DNS config (Go `nm.DNS.CertDomains`), or empty
    /// until control sends a DNS config carrying one. The facade reads this for `Device::cert_domains`.
    cert_domains: watch::Sender<Vec<String>>,
    /// The names this node may hold a certificate for, written once per map for the cert issuers.
    #[cfg(feature = "acme")]
    cert_scope: watch::Sender<CertScope>,
    /// Latest full DNS config from control's netmap (Go `netmap.NetworkMap.DNS`), or `None` until
    /// control sends one. The facade reads this for `Device::dns_config` (the daemon's
    /// `tnet dns status`). A superset of [`cert_domains`](Self::cert_domains), which is kept as its
    /// own cell for the narrower TLS-cert use.
    dns_config: watch::Sender<Option<ts_control::DnsConfig>>,
    /// Latest interactive-login / consent URL control asked this node to open
    /// (`MapResponse.PopBrowserURL`), or `None` until control sends one. The facade reads this for
    /// `Device::pop_browser_url` (a daemon driving a non-authkey login surfaces it to the user), and
    /// [`Runtime::watch_ipn_bus`](crate::Runtime::watch_ipn_bus) subscribes to it for the bus's
    /// `browse_to_url` running-node events.
    ///
    /// **Sticky, not per-update** (Go `controlclient` `sess.lastPopBrowserURL`): control sends
    /// `MapResponse.PopBrowserURL` empty on nearly every netmap tick, so this cell is updated ONLY on
    /// a non-empty URL that differs from its current value (`sticky_update_pop_browser_url`, via
    /// `send_if_modified` — the cell's own value is the "last URL seen", so no separate mirror is
    /// needed). It is never reset to `None` by an empty update — matching Go's `direct.go` guard
    /// `u != "" && u != sess.lastPopBrowserURL`. Updating on every tick would thrash the cell to
    /// `None` and coalesce the URL away for a `watch` subscriber.
    pop_browser_url: watch::Sender<Option<url::Url>>,
    /// Latest network-conditions report (preferred DERP region + per-region latencies), updated each
    /// time the DERP-latency measurer reports in. The facade reads this for `Device::netcheck` (the
    /// daemon's `tnet netcheck`). Empty until the first measurement.
    netcheck: watch::Sender<crate::status::NetcheckReport>,
    /// The DERP home region currently selected.
    /// `None` until the first home region is chosen. Used to apply selection **hysteresis** (Go
    /// `netcheck.addReportHistoryAndSetPreferredDERP`): the home region is only switched when a new
    /// region is *meaningfully* lower-latency than the current one, so jitter between near-equal
    /// regions does not flap the home relay (which would cause repeated reconnects + brief loss).
    home_region: Option<ts_derp::RegionId>,
    /// Whether `home_region` was chosen only by fallback (`pick_derp_fallback`) when all probes
    /// failed; while true, `None` is passed as the current home to latency selection so a real
    /// measured region replaces the fallback without hysteresis.
    home_is_fallback: bool,
    /// Rolling history of per-cycle DERP-latency reports within the last [`DERP_HISTORY_MAX_AGE`]
    /// (Go `netcheck` `maxAge`), each stamped with its arrival `Instant`. This is Go's one
    /// `netcheck.Client.prev` history and, like it, has two readers:
    ///
    /// 1. the `bestRecent` smoothing (Go `addReportHistoryAndSetPreferredDERP`) — the new home
    ///    candidate is chosen by each region's **minimum** latency over this window, not its raw
    ///    current sample, so a best region whose latency oscillates across the switch boundary does
    ///    not flap the home relay; and
    /// 2. [`ControlRunner::recent_region_latency`] (Go `RecentRegionLatency`) — the per-region
    ///    latencies the exit-node suggestion ranks candidates on, which need the union of several
    ///    *partial* measurements to cover every region at all.
    ///
    /// Aged entries are evicted on each measurement; the buffer is therefore bounded by the netcheck
    /// cadence × the window.
    derp_report_history: Vec<(Instant, Arc<Vec<ts_netcheck::RegionResult>>)>,
    /// The client's latest control time, copied to the peer tracker's cell before each netmap
    /// is published (see [`forward_control_time`]).
    client_clock: watch::Receiver<Option<ControlTimeSample>>,
    /// The status pump and the sideband reader. Aborted on [`Drop`] so they cannot outlive the
    /// actor.
    tasks: Vec<tokio::task::JoinHandle<()>>,
    /// The `StateUpdate` published for each accepted map, until the bus subscribers read
    /// installed state.
    legacy: crate::compat::LegacyProjection,
    /// The maps that wait for the first chain of a lock control reports on ([`MapHold`]).
    map_hold: MapHold,
    /// The timer that judges the self node's expiry when no map does ([`SelfExpiryTimer`]).
    self_expiry: SelfExpiryTimer,
    /// When an ephemeral node that control removed logs in again.
    relogin: ReloginTimer,
    /// The keys control RPCs use, and the node key the engine runs under (see
    /// [`KeyHandoff`](crate::key_handoff::KeyHandoff)).
    handoff: crate::key_handoff::KeyHandoff,
    /// Per-domain TLS certificate cache shared with c2n `GET /tls-cert-status` and all
    /// `DomainCertResolver` listeners built from this runner (`acme` feature).
    #[cfg(feature = "acme")]
    cert_cache: Arc<ts_control::CertCache>,
    /// Latest node keys for background ACME `set-dns` renewals (`acme` feature).
    #[cfg(feature = "acme")]
    cert_keys: Arc<std::sync::RwLock<Arc<ts_keys::NodeState>>>,
    /// Background certificate renewal task handle; cancelled on `on_stop` / `Drop`.
    #[cfg(feature = "acme")]
    cert_renewal: ts_control::CertRenewalHandle,
}

/// The tracing target of the runner's events, which [`Backend`] logs under too.
pub(crate) const LOG_TARGET: &str = module_path!();

impl Drop for ControlRunner {
    fn drop(&mut self) {
        // Stop the status pump and the sideband reader so they do not outlive the actor.
        for task in &self.tasks {
            task.abort();
        }
        // `on_stop` has joined it on every ordinary stop; this only covers a drop without one.
        self.authority.abort();
    }
}

/// Control runner args.
pub struct Params {
    /// Control config.
    pub(crate) config: ts_control::Config,

    /// Auth key (if needed).
    pub(crate) auth_key: Option<String>,

    /// How the first registration logs in.
    pub(crate) login: LoginFlags,

    /// The [`crate::Env`] for this actor.
    pub(crate) env: crate::Env,

    /// Sender for the device connection-state cell. Created in [`Runtime::spawn`](crate::Runtime)
    /// so it outlives the actor's `on_start` (which may publish [`DeviceState::Failed`] and then
    /// return `Err`, before `Self` exists). The runtime keeps the matching `Receiver` for
    /// [`watch_state`](crate::Runtime::watch_state) / [`wait_until_running`](crate::Runtime::wait_until_running).
    /// The runner's [`Backend`] writes it, through a clone; this one is never written, and closes
    /// the cell when `Params` drops.
    pub(crate) state_tx: watch::Sender<crate::DeviceState>,

    /// Sender for the key-state cell ([`Runtime::watch_key_state`](crate::Runtime)), seeded with the
    /// start-up keys. The handoff publishes each adopted `Persist` through a clone of it; this one is
    /// never written, so every sender is runner-owned and the cell closes with the runner.
    pub(crate) key_tx: watch::Sender<ts_keys::PersistState>,

    /// Sender for the cell that says whether this node has a node key, as Go counts one
    /// ([`Runtime::watch_node_key_held`](crate::Runtime::watch_node_key_held)).
    pub(crate) key_held: watch::Sender<Option<NodeKeyHeld>>,

    /// Sender for the TKA enforcement-authority cell the peer tracker reads (Go
    /// `tkaFilterNetmapLocked`). Created in [`Runtime::spawn`](crate::Runtime) and threaded into BOTH
    /// the peer tracker (the `Receiver`) and this runner (the `Sender`), so the runner is the sole
    /// writer and the tracker reads the latest verified `Authority` on demand. `None` = no lock /
    /// disabled (admit all).
    pub(crate) tka_authority: watch::Sender<Option<Arc<ts_tka::Authority>>>,

    /// Sender for the selected DERP home region (the **smoothed** `bestRecent` + hysteresis choice,
    /// Go `report.PreferredDERP`). Created in [`Runtime::spawn`](crate::Runtime); the runner is the
    /// sole writer and [`Multiderp`](crate::multiderp) holds the `Receiver`, so the local DERP relay
    /// follows the SAME home the runner advertises to control — not the raw per-cycle latency
    /// minimum (which would flap on jitter and disagree with the advertised home). `None` until the
    /// first home is chosen.
    pub(crate) home_region: watch::Sender<Option<ts_derp::RegionId>>,

    /// Sender for the latest control time the peer tracker judges expiry against (Go
    /// `onControlTime`). The runner forwards the client's samples of the current epoch.
    pub(crate) control_time: watch::Sender<Option<ControlTimeSample>>,

    /// Sender for the last client version control sent (Go `b.lastClientVersion`). It outlives the
    /// client: a logout does not clear it, as in Go.
    pub(crate) client_version: watch::Sender<Option<ClientVersion>>,

    /// Sender for the runner's current epoch (Go's `b.cc`). The runner's [`Backend`] is the sole
    /// writer: a logout moves it before anything else, and the peer tracker judges its installed map
    /// again only within the epoch that offered it.
    pub(crate) epoch: watch::Sender<Epoch>,

    /// The profile's Tailnet-Lock chain store, opened by [`Runtime::spawn`](crate::Runtime) before
    /// this runner starts and, for a configured directory, under the profile's lease, which the
    /// runner holds until it is dropped (design F2a-3).
    pub(crate) tka_store: TkaChainStore,

    /// What a node-key handoff switches, in Go's order: the underlay socket (magicsock), DERP,
    /// then the tunnel. [`Runtime::spawn`](crate::Runtime) spawns all three before this runner,
    /// which takes the socket's handle from the direct manager as it starts.
    pub(crate) direct: ActorRef<crate::direct::DirectManager>,
    pub(crate) multiderp: ActorRef<crate::multiderp::Multiderp>,
    pub(crate) dataplane: ActorRef<crate::dataplane::DataplaneActor>,

    /// Shared non-blocking health tracker updated on registration, map-poll transitions,
    /// status-consumer backpressure, and node removal.
    pub(crate) health: crate::health::HealthTracker,

    /// Test only: a client that stands for a registering one, so a test runs this actor with no
    /// control behind it. Its registration has succeeded as the runner starts, or, with a hold,
    /// once the hold says so (`false` stops the runner).
    #[cfg(test)]
    pub(crate) registered: Option<(AsyncControlClient, StatusReceiver, Sideband, Option<Hold>)>,
}

/// Test only: a registration's hold, which the test releases (`false` stops the runner), and the
/// signal that it is being waited on.
#[cfg(test)]
pub(crate) type Hold = (
    tokio::sync::oneshot::Receiver<bool>,
    tokio::sync::oneshot::Sender<()>,
);

#[doc(hidden)]
#[derive(Debug, thiserror::Error)]
pub enum ControlRunnerError {
    #[error(transparent)]
    Control(#[from] ControlError),

    #[error(transparent)]
    Crate(#[from] crate::Error),

    /// The runtime shut down while the control session was starting.
    #[error("runtime shut down while starting the control session")]
    Shutdown,
}

impl kameo::Actor for ControlRunner {
    type Args = Params;
    type Error = ControlRunnerError;

    async fn on_start(mut params: Params, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        // Attach the shared TLS cert cache to `params.config` before constructing the control
        // client so c2n `GET /tls-cert-status` reads the same cache that certificate issuance and
        // background renewal populate (Go `feature/acme/c2n.go:28-83`).
        #[cfg(feature = "acme")]
        let cert_cache = params.config.shared_cert_cache();
        // The Tailnet-Lock chain is opened and verified on its own, before the cached netmap is
        // replayed and before control answers, as Go opens a profile's authority apart from its
        // netmap cache: a verified chain enforces from the first netmap on, cached or live, even
        // when there is no cache to replay (design §5.2, F2a-2).
        // The authority takes the store, and with it the runner's hold on the lease; the empty
        // in-memory store left in `params` is never used.
        let store = std::mem::replace(&mut params.tka_store, TkaChainStore::memory());
        // The node-key handoff writes the socket's key cell through this handle, never through
        // the direct manager's mailbox, so a stalled direct message cannot stall control. It is
        // taken here, before registration, while the direct manager has just started; `None`
        // when the socket's bind failed.
        let sock = params
            .direct
            .ask(crate::direct::SockHandle)
            .await
            .map_err(crate::Error::from)?;
        // The backend writes the device-state and epoch cells from here on, through clones of the
        // senders; the ones in `params` are never written and keep the cells open until `params`
        // drops. The device-state cell closes there, as it always did; the epoch cell, which its
        // readers only borrow, closes there too rather than after the later fields.
        let mut backend = Backend::new(
            params.state_tx.clone(),
            params.epoch.clone(),
            params.health.clone(),
        );
        // The chain and the cached netmap are read from disk under the runtime's shutdown, since
        // the runner holds the profile's lease from here on (design F2a-3).
        let startup = async {
            // Cold start: replay the netmap this node cached the last time control granted it
            // `cache-network-maps` (Go `nodecap.CacheNetworkMaps`, capability version 135 — upstream
            // does the same from `ipnlocal.Start`, feeding the cached map through
            // `setControlClientStatusLocked` before it builds its control client). Publishing it here,
            // ahead of registration, is the whole point: the peer tracker, dataplane and packet filter
            // get the last-known peers, DERP map and rules while this node is still doing its
            // register/poll round trips, so peer connectivity can start coming up before control has
            // said a word. Control's own first netmap lands on the same bus moments later and replaces
            // it, and a netmap that no longer carries the attribute deletes the cache once it is
            // installed (see `ts_control::NetmapCacheWriter`).
            //
            // Nothing here can fail the start-up: no cache configured, nothing cached, or an
            // undecodable cache all mean "carry on without one".
            // The chain is opened and put in the tracker's cell first, inside `open_stored_state`.
            let cache = params
                .config
                .netmap_cache_dir
                .as_ref()
                .map(ts_control::NetmapCache::new);
            open_stored_state(
                store,
                cache.as_ref(),
                &params.env,
                &params.home_region,
                &params.tka_authority,
            )
            .await
        };
        let mut shutdown = params.env.shutdown.clone();
        let (authority, replayed) = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopping| *stopping) => {
                tracing::info!("runtime shut down while starting; control runner stopping");
                return Err(ControlRunnerError::Shutdown);
            }
            opened = startup => opened,
        };

        // Register from the client's run loop, never from here: the actor handles no message
        // until this returns, and registration can wait for a person, an admin or the network
        // for as long as they take. Go's `Start` and `Login` return at once too, and `authRoutine`
        // registers (`control/controlclient/auto.go:209`, `:314`, `:752`).
        //
        // The epoch and the first login goal are the runner's (Go `b.cc`, and the goal `Start`
        // submits). The client stamps both on what it reports, so the `Status` handler accepts it
        // from the first status on.
        let (epoch, login_gen) = (Epoch::initial(), LoginGen::next());
        // A lost network that was reported before now is only in the cell: the client starts
        // paused then, so it does not dial first. Later reports arrive as messages.
        subscribe_inputs(&params.env, &slf).await?;
        let paused = !params.env.network_up().await;
        // No map says yet whether Tailnet Lock is on, so the stored chain does. One that cannot be
        // read counts as a lock.
        let locked = {
            let enforced = params.tka_authority.subscribe();
            let unreadable = authority.unreadable();
            move || enforced.borrow().is_some() || *unreadable.borrow()
        };
        #[cfg(test)]
        let registered = params.registered.take();
        #[cfg(test)]
        let mut hold = None;
        #[cfg(test)]
        let started = match registered {
            Some((client, statuses, sideband, held)) => {
                client.handle().set_paused(paused);
                hold = Some(held);
                Ok((client, statuses, sideband))
            }
            None => AsyncControlClient::start_guarded(
                &params.config,
                &params.env.keys,
                params.auth_key.as_deref(),
                epoch,
                (login_gen, params.login),
                paused,
                locked,
            ),
        };
        #[cfg(not(test))]
        let started = AsyncControlClient::start_guarded(
            &params.config,
            &params.env.keys,
            params.auth_key.as_deref(),
            epoch,
            (login_gen, params.login),
            paused,
            locked,
        );
        let (mut client, statuses, sideband) = started.map_err(|e| {
            // This node's own configuration is wrong, so no retry can succeed. Go rejects it
            // before `authRoutine` starts (`controlclient.NewDirect`).
            tracing::error!(error = %e, "invalid configuration; control runner stopping");
            backend.on_startup(StartupEvent::Failed(crate::RegistrationError::from(&e)));
            e
        })?;
        // The shutdown ends the client itself: messages queued ahead of this actor's stop must not
        // give a registration the time to finish.
        client.stop_on(params.env.shutdown.clone());
        backend.on_started(epoch, login_gen);
        if params.login.new_node_key {
            backend.on_new_key_sent();
        }

        // The netmap cache writer records the home region a cold start restored, so the netmap it
        // writes next carries it (Go: seeding magicsock from the cached self node publishes
        // `HomeDERPChanged{Old: 0, New: cached}`, which `onHomeDERPUpdate` records). No update has
        // been acknowledged yet: that happens in this actor's handlers, after `on_start`.
        if let (Some(home), Some(cache)) = (replayed.home, client.netmap_cache()) {
            cache.restore_home_derp(home.0.get());
        }

        // The netmap cache lives in the profile directory: its writer touches it only while the
        // lease is held, so a write still queued when a shutdown times out and lets the lease go
        // cannot land in a directory that a new runtime holds.
        if let (Some(lease), Some(cache)) = (authority.lease(), client.netmap_cache()) {
            let owner: Arc<dyn std::any::Any + Send + Sync> = lease;
            cache.bind_owner(Arc::downgrade(&owner));
        }

        // Statuses reach the actor one at a time (the pump waits for each turn), so a slow turn
        // makes the client hold, then pause, rather than grow a mailbox. The sideband values go
        // straight to their cells.
        let epoch_rx = backend.subscribe_epoch();
        let pop_browser_url = watch::Sender::new(None);
        let client_clock = sideband.control_time.clone();
        let mut tasks = vec![
            spawn_status_pump(statuses, slf.downgrade()),
            watch_unlock(params.tka_authority.subscribe(), slf.downgrade()),
            report_firewall_mode(
                params.env.firewall_mode.subscribe(),
                client.handle().clone(),
            ),
            report_exit_node(
                params.env.exit_node_rx.clone(),
                params.env.resolved_exit_node.subscribe(),
                client.handle().clone(),
            ),
            spawn_sideband_reader(
                sideband,
                epoch_rx,
                params.config.server_url.clone(),
                params.control_time.clone(),
                pop_browser_url.clone(),
                params.client_version.clone(),
            ),
        ];
        if let Some(router_health) = params.health.router_health() {
            tasks.push(report_router_health(router_health, client.handle().clone()));
        }

        // Clone the TKA authority publisher before `params` moves into `Self` below. The matching
        // `Receiver` lives on the peer tracker; this sender is the sole writer (enforce on sync,
        // clear on disable).
        let tka_authority = params.tka_authority.clone();
        let map_hold = MapHold::new(params.env.clone());
        // Registration runs under the start-up keys, as no status exists yet to name another; the
        // first `Persist` replaces them for RPCs.
        let handoff = crate::key_handoff::KeyHandoff::new(
            params.env.keys.clone(),
            sock,
            params.multiderp.clone(),
            params.dataplane.clone(),
            params.key_tx.clone(),
        );

        #[cfg(feature = "acme")]
        let cert_keys = Arc::new(std::sync::RwLock::new(handoff.keys().clone()));
        let cert_domains = watch::Sender::new(Vec::new());
        let self_node = watch::Sender::new(None);
        #[cfg(feature = "acme")]
        let cert_scope = watch::Sender::new(replayed.cert_scope);
        #[cfg(feature = "acme")]
        let cert_renewal =
            cert_cache.spawn_renewal_loop(Arc::new(RenewalIssuer(AcmeSetDnsIssuer {
                config: params.config.clone(),
                keys: Arc::clone(&cert_keys),
                scope: cert_scope.subscribe(),
            })));

        let mut runner = Self {
            client,
            backend,
            params,
            self_node,
            ssh_policy: Default::default(),
            tka: Default::default(),
            authority,
            tka_authority,
            cert_domains,
            #[cfg(feature = "acme")]
            cert_scope,
            dns_config: Default::default(),
            pop_browser_url,
            netcheck: Default::default(),
            home_region: None,
            home_is_fallback: false,
            derp_report_history: Vec::new(),
            client_clock,
            tasks,
            legacy: Default::default(),
            map_hold,
            self_expiry: SelfExpiryTimer::default(),
            relogin: ReloginTimer::default(),
            handoff,
            #[cfg(feature = "acme")]
            cert_cache,
            #[cfg(feature = "acme")]
            cert_keys,
            #[cfg(feature = "acme")]
            cert_renewal,
        };
        // A cached self node is judged on the deadline the replay left, also while registration
        // runs. One that had expired already was withdrawn by the replay: its verdict is taken
        // now, so the node never shows as running first. It is `Expired` even with an auth key: Go
        // rotates the node key only for the expiry of a map control sent this run
        // (`control/controlclient/direct.go:653`, set at `:1260`), so the re-authentication waits
        // for the first live map that confirms it.
        if replayed.blocked {
            runner.backend.on_self_expiry();
        } else {
            runner.self_expiry.arm(
                replayed.deadline,
                runner.backend.epoch(),
                local_now(),
                slf.downgrade(),
            );
        }
        #[cfg(test)]
        match hold {
            Some(None) => runner.on_first_registration().await,
            Some(Some((hold, entered))) => {
                let runner = slf.downgrade();
                tokio::spawn(async move {
                    entered.send(()).ok();
                    let ok = hold.await.unwrap_or(false);
                    if let Some(runner) = runner.upgrade() {
                        runner.tell(RegisteredForTest(ok)).await.ok();
                    }
                });
            }
            None => {}
        }
        Ok(runner)
    }

    /// Join the authority task before the runner goes away, so a chain write it started has
    /// finished before a later owner of this profile (a restart) opens the chain (design F2a-3).
    async fn on_stop(
        &mut self,
        _: kameo::actor::WeakActorRef<Self>,
        _: kameo::error::ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.self_expiry.cancel();
        self.relogin.cancel();
        #[cfg(feature = "acme")]
        self.cert_renewal.cancel();
        self.authority.finish().await;
        Ok(())
    }
}

impl ControlRunner {
    /// Decide whether the latest netmap's Tailnet-Lock status warrants a (re)sync and, if so, spawn
    /// the authority task off the actor thread (so the netmap stream never blocks on a control
    /// round-trip). The result returns via the [`TkaSynced`] self-message, after the task stored
    /// the chain it verified.
    ///
    /// Go `tkaSyncIfNeeded` (`tailnet-lock.go:357-437`): with the lock on, a sync when no chain is
    /// verified yet (bootstrap) or control's head differs from ours, and at most one at a time.
    /// With the lock reported off and a verified chain held, the task fetches the disablement
    /// secret and the lock turns off only if the chain verifies it (Go
    /// `tkaApplyDisablementLocked`); a bare disabled bit changes nothing, and an unverifiable chain
    /// stays stored (design §2d.5, the authority bridge).
    ///
    /// `lock` is `None` for a map session with no `TKAInfo`, which reads as the lock off, as Go's
    /// `TKAEnabled` does ([`TkaAuthority::on_lock`]). A status that arrives while a task runs is
    /// judged when the task ends ([`apply_tka_synced`](Self::apply_tka_synced)).
    ///
    /// Then `msg` and `install`, the map that reported `lock`, go to the bus, or wait for the sync
    /// just started while no chain is in force, as Go's waits for `tkaSyncIfNeeded`
    /// ([`MapHold`], GeiserX #752).
    async fn maybe_sync_tka(
        &mut self,
        lock: Option<&TkaStatus>,
        msg: Arc<StateUpdate>,
        install: Install,
        self_key: Option<ts_keys::NodePublicKey>,
        self_ref: ActorRef<Self>,
    ) {
        let config = &self.params.config;
        // The keys of the status this map came with: its `Persist` was adopted first.
        let keys = self.handoff.keys().clone();
        self.map_hold.blocked = self.backend.blocked();
        self.map_hold
            .take_map(
                &mut self.authority,
                self.client.netmap_cache(),
                &self.tka_authority,
                lock,
                (msg, install),
                self_key,
                Some(&mut self.handoff),
                |authority, kind| start_tka_task(authority, config, keys, kind, self_ref),
            )
            .await;
    }

    /// If the last map brings the node to `Running`, show that once the netstack has its addresses. Go has
    /// the same order: the lock's sync, the netstack's addresses and then the state
    /// (v1.106.8 `ipn/ipnlocal/local.go:2117`, `:2148` with `:7862`, `:2254`). A map that is held for
    /// that sync calls this again when it goes out. The runner does not wait here: an actor that the bus
    /// waits for may ask it something.
    async fn release_running_when_addressed(&self, runner: &ActorRef<Self>) {
        let Some(hold) = self.backend.running_hold() else {
            return;
        };
        if !self.map_hold.held.is_empty() {
            return;
        }
        let (applied, done) = tokio::sync::oneshot::channel();
        let applied = crate::netstack_actor::AddressesApplied(Arc::new(applied));
        if let Err(e) = self.params.env.publish(applied).await {
            tracing::error!(error = %e, "asking for the netstack's addresses");
        }
        let runner = runner.downgrade();
        self.spawn_until_shutdown(async move {
            // It ends with an error when the last copy of the sender is gone.
            drop(done.await);
            if let Some(runner) = runner.upgrade() {
                drop(runner.tell(ReleaseRunning(hold)).await);
            }
        });
    }

    /// Stop the running authority task and join it before this runner hands the profile on (a
    /// logout): nothing of it writes the chain afterwards, and a chain it committed before it
    /// stopped is enforced ([`TkaAuthority::finish`], design F2a-3). The maps held for it are the
    /// old session's and are dropped ([`MapHold::finish`]): Go drops a status whose client a
    /// logout replaced once its sync returns (`ipn/ipnlocal/local.go:2111-2115`).
    async fn finish_tka_task(&mut self) {
        self.map_hold
            .finish(
                &mut self.authority,
                self.client.netmap_cache(),
                &self.tka_authority,
            )
            .await;
    }

    /// Apply the outcome of a spawned [`maybe_sync_tka`] task on the actor thread: a newer verified
    /// chain the store committed is enforced (the netmap cache invalidated first, see
    /// [`enforce_tka_authority`]), and a verified disablement clears the authority; anything else,
    /// or a result from a task finished before it reported, leaves the chain and the authority as
    /// they were. Then the lock status of a map that arrived while the task ran is judged
    /// ([`TkaAuthority::after_task`]), and the maps held for the sync the task ran are published
    /// ([`MapHold`]).
    async fn apply_tka_synced(
        &mut self,
        result: crate::tka_chain::SyncResult,
        generation: u64,
        self_ref: ActorRef<Self>,
    ) {
        let config = &self.params.config;
        let keys = self.handoff.keys().clone();
        let runner = self_ref.clone();
        self.map_hold.blocked = self.backend.blocked();
        let current = self.authority.ends_task(generation);
        let enforced = self
            .map_hold
            .take_task_result(
                &mut self.authority,
                self.client.netmap_cache(),
                &self.tka_authority,
                result,
                generation,
                Some(&mut self.handoff),
                |authority, kind| start_tka_task(authority, config, keys, kind, self_ref),
            )
            .await;
        self.release_running_when_addressed(&runner).await;
        // The result of a task that a logout ended says nothing: the logout cleared the warnings.
        // Go drops it with its map (`ipn/ipnlocal/local.go:2111-2115`).
        if current {
            self.update_tka_health();
        }
        let Some(authority) = enforced else {
            return;
        };
        if let Some(self_node) = self.self_node.borrow().as_ref() {
            log_self_lockout(self_node, &authority);
        }
    }

    /// Synchronize the Tailnet Lock health warnings (`tailnet-lock` and
    /// `no-tailnet-lock-state-dir`) with the current authority, self node, and store backing.
    fn update_tka_health(&self) {
        let authority = self.tka_authority.borrow().clone();
        let self_node = self.self_node.borrow().clone();
        update_tka_health_state(
            &self.params.health,
            authority.as_deref(),
            self_node.as_ref(),
            self.authority.lease().is_some(),
        );
    }

    /// Run a control request a caller asked for outside the mailbox. It ends unanswered, which the
    /// caller sees as an error, when the runtime shuts down: nothing may write to control for this
    /// node after its stop. It also ends when the caller stops waiting, as Go's requests end with
    /// their context.
    fn spawn_request<R: kameo::Reply>(
        &self,
        replier: ReplySender<R>,
        request: impl Future<Output = R> + Send + 'static,
    ) {
        let mut waiting = Waiting::from(replier);
        self.spawn_until_shutdown(async move {
            tokio::select! {
                biased;
                () = waiting.gone() => {}
                reply = request => waiting.send(reply),
            }
        });
    }

    /// Run `task` until it ends or the runtime shuts down.
    fn spawn_until_shutdown(&self, task: impl Future<Output = ()> + Send + 'static) {
        let mut shutdown = self.params.env.shutdown.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = async { drop(shutdown.wait_for(|stopping| *stopping).await) } => {}
                () = task => {}
            }
        });
    }

    /// `f` of the self node, waiting for the first netmap while one is on its way. `None` when the
    /// runtime shuts down, when the node is logged out, or when no netmap can come until something
    /// else happens first: a login, an admin's approval, or a registration that keeps failing.
    fn with_self_node<F, R>(&self, f: F) -> impl Future<Output = Option<R>> + use<F, R>
    where
        F: FnOnce(&Node) -> R,
    {
        let mut sub = self.self_node.subscribe();
        let mut shutdown = self.params.env.shutdown.clone();
        let mut state = self.params.state_tx.subscribe();
        let mut epoch = self.backend.subscribe_epoch();

        async move {
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|x| *x) => {
                    None
                },
                node = sub.wait_for(Option::is_some) => {
                    Some(f(node.ok()?.as_ref()?))
                },
                _ = state.wait_for(crate::DeviceState::is_stalled) => {
                    None
                },
                // Only a logout moves the epoch, and nothing logs this node in after it.
                _ = epoch.wait_for(|epoch| *epoch != Epoch::initial()) => {
                    None
                },
            }
        }
    }
}

// The actor must not keep polling after the SSH handler goes away (Go
// ssh/tailssh/tailssh.go:537-547). A timeout drops the same receiver.
async fn reply_to_ssh_check(
    mut reply: tokio::sync::oneshot::Sender<std::io::Result<(u16, Vec<u8>)>>,
    request: impl Future<Output = std::io::Result<(u16, Vec<u8>)>>,
) {
    tokio::select! {
        biased;
        () = reply.closed() => {}
        result = request => drop(reply.send(result)),
    }
}

#[tokio::test(start_paused = true)]
async fn dropping_ssh_reply_cancels_in_flight_control_request() {
    use tokio::sync::oneshot;

    let (reply, result) = oneshot::channel();
    let (started, start) = oneshot::channel();
    let (live, dropped) = oneshot::channel::<()>();
    let request = async move {
        let _live = live;
        started.send(()).unwrap();
        std::future::pending().await
    };
    let task = tokio::spawn(reply_to_ssh_check(reply, request));
    start.await.unwrap();
    drop(result);
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("the actor must stop polling")
        .unwrap();
    assert!(dropped.await.is_err());
}

/// Apply the local post-logout cleanup once control answers the logout RPC.
///
/// Clears the saved netmap cache on a successful logout so the old account's netmap does not
/// survive on disk into the next login on the same profile directory. If the cached netmap file
/// still cannot be removed, returns an error so the caller does not observe a clean logout while
/// the previous user's map remains on disk.
async fn finish_logout(
    result: Result<(), LogoutError>,
    held: &watch::Sender<Option<NodeKeyHeld>>,
    epoch: Epoch,
    cache: Option<&ts_control::NetmapCacheWriter>,
) -> Result<(), LogoutError> {
    if result.is_ok() {
        NodeKeyHeld::deleted(held, epoch);
        if let Some(cache) = cache
            && !cache.reset_for_logout().await
        {
            tracing::warn!("logout succeeded at control but cached netmap could not be removed");
            return Err(LogoutError::CacheClearFailed);
        }
    }
    result
}

/// Apply Go's sticky `PopBrowserURL` semantics to the consent-URL `watch` cell.
///
/// Control sends `MapResponse.PopBrowserURL` empty on nearly every netmap update, so the cell is
/// updated ONLY when `incoming` is a non-empty URL that differs from the cell's current value —
/// Go's `direct.go` guard `u != "" && u != sess.lastPopBrowserURL`. The cell is **never reset to
/// `None`** by an empty/absent update — the running-node consent URL is sticky for the session.
/// Updating unconditionally would thrash the cell to `None` on every tick and coalesce the URL away
/// for a `watch`/bus subscriber.
///
/// The dedupe is in-place via [`watch::Sender::send_if_modified`] — the cell's own value is the
/// "last URL sent" (this sticky path is its only writer), so no separate mirror field is needed and
/// the watch is woken only on a genuine change (Go's `sess.lastPopBrowserURL` role, for free). This
/// matches the [`send_if_modified`](watch::Sender::send_if_modified) idiom already used for the
/// device-state cell in this handler.
///
/// Factored out of the netmap-update handler so the (easy-to-regress) sticky logic is unit-testable
/// against a plain `watch` channel without standing up the actor.
fn sticky_update_pop_browser_url(
    cell: &watch::Sender<Option<url::Url>>,
    incoming: Option<&url::Url>,
) {
    if let Some(url) = incoming {
        cell.send_if_modified(|current| {
            if current.as_ref() == Some(url) {
                false
            } else {
                *current = Some(url.clone());
                true
            }
        });
    }
}

/// Track control's DNS config (Go `netmap.NetworkMap.DNS`) and its cert domains
/// (`nm.DNS.CertDomains`) across netmap responses.
///
/// Most responses are deltas that carry no DNS config; absent means "no change", not "none". Go's
/// map session keeps the last one it saw (`ms.lastDNSConfig`, replaced only when
/// `resp.DNSConfig != nil`) and builds every netmap from it. Clearing the cells on a delta left
/// `tnet dns status` empty and the cert-domain list empty after the first delta, so certificate
/// issuance refused every domain. A present config replaces both cells, even when it is empty.
///
/// Factored out of the netmap-update handler so it is unit-testable against plain `watch` channels
/// (mirrors [`sticky_update_pop_browser_url`]).
fn retain_dns_config(
    dns_config: &watch::Sender<Option<ts_control::DnsConfig>>,
    cert_domains: &watch::Sender<Vec<String>>,
    incoming: Option<&ts_control::DnsConfig>,
) {
    if let Some(cfg) = incoming {
        cert_domains.send_replace(cfg.cert_domains.clone());
        dns_config.send_replace(Some(cfg.clone()));
    }
}

/// Set the cell `Device::tka_status` reads to control's lock status as the folded map holds it:
/// the last `TKAInfo` of this map session, or `None` once a new session sends none (Go's map
/// session keeps `lastTKAInfo` per session). Unchanged, the cell's watchers are not woken.
fn retain_tka_status(cell: &watch::Sender<Option<TkaStatus>>, folded: Option<&TkaStatus>) {
    cell.send_if_modified(|held| {
        if held.as_ref() == folded {
            return false;
        }
        *held = folded.cloned();
        true
    });
}

/// Keep the self node across map responses that do not carry one.
///
/// Control sends `MapResponse.Node` only when the self node changed; absent means "no change". Go's
/// map session keeps the last one (`ms.lastNode`, replaced only when `resp.Node != nil`), so the
/// netmap, and every projection of it such as `Status.CurrentTailnet.StableID`, keeps the self
/// node's fields. A present node replaces the previous one whole: a field it lacks, such as
/// `StableTailnetID`, is cleared, not kept from the previous node.
///
/// Factored out of the netmap-update handler so it is unit-testable against a plain `watch`
/// channel (mirrors [`retain_dns_config`]).
fn retain_self_node(self_node: &watch::Sender<Option<Node>>, incoming: Option<&Node>) {
    if let Some(node) = incoming {
        self_node.send_replace(Some(node.clone()));
    }
}

/// The classification of SELF against the active network lock — the observability analog of Go
/// `tkaFilterNetmapLocked`'s self check (which raises a `LockedOut` health warning).
#[derive(Debug, Clone, PartialEq, Eq)]
enum SelfLockVerdict {
    /// Self carries no key-signature at all (empty). The common "not signed yet" case: the node
    /// simply has not been signed for this lock — not locked out, just unsigned.
    Unsigned,
    /// Self's key-signature is authorized by the active lock; nothing to warn about.
    Authorized,
    /// Self has a key-signature but the lock does NOT authorize it (the message is the verify
    /// error). The operator-facing `LockedOut` condition: locked peers will reject this node.
    LockedOut(String),
}

/// Classify a node key + its key-signature against `authority` (pure: verify-and-classify, no
/// logging, no I/O). Takes only the two fields it needs — not the whole `Node` — so the decision is
/// unit-testable without constructing a full `Node` or standing up the actor.
fn self_lock_verdict(
    node_key: &ts_keys::NodePublicKey,
    key_signature: &[u8],
    authority: &ts_tka::Authority,
) -> SelfLockVerdict {
    // Mirror the peer path (`peer_tracker` `tka_snapshot_admits`): treat an empty signature as
    // "unsigned" rather than the `LockedOut` bucket Go's `NodeKeyAuthorized` would put a nil sig in
    // (it errors at decode). This is a deliberate, narrow divergence from a literal Go port: it
    // avoids `warn`-spam on a lock that simply has not signed this node yet, and keeps self and peer
    // classification consistent.
    if key_signature.is_empty() {
        return SelfLockVerdict::Unsigned;
    }
    match authority.node_key_authorized(&node_key.to_bytes(), key_signature) {
        Ok(()) => SelfLockVerdict::Authorized,
        Err(e) => SelfLockVerdict::LockedOut(e.to_string()),
    }
}

/// Update Tailnet Lock health warnings (Go `tkaFilterNetmapLocked` → `SetTKAHealth(LockedOut)` and
/// `noTailnetLockStateDirWarnable`, `ipn/ipnlocal/tailnet-lock.go:130-135,245-250,562`).
///
/// Both an unsigned self node (empty signature) and an invalid signature are reported as locked
/// out, matching Go's `NodeKeyAuthorized` check. When no authority is active, both warnings clear.
fn update_tka_health_state(
    health: &crate::health::HealthTracker,
    authority: Option<&ts_tka::Authority>,
    self_node: Option<&Node>,
    has_state_dir: bool,
) {
    let Some(authority) = authority else {
        health.set_tka_health(None);
        health.set_no_tailnet_lock_state_dir(false);
        return;
    };
    health.set_no_tailnet_lock_state_dir(!has_state_dir);
    let locked_out = self_node.is_some_and(|node| {
        !matches!(
            self_lock_verdict(&node.node_key, &node.key_signature, authority),
            SelfLockVerdict::Authorized
        )
    });
    health.set_tka_health(locked_out.then_some(crate::health::LOCKED_OUT_TEXT));
}

/// Log the self-locked-out observability signal alongside the health warning set by
/// [`update_tka_health_state`]. A never-signed node (empty signature) logs at `info`, distinct from
/// a present-but-invalid signature (`warn`).
fn log_self_lockout(self_node: &Node, authority: &ts_tka::Authority) {
    match self_lock_verdict(&self_node.node_key, &self_node.key_signature, authority) {
        SelfLockVerdict::Unsigned => tracing::info!(
            "TKA: this node has no key-signature for the active lock; it cannot prove itself to \
             locked peers until control signs it (not locked out, just unsigned)"
        ),
        SelfLockVerdict::Authorized => {
            tracing::debug!("TKA: self node-key is authorized by the active lock")
        }
        SelfLockVerdict::LockedOut(error) => tracing::warn!(
            %error,
            "TKA self locked out: this node's key-signature is not authorized by the active \
             network lock; locked peers will reject it until control re-signs this node \
             (Go LockedOut)"
        ),
    }
}

// The `#[kameo::messages]` macro generates message structs whose fields mirror the method params;
// those generated fields carry no doc and can't take attributes, so wrap in a module where
// missing-docs is allowed (same pattern as PeerTracker's `msg_impl`). The generated message structs
// are re-exported so callers keep referencing them at `control_runner::<Name>`.
pub use msg_impl::*;

#[allow(missing_docs)]
mod msg_impl {
    use kameo::{message::Context, reply::DelegatedReply};

    use super::*;

    #[kameo::messages]
    impl ControlRunner {
        /// Whether the current map poll has received a response and is still live.
        #[message]
        pub fn control_connected(&self) -> bool {
            self.client.is_connected()
        }

        /// Whether the control client has paused its map poll because this runner is a whole
        /// status bound behind (design §2a.3), reported as a health warning while it lasts.
        #[message]
        pub fn control_status_behind(&self) -> bool {
            self.client.handle().status_consumer_behind()
        }

        /// Fetch the IPv4 address for this tailscale device.
        #[message(ctx)]
        pub fn ipv4(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Option<Ipv4Addr>>>,
        ) -> DelegatedReply<Option<Ipv4Addr>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let fut = self.with_self_node(|node| node.tailnet_address.ipv4.addr());

                self.spawn_request(replier, fut);
            }

            deleg
        }

        /// Fetch the IPv6 address for this tailscale device.
        #[message(ctx)]
        pub fn ipv6(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Option<Ipv6Addr>>>,
        ) -> DelegatedReply<Option<Ipv6Addr>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let fut = self.with_self_node(|node| node.tailnet_address.ipv6.addr());

                self.spawn_request(replier, fut);
            }

            deleg
        }

        /// Fetch the self node for this tailscale device.
        #[message(ctx)]
        pub fn self_node(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
        ) -> DelegatedReply<Option<Node>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let node = self.with_self_node(|node| node.clone());

                self.spawn_request(replier, node);
            }

            deleg
        }

        /// Fetch the current Tailscale SSH policy, if control has pushed one.
        ///
        /// Returns `None` when control has not sent an SSH policy, or after a logout (the SSH server
        /// treats this as deny-all — fail-closed). Unlike `self_node` this does not block waiting
        /// for a value: an absent policy is a legitimate, immediate answer.
        #[message]
        pub fn current_ssh_policy(&self) -> Option<SshPolicy> {
            self.ssh_policy.borrow().clone()
        }

        /// Subscribe to the SSH policy cell, the one [`CurrentSshPolicy`] reads. The SSH server
        /// watches it to end the sessions a new policy no longer allows.
        #[message(derive(Clone))]
        pub fn watch_ssh_policy(&self) -> watch::Receiver<Option<SshPolicy>> {
            self.ssh_policy.subscribe()
        }

        /// Create the client that one SSH check hold uses for all its requests to control.
        #[message]
        pub fn ssh_action_client(
            &self,
        ) -> Result<ts_control::SshActionClient, std::convert::Infallible> {
            Ok(ts_control::SshActionClient::new(
                &self.params.config,
                self.handoff.keys(),
            ))
        }

        /// Start a check request outside the mailbox. Closing the reply channel
        /// cancels the Noise request, including a pending connect or body read.
        #[message]
        pub fn fetch_ssh_action(
            &self,
            target: String,
            reply: tokio::sync::oneshot::Sender<std::io::Result<(u16, Vec<u8>)>>,
        ) {
            let config = self.params.config.clone();
            let keys = self.handoff.keys().clone();
            self.spawn_until_shutdown(async move {
                let request = ts_control::fetch_ssh_action(&config, &keys, &target);
                reply_to_ssh_check(reply, request).await;
            });
        }

        /// Fetch the current Tailnet Lock status, if control has pushed one.
        ///
        /// Returns `None` when control has sent no `TKAInfo` (tailnet lock not in use / no change seen).
        #[message]
        pub fn current_tka_status(&self) -> Option<TkaStatus> {
            self.tka.borrow().clone()
        }

        /// Read up to `limit` entries of the Tailnet-Lock update-chain log, **head-first** (newest →
        /// oldest), from the locally-synced AUM chain (Go `NetworkLockLog`).
        ///
        /// A **pure local read** — no crypto, no mutation, no control round-trip: it walks the
        /// already-verified `SyncedTka` store this actor owns. Returns an empty `Vec` when no lock is
        /// synced (Go's `b.tka == nil`). Synchronous (no spawn), like `current_tka_status` — the
        /// chain is in memory.
        #[message]
        pub fn tka_log(&self, limit: usize) -> Vec<crate::tka_sync::TkaLogEntry> {
            let Some(synced) = self.authority.chain().verified() else {
                return Vec::new();
            };
            crate::tka_sync::tka_log_entries(&synced.store, synced.oldest, limit)
        }

        /// Sign `node_key` directly with this node's network-lock key and submit the signature to
        /// control (Go `tka.sign` for the Direct case → `tkaSubmitSignature`).
        ///
        /// Builds a `Direct` [`NodeKeySignature`](ts_tka::NodeKeySignature) via
        /// [`sign_direct`](ts_tka::NodeKeySignature::sign_direct) over this node's inner ed25519
        /// network-lock signing key, serializes it (raw CBOR), and POSTs it to `/machine/tka/sign`.
        /// Mirrors `set_dns`/`get_certificate`: clones the control config + node keys into a spawned
        /// task (delegated reply, so the round-trip doesn't block the mailbox) over a fresh Noise
        /// channel.
        ///
        /// **Posture: this only *submits* a signature to control — it does NOT mutate the local
        /// [`Authority`](ts_tka::Authority).** The local trusted-key state advances solely through the
        /// existing verified-sync path (`sync_tka` → `VerifiedAumChain::verify`); a `tka_sign` success
        /// is acknowledged to the caller, and the resulting AUM is picked up on the next netmap-driven
        /// sync. Verify-and-log is unchanged.
        #[message(ctx)]
        pub fn tka_sign(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Result<(), TkaSyncError>>>,
            node_key: [u8; 32],
        ) -> DelegatedReply<Result<(), TkaSyncError>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_request(replier, async move {
                    // Sign the node key with our network-lock key, then submit the raw-CBOR NKS.
                    let nks = ts_tka::NodeKeySignature::sign_direct(
                        &node_key,
                        &keys.network_lock_keys.private.signing_key(),
                    );
                    let req = ts_control::TkaSubmitSignatureRequest {
                        // node_key + version are stamped by the RPC client from `keys`.
                        version: Default::default(),
                        node_key: keys.node_keys.public,
                        signature: nks.serialize(),
                    };
                    tka_submit_signature(
                        &config.server_url,
                        &keys,
                        req,
                        config.allow_http_key_fetch,
                    )
                    .await
                    .map(|_response| ())
                });
            }

            deleg
        }

        /// Disable Tailnet Lock by presenting the disablement secret to control (Go
        /// `tka.disable` → `/machine/tka/disable`).
        ///
        /// Targets the **current** authority head (read from the cached [`TkaStatus`]); the caller
        /// supplies the `disablement_secret` out of band (it is the operator-held capability that
        /// authorizes turning the lock off). Mirrors `tka_sign`: clones config + keys into a spawned
        /// task (delegated reply). Returns [`TkaSyncError::Unsupported`] when there is no known TKA
        /// head (lock not in use / control hasn't pushed a status), since there is nothing to disable.
        ///
        /// **Submit-only, like `tka_sign`:** this POSTs the disablement to control and does NOT mutate
        /// the local [`Authority`](ts_tka::Authority). Control acts on the disablement; this node
        /// observes the result through the existing verified-sync path. Verify-and-log unchanged.
        #[message(ctx)]
        pub fn tka_disable(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Result<(), TkaSyncError>>>,
            disablement_secret: Vec<u8>,
        ) -> DelegatedReply<Result<(), TkaSyncError>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                // Read the current head from the cached status BEFORE the spawn (can't borrow &self
                // across the await). No head ⇒ no lock to disable ⇒ Unsupported.
                let head = self.tka.borrow().as_ref().map(|s| s.head.clone());
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_request(replier, async move {
                    match head {
                        Some(head) => {
                            let req = ts_control::TkaDisableRequest {
                                // node_key + version are stamped by the RPC client from `keys`.
                                version: Default::default(),
                                node_key: keys.node_keys.public,
                                head,
                                disablement_secret,
                            };
                            tka_disable(&config.server_url, &keys, req, config.allow_http_key_fetch)
                                .await
                                .map(|_response| ())
                        }
                        None => Err(TkaSyncError::Unsupported),
                    }
                });
            }

            deleg
        }

        /// Forcibly disable Tailnet Lock locally and denylist the current authority's StateID so
        /// future syncs refuse to re-bootstrap it (Go `TailnetLockForceLocalDisable`,
        /// `ipn/ipnlocal/tailnet-lock.go:811-835`).
        ///
        /// Stops any in-flight authority task first, records `"{state_id1}:{state_id2}"` in the
        /// node's `PersistState::disallowed_tka_state_ids` (published on `watch_key_state` so the
        /// embedder persists it), removes the local chain from storage, and clears enforcement.
        /// Returns `Err(io::ErrorKind::NotFound)` when no verified Tailnet Lock authority is active
        /// (Go `errTailnetLockNotActive`).
        #[message]
        pub async fn tka_force_local_disable(&mut self) -> Result<(), std::io::Error> {
            let not_active =
                || std::io::Error::new(std::io::ErrorKind::NotFound, "tailnet lock is not active");
            // A stored chain that this node cannot read has no StateID to refuse later. It is only
            // removed, since it counts as a lock at a start.
            if matches!(self.authority.chain(), ChainState::Unverifiable) {
                self.finish_tka_task().await;
            }
            if matches!(self.authority.chain(), ChainState::Unverifiable) {
                let change = self
                    .authority
                    .force_local_disable()
                    .await
                    .map_err(std::io::Error::other)?;
                publish_authority_change(self.client.netmap_cache(), &self.tka_authority, change)
                    .await;
                self.update_tka_health();
                self.backend.on_lock_removed();
                return Ok(());
            }
            // Go checks `b.tka == nil` before touching anything (`tailnet-lock.go:815-817`). Check
            // first here too: stopping the task also drops the maps held for a first sync, which
            // must not happen on a call that then refuses.
            if self.authority.chain().verified().is_none() {
                return Err(not_active());
            }
            self.finish_tka_task().await;
            // The stopped task may have committed a disablement; read the chain again.
            let Some(synced) = self.authority.chain().verified() else {
                return Err(not_active());
            };
            let (id1, id2) = synced.authority.state_ids();
            let state_id = format!("{id1}:{id2}");
            self.handoff.disallow_tka_state_id(state_id);
            let change = self
                .authority
                .force_local_disable()
                .await
                .map_err(std::io::Error::other)?;
            publish_authority_change(self.client.netmap_cache(), &self.tka_authority, change).await;
            self.update_tka_health();
            self.backend.on_lock_removed();
            Ok(())
        }

        /// Initialize Tailnet Lock with this node as the sole initial trusted key, gated by
        /// `disablement_secret` (Go `LocalClient.NetworkLockInit` — the "lock yourself in" case).
        ///
        /// Builds + signs a genesis Checkpoint AUM whose only trusted key is this node's network-lock
        /// public key (votes 1) and whose single DisablementValue is `disablement_value(secret)`, then
        /// drives the two-phase init: `tka/init/begin` (submit the genesis) → if control needs no
        /// further node signatures (`NeedSignatures` empty, the case when this node is the only key) →
        /// `tka/init/finish` carrying the raw `disablement_secret` as `SupportDisablement`. Mirrors
        /// `tka_sign`/`tka_disable`: cloned config + keys into a spawned task (delegated reply).
        ///
        /// If control returns a non-empty `NeedSignatures` (other nodes must be re-signed under the new
        /// lock — a multi-node tailnet), this returns [`TkaSyncError::Unsupported`]: re-signing each
        /// listed node (incl. the Rotation-key case) is a larger flow deferred to a fuller
        /// `tka_init(keys, secrets)` — the single-node lock-init is the shipped subset.
        ///
        /// **Submit-only**, like `tka_sign`/`tka_disable`: this creates the lock at control and does
        /// NOT seed the local [`Authority`](ts_tka::Authority) — the node picks up the new lock through
        /// the existing verified netmap-sync (control pushes a `TKAInfo`, `maybe_sync_tka` bootstraps
        /// the genesis through `VerifiedAumChain::verify`). Verify-and-log posture unchanged.
        #[message(ctx)]
        pub fn tka_init(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Result<(), TkaSyncError>>>,
            disablement_secret: Vec<u8>,
        ) -> DelegatedReply<Result<(), TkaSyncError>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_request(replier, async move {
                    tka_init_run(&config, &keys, disablement_secret).await
                });
            }

            deleg
        }

        /// Full Tailnet Lock initialization with caller-specified trusted keys, disablement values,
        /// optional support disablement, and multi-node re-signing (Go `TailnetLockInit`).
        #[message(ctx)]
        pub fn tka_init_with_keys(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Result<(), crate::tka_sync::TkaWriteError>>>,
            trusted_keys: Vec<ts_tka::AumKey>,
            disablement_values: Vec<Vec<u8>>,
            support_disablement: Vec<u8>,
        ) -> DelegatedReply<Result<(), crate::tka_sync::TkaWriteError>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_request(replier, async move {
                    crate::tka_sync::tka_init_with_keys_run(
                        &config,
                        &keys,
                        trusted_keys,
                        disablement_values,
                        support_disablement,
                    )
                    .await
                });
            }

            deleg
        }

        /// Sign `node_key` with optional `rotation_pubkey` and submit to control (Go
        /// `TailnetLockSign`).
        #[message(ctx)]
        pub fn tka_sign_with_rotation(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Result<(), crate::tka_sync::TkaWriteError>>>,
            node_key: [u8; 32],
            rotation_pubkey: Vec<u8>,
        ) -> DelegatedReply<Result<(), crate::tka_sync::TkaWriteError>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let authority = self
                    .authority
                    .chain()
                    .verified()
                    .map(|s| Arc::clone(&s.authority));
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_request(replier, async move {
                    match authority {
                        Some(authority) => {
                            crate::tka_sync::tka_sign_with_rotation_run(
                                &config,
                                &keys,
                                &authority,
                                node_key,
                                rotation_pubkey,
                            )
                            .await
                        }
                        None => Err(crate::tka_sync::TkaWriteError::NotActive),
                    }
                });
            }

            deleg
        }

        /// Add and/or remove trusted keys in Tailnet Lock (Go `TailnetLockModify`).
        #[message(ctx)]
        pub fn tka_modify(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Result<(), crate::tka_sync::TkaWriteError>>>,
            add_keys: Vec<ts_tka::AumKey>,
            remove_key_ids: Vec<Vec<u8>>,
        ) -> DelegatedReply<Result<(), crate::tka_sync::TkaWriteError>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let synced = self.authority.chain().verified().cloned();
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_request(replier, async move {
                    match synced {
                        Some(synced) => {
                            crate::tka_sync::tka_modify_run(
                                &config,
                                &keys,
                                &synced,
                                add_keys,
                                remove_key_ids,
                            )
                            .await
                        }
                        None => Err(crate::tka_sync::TkaWriteError::NotActive),
                    }
                });
            }

            deleg
        }

        /// Query control for signatures affected by removing `key_id` and verify them against the
        /// live authority after the RPC completes (Go `TailnetLockAffectedSigs`,
        /// `ipn/ipnlocal/tailnet-lock.go:1063-1117`).
        #[message(ctx)]
        pub fn tka_affected_sigs(
            &self,
            ctx: &mut Context<Self, DelegatedReply<crate::tka_sync::TkaAffectedSigsResult>>,
            key_id: Vec<u8>,
        ) -> DelegatedReply<crate::tka_sync::TkaAffectedSigsResult> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let active = self.tka_authority.borrow().is_some();
                let authority_rx = self.tka_authority.subscribe();
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_request(replier, async move {
                    if active {
                        crate::tka_sync::tka_affected_sigs_run(&config, &keys, authority_rx, key_id)
                            .await
                    } else {
                        Err(crate::tka_sync::TkaWriteError::NotActive)
                    }
                });
            }

            deleg
        }

        /// Wrap `preauth_key` with a credential signature signed by `tka_key` (Go
        /// `TailnetLockWrapPreauthKey`).
        #[message]
        pub fn tka_wrap_preauth_key(
            &self,
            preauth_key: String,
            tka_key: ts_keys::NetworkLockPrivateKey,
        ) -> Result<String, crate::tka_sync::TkaWriteError> {
            if self.authority.chain().verified().is_none() {
                return Err(crate::tka_sync::TkaWriteError::NotActive);
            }
            Ok(crate::tka_sync::tka_wrap_preauth_key_local(
                &preauth_key,
                &tka_key,
            ))
        }

        /// Wrap `preauth_key` with a fresh ephemeral TKA key and add that key to the authority (Go
        /// `tailscale lock sign <auth-key>`).
        #[message(ctx)]
        pub fn tka_sign_auth_key(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Result<String, crate::tka_sync::TkaWriteError>>>,
            preauth_key: String,
        ) -> DelegatedReply<Result<String, crate::tka_sync::TkaWriteError>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let synced = self.authority.chain().verified().cloned();
                let wrapper_stable_id = self
                    .self_node
                    .borrow()
                    .as_ref()
                    .map(|n| n.stable_id.0.clone());
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_request(replier, async move {
                    match synced {
                        Some(synced) => {
                            crate::tka_sync::tka_sign_auth_key_run(
                                &config,
                                &keys,
                                &synced,
                                preauth_key,
                                wrapper_stable_id,
                            )
                            .await
                        }
                        None => Err(crate::tka_sync::TkaWriteError::NotActive),
                    }
                });
            }

            deleg
        }

        /// Generate and sign a retroactive-revocation recovery AUM (Go
        /// `TailnetLockGenerateRecoveryAUM`).
        #[message]
        pub fn tka_generate_recovery_aum(
            &self,
            remove_key_ids: Vec<Vec<u8>>,
            fork_from: Option<ts_tka::AumHash>,
        ) -> Result<Vec<u8>, crate::tka_sync::TkaWriteError> {
            let Some(synced) = self.authority.chain().verified() else {
                return Err(crate::tka_sync::TkaWriteError::NotActive);
            };
            crate::tka_sync::generate_recovery_aum_local(
                synced,
                &self.handoff.keys().network_lock_keys.private,
                &remove_key_ids,
                fork_from,
            )
        }

        /// Co-sign a recovery AUM with this node's network-lock key (Go
        /// `TailnetLockCosignRecoveryAUM`).
        #[message]
        pub fn tka_cosign_recovery_aum(
            &self,
            recovery_aum: Vec<u8>,
        ) -> Result<Vec<u8>, crate::tka_sync::TkaWriteError> {
            if self.authority.chain().verified().is_none() {
                return Err(crate::tka_sync::TkaWriteError::NotActive);
            }
            crate::tka_sync::cosign_recovery_aum_local(
                &self.handoff.keys().network_lock_keys.private,
                &recovery_aum,
            )
        }

        /// Submit a recovery AUM to control via `/machine/tka/sync/send` (Go
        /// `TailnetLockSubmitRecoveryAUM`).
        #[message(ctx)]
        pub fn tka_submit_recovery_aum(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Result<(), crate::tka_sync::TkaWriteError>>>,
            recovery_aum: Vec<u8>,
        ) -> DelegatedReply<Result<(), crate::tka_sync::TkaWriteError>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let active = self.authority.chain().verified().is_some();
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_request(replier, async move {
                    if active {
                        crate::tka_sync::submit_recovery_aum_run(&config, &keys, &recovery_aum)
                            .await
                    } else {
                        Err(crate::tka_sync::TkaWriteError::NotActive)
                    }
                });
            }

            deleg
        }

        /// The cert-eligible DNS names from control's netmap DNS config (Go `nm.DNS.CertDomains`).
        ///
        /// Returns an empty `Vec` when control has sent no DNS config, or one carrying no cert
        /// domains (an empty list is a legitimate, immediate answer — like `current_ssh_policy`, this
        /// does not block waiting for a value).
        #[message]
        pub fn cert_domains(&self) -> Vec<String> {
            self.cert_domains.borrow().clone()
        }

        /// The full DNS config from control's netmap (Go `netmap.NetworkMap.DNS`), or `None` when
        /// control has sent no DNS config yet. An immediate answer (does not block); the facade
        /// surfaces this for `Device::dns_config` (the daemon's `tnet dns status`).
        #[message]
        pub fn dns_config(&self) -> Option<ts_control::DnsConfig> {
            self.dns_config.borrow().clone()
        }

        /// The interactive-login / consent URL control last asked this node to open
        /// (`MapResponse.PopBrowserURL`), or `None` when control has sent none. An immediate answer
        /// (does not block); the facade surfaces this for `Device::pop_browser_url`.
        #[message]
        pub fn pop_browser_url(&self) -> Option<url::Url> {
            self.pop_browser_url.borrow().clone()
        }

        /// Subscribe to the interactive-login / consent URL cell (`MapResponse.PopBrowserURL`).
        ///
        /// Returns a [`watch::Receiver`] whose value is the latest running-node consent URL, used by
        /// [`Runtime::watch_ipn_bus`](crate::Runtime::watch_ipn_bus) to surface `browse_to_url`
        /// events mid-session. The cell is sticky (updated only on a new non-empty URL, never reset
        /// to `None` by an empty update — see the field docs), so a subscriber is not thrashed and a
        /// late subscriber sees the current URL. The initial value is `None` until control sends one.
        #[message(derive(Clone))]
        pub fn watch_browser_url(&self) -> watch::Receiver<Option<url::Url>> {
            self.pop_browser_url.subscribe()
        }

        /// Subscribe to the self-node cell: the latest self node control sent, `None` until the
        /// first one arrives. [`Runtime::watch_ipn_bus`](crate::Runtime::watch_ipn_bus) watches it
        /// so a netmap update that moves only this node (key-expiry extension, rename, reassigned
        /// addresses) still reaches bus watchers as a `net_map` tick, as Go's `Notify.SelfChange`
        /// does.
        #[message(derive(Clone))]
        pub fn watch_self_node(&self) -> watch::Receiver<Option<Node>> {
            self.self_node.subscribe()
        }

        /// The latest network-conditions report (preferred DERP region + per-region latencies). An
        /// immediate answer (does not block); empty before the first DERP-latency measurement. The
        /// facade surfaces this for `Device::netcheck` (the daemon's `tnet netcheck`).
        #[message]
        pub fn netcheck(&self) -> crate::status::NetcheckReport {
            self.netcheck.borrow().clone()
        }

        /// The lowest latency seen for each DERP region across the retained measurement history —
        /// the Rust analog of Go `netcheck.Client.RecentRegionLatency()`, and what
        /// [`Runtime::suggest_exit_node`](crate::Runtime::suggest_exit_node) ranks exit-node
        /// candidates on.
        ///
        /// Ranking on this rather than on the newest report is the whole point: every measurement
        /// this fork makes is *partial* (`ts_netcheck::Config::complete_threshold` ends it once
        /// three regions have answered), so the newest report names a handful of regions and a
        /// candidate homed anywhere else would be ranked against nothing — collapsing the
        /// suggestion to a uniform random pick. The union over the retained window gives every
        /// region a recent latency to be ranked on.
        ///
        /// The window (`DERP_HISTORY_MAX_AGE`) is re-applied *here*, at read time, not just when
        /// a measurement lands: the history is only pruned on arrival, so a node that has gone
        /// quiet must not serve latencies that have since aged out. An immediate answer (does not
        /// block); empty before the first DERP-latency measurement.
        #[message]
        pub fn recent_region_latency(&self) -> HashMap<ts_derp::RegionId, Duration> {
            best_recent(
                &self.derp_report_history,
                Instant::now(),
                DERP_HISTORY_MAX_AGE,
            )
        }

        /// Request an OIDC ID token from control scoped to `audience` (workload-identity federation).
        ///
        /// Opens a fresh Noise channel and POSTs `/machine/id-token`; returns the signed JWT or an
        /// [`IdTokenError`]. Runs on a spawned task (delegated reply) so the actor mailbox isn't blocked
        /// for the round-trip.
        #[message(ctx)]
        pub fn fetch_id_token(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Result<String, IdTokenError>>>,
            audience: String,
        ) -> DelegatedReply<Result<String, IdTokenError>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_request(replier, async move {
                    ts_control::fetch_id_token(&config, &keys, &audience).await
                });
            }

            deleg
        }

        /// Submit a client audit log record over Noise (`POST /machine/audit-log`, Go
        /// `controlclient.Direct.sendAuditLog`, `control/controlclient/direct.go:1930-1962`).
        /// Cancels the in-flight RPC if `cancel` closes (caller dropped or outer timeout fired).
        #[message(ctx)]
        pub fn send_audit_log(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Result<(), ts_control::AuditLogError>>>,
            action: ts_control::ClientAuditAction,
            details: String,
            timestamp: Option<chrono::DateTime<chrono::Utc>>,
            cancel: tokio::sync::oneshot::Receiver<()>,
        ) -> DelegatedReply<Result<(), ts_control::AuditLogError>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_until_shutdown(async move {
                    tokio::select! {
                        biased;
                        _ = cancel => {}
                        res = ts_control::send_audit_log(&config, &keys, action, details, timestamp) => {
                            replier.send(res);
                        }
                    }
                });
            }

            deleg
        }

        /// As `send_audit_log`, but nothing is sent if `node_key` is no longer the key of this node: a login
        /// can have moved the node to another tailnet, whose admins must not see the record.
        #[message(ctx)]
        pub fn send_audit_log_as(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Result<(), ts_control::AuditLogError>>>,
            node_key: ts_keys::NodePublicKey,
            action: ts_control::ClientAuditAction,
            details: String,
            timestamp: Option<chrono::DateTime<chrono::Utc>>,
            cancel: tokio::sync::oneshot::Receiver<()>,
        ) -> DelegatedReply<Result<(), ts_control::AuditLogError>> {
            if node_key != self.handoff.keys().node_keys.public {
                return ctx.reply(Err(ts_control::AuditLogError::NoNodeKey));
            }
            self.send_audit_log(ctx, action, details, timestamp, cancel)
        }

        /// Start a web-client browser-session auth request on control for `src` managing this node
        /// (`POST /machine/webclient/init/{src}/to/{dst}`, Go `ipn/ipnlocal/web_client.go:155-207`).
        /// Cancels the in-flight RPC if `cancel` closes (caller dropped or outer deadline fired).
        #[message(ctx)]
        pub fn web_client_init(
            &self,
            ctx: &mut Context<
                Self,
                DelegatedReply<
                    Result<ts_control::WebClientAuthResponse, ts_control::WebClientError>,
                >,
            >,
            src: ts_control::NodeId,
            cancel: tokio::sync::oneshot::Receiver<()>,
        ) -> DelegatedReply<Result<ts_control::WebClientAuthResponse, ts_control::WebClientError>>
        {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let Some(dst) = self.self_node.borrow().as_ref().map(|n| n.id) else {
                    replier.send(Err(ts_control::WebClientError::NoSelfNode));
                    return deleg;
                };
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_until_shutdown(run_cancellable_web_client(
                    cancel,
                    move |result| replier.send(result),
                    async move { ts_control::web_client_init(&config, &keys, src, dst).await },
                ));
            }

            deleg
        }

        /// Wait on control for an existing web-client browser-session auth request `id` to complete
        /// (`POST /machine/webclient/wait/{src}/to/{dst}/{id}`, Go
        /// `ipn/ipnlocal/web_client.go:169-207`). Cancels the in-flight poll if `cancel` closes.
        #[message(ctx)]
        pub fn web_client_wait(
            &self,
            ctx: &mut Context<
                Self,
                DelegatedReply<
                    Result<ts_control::WebClientAuthResponse, ts_control::WebClientError>,
                >,
            >,
            src: ts_control::NodeId,
            id: String,
            timeout: core::time::Duration,
            cancel: tokio::sync::oneshot::Receiver<()>,
        ) -> DelegatedReply<Result<ts_control::WebClientAuthResponse, ts_control::WebClientError>>
        {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let Some(dst) = self.self_node.borrow().as_ref().map(|n| n.id) else {
                    replier.send(Err(ts_control::WebClientError::NoSelfNode));
                    return deleg;
                };
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_until_shutdown(run_cancellable_web_client(
                    cancel,
                    move |result| replier.send(result),
                    async move {
                        ts_control::web_client_wait(&config, &keys, src, dst, &id, timeout).await
                    },
                ));
            }

            deleg
        }

        /// Go ipn/ipnlocal/local.go:5012-5042 and control/controlclient/auto.go:835-852.
        /// Only StartLoginInteractive reuses a current URL. Login always replaces the goal.
        #[message]
        pub fn login(
            &mut self,
            mut flags: LoginFlags,
            resume: bool,
        ) -> Result<LoginProgress, LoginError> {
            if self.backend.current_login().is_none() {
                return Err(LoginError::Closed);
            }
            // The first registration already waits for its person, admin or control. Once control has
            // refused it, a new login takes its place.
            if self.backend.registering() && !self.backend.refused() {
                return Err(LoginError::Starting);
            }
            if resume && let Some(progress) = self.backend.resume_login() {
                return Ok(progress);
            }
            // Go control/controlclient/direct.go:653,667-678. Only a live
            // self map supplies the expiry, even before the withdrawal wake. After a refusal for
            // another reason the key can still be good, so a plain login tries it first (`:725-727`).
            flags.new_node_key |= resume
                || self.backend.key_refused()
                || self
                    .self_node
                    .borrow()
                    .as_ref()
                    .is_some_and(|node| node.key_expired(local_now()));
            if flags.new_node_key && self.rotation_locked() {
                return Err(LoginError::TailnetLocked);
            }
            self.prepare_and_send_login(flags)
                .map_err(|err| match err {
                    ts_control::SubmitError::Busy => LoginError::Busy,
                    ts_control::SubmitError::Closed => LoginError::Closed,
                })?;
            Ok(self.backend.watch_login())
        }

        /// Log this node out of the tailnet: deregister it by expiring the node key control last
        /// accepted (Go `TryLogout`).
        ///
        /// Moves to a new epoch and submits the logout to the control client, which re-POSTs
        /// `/machine/register` with a past expiry; the reply is delegated, so the round-trip
        /// doesn't block the mailbox. If the client has stopped, the start-up key is expired
        /// directly, unless a login with a new key was submitted, which is an error. This is a
        /// control-plane state change only — it does NOT stop this actor or tear down the datapath
        /// (the caller follows up with the normal runtime shutdown), and it does not touch the
        /// on-disk node key, so re-registering with the same key is the re-login path.
        #[message(ctx)]
        pub async fn logout(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Result<(), LogoutError>>>,
        ) -> DelegatedReply<Result<(), LogoutError>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let client = &self.client;
                match self
                    .backend
                    .logout(|next| client.handle().submit_logout(next))
                {
                    LogoutStep::Submitted(done) => {
                        self.enter_epoch().await;
                        let (held, epoch) = (self.params.key_held.clone(), self.backend.epoch());
                        let cache = self.client.netmap_cache().cloned();
                        // The caller may stop waiting; the logout goes on without it.
                        tokio::spawn(async move {
                            let result =
                                finish_logout(done.await, &held, epoch, cache.as_ref()).await;
                            replier.send(result);
                        });
                    }
                    LogoutStep::Busy => {
                        // Nothing changed; the caller may try again.
                        tracing::warn!("control client command queue full; not logging out");
                        replier.send(Err(LogoutError::NetworkError));
                    }
                    LogoutStep::Closed { rotated: true } => {
                        // The run loop has ended after it may have registered a new node key,
                        // which only it knew: the start-up key is not the one to expire.
                        self.enter_epoch().await;
                        replier.send(Err(LogoutError::NetworkError));
                    }
                    LogoutStep::Closed { rotated: false } => {
                        // The run loop has ended: expire the key directly, as before it existed.
                        self.enter_epoch().await;
                        let config = self.params.config.clone();
                        let keys = self.handoff.keys().clone();
                        let (held, epoch) = (self.params.key_held.clone(), self.backend.epoch());
                        let cache = self.client.netmap_cache().cloned();
                        self.spawn_until_shutdown(async move {
                            let result = ts_control::logout(&config, &keys).await;
                            let result = finish_logout(result, &held, epoch, cache.as_ref()).await;
                            replier.send(result);
                        });
                    }
                }
            }

            deleg
        }

        /// Publish a DNS record for this node via control's `/machine/set-dns` (Go
        /// `LocalClient.SetDNS`).
        ///
        /// Mirrors `fetch_id_token`: clones the control config + node keys
        /// into a spawned task (delegated reply, so the round-trip doesn't block the mailbox) and
        /// POSTs the record over a fresh Noise channel. Go's `SetDNS` is `TXT`-only (its sole use is
        /// the ACME DNS-01 `_acme-challenge` record); the record type is fixed to `"TXT"` here to
        /// match, so the surfaced API takes only `name` + `value`.
        #[message(ctx)]
        pub fn set_dns(
            &self,
            ctx: &mut Context<Self, DelegatedReply<Result<(), SetDnsError>>>,
            name: String,
            value: String,
        ) -> DelegatedReply<Result<(), SetDnsError>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                let config = self.params.config.clone();
                let keys = self.handoff.keys().clone();
                self.spawn_request(replier, async move {
                    ts_control::set_dns(&config, &keys, &name, "TXT", &value).await
                });
            }

            deleg
        }
    }

    /// The reply type of the [`get_cert_pair`](ControlRunner::get_cert_pair) message: the issued
    /// `(cert_chain_pem, key_pem)` PEM pair (the `tnet cert` surface) or a [`ts_control::CertError`].
    /// Aliased so the message's `Context` type stays under clippy's `type_complexity` bar (the
    /// nested `Result<(String, String), _>` trips it inline).
    #[cfg(feature = "acme")]
    pub type CertPairReply = Result<(String, String), ts_control::CertError>;

    // The `acme`-gated cert-issuance message lives in its own `#[kameo::messages]` impl block so the
    // proc-macro never sees it in a non-`acme` build (a `#[cfg]` *inside* a single messages-impl
    // block is not honored by the macro's generated dispatch — it would emit a `GetCertificate`
    // handler calling a `get_certificate` method that the same `#[cfg]` strips). A separate gated
    // block keeps the default build clean.
    #[cfg(feature = "acme")]
    #[kameo::messages]
    impl ControlRunner {
        /// Issue a real Let's Encrypt certificate for this node's MagicDNS `name` via the
        /// client-side ACME DNS-01 engine (`acme` feature).
        ///
        /// Mirrors `fetch_id_token`: clones the control config + node keys
        /// into a spawned task (delegated reply, so the round-trip doesn't block the mailbox), loads
        /// or generates the ACME account key, and runs issuance against Let's Encrypt production,
        /// publishing the DNS-01 challenge TXT through the node's `POST /machine/set-dns` RPC.
        ///
        /// The account key is loaded from [`ts_keys::NodeState::acme_account_key`] (PKCS#8 DER) when
        /// present, so the same ACME account persists across renewals; otherwise it is the key of the
        /// certificate cache, which stays on disk in [`ts_control::Config::cert_dir`]. SaaS-only:
        /// against a self-hosted control plane the set-dns publish 501s.
        #[message(ctx)]
        pub fn get_certificate(
            &self,
            ctx: &mut Context<
                Self,
                DelegatedReply<Result<ts_control::tls::CertifiedKey, ts_control::CertError>>,
            >,
            name: String,
        ) -> DelegatedReply<Result<ts_control::tls::CertifiedKey, ts_control::CertError>> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                *self.cert_keys.write().unwrap_or_else(|e| e.into_inner()) =
                    self.handoff.keys().clone();
                let cache = Arc::clone(&self.cert_cache);
                let issuer = AcmeSetDnsIssuer {
                    config: self.params.config.clone(),
                    keys: Arc::clone(&self.cert_keys),
                    scope: self.cert_scope.subscribe(),
                };
                self.spawn_request(replier, async move {
                    let bundle = issuer.get_or_issue(&cache, &name, None).await?;
                    Ok((*bundle.certified).clone())
                });
            }

            deleg
        }

        /// Issue (or reuse from cache) a real Let's Encrypt certificate for this node's MagicDNS
        /// `name` and return a dynamic [`ts_control::DomainCertResolver`] backed by the shared
        /// [`ts_control::CertCache`]. Every TLS handshake resolves the latest cached certificate,
        /// so background renewals take effect without restarting the listener. `acme` feature.
        #[message(ctx)]
        pub fn listen_tls_resolver(
            &self,
            ctx: &mut Context<
                Self,
                DelegatedReply<Result<Arc<ts_control::DomainCertResolver>, ts_control::CertError>>,
            >,
            name: String,
        ) -> DelegatedReply<Result<Arc<ts_control::DomainCertResolver>, ts_control::CertError>>
        {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                *self.cert_keys.write().unwrap_or_else(|e| e.into_inner()) =
                    self.handoff.keys().clone();
                let cache = Arc::clone(&self.cert_cache);
                let issuer = AcmeSetDnsIssuer {
                    config: self.params.config.clone(),
                    keys: Arc::clone(&self.cert_keys),
                    scope: self.cert_scope.subscribe(),
                };
                self.spawn_request(replier, async move {
                    issuer.get_or_issue(&cache, &name, None).await?;
                    // The listener asks the issuer on each handshake whether the name is still ours.
                    cache.resolver_for(&name, Arc::new(issuer))
                });
            }

            deleg
        }

        /// Issue (or reuse from cache) a real Let's Encrypt certificate for this node's MagicDNS
        /// `name` and return the **PEM pair** — `(cert_chain_pem, key_pem)` — for writing the
        /// on-disk `.crt` + `.key` (the daemon's `tnet cert`, Go's
        /// `LocalClient.CertPairWithValidity`). `acme` feature.
        ///
        /// Honors `min_validity` matching Go `feature/acme/cert.go:175-181`: returns the cached
        /// PEM pair when it has at least `min_validity` remaining, or renews synchronously when
        /// remaining validity is shorter. The leaf **private key** PEM is the second tuple element
        /// and is NEVER logged.
        #[message(ctx)]
        pub fn get_cert_pair(
            &self,
            ctx: &mut Context<Self, DelegatedReply<CertPairReply>>,
            name: String,
            min_validity: Option<core::time::Duration>,
        ) -> DelegatedReply<CertPairReply> {
            let (deleg, replier) = ctx.reply_sender();

            if let Some(replier) = replier {
                *self.cert_keys.write().unwrap_or_else(|e| e.into_inner()) =
                    self.handoff.keys().clone();
                let cache = Arc::clone(&self.cert_cache);
                let issuer = AcmeSetDnsIssuer {
                    config: self.params.config.clone(),
                    keys: Arc::clone(&self.cert_keys),
                    scope: self.cert_scope.subscribe(),
                };
                self.spawn_request(replier, async move {
                    let bundle = issuer.get_or_issue(&cache, &name, min_validity).await?;
                    Ok((bundle.cert_chain_pem, bundle.key_pem))
                });
            }

            deleg
        }
    }
}

/// Build and sign a genesis `Checkpoint` AUM for a new Tailnet Lock trusting this node's
/// network-lock key, with fresh random 128-bit `(state_id1, state_id2)` (Go
/// `ipn/ipnlocal/tailnet-lock.go:720-734`) so re-initializing a lock after a local disable never
/// collides with the old authority's disallowed state ID.
#[cfg(test)]
fn build_genesis_aum(
    keys: &ts_keys::NodeState,
    disablement_secret: &[u8],
) -> Result<ts_tka::Aum, TkaSyncError> {
    let nl_public = keys.network_lock_keys.public.to_bytes().to_vec();
    let genesis_key = ts_tka::AumKey {
        kind: ts_tka::KeyKind::Ed25519,
        votes: 1,
        public: nl_public,
        meta: Vec::new(),
    };
    let dvalue = ts_tka::disablement_value(disablement_secret).to_vec();
    let mut genesis = ts_tka::Aum::new_genesis_checkpoint(vec![genesis_key], vec![dvalue])
        // A malformed genesis is a local construction bug, not a transient RPC failure — surface it as a
        // coarse internal error rather than NetworkError (which would invite a pointless retry).
        .map_err(|_| TkaSyncError::Internal(ts_control::TkaSyncInternalErrorKind::SerDe))?;
    let entropy: [u8; 16] = rand::random();
    if let Some(state) = genesis.state.as_mut() {
        state.state_id1 = u64::from_le_bytes(entropy[..8].try_into().unwrap_or([0; 8]));
        state.state_id2 = u64::from_le_bytes(entropy[8..].try_into().unwrap_or([0; 8]));
    }
    genesis.sign(&keys.network_lock_keys.private.signing_key());
    Ok(genesis)
}

/// The `tka_init` body (the genesis-build + two-phase init/begin→init/finish choreography),
/// factored out of the actor handler so it runs in the spawned task. See [`ControlRunner::tka_init`].
///
/// Builds a genesis trusting this node's network-lock key (votes 1) and storing one
/// DisablementValue = `disablement_value(secret)`, signs every node returned in `NeedSignatures`,
/// and leaves `SupportDisablement` empty so the operator's secret never leaves the node.
async fn tka_init_run(
    config: &ts_control::Config,
    keys: &ts_keys::NodeState,
    disablement_secret: Vec<u8>,
) -> Result<(), TkaSyncError> {
    crate::tka_sync::tka_init_default_via(
        keys,
        &disablement_secret,
        |begin_req| {
            tka_init_begin(
                &config.server_url,
                keys,
                begin_req,
                config.allow_http_key_fetch,
            )
        },
        |finish_req| {
            tka_init_finish(
                &config.server_url,
                keys,
                finish_req,
                config.allow_http_key_fetch,
            )
        },
    )
    .await
}

/// [`ts_control::CertIssuer`] backed by the ACME DNS-01 engine and this node's `POST /machine/set-dns`
/// RPC (`acme` feature). Reads the latest node keys on every issuance so key rotations are picked up
/// by background renewals.
#[cfg(feature = "acme")]
struct AcmeSetDnsIssuer {
    config: ts_control::Config,
    keys: Arc<std::sync::RwLock<Arc<ts_keys::NodeState>>>,
    /// What this runtime may hold, so its renewal loop leaves another runtime's domains in a
    /// shared cache alone.
    scope: watch::Receiver<CertScope>,
}

/// The names control lets this node hold a certificate for, both facts from the same netmap.
#[cfg(feature = "acme")]
#[derive(Debug, Default, PartialEq, Eq)]
struct CertScope {
    /// Whether there is a netmap, from control or from the cache of the last run.
    netmap: bool,
    /// Whether control sent it in this run.
    live: bool,
    /// Control's `CertDomains`.
    domains: Vec<String>,
    /// Whether the self node has `dns-subdomain-resolve`, which a wildcard needs.
    wildcards: bool,
}

#[cfg(feature = "acme")]
impl CertScope {
    /// The scope of a netmap with this self node and these `CertDomains`.
    fn new(self_node: Option<&Node>, domains: Vec<String>, live: bool) -> Self {
        Self {
            netmap: self_node.is_some(),
            live,
            domains,
            wildcards: self_node.is_some_and(Node::resolves_subdomains),
        }
    }
}

#[cfg(feature = "acme")]
impl AcmeSetDnsIssuer {
    /// Fail while no netmap has come. Without this, every name would be refused as one that is not
    /// this node's.
    fn check_netmap(&self) -> Result<(), ts_control::CertError> {
        if self.scope.borrow().netmap {
            Ok(())
        } else {
            Err(ts_control::CertError::NoNetmap)
        }
    }

    /// The certificate of `name` from `cache`, or a new one.
    ///
    /// A name that is not in the netmap of the last run can be new. So before control has answered, that
    /// is [`NoNetmap`](ts_control::CertError::NoNetmap) and not the final answer.
    async fn get_or_issue(
        &self,
        cache: &ts_control::CertCache,
        name: &str,
        min_validity: Option<core::time::Duration>,
    ) -> Result<ts_control::CertBundle, ts_control::CertError> {
        self.check_netmap()?;
        let live = self.scope.borrow().live;
        match cache.get_or_issue(name, min_validity, self).await {
            Err(ts_control::CertError::NotCertDomain(_)) if !live => {
                Err(ts_control::CertError::NoNetmap)
            }
            result => result,
        }
    }
}

#[cfg(feature = "acme")]
type CertFuture<'a, T> =
    core::pin::Pin<Box<dyn Future<Output = Result<T, ts_control::CertError>> + Send + 'a>>;

#[cfg(feature = "acme")]
impl AcmeSetDnsIssuer {
    /// Order a certificate for `domain`, in the place of the one with the ID `replaces`.
    fn order(
        &self,
        domain: &str,
        replaces: Option<&str>,
    ) -> CertFuture<'_, ts_control::CertBundle> {
        let (domain, replaces) = (domain.to_string(), replaces.map(str::to_owned));
        Box::pin(async move {
            // An order needs control for its TXT record. Before control has answered, it could only fail, and
            // count for the limits of the CA. A stored certificate needs no order.
            if !self.scope.borrow().live {
                return Err(ts_control::CertError::NoNetmap);
            }
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner()).clone();
            let replaces = replaces.as_deref();
            let issued = issue_cert_pair_inner(&self.config, &keys, &domain, replaces).await?;
            Ok(ts_control::CertBundle::from(issued))
        })
    }
}

#[cfg(feature = "acme")]
impl ts_control::CertIssuer for AcmeSetDnsIssuer {
    fn issue(&self, domain: &str) -> CertFuture<'_, ts_control::CertBundle> {
        self.order(domain, None)
    }

    fn renew(&self, domain: &str, replaces: &str) -> CertFuture<'_, ts_control::CertBundle> {
        self.order(domain, Some(replaces))
    }

    fn renewal_info(&self, cert_id: &str) -> CertFuture<'_, Option<ts_control::RenewalInfo>> {
        let cert_id = cert_id.to_string();
        Box::pin(async move { ts_control::acme::renewal_info(&acme_directory()?, &cert_id).await })
    }

    /// A domain control lists in this node's `CertDomains`, or the wildcard over one while the node
    /// has `dns-subdomain-resolve` (Go checks a name against them before it issues,
    /// `resolveCertDomain`, `feature/acme/cert.go:736-774`).
    fn owns(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let scope = self.scope.borrow();
        let base = match domain.strip_prefix("*.") {
            Some(_) if !scope.wildcards => return false,
            Some(base) => base,
            None => &domain,
        };
        scope
            .domains
            .iter()
            .any(|d| d.trim_end_matches('.').eq_ignore_ascii_case(base))
    }
}

/// The issuer of the renewal loop. It owns no name before control has answered. A renewal could only
/// fail until then, and the wait after that failure would still delay it once control is there.
/// Lookups and handshakes use [`AcmeSetDnsIssuer`], so they get a stored certificate meanwhile.
#[cfg(feature = "acme")]
struct RenewalIssuer(AcmeSetDnsIssuer);

#[cfg(feature = "acme")]
impl ts_control::CertIssuer for RenewalIssuer {
    fn issue(&self, domain: &str) -> CertFuture<'_, ts_control::CertBundle> {
        self.0.issue(domain)
    }

    fn renew(&self, domain: &str, replaces: &str) -> CertFuture<'_, ts_control::CertBundle> {
        self.0.renew(domain, replaces)
    }

    fn renewal_info(&self, cert_id: &str) -> CertFuture<'_, Option<ts_control::RenewalInfo>> {
        self.0.renewal_info(cert_id)
    }

    fn owns(&self, domain: &str) -> bool {
        self.0.scope.borrow().live && self.0.owns(domain)
    }
}

/// The directory of the CA that this node orders from.
#[cfg(all(feature = "acme", not(test)))]
const ACME_DIRECTORY: &str = ts_control::acme::LETS_ENCRYPT_PRODUCTION_DIRECTORY;

/// A closed port of this host, so that no test of this crate can reach a real CA, also by mistake.
#[cfg(all(feature = "acme", test))]
const ACME_DIRECTORY: &str = "https://127.0.0.1:1/directory";

#[cfg(all(feature = "acme", test))]
tokio::task_local! {
    /// The fake CA of one test on this host, in the place of [`ACME_DIRECTORY`].
    static FAKE_CA: url::Url;
}

#[cfg(feature = "acme")]
fn acme_directory() -> Result<url::Url, ts_control::CertError> {
    #[cfg(test)]
    if let Ok(directory) = FAKE_CA.try_with(Clone::clone) {
        return Ok(directory);
    }
    ACME_DIRECTORY.parse().map_err(|e| {
        ts_control::CertError::Acme(format!("parsing Let's Encrypt directory URL: {e}"))
    })
}

/// Shared issuance core for [`AcmeSetDnsIssuer`]: load (or generate) the
/// ACME account key, target Let's Encrypt production, and run one DNS-01 issuance, returning the
/// full [`IssuedCert`](ts_control::acme::IssuedCert) so each caller projects out what it needs (one
/// ACME order, two consumers).
///
/// Reuses the persisted [`ts_keys::NodeState::acme_account_key`] (PKCS#8 DER) when present so the
/// same Let's Encrypt account survives renewals; otherwise takes the key of the certificate cache
/// ([`ts_control::CertCache::account_key`]), which is in [`ts_control::Config::cert_dir`] if that is
/// set. It is not copied from one place to the other. Always targets Let's
/// Encrypt production ([`ts_control::acme::LETS_ENCRYPT_PRODUCTION_DIRECTORY`]). Never logs the leaf
/// private key.
#[cfg(feature = "acme")]
async fn issue_cert_pair_inner(
    config: &ts_control::Config,
    keys: &ts_keys::NodeState,
    name: &str,
    replaces: Option<&str>,
) -> Result<ts_control::acme::IssuedCert, ts_control::CertError> {
    let account_key = match (keys.acme_account_key.as_deref(), &config.cert_cache) {
        (Some(der), _) => ts_control::acme::AcmeAccountKey::from_pkcs8(der)?,
        (None, Some(cache)) => cache.account_key().await?,
        // Not in a running node: its control runner sets the cache.
        (None, None) => ts_control::acme::AcmeAccountKey::generate()?.0,
    };
    let directory = acme_directory()?;
    ts_control::renew_cert_pair_via_setdns(config, keys, name, replaces, &account_key, &directory)
        .await
}

/// Read what an earlier run left on disk, in the order enforcement needs: open the stored
/// Tailnet-Lock chain, put it in the peer tracker's enforcement cell ([`enforce_stored_chain`]),
/// then publish the cached netmap, if this node has one, onto the netmap bus
/// ([`replay_netmap_cache`]). Start-up and its test run this one function, so the replayed peers
/// are always admitted under the stored chain. Returns the opened chain and the restored home
/// region.
///
/// The cold-start half of the netmap cache (Go `nodecap.CacheNetworkMaps`). `cache` is the cache
/// in [`Config::netmap_cache_dir`](ts_control::Config::netmap_cache_dir) — `None` means the
/// embedder configured no storage, so there is nothing to replay — and whatever is there is decoded
/// with the same decoder the live map poll uses. The chain is opened even without a cache, so a
/// verified chain enforces from the first netmap on, cached or live.
///
/// The read is deliberately **not** gated on the node attributes. Nothing is ever written without
/// the grant, so the presence of a cache is itself the record that control asked for one (Go makes
/// the same argument: at this point in start-up the client has not spoken to control yet, so the
/// grant is not knowable). If the grant has since been withdrawn, the first netmap of this session
/// says so and the cache is discarded then.
///
/// **Peers cached under Tailnet Lock are filtered, not withheld.** Go replays its cached map through
/// `tkaFilterNetmapLocked`, which it can do at cold start because its TKA authority is persisted on
/// disk; the peers that hold a valid signature survive and are dialed. This port persists the same
/// authority next to the cached netmap (see [`load_cached_netmap`]) and runs the same filter over the
/// cached peers. With no persisted authority to run it with — a cache written before this node ever
/// completed a TKA sync — the peers are withheld and control's first netmap brings them back moments
/// later, behind a synced authority.
///
/// The bus has no replay, so this reaches only subscribers already registered. Every netmap
/// subscriber is spawned by `Runtime::spawn` before the control runner and registers from its own
/// `on_start` with no I/O in the way, while this path awaits a file read first — so in practice the
/// subscribers are there. A subscriber that is not simply misses the head start and is brought
/// current by control's first netmap, which is exactly the behaviour of a node with no cache.
///
/// The cached self node also records the home DERP region this node last used. It becomes the home
/// region now, before control answers, so peers that last saw this node there can still reach it
/// (Go `ForceSetNearestDERP(cachedHome)` on a cached netmap, `ipn/ipnlocal/local.go:2172-2184`).
/// Only the relay is pointed at it: the latency history is left empty, so the first measurement
/// after control connects picks a home on its own, as Go's netcheck does. The netmap cache writer
/// takes that region.
async fn open_stored_state(
    store: TkaChainStore,
    cache: Option<&ts_control::NetmapCache>,
    env: &crate::Env,
    home_region: &watch::Sender<Option<ts_derp::RegionId>>,
    tka_cell: &watch::Sender<Option<Arc<ts_tka::Authority>>>,
) -> (TkaAuthority, Replayed) {
    let authority = TkaAuthority::open(store).await;
    enforce_stored_chain(authority.chain(), tka_cell);
    let replayed = match cache {
        Some(cache) => replay_netmap_cache(cache, authority.chain(), env, home_region).await,
        None => Replayed::default(),
    };
    (authority, replayed)
}

/// What a cold start's replay of the netmap cache left behind.
#[derive(Default)]
struct Replayed {
    /// The home DERP region the cache recorded and the relay now uses.
    home: Option<ts_derp::RegionId>,
    /// The cached self node and when the self-expiry timer judges it, if the replay found it live.
    deadline: Option<(Arc<Node>, chrono::DateTime<chrono::Utc>)>,
    /// The tracker holds a block for the cached self: it was already expired at replay, or
    /// start-up published the block for its deadline while it waited for registration.
    blocked: bool,
    /// The certificate names of the cached map, if the replay found its self node live.
    #[cfg(feature = "acme")]
    cert_scope: CertScope,
}

/// The netmap half of [`open_stored_state`]: publish the cached netmap, filtered under `chain`,
/// and restore the cached home region.
async fn replay_netmap_cache(
    cache: &ts_control::NetmapCache,
    chain: &ChainState,
    env: &crate::Env,
    home_region: &watch::Sender<Option<ts_derp::RegionId>>,
) -> Replayed {
    let Some((update, legacy)) = load_cached_netmap(cache, chain, env.keys.node_keys.public).await
    else {
        return Replayed::default();
    };

    let peers = match update.peer_update.as_ref() {
        Some(ts_control::PeerUpdate::Full(peers)) => peers.len(),
        _ => 0,
    };
    tracing::info!(peers, "replaying cached netmap on cold start");

    // The same vouched frame, as the map the peer tracker installs (Go's cached `setNetMapLocked`):
    // the tracker learns the self node and profiles even when a key mismatch withheld the peers.
    let self_node = update.node.clone().map(Arc::new);
    let derp_map = cache.load_derp_map().await;
    let mismatched = legacy.cached_key_mismatch;
    let install = Install {
        epoch: Epoch::initial(),
        open: SessionOpen::Fresh,
        map: Arc::new(ts_control::FoldedMap {
            self_node: self_node.clone(),
            peers: match update.peer_update.as_ref() {
                Some(ts_control::PeerUpdate::Full(rows)) => Arc::new(
                    rows.iter()
                        .map(|row| (row.id, Arc::new(row.clone())))
                        .collect(),
                ),
                _ => Default::default(),
            },
            user_profiles: Arc::new(
                update
                    .user_profiles
                    .iter()
                    .map(|profile| (profile.id, Arc::new(profile.clone())))
                    .collect(),
            ),
            derp_map: derp_map.clone(),
            ..ts_control::FoldedMap::default()
        }),
        cache_ack: None,
        legacy,
        blocked: false,
        update: None,
    };

    // The cache's own clock decides, as the first live map's self node would: an expired cached
    // self withdraws the cached peers too, until a live map says otherwise. Another key's self
    // node is metadata only.
    let now = local_now();
    let current = self_node.filter(|_| !mismatched);
    let blocked = current
        .as_deref()
        .is_some_and(|node| node.key_expired_at_unix(now.timestamp()));
    // The certificate names count before control answers, as in Go, whose cached map goes through
    // `setControlClientStatusLocked` (`ipn/ipnlocal/local.go:3424-3440`). Go also accepts the names
    // of an expired self node. Here they wait for a live map, as the tunnel does.
    #[cfg(feature = "acme")]
    let cert_scope = match current.as_deref().filter(|_| !blocked) {
        Some(node) => CertScope::new(
            Some(node),
            update
                .dns_config
                .as_ref()
                .map(|dns| dns.cert_domains.clone())
                .unwrap_or_default(),
            false,
        ),
        None => CertScope::default(),
    };
    let deadline = current.and_then(|node| expiry_deadline(node, now));
    if !publish_map(env, Arc::new(update), install, blocked).await {
        return Replayed::default();
    }
    env.derp_map.send_replace(derp_map);

    let home = cache.load_home_derp().await;
    if let Some(home) = home {
        tracing::info!(region_id = %home, "restoring the cached home DERP region");
        home_region.send_replace(Some(home));
    }
    Replayed {
        home,
        deadline,
        blocked,
        #[cfg(feature = "acme")]
        cert_scope,
    }
}

/// The bus side of a logout: clear the DERP map and publish [`Reset`] for the new `epoch`, and only
/// then run `finish`, the stop of the old epoch's authority task, which may wait on a chain write.
/// The tracker withdraws the old session's peers at the `Reset`, so neither they nor the map
/// ([`crate::Runtime::derp_map`]) stay for as long as the task takes to end. Go resets the netmap
/// with the profile (`ipn/ipnlocal/local.go:8859-8866`); disabling Tailnet Lock locally keeps it
/// (`ipn/ipnlocal/tailnet-lock.go:813-834`), so the stop itself does not clear it.
async fn end_epoch(env: &crate::Env, epoch: Epoch, finish: impl Future<Output = ()>) {
    env.derp_map.send_replace(None);
    if let Err(e) = env.publish(Reset { epoch }).await {
        tracing::error!(error = %e, "publishing the end of the control epoch");
    }
    finish.await;
}

/// Put the chain start-up opened into the peer tracker's enforcement cell, before the cached
/// netmap is replayed, so the replay's peers are admitted under it.
fn enforce_stored_chain(chain: &ChainState, cell: &watch::Sender<Option<Arc<ts_tka::Authority>>>) {
    match chain {
        ChainState::Verified(synced) => {
            tracing::info!("enforcing the tailnet-lock chain stored by an earlier run");
            cell.send_replace(Some(synced.authority.clone()));
        }
        // Go's failed bootstrap: `b.tka` stays nil until a sync verifies a chain, and a live map
        // that reports the lock on waits for that sync ([`MapHold`]); the design's stronger
        // `Unknown` admission is optional and not applied. The chain vouches for no cached peer
        // and stays stored.
        ChainState::Unverifiable => tracing::warn!(
            "the stored tailnet-lock chain cannot be verified; enforcing nothing until a sync \
             verifies one"
        ),
        ChainState::None => {}
    }
}

/// Start enforcing `authority`: try to invalidate the netmap cache, then publish it to the peer
/// tracker's enforcement cell, whether or not the removal succeeded.
///
/// The authority may reject peers the cache on disk holds, and the tracker evicts them as soon as
/// it reads the cell. The tracker can tell the cache only through the acknowledgement of a live
/// update it installed, and on a cold start it may have none yet: the peers came from the cache,
/// and the first live update can still be on its way when the sync lands, because the cell and the
/// netmap bus are not ordered. A cache written before the lock was on is replayed without a lock
/// check, so it would bring the evicted peer back on the next cold start. Removing it first, before
/// any peer is evicted, leaves nothing to replay; the next installed update, or the tracker's report
/// of the peers it kept, writes it again. A removal that fails is logged and does not hold the
/// authority back: the next operation that discards tries it again, and until then a cold start's
/// check against the stored chain ([`load_cached_netmap`]) withholds cached peers the chain does
/// not vouch for (GeiserX #723). The chain is not touched (GeiserX #725). (Go has no window here:
/// it syncs the authority, filters the netmap and writes the cache in one
/// `setControlClientStatusLocked` call, `ipn/ipnlocal/local.go:2106-2131` and `:7907-7928`).
pub(crate) async fn enforce_tka_authority(
    cache: Option<&ts_control::NetmapCacheWriter>,
    cell: &watch::Sender<Option<Arc<ts_tka::Authority>>>,
    authority: Arc<ts_tka::Authority>,
) {
    if let Some(cache) = cache {
        cache.invalidate_peers().await;
    }
    cell.send_replace(Some(authority));
}

/// Make the change the authority asks for in the peer tracker's enforcement cell: a verified chain
/// is enforced ([`enforce_tka_authority`]), and a verified disablement clears the cell (Go
/// `tkaApplyDisablementLocked` sets `b.tka = nil`), so the tracker judges its installed map
/// again with no authority.
pub(crate) async fn publish_authority_change(
    cache: Option<&ts_control::NetmapCacheWriter>,
    cell: &watch::Sender<Option<Arc<ts_tka::Authority>>>,
    change: AuthorityChange,
) {
    match change {
        AuthorityChange::Enforce(authority) => enforce_tka_authority(cache, cell, authority).await,
        AuthorityChange::Disable => {
            cell.send_replace(None);
        }
    }
}

/// Spawn the authority task for `kind` on `authority`; its result returns to `runner` via the
/// [`TkaSynced`] self-message.
fn start_tka_task(
    authority: &mut TkaAuthority,
    config: &ts_control::Config,
    keys: Arc<ts_keys::NodeState>,
    kind: SyncKind,
    runner: ActorRef<ControlRunner>,
) {
    let config = config.clone();
    authority.start(
        kind,
        move |current| run_tka_sync(config, keys, current, kind),
        move |result, generation| report_tka_synced(runner, TkaSynced { result, generation }),
    );
}

/// Take control's lock status from one map ([`TkaAuthority::on_lock`]): publish the change it
/// returns (a held disablement, once control reports the lock off), then `start` the task it asks
/// for. This is all of [`ControlRunner::maybe_sync_tka`] but the actor, so a test can drive it.
pub(crate) async fn take_lock_status(
    authority: &mut TkaAuthority,
    cache: Option<&ts_control::NetmapCacheWriter>,
    cell: &watch::Sender<Option<Arc<ts_tka::Authority>>>,
    lock: Option<&TkaStatus>,
    start: impl FnOnce(&mut TkaAuthority, SyncKind),
) {
    let (change, kind) = authority.on_lock(lock);
    if let Some(change) = change {
        publish_authority_change(cache, cell, change).await;
    }
    if let Some(kind) = kind {
        start(authority, kind);
    }
}

/// Adopt an authority task's result ([`TkaAuthority::accept`]): publish the change it returns,
/// then publish the change and `start` the task that the lock status of a map that arrived while
/// it ran needs ([`TkaAuthority::after_task`]). Returns the authority it newly enforces, if any.
/// This is all of [`ControlRunner::apply_tka_synced`] but the actor, the held maps
/// ([`MapHold::take_task_result`]) and the self check, so a test can drive it.
pub(crate) async fn take_task_result(
    authority: &mut TkaAuthority,
    cache: Option<&ts_control::NetmapCacheWriter>,
    cell: &watch::Sender<Option<Arc<ts_tka::Authority>>>,
    result: crate::tka_chain::SyncResult,
    generation: u64,
    start: impl FnOnce(&mut TkaAuthority, SyncKind),
) -> Option<Arc<ts_tka::Authority>> {
    let change = authority.accept(result, generation);
    let enforced = match &change {
        Some(AuthorityChange::Enforce(enforced)) => Some(enforced.clone()),
        _ => None,
    };
    if let Some(change) = change {
        publish_authority_change(cache, cell, change).await;
    }
    let (change, kind) = authority.after_task();
    if let Some(change) = change {
        publish_authority_change(cache, cell, change).await;
    }
    if let Some(kind) = kind {
        start(authority, kind);
    }
    enforced
}

/// The maps that wait for the first chain of a lock control reports on (GeiserX #752).
///
/// Go runs `tkaSyncIfNeeded` before it filters a map (`ipn/ipnlocal/local.go:2107`, `:2131`), so
/// the map that turns the lock on is filtered by the chain its sync bootstraps. Here the sync runs
/// as a task off the actor thread ([`TkaAuthority::start`]), so the map stream and its keep-alives
/// never wait on control's TKA round trips. Instead, while no chain is in force and a lock-on sync
/// runs, the runner holds the maps it would publish, in order, and publishes them when that sync
/// ends: under the chain it committed, or with no check if it committed none. The second matches
/// Go when its bootstrap fails or control returns no genesis: `b.tka` stays nil, so
/// `tkaFilterNetmapLocked` returns early (`ipn/ipnlocal/tailnet-lock.go:189-197`). When the
/// bootstrap verifies and a later step of the sync fails, Go has already set `b.tka` to the
/// genesis chain (`:578`, before `tkaSyncLocked` at `:423-426`) and filters the map with it, so
/// [`sync_tka`](crate::tka_sync::sync_tka) returns the genesis chain then and it is committed
/// (GeiserX #781).
/// Each round trip of the sync times out, so a map waits for one sync at most. A chain already in
/// force filters each map as it comes, and a logout drops the held maps with their session.
///
/// The map stream keeps running meanwhile, so the hold merges each map into the one held before
/// it ([`compat::merge`](crate::compat::merge) for the update, [`Install::merged_with`] for the
/// install), as Go's status queue keeps only the newer of two netmaps (`canSkipStatus`,
/// `control/controlclient/auto.go:797-835`) while its `SetControlClientStatus` waits for the sync.
/// A long sync on a large tailnet then holds one peer set, not one per frame. Maps the merge
/// refuses, or of different epochs, are held beside the others. Unlike Go, the hold merges even
/// when control sets `DisableSkipStatusQueue` (the client's outbox honours that knob): the merged
/// update leaves the subscribers where the held ones in turn would.
///
/// Each map carries its own folded self node key. Once the map is sent, in the one send path that
/// immediate and released maps share, the engine takes the latest `Persist` key if that is the
/// map's self key ([`KeyHandoff::apply`](crate::key_handoff::KeyHandoff::apply)), as Go's
/// `authReconfig` does for each netmap. A failed handoff does not stop the maps released after it,
/// and a map that is held, dropped by a logout or refused by the bus hands off nothing. Maps merged
/// while held keep the later map's self key.
pub(crate) struct MapHold {
    env: crate::Env,
    held: Vec<HeldMap>,
    /// How many maps the held entries stand for, for the log.
    held_maps: usize,
    /// The backend's [`blocked`](Backend::blocked) when the runner last handed the hold a map or a
    /// sync result: the verdict each map is stamped with as it is sent, held or not.
    pub(crate) blocked: bool,
}

/// One map the runner publishes: its legacy update and the [`Install`] the peer tracker takes it
/// from, which [`publish_map`] sends as a pair, and the self node key of its folded map, which the
/// engine takes once the pair is sent. Entries are never coalesced beyond a merge of all three,
/// so each keeps its own epoch and acknowledgement; a merge keeps the later map's key.
pub(crate) struct HeldMap {
    pub(crate) update: Arc<StateUpdate>,
    pub(crate) install: Install,
    pub(crate) self_key: Option<ts_keys::NodePublicKey>,
}

#[cfg(test)]
impl From<(Arc<StateUpdate>, Install)> for HeldMap {
    fn from((update, install): (Arc<StateUpdate>, Install)) -> Self {
        Self {
            update,
            install,
            self_key: None,
        }
    }
}

impl MapHold {
    /// A hold that publishes to `env`'s bus.
    pub(crate) fn new(env: crate::Env) -> Self {
        Self {
            env,
            held: Vec::new(),
            held_maps: 0,
            blocked: false,
        }
    }

    /// Take one map: its lock status first ([`take_lock_status`], which may `start` the sync),
    /// then its update ([`publish`](Self::publish)). The order is the guard: the map that turns
    /// the lock on starts the sync it then waits for. This is all of
    /// [`ControlRunner::maybe_sync_tka`] but the actor, so a test can drive it.
    pub(crate) async fn take_map(
        &mut self,
        authority: &mut TkaAuthority,
        cache: Option<&ts_control::NetmapCacheWriter>,
        cell: &watch::Sender<Option<Arc<ts_tka::Authority>>>,
        lock: Option<&TkaStatus>,
        (update, install): (Arc<StateUpdate>, Install),
        self_key: Option<ts_keys::NodePublicKey>,
        engine: Option<&mut crate::key_handoff::KeyHandoff>,
        start: impl FnOnce(&mut TkaAuthority, SyncKind),
    ) {
        take_lock_status(authority, cache, cell, lock, start).await;
        self.publish(
            authority,
            cell,
            HeldMap {
                update,
                install,
                self_key,
            },
            engine,
        )
        .await;
    }

    /// Publish one map, after the maps held before it, or hold it while no chain is in force
    /// (`cell` is empty) and `authority` runs a lock-on sync.
    async fn publish(
        &mut self,
        authority: &TkaAuthority,
        cell: &watch::Sender<Option<Arc<ts_tka::Authority>>>,
        map: HeldMap,
        mut engine: Option<&mut crate::key_handoff::KeyHandoff>,
    ) {
        if cell.borrow().is_none() && authority.syncs_lock() {
            if self.held.is_empty() {
                tracing::info!(
                    "control reports the tailnet lock on and no chain is in force; holding the \
                     netmap until the lock's sync ends"
                );
            }
            self.hold(map);
            return;
        }
        // Defensive: maps are held only while a lock-on sync runs with no chain in force, and the
        // end of that sync releases them, so nothing is held here today. If something ever is, it
        // goes out before this newer map, never after it.
        self.release(engine.as_deref_mut()).await;
        self.send(map, engine).await;
    }

    /// Adopt an authority task's result ([`take_task_result`]), then publish the maps held for the
    /// sync the task ran, under the chain it committed or with none. The late result of a stopped
    /// task ends no sync: the maps held then wait for the sync that runs now. This is all of
    /// [`ControlRunner::apply_tka_synced`] but the actor and the self check, so a test can drive
    /// it.
    pub(crate) async fn take_task_result(
        &mut self,
        authority: &mut TkaAuthority,
        cache: Option<&ts_control::NetmapCacheWriter>,
        cell: &watch::Sender<Option<Arc<ts_tka::Authority>>>,
        result: crate::tka_chain::SyncResult,
        generation: u64,
        engine: Option<&mut crate::key_handoff::KeyHandoff>,
        start: impl FnOnce(&mut TkaAuthority, SyncKind),
    ) -> Option<Arc<ts_tka::Authority>> {
        let ends_sync = authority.ends_task(generation);
        let enforced = take_task_result(authority, cache, cell, result, generation, start).await;
        if ends_sync {
            self.release(engine).await;
        }
        enforced
    }

    /// Stop the running authority task and join it ([`TkaAuthority::finish`]), publish the
    /// change it returns (a chain it committed before it stopped), then drop the held maps: a
    /// logout ended their session. This is all of [`ControlRunner::finish_tka_task`] but the
    /// actor, so a test can drive it.
    pub(crate) async fn finish(
        &mut self,
        authority: &mut TkaAuthority,
        cache: Option<&ts_control::NetmapCacheWriter>,
        cell: &watch::Sender<Option<Arc<ts_tka::Authority>>>,
    ) {
        if let Some(change) = authority.finish().await {
            publish_authority_change(cache, cell, change).await;
        }
        self.held.clear();
        self.held_maps = 0;
    }

    /// Hold `map` after the held ones, merged into the last of them when it can be: both halves
    /// merge, or neither does. A merged map keeps the later map's self key; a refused merge or an
    /// epoch split keeps each map's own.
    fn hold(&mut self, map: HeldMap) {
        self.held_maps += 1;
        let Some(last) = self.held.pop() else {
            self.held.push(map);
            return;
        };
        if last.install.epoch != map.install.epoch {
            self.held.extend([last, map]);
            return;
        }
        let rewrap = |update: Result<StateUpdate, Arc<StateUpdate>>| {
            update.map_or_else(|shared| shared, Arc::new)
        };
        let (earlier, later) = (last.install, map.install);
        let (earlier_key, later_key) = (last.self_key, map.self_key);
        // Both are owned here: the runner hands each map over and keeps no copy.
        match (Arc::try_unwrap(last.update), Arc::try_unwrap(map.update)) {
            (Ok(first), Ok(second)) => match crate::compat::merge(first, second) {
                Ok(merged) => {
                    let install = earlier.merged_with(later, &merged);
                    let update = Arc::new(merged);
                    self.held.push(HeldMap {
                        update,
                        install,
                        self_key: later_key,
                    });
                }
                Err((first, second)) => self.held.extend([
                    HeldMap {
                        update: Arc::new(first),
                        install: earlier,
                        self_key: earlier_key,
                    },
                    HeldMap {
                        update: Arc::new(second),
                        install: later,
                        self_key: later_key,
                    },
                ]),
            },
            (first, second) => self.held.extend([
                HeldMap {
                    update: rewrap(first),
                    install: earlier,
                    self_key: earlier_key,
                },
                HeldMap {
                    update: rewrap(second),
                    install: later,
                    self_key: later_key,
                },
            ]),
        }
    }

    /// Publish the held maps, in the order they arrived.
    async fn release(&mut self, mut engine: Option<&mut crate::key_handoff::KeyHandoff>) {
        if !self.held.is_empty() {
            tracing::info!(
                maps = self.held_maps,
                updates = self.held.len(),
                "the tailnet lock's sync ended; publishing the netmaps held for it"
            );
        }
        self.held_maps = 0;
        for map in core::mem::take(&mut self.held) {
            self.send(map, engine.as_deref_mut()).await;
        }
    }

    /// Publish one map as the runner does ([`publish_map`]), the one place a map is sent. Only a
    /// map the bus took in full hands its self key to the engine, at once, in the order the maps
    /// are sent. Whether the broker took both halves.
    async fn send(
        &mut self,
        HeldMap {
            update,
            install,
            self_key,
        }: HeldMap,
        engine: Option<&mut crate::key_handoff::KeyHandoff>,
    ) -> bool {
        let next = install.map.derp_map.clone();
        // Region changes already trigger a probe. A score-only update is absent
        // from the legacy projection but can still change the preferred region.
        fn scores(
            map: &ts_control::FoldedDerpMap,
        ) -> Option<&std::collections::BTreeMap<ts_derp::RegionId, f64>> {
            map.home_params.as_ref()?.region_score.as_ref()
        }
        let refresh = update.derp.is_none()
            && self.env.derp_map.borrow().as_deref().and_then(scores)
                != next.as_deref().and_then(scores);
        if !publish_map(&self.env, update, install, self.blocked).await {
            return false;
        }
        // Scores become effective only when both halves of their map reach the bus.
        self.env.derp_map.send_replace(next);
        if let Some(engine) = engine {
            engine.apply(self_key).await;
        }
        if refresh && let Err(e) = self.env.publish(crate::derp_latency::MeasureNow).await {
            tracing::warn!(error = %e, "requesting DERP measurement after score change");
        }
        true
    }
}

/// Read the cached netmap and decide whether its peers may be replayed, with the chain this run
/// opened at start-up — the whole of the cold-start decision, with no actor state in it so it can be
/// tested directly.
///
/// The decision here is a gate, not an admission. Peers that pass it go to the peer tracker whole,
/// and the tracker runs the one admission every map gets: expiry first, then the Tailnet-Lock pass
/// (Go `tkaFilterNetmapLocked`) under the authority start-up put in its cell, which is this
/// chain's. So a cached successor that expired while the node was off is key-broken before its
/// rotation details are read, and cannot evict the predecessor it names (design F2a-1; the
/// replay used to run the lock pass over the raw rows first).
///
/// A netmap cached while the lock was **off** replays whole when no chain is stored: there is
/// nothing to enforce (Go's `tkaFilterNetmapLocked` returns early on `b.tka == nil`). Otherwise
/// the peers pass only when the cached frame says the lock was on and the verified chain is at
/// the head that frame recorded ([`vouch_cached_peers`]); a chain beside a lock-off netmap, a
/// chain that does not verify, and a chain at another head withhold every cached peer until
/// control's first netmap. These are conservative gates kept from before the chain store: Go
/// replays its cached map under whatever authority it opened.
///
/// A cached peer list that repeats a node ID is ambiguous: the folded map keeps one row per ID, so
/// replaying it would keep whichever row came last, which the cache's order does not vouch for.
/// Such a list withholds every cached peer (with a warning) until control's first netmap.
///
/// A cache with no self node withholds its peers too: the tracker's backend installs no map without one.
///
/// The chain is safe to enforce with because it was re-verified from genesis when start-up opened
/// it, and it is read out of the same directory the netmap is, vetted as private to this user.
///
/// `boot_key` is the node key the node starts under, the last identity committed. Go hands the
/// engine a key only when its public half is the cached netmap's node key
/// (`ipn/ipnlocal/local.go:6486-6497`, `netmapcache.go:270-281`), so a cache written under another
/// key reaches no peer. Rust has no keyless engine, so the cached peers are withheld here; the self
/// node, DERP map and home region still replay. Tell the tracker why the peers are absent so
/// it does not infer a withdrawal from a map cached under another key.
pub(crate) async fn load_cached_netmap(
    cache: &ts_control::NetmapCache,
    chain: &ChainState,
    boot_key: ts_keys::NodePublicKey,
) -> Option<(StateUpdate, LegacyBits)> {
    let chain_on_disk = !matches!(chain, ChainState::None);
    let authority = chain.verified().map(|synced| synced.authority.as_ref());
    let mut update = cache
        .load_state_update_vouched(|tka, peers| vouch_cached_peers(authority, tka, peers))
        .await?;

    if peers_predate_the_lock(chain_on_disk, update.tka.as_ref()) {
        tracing::warn!(
            "a tailnet-lock chain is on disk beside a netmap cached with the lock off; withholding \
             its peers until control's first netmap"
        );
        update.peer_update = None;
        update.peer_patches.clear();
    }

    // The tracker installs a map only with a self node, so the peers of a cache that has none
    // would reach the legacy subscribers and no one else: they wait for control's first map.
    if update.node.is_none() && update.peer_update.is_some() {
        tracing::warn!(
            "the cached netmap has no self node; withholding its peers until control's first netmap"
        );
        update.peer_update = None;
        update.peer_patches.clear();
    }

    // A raw cache written before the cache stored folded maps could repeat a node ID in its
    // `Peers`. A map holds one row per ID and the old order of the rows is not kept, so which one
    // stood for the peer is not known: none is replayed, as when the chain cannot vouch for them,
    // and control's first map brings them back.
    if let Some(ts_control::PeerUpdate::Full(rows)) = update.peer_update.as_ref() {
        let ids: std::collections::HashSet<_> = rows.iter().map(|row| row.id).collect();
        if ids.len() != rows.len() {
            tracing::warn!(
                "the cached netmap lists a node ID twice; withholding its peers until control's \
                 first netmap"
            );
            update.peer_update = None;
            update.peer_patches.clear();
        }
    }

    let mismatched = update.node.as_ref().filter(|n| n.node_key != boot_key);
    if let Some(cached) = mismatched {
        tracing::warn!(
            cached = %cached.node_key,
            boot = %boot_key,
            "the cached netmap was written under another node key; withholding its peers until \
             control's first netmap"
        );
        update.peer_update = None;
        update.peer_patches.clear();
    }

    let legacy = LegacyBits {
        cached_key_mismatch: mismatched.is_some(),
        ..LegacyBits::of(&update)
    };
    Some((update, legacy))
}

/// The node key the replay tests boot under; their cached self nodes carry it as `"Key"`.
#[cfg(test)]
pub(crate) const BOOT_KEY: [u8; 32] = [1; 32];

/// [`load_cached_netmap`] with the chain a start-up opens from `cache`'s directory.
#[cfg(test)]
pub(crate) async fn replay_from_disk(cache: &ts_control::NetmapCache) -> Option<StateUpdate> {
    let chain = crate::tka_chain::read_chain(cache).await;
    load_cached_netmap(cache, &chain, BOOT_KEY.into())
        .await
        .map(|(update, _)| update)
}

/// Whether the cached peers were written with the lock off while a chain is stored: no lock judged
/// them when they were cached, and the chain may since have revoked one, so none of them is
/// replayed. The chain outlives a bare disabled bit (only a verified disablement removes it), so
/// this is also the netmap of a node whose lock control reported off without a disablement.
fn peers_predate_the_lock(chain_on_disk: bool, cached_lock: Option<&TkaStatus>) -> bool {
    chain_on_disk && !cached_lock.is_some_and(TkaStatus::is_enabled)
}

/// The peers of a netmap cached under an **active** Tailnet Lock that may go on to the peer
/// tracker's admission on this cold start: all of them when the chain start-up verified is at the
/// head the cached frame recorded, none otherwise. The tracker then admits them with that chain's
/// authority, expiry first ([`load_cached_netmap`]); this function decides only whether the chain
/// speaks for this netmap.
///
/// * **no verified chain** (this node has never completed a TKA sync, or the chain did not
///   verify) ⇒ no peers. There is nothing to check a `key_signature` against, and admitting them
///   unchecked would dial a peer the lock may have revoked while this node was off.
/// * **the chain is not at the head the cached frame recorded** (`MapResponse.TKAInfo.Head`) ⇒ no
///   peers. The netmap and the chain are written on separate events, so they can disagree — a crash
///   between them, or a lock disabled and re-enabled under a fresh genesis — and a chain that
///   describes a different lock says nothing about these peers.
pub(crate) fn vouch_cached_peers(
    authority: Option<&ts_tka::Authority>,
    tka: &TkaStatus,
    peers: Vec<Node>,
) -> Vec<Node> {
    let Some(authority) = authority else {
        tracing::info!(
            "no verified tailnet-lock chain to judge the cached peers with; withholding them \
             until control's first netmap"
        );
        return Vec::new();
    };

    if !ts_tka::AumHash::from_base32(&tka.head).is_some_and(|head| authority.head_matches(&head)) {
        tracing::warn!(
            head = %tka.head,
            "the tailnet-lock chain is not at the head the cached netmap recorded; withholding its \
             peers"
        );
        return Vec::new();
    }
    peers
}

/// One sync over owned inputs, for the authority task.
async fn run_tka_sync(
    config: ts_control::Config,
    keys: Arc<ts_keys::NodeState>,
    current: Option<crate::tka_sync::SyncedTka>,
    kind: SyncKind,
) -> crate::tka_chain::SyncResult {
    match (kind, current) {
        (SyncKind::Disable, Some(current)) => {
            crate::tka_sync::check_disablement(&config, &keys, &current)
                .await
                .map(|()| SyncOutcome::Disabled)
        }
        // No chain to disable: nothing to ask.
        (SyncKind::Disable, None) => Ok(SyncOutcome::NoGenesis),
        (SyncKind::Sync, current) => crate::tka_sync::sync_tka(&config, &keys, current)
            .await
            .map(|synced| synced.map_or(SyncOutcome::NoGenesis, SyncOutcome::Chain)),
    }
}

/// Hand a sync's outcome back to the actor thread to apply. A send failure just means the actor is
/// gone — nothing to do; the chain the task stored, if any, has committed.
async fn report_tka_synced(runner: ActorRef<ControlRunner>, synced: TkaSynced) {
    if let Err(e) = runner.tell(synced).await {
        tracing::debug!(error = ?e, "TKA sync result not delivered (actor gone)");
    }
}

/// Whether the runner accepts `st`: produced in the current epoch (Go `b.cc != c`,
/// `local.go:1939`), and, for a login result, under the goal it submitted last (Go
/// `goalStillCurrentGoal`, which the client checks too).
pub(crate) fn accepts(st: &Status, epoch: Epoch, current_login: Option<LoginGen>) -> bool {
    st.epoch == epoch
        && st
            .auth
            .as_ref()
            .is_none_or(|auth| Some(auth.login_gen) == current_login)
}

/// Verified disablement can follow the last map and the expiry wake in
/// either order. Recheck the current state in the actor, even after a local
/// disable, without retaining a second timer or replaying a stale map.
fn watch_unlock(
    mut authority: watch::Receiver<Option<Arc<ts_tka::Authority>>>,
    runner: WeakActorRef<ControlRunner>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while authority.changed().await.is_ok() {
            if authority.borrow_and_update().is_none() {
                let Some(runner) = runner.upgrade() else {
                    break;
                };
                if runner.tell(RecheckExpiry).await.is_err() {
                    break;
                }
            }
        }
    })
}

struct RecheckExpiry;

impl Message<RecheckExpiry> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, _: RecheckExpiry, _: &mut Context<Self, Self::Reply>) {
        self.maybe_auto_login();
    }
}

/// Hand the client's statuses to the runner one at a time: the next is read only once the
/// runner's turn for the previous one has finished, so a slow runner makes the client hold its
/// statuses (and pause at its bound) rather than grow the mailbox.
fn spawn_status_pump(
    mut statuses: StatusReceiver,
    runner: WeakActorRef<ControlRunner>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(st) = statuses.recv().await {
            let Some(runner) = runner.upgrade() else {
                break;
            };
            if runner.ask(st).await.is_err() {
                break;
            }
        }
        tracing::debug!("control status stream ended");
    })
}

/// Forward the client's out-of-band values of the current epoch: control time to the peer
/// tracker's cell, consent URLs to the sticky `pop_browser_url` cell. The client version goes to its
/// cell whatever the epoch: it is about this program, not about the login.
fn spawn_sideband_reader(
    mut sideband: Sideband,
    epoch: watch::Receiver<Epoch>,
    server: url::Url,
    control_time: watch::Sender<Option<ControlTimeSample>>,
    pop_browser_url: watch::Sender<Option<url::Url>>,
    client_version: watch::Sender<Option<ClientVersion>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Each part runs to its own end, so a closed clock cell cannot cut short the URLs already
        // queued, nor the other way round.
        let (mut clock_open, mut urls_open, mut version_open) = (true, true, true);
        while clock_open || urls_open || version_open {
            tokio::select! {
                changed = sideband.control_time.changed(), if clock_open => {
                    if changed.is_err() {
                        clock_open = false;
                        continue;
                    }
                    forward_control_time(&mut sideband.control_time, &control_time, || {
                        *epoch.borrow()
                    });
                }
                url = sideband.consent_urls.recv(), if urls_open => {
                    let Some((at, url)) = url else {
                        urls_open = false;
                        continue;
                    };
                    let current = epoch.borrow();
                    if at == *current {
                        if valid_pop_browser_url(url.as_str(), &server) {
                            sticky_update_pop_browser_url(&pop_browser_url, Some(&url));
                        } else {
                            tracing::warn!("ignoring invalid PopBrowserURL from control");
                        }
                    }
                    drop(current);
                }
                changed = sideband.client_version.changed(), if version_open => {
                    if changed.is_err() {
                        version_open = false;
                        continue;
                    }
                    let version = sideband.client_version.borrow_and_update().clone();
                    client_version.send_replace(version);
                }
            }
        }
    })
}

/// Publish a map's legacy `StateUpdate` and then its [`Install`] on the bus, as one pair under
/// [`Env::tracker_input_order`](crate::Env::tracker_input_order): no TSMP or observed disco key
/// is published between them. The broker delivers every message the peer tracker takes in one
/// order, so the tracker meets each disco key on the same side of the map as the update, and a
/// subscriber of both values gets the update before any `PeerState` the map causes. Whether the
/// broker took **both** sends.
async fn publish_map(
    env: &crate::Env,
    update: Arc<StateUpdate>,
    install: Install,
    blocked: bool,
) -> bool {
    let install = Install {
        blocked,
        update: Some(update.clone()),
        ..install
    };
    let _order = env.tracker_input_order().await;
    if let Err(e) = env.publish(update).await {
        tracing::error!(error = %e, "publishing netmap update");
        return false;
    }
    if let Err(e) = env.publish(install).await {
        tracing::error!(error = %e, "publishing the map to install");
        return false;
    }
    true
}

/// A map's legacy projection and the [`Install`] the peer tracker gets for it: the projection's
/// bits decide the tracker's publication and whether it installs the map in place, and the frame's
/// cache acknowledgement rides the install.
pub(crate) fn map_messages(
    legacy: &mut crate::compat::LegacyProjection,
    open: SessionOpen,
    map: Arc<ts_control::FoldedMap>,
    cache_ack: Option<ts_control::NetmapCacheAck>,
    epoch: Epoch,
) -> (StateUpdate, Install) {
    let update = legacy.project(open, &map);
    let install = Install {
        epoch,
        open,
        legacy: LegacyBits::of(&update),
        cache_ack,
        map,
        blocked: false,
        update: None,
    };
    (update, install)
}

/// Copy the client's latest control time to the peer tracker's cell, if it is of the current
/// epoch. Two writers do this: the sideband reader, for keep-alives, and the runner before it
/// publishes each netmap, so that the tracker finds that netmap's sample, or a later one, when it
/// installs the netmap. The cell then always holds the latest sample in the order the client
/// received them, as Go's expiry manager keeps the last `ControlTime` it was sent. Each write
/// reads the client's latest value and the epoch under the cell's lock, so neither writer can
/// put back an older sample than the other wrote, and a logout's `enter_epoch` (which changes
/// the epoch first and then clears the cell) cannot slip in between the check and the write.
fn forward_control_time(
    latest: &mut watch::Receiver<Option<ControlTimeSample>>,
    cell: &watch::Sender<Option<ControlTimeSample>>,
    current_epoch: impl FnOnce() -> Epoch,
) {
    cell.send_if_modified(|held| {
        let Some(sample) = *latest.borrow_and_update() else {
            return false;
        };
        if sample.epoch != current_epoch() || *held == Some(sample) {
            return false;
        }
        *held = Some(sample);
        true
    });
}

/// What control last said about this node's key: a netmap for a logged-in node stores it (Go
/// `Status.Persist`, `control/controlclient/auto.go:730-744`, `ipn/ipnlocal/local.go:2039-2044`),
/// and an acknowledged logout deletes it with its profile (`local.go:7531-7540`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeKeyHeld {
    epoch: Epoch,
    held: bool,
}

impl NodeKeyHeld {
    /// Whether the node has the key.
    pub fn held(self) -> bool {
        self.held
    }

    /// Control sent a netmap for the key in `epoch`.
    fn stored(cell: &watch::Sender<Option<Self>>, epoch: Epoch) {
        let now = Some(Self { epoch, held: true });
        cell.send_if_modified(|last| std::mem::replace(last, now) != now);
    }

    /// Control acknowledged the logout that began `epoch`. A login after that logout may have
    /// stored a key before this is written, and that key stays.
    fn deleted(cell: &watch::Sender<Option<Self>>, epoch: Epoch) {
        cell.send_if_modified(|last| {
            let newer = last.is_some_and(|last| last.epoch >= epoch);
            if !newer {
                *last = Some(Self { epoch, held: false });
            }
            !newer
        });
    }
}

impl ControlRunner {
    /// Go `Logout`'s effect here, after [`Backend::logout`] moved to a new epoch with no login
    /// goal: every status, sideband value and TKA sync the client started before it is dropped on
    /// arrival. The old session's peers and DNS are withdrawn first ([`end_epoch`]), then the running
    /// authority task is stopped and joined, so nothing of the old epoch writes the profile's
    /// chain after the logout returns.
    async fn enter_epoch(&mut self) {
        // Without a map this node may hold a certificate for no name. First, as the wait below for
        // the authority task may have to let a chain write finish.
        #[cfg(feature = "acme")]
        self.cert_scope.send_replace(CertScope::default());
        // The epoch moved first (`Backend::logout`). The peer tracker drops the old session's map
        // (Go `resetForProfileChangeLocked`); the broker delivers in publication order, so the
        // reset lands behind every map of the old epoch the runner published. It is published
        // before the sync below is stopped, and an authority that sync commits before the tracker
        // takes the reset is refused by the tracker's epoch guard (the shared epoch already moved),
        // so it never judges the old map.
        let env = self.params.env.clone();
        self.self_expiry.cancel();
        self.relogin.cancel();
        end_epoch(&env, self.backend.epoch(), self.finish_tka_task()).await;
        // A control time the tracker has not applied yet is from the old epoch.
        self.params.control_time.send_replace(None);
        // Nobody may log in over SSH any more, and the open sessions end (Go shuts its SSH server
        // down in `Logout`'s prefs edit, `ipn/ipnlocal/local.go:7506-7512,5900-5905`).
        self.ssh_policy.send_replace(None);
        // The bus subscribers hold the old epoch's netmap; the next map restates everything.
        self.legacy.reset();
        // Go `setNetMapLocked(nil)` (`ipn/ipnlocal/local.go:8864,7815`).
        self.params.health.set_control_health(BTreeMap::new());
        self.params.health.set_tka_health(None);
    }

    /// Submit a login goal (Go `Auto.Login`) through [`Backend::submit_login`], with the
    /// client's reserved command slot.
    fn prepare_and_send_login(&mut self, flags: LoginFlags) -> Result<(), ts_control::SubmitError> {
        let authority = self.tka_authority.subscribe();
        let status = self.tka.subscribe();
        // Before the first map, a stored chain that cannot be read counts as a lock.
        let unreadable = self
            .backend
            .registering()
            .then(|| self.authority.unreadable());
        let reserve = self.client.handle().try_reserve_login().map(|permit| {
            move |login_gen, flags| {
                permit.send_guarded(login_gen, flags, move || {
                    authority.borrow().is_some()
                        || status.borrow().as_ref().is_some_and(TkaStatus::is_enabled)
                        || unreadable
                            .as_ref()
                            .is_some_and(|unreadable| *unreadable.borrow())
                })
            }
        });
        self.backend.submit_login(reserve, flags)
    }

    /// A result of the client's first registration, which the client repeats until control
    /// authorizes this node.
    async fn on_first_auth(&mut self, kind: AuthKind) {
        // The program can switch the lock off while the refusal is on its way. The next try goes
        // through then, so the old answer counts no more.
        if matches!(&kind, AuthKind::Rejected(reason) if reason == ts_control::TAILNET_LOCK_REFUSAL)
            && self.backend.repeats_start()
            && !self.rotation_locked()
        {
            tracing::debug!("the lock that held the login back is gone; the client tries again");
            return;
        }
        self.apply_first_auth(kind.clone()).await;
        // A program that replaced a refused first registration watches its own login. It hears of the
        // result after the state shows it. A URL that this node may not open ends that login, without
        // the URL.
        let kind = match kind {
            AuthKind::Url(_)
                if !matches!(self.backend.project(), crate::DeviceState::NeedsLogin(_)) =>
            {
                AuthKind::Rejected(REFUSED_LOGIN_URL.into())
            }
            other => other,
        };
        self.backend.login_event(&kind);
    }

    async fn apply_first_auth(&mut self, kind: AuthKind) {
        match kind {
            AuthKind::Succeeded => self.on_first_registration().await,
            AuthKind::Url(url) => {
                if !valid_pop_browser_url(url.as_str(), &self.params.config.server_url) {
                    tracing::warn!("{REFUSED_LOGIN_URL}");
                    self.backend.on_startup(StartupEvent::Failed(
                        crate::RegistrationError::Control(REFUSED_LOGIN_URL.into()),
                    ));
                    return;
                }
                // The URL lets whoever has it approve this node, so it is not logged.
                tracing::info!(
                    "control asks a person to authorize this machine at the login URL; an auth key \
                     avoids that"
                );
                self.backend.on_startup(StartupEvent::Url(url));
            }
            AuthKind::UrlGone => {
                tracing::info!("the login URL was used or ran out; registering again");
                self.backend.on_startup(StartupEvent::UrlGone);
            }
            AuthKind::NeedsMachineApproval => {
                tracing::info!(
                    "machine awaiting admin approval to join the tailnet; polling until approved"
                );
                self.backend.on_startup(StartupEvent::Approval);
            }
            // Control chooses the reason's text, so it goes to the caller and not to the log.
            AuthKind::Rejected(reason) => {
                tracing::warn!("control rejected the registration; retrying with backoff");
                self.backend
                    .on_startup(StartupEvent::Failed(crate::RegistrationError::rejected(
                        reason,
                    )));
            }
            AuthKind::Failed(failure) => match &*failure.error {
                // Control asked for a pause, which is no failure (Go `waitRetryAfter`).
                ControlError::RateLimited(rle) => {
                    tracing::warn!(
                        retry_after = ?rle.retry_after,
                        "control rate-limited the registration"
                    );
                }
                // The login URL still works, and the client goes on following it up: Go reports the
                // error and stays in `NeedsLogin` (`control/controlclient/auto.go:366-374`). A refusal
                // of the key is different: no login at that URL helps, and the client drops it.
                e if matches!(self.backend.project(), crate::DeviceState::NeedsLogin(_))
                    && !crate::RegistrationError::from(e).is_permanent() =>
                {
                    tracing::warn!(error = %e.for_log(), "following up the login URL failed; retrying");
                }
                e => {
                    tracing::warn!(error = %e.for_log(), "registration failed; the client retries");
                    self.backend
                        .on_startup(StartupEvent::Failed(crate::RegistrationError::from(e)));
                }
            },
            _ => {}
        }
    }

    /// Control authorized this node for the first time: it is up with the first network map.
    async fn on_first_registration(&mut self) {
        // A cached self whose key is due by now is judged first, so the node never shows as running
        // over a withdrawn tunnel.
        self.judge_self_expiry(local_now()).await;
        self.backend.on_registered();
        self.params
            .health
            .attach_control_handle(self.client.handle().clone());
    }

    /// Take the verdict on the armed self node, if it is due at `now`. Returns whether it was.
    async fn judge_self_expiry(&mut self, now: chrono::DateTime<chrono::Utc>) -> bool {
        if self
            .self_expiry
            .armed
            .take_if(|(_, at)| *at <= now)
            .is_none()
        {
            return false;
        }
        let was_blocked = self.backend.blocked();
        self.backend.on_self_expiry();
        self.block_if_flipped(was_blocked).await;
        true
    }

    /// A login result for the current goal.
    fn on_auth(&mut self, kind: AuthKind) {
        let kind = match kind {
            AuthKind::Url(url)
                if !valid_pop_browser_url(url.as_str(), &self.params.config.server_url) =>
            {
                tracing::warn!("{REFUSED_LOGIN_URL}");
                AuthKind::Rejected(REFUSED_LOGIN_URL.into())
            }
            other => other,
        };
        self.backend.on_relogin_answer(&kind);
        self.backend.login_event(&kind);
        match kind {
            AuthKind::Url(url) => {
                tracing::info!("control asks to authorize this machine again at the login URL");
                self.backend.on_auth_url(url);
            }
            // The rotation stays pending until a map judges another key or the old key
            // recovers ([`Backend::on_self_node`]): the old poll may still have expired maps for the
            // old key queued behind this result, and they are not the new login's failures.
            // A result that waits for approval commits the new key too, so the same holds.
            AuthKind::Succeeded => tracing::info!("login finished"),
            AuthKind::UrlGone => {
                tracing::info!("the login URL was used or ran out; logging in again");
            }
            AuthKind::NeedsMachineApproval => {
                tracing::info!("machine awaiting admin approval to join the tailnet");
            }
            AuthKind::Rejected(_) => {
                self.backend.on_login_rejected();
                tracing::warn!("control rejected the login");
            }
            AuthKind::Failed(failure) => tracing::warn!(
                error = %failure.error.for_log(),
                "login attempt failed; the client retries"
            ),
            _ => {}
        }
    }

    /// Log in again after an expiry, if `Config::reauth_on_expiry` asks for it. This login while the
    /// node runs is our own addition and off by default. Go v1.106.8 only blocks the engine on an
    /// expired key. It logs in at a start (`ipn/ipnlocal/local.go:3534`), when the user asks
    /// (`:5129`), and when the node is switched on again (`:6035`).
    ///
    /// The login is submitted once, after publishing Expired and the tunnel block. Only a live
    /// map confirms the key (control/controlclient/direct.go:653,1260).
    fn maybe_auto_login(&mut self) {
        if !self.backend.can_auto_login()
            || !self.params.config.reauth_on_expiry
            || self.params.auth_key.is_none()
            || self.rotation_locked()
        {
            return;
        }
        let Some(key) = self.self_node.borrow().as_ref().map(|node| node.node_key) else {
            return;
        };
        if self.prepare_and_send_login(LoginFlags::INTERACTIVE).is_ok() {
            self.backend.on_auto_login(key);
        }
    }

    /// Whether this node logs in again by itself after control removed it: only an ephemeral one
    /// with an auth key. Control removes such a node when it was offline for some time, and the
    /// node cannot tell that from a removal by an admin. This is our own addition: Go v1.106.8
    /// waits for a login (`ipn/ipnlocal/local.go:7392-7401`).
    fn may_log_in_again(&self) -> bool {
        self.params.config.ephemeral && self.params.auth_key.is_some() && !self.rotation_locked()
    }

    /// Start the one login after a removal, now or after a wait ([`ReloginTimer`]). Nothing is
    /// blocked until it is over.
    fn log_in_again(&mut self, runner: WeakActorRef<ControlRunner>) {
        self.backend.on_removed_for_now();
        // The timer is of the old key. If this login brings no new one, the removal blocks.
        self.self_expiry.cancel();
        let delay = self.relogin.next_delay();
        tracing::info!(
            ?delay,
            "control removed this ephemeral node; logging in again with the auth key"
        );
        if delay.is_zero() {
            self.send_relogin(runner);
        } else {
            self.backend.on_relogin_delayed();
            self.relogin.sleep(delay, runner);
        }
    }

    /// Hand that login to the client. While the client has no room for it, it waits on.
    fn send_relogin(&mut self, runner: WeakActorRef<ControlRunner>) {
        if self.rotation_locked() {
            self.backend
                .on_relogin_over("cannot log in again by itself because Tailnet Lock is on");
            return;
        }
        match self.prepare_and_send_login(LoginFlags::INTERACTIVE) {
            Ok(()) => self.backend.on_relogin_sent(),
            Err(ts_control::SubmitError::Busy) => {
                self.backend.on_relogin_delayed();
                self.relogin.sleep(RELOGIN_BUSY, runner);
            }
            Err(ts_control::SubmitError::Closed) => self
                .backend
                .on_relogin_over("cannot log in again because the control client has ended"),
        }
    }

    /// Until live re-signing (Go control/controlclient/direct.go:741-751),
    /// never send an unsigned replacement, including during bootstrap. An auth key that is signed for
    /// Tailnet Lock signs the replacement (`:752-759`).
    fn rotation_locked(&self) -> bool {
        if ts_control::signs_new_node_key(self.params.auth_key.as_deref()) {
            return false;
        }
        self.tka_authority.borrow().is_some()
            || self
                .tka
                .borrow()
                .as_ref()
                .is_some_and(TkaStatus::is_enabled)
            || (self.backend.registering() && *self.authority.unreadable().borrow())
    }

    /// Publish [`Block`] if the backend is blocked and `was_blocked` says it was not.
    async fn block_if_flipped(&self, was_blocked: bool) {
        if was_blocked || !self.backend.blocked() {
            return;
        }
        publish_block(&self.params.env, self.backend.epoch()).await;
    }

    /// One map from control: the self node's expiry, SSH policy, Tailnet Lock, DNS, then its
    /// compatibility projection onto the bus. `lock` is the map's Tailnet-Lock status, judged on
    /// every map as Go's `tkaSyncIfNeeded` is, whether or not it changed.
    async fn on_map_frame(
        &mut self,
        msg: Arc<StateUpdate>,
        install: Install,
        lock: Option<&TkaStatus>,
        self_key: Option<ts_keys::NodePublicKey>,
        ctx: &mut Context<Self, ()>,
    ) {
        if let Some(node) = msg.node.as_ref() {
            let was_blocked = self.backend.blocked();
            let now = local_now();
            self.backend.hold_running();
            self.backend.on_self_node(
                node.key_expired_at_unix(now.timestamp())
                    .then_some(node.node_key),
                node.extra.machine_authorized,
            );
            // The node is back, so a login that still waits is not sent.
            self.relogin.cancel();
            // The block goes out at once, never behind a map held for a sync. Go stores
            // `keyExpired` on arrival (`local.go:1995-2002`), before the sync (`:2106-2107`), and
            // runs the state machine after it (`:2244`): the runner blocks at the first of these.
            self.block_if_flipped(was_blocked).await;
            // A self node a map restates is judged at arrival; a held map re-arms the timer too.
            self.self_expiry.arm(
                expiry_deadline(Arc::new(node.clone()), now),
                self.backend.epoch(),
                now,
                ctx.actor_ref().downgrade(),
            );
        } else if let Some((node, _)) = self.self_expiry.armed.clone() {
            // A map that does not restate the self node still judges it: Go reads
            // `SelfKeyExpiry()` against the clock on every netmap (`local.go:1995-2000`). This
            // catches a forward wall-clock step past the expiry before the timer's monotonic
            // sleep ends. The verdict is the timer's own, so a removal stays.
            let now = local_now();
            if node.key_expired_at_unix(now.timestamp()) {
                let was_blocked = self.backend.blocked();
                self.self_expiry.cancel();
                self.backend.on_self_expiry();
                self.block_if_flipped(was_blocked).await;
            }
        }
        retain_self_node(&self.self_node, msg.node.as_ref());

        if let Some(policy) = msg.ssh_policy.as_ref() {
            self.ssh_policy.send_replace(Some(policy.clone()));
        }

        // Control's lock status as this map session has it, for `Device::tka_status`: `None` once
        // a new session sends no `TKAInfo`, rather than the last session's.
        retain_tka_status(&self.tka, lock);

        // Track the DNS config for `Device::dns_config` (the daemon's `tnet dns status`) and
        // its cert-domain list for `Device::cert_domains`. See `retain_dns_config`: a delta
        // without a DNS config leaves both as they were.
        retain_dns_config(
            &self.dns_config,
            &self.cert_domains,
            msg.dns_config.as_ref(),
        );
        #[cfg(feature = "acme")]
        {
            let before = self.cert_scope.send_replace(CertScope::new(
                self.self_node.borrow().as_ref(),
                self.cert_domains.borrow().clone(),
                true,
            ));
            // The renewal loop owned no name until now, so it sleeps although a renewal can be due.
            if !before.live {
                self.cert_cache.wake_loops();
            }
        }

        // The client wrote this update's control time before it sent the update, so after this
        // copy the cell holds that sample or a later one when the peer tracker installs it.
        let epoch = self.backend.epoch();
        forward_control_time(&mut self.client_clock, &self.params.control_time, || epoch);

        // A map with no `TKAInfo` this session reads as the lock off, as Go's `TKAEnabled` does
        // (`map.go`, `lastTKAInfo != nil && !Disabled`): with a chain held, that asks control for
        // its disablement secret, and only a secret the chain verifies turns the lock off. Then
        // the map goes to the bus (its update, then its install, [`publish_map`]), or, with the
        // lock on and no chain in force, waits for the sync this map started (GeiserX #752). The
        // netmap cache is acknowledged by the peer tracker once it has installed this map
        // (`ts_control::NetmapCacheAck`, which rides the install), not here: handing the update to
        // the bus is not installing it.
        self.maybe_sync_tka(lock, msg, install, self_key, ctx.actor_ref().clone())
            .await;
        self.release_running_when_addressed(ctx.actor_ref()).await;
        self.update_tka_health();
        self.maybe_auto_login();
    }
}

/// What a status's map hands the runner's frame.
pub(crate) struct StatusMap {
    pub(crate) update: Arc<StateUpdate>,
    /// The map the peer tracker installs, with the folded map for its lock status.
    pub(crate) install: Install,
    /// The folded map's own self node key, which the engine checks against the latest `Persist`
    /// key once the map is sent ([`KeyHandoff::apply`](crate::key_handoff::KeyHandoff::apply)).
    pub(crate) self_key: Option<ts_keys::NodePublicKey>,
}

/// What the program hears instead of a login URL that this node may not open.
const REFUSED_LOGIN_URL: &str = "control sent a login URL that this node may not open";

/// A status as the runner takes it: its `Persist` first (control RPCs use its node key from here
/// on, even for a status with no map), then, for a map, its update and install ([`map_messages`])
/// and the node key it offers the engine. The folded map's self node names the key, not
/// `update.node`, which only a change carries.
pub(crate) fn status_map(
    handoff: &mut crate::key_handoff::KeyHandoff,
    legacy: &mut crate::compat::LegacyProjection,
    epoch: Epoch,
    st: Status,
) -> Option<StatusMap> {
    handoff.adopt(st.persist.as_ref());
    let map = st.map?;
    match map.change {
        MapChange::Rebuild { open, map: folded } => {
            let self_key = folded.self_node.as_ref().map(|node| node.node_key);
            let (update, install) = map_messages(legacy, open, folded, map.cache_ack, epoch);
            Some(StatusMap {
                update: Arc::new(update),
                install,
                self_key,
            })
        }
        _ => {
            tracing::warn!("unsupported map change");
            None
        }
    }
}

impl Message<Status> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, st: Status, ctx: &mut Context<Self, Self::Reply>) {
        if !self.backend.accepts(&st) {
            tracing::debug!("dropping a control status from an earlier epoch or login goal");
            return;
        }
        // Sample map-poll liveness and backpressure solely from the live `ControlHandle` so a
        // queued `Status` from an earlier disconnect can never overwrite a resumed map poll.
        self.params.health.sync_control();
        if st.persist.is_some() {
            NodeKeyHeld::stored(&self.params.key_held, self.backend.epoch());
        }
        // First, so that the end of the first registration sees the key it ended with.
        let old_key = self.handoff.keys().node_keys.public;
        self.handoff.adopt(st.persist.as_ref());
        let new_key = self.handoff.keys().node_keys.public != old_key;
        if new_key {
            // The armed timer is of the old key. The next map arms it for the new one.
            self.self_expiry.cancel();
        }
        if let Some(auth) = &st.auth {
            if self.backend.registering() {
                if new_key {
                    // The cached self and its expiry are the old key's.
                    self.backend.on_first_new_key();
                }
                self.on_first_auth(auth.kind.clone()).await;
            } else {
                let was_blocked = self.backend.blocked();
                self.on_auth(auth.kind.clone());
                if !was_blocked && self.backend.blocked() {
                    // The automatic login after a removal is over.
                    self.legacy.reset();
                }
                self.block_if_flipped(was_blocked).await;
            }
        }
        if let Some(err) = &st.err {
            let error = match err {
                ts_control::StatusError::Poll(error) => error.for_log(),
                error => error.to_string(),
            };
            tracing::warn!(error, "control map poll");
            let was_blocked = self.backend.blocked();
            if self.backend.can_log_in_again(err) && self.may_log_in_again() {
                // Recovery needs a self-node verdict, as below.
                self.legacy.reset();
                self.log_in_again(ctx.actor_ref().downgrade());
            } else if self.backend.on_poll_error(err) {
                // Recovery needs a self-node verdict even when a resumed map
                // carries the same self node as the last successful poll.
                self.legacy.reset();
            }
            self.block_if_flipped(was_blocked).await;
        }
        let epoch = self.backend.epoch();
        let taken = status_map(&mut self.handoff, &mut self.legacy, epoch, st);
        // Background certificate renewals run long after any cert call, so they must see the node
        // key a `Persist` just rotated in, not the one the last cert call copied.
        #[cfg(feature = "acme")]
        {
            *self.cert_keys.write().unwrap_or_else(|e| e.into_inner()) =
                self.handoff.keys().clone();
        }
        if let Some(m) = taken {
            let folded = m.install.map.clone();
            self.params
                .health
                .set_control_health(control_health(&folded, &self.params.config.server_url));
            self.on_map_frame(m.update, m.install, folded.tka.as_ref(), m.self_key, ctx)
                .await;
        }
    }
}

/// The messages of `map` that health shows. A message loses its action when its URL is none that
/// the control server at `server` may send (Go `setNetMapLocked`, `ipn/ipnlocal/local.go:7805-7813`).
fn control_health(map: &FoldedMap, server: &url::Url) -> BTreeMap<String, DisplayMessage> {
    let messages = map.display_messages_with_health().into_iter();
    let shown = messages.map(|(id, mut msg)| {
        msg.primary_action
            .take_if(|(url, _)| !valid_pop_browser_url(url, server));
        msg.title = plain_text(&msg.title);
        msg.text = plain_text(&msg.text);
        if let Some((_, label)) = &mut msg.primary_action {
            *label = plain_text(label);
        }
        (plain_id(&id), msg)
    });
    shown.collect()
}

/// `text` with a space for each character that a terminal acts on.
pub(crate) fn plain_text(text: &str) -> String {
    text.replace(acts_on_terminal, " ")
}

/// `id` with an escape for each character that a terminal acts on, and for the backslash, so that two
/// IDs never become one.
fn plain_id(id: &str) -> String {
    let mut plain = String::with_capacity(id.len());
    for c in id.chars() {
        if c == '\\' || acts_on_terminal(c) {
            plain.extend(c.escape_unicode());
        } else {
            plain.push(c);
        }
    }
    plain
}

/// Whether a terminal acts on `c`: the control characters, and those that change the direction of the
/// text.
fn acts_on_terminal(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}')
        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Whether the control server at `server` may send `url` for the user to open (Go
/// `validPopBrowserURLLocked`, `ipn/ipnlocal/local.go:4694-4722`): Tailscale's own control server
/// only one of `tailscale.com`, and any server only `https`, or `http` when it uses `http` itself.
fn valid_pop_browser_url(url: &str, server: &url::Url) -> bool {
    // Health shows `url` as it came, and other programs read it their own way: this parser ends the
    // host at a backslash, others take what is before the next `@` for a user name.
    if !url.chars().all(|c| c.is_ascii_graphic() && c != '\\') {
        return false;
    }
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    // Require `scheme://` verbatim so missing slashes (`https:host`, `https:/host`) and extra
    // slashes (`https:///host`) that WHATWG normalizes are refused, and reject userinfo (`@`) or
    // percent-encoding (`%`) in the authority/host before normalization hides them.
    let Some(after_scheme) = url
        .get(parsed.scheme().len()..)
        .and_then(|rest| rest.strip_prefix("://"))
    else {
        return false;
    };
    let raw_authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if raw_authority.is_empty()
        || raw_authority.contains('@')
        || raw_authority.contains('%')
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return false;
    }
    // Go `IsLoginServerSynonym` (`ipn/prefs.go:52`).
    let tailscale = matches!(
        server.as_str(),
        "https://login.tailscale.com/" | "https://controlplane.tailscale.com/"
    );
    let host = parsed.host_str().unwrap_or_default();
    if host.is_empty() || host.contains('%') {
        return false;
    }
    if tailscale && host != "tailscale.com" && !host.ends_with(".tailscale.com") {
        return false;
    }
    match parsed.scheme() {
        "https" => true,
        "http" => server.scheme() == "http",
        _ => false,
    }
}

/// The timer that judges the self node's key expiry when no map does (Go `handleNetmapExpiry`,
/// `ipn/ipnlocal/local.go:1966-1990`): the peer tracker's timer judges the peers only.
///
/// Armed for the retained self node's `KeyExpiry` plus the slack the tracker's timer adds, on the
/// local clock. A wake names the epoch and generation it was armed under and is ignored unless both
/// are current: aborting the task cannot take back a wake already in the mailbox.
#[derive(Default)]
struct SelfExpiryTimer {
    /// Changed by every arming and every cancel, so an earlier arming's wake is stale.
    generation: u64,
    /// The self node to judge and the local instant it is judged at.
    armed: Option<(Arc<Node>, chrono::DateTime<chrono::Utc>)>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl SelfExpiryTimer {
    /// Arm for `armed`, what [`expiry_deadline`] found for the self node a map or the cache replay
    /// named, if anything. Anything armed before is dropped.
    fn arm(
        &mut self,
        armed: Option<(Arc<Node>, chrono::DateTime<chrono::Utc>)>,
        epoch: Epoch,
        now: chrono::DateTime<chrono::Utc>,
        runner: WeakActorRef<ControlRunner>,
    ) {
        self.cancel();
        self.armed = armed;
        self.sleep(epoch, now, runner);
    }

    /// Wake at the armed instant.
    fn sleep(
        &mut self,
        epoch: Epoch,
        now: chrono::DateTime<chrono::Utc>,
        runner: WeakActorRef<ControlRunner>,
    ) {
        let Some((_, at)) = &self.armed else {
            return;
        };
        let delay = (*at - now).to_std().unwrap_or(Duration::ZERO);
        let generation = self.generation;
        // The sleep starts now, not when the task is first polled.
        let sleep = tokio::time::sleep(delay);
        self.task = Some(tokio::spawn(async move {
            sleep.await;
            if let Some(runner) = runner.upgrade() {
                runner.tell(SelfExpiryWake { epoch, generation }).await.ok();
            }
        }));
    }

    /// Drop what is armed, and with it every wake already sent.
    fn cancel(&mut self) {
        self.generation += 1;
        self.armed = None;
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// How long the login after a removal waits for room in the client's queue.
const RELOGIN_BUSY: Duration = Duration::from_secs(1);

/// The waits before the automatic logins of an ephemeral node that control removes again and again.
/// The first login starts at once. Each one that follows within [`CALM`](Self::CALM) waits twice as
/// long as the one before.
#[derive(Default)]
struct ReloginTimer {
    /// The logins in a row, and when the last one started or is to start.
    row: Option<(u32, tokio::time::Instant)>,
    generation: u64,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ReloginTimer {
    const FIRST: Duration = Duration::from_secs(5);
    const MAX: Duration = Duration::from_secs(300);
    /// After this time without a removal, the next login starts at once again.
    const CALM: Duration = Duration::from_secs(600);

    fn next_delay(&mut self) -> Duration {
        let now = tokio::time::Instant::now();
        let before = match self.row {
            Some((n, at)) if now.saturating_duration_since(at) < Self::CALM => n,
            _ => 0,
        };
        let delay = match before.checked_sub(1) {
            None => Duration::ZERO,
            Some(doublings) => (Self::FIRST * 2u32.pow(doublings.min(8))).min(Self::MAX),
        };
        self.row = Some((before.saturating_add(1), now + delay));
        delay
    }

    fn sleep(&mut self, delay: Duration, runner: WeakActorRef<ControlRunner>) {
        self.cancel();
        let generation = self.generation;
        let sleep = tokio::time::sleep(delay);
        self.task = Some(tokio::spawn(async move {
            sleep.await;
            if let Some(runner) = runner.upgrade() {
                runner.tell(ReloginWake(generation)).await.ok();
            }
        }));
    }

    /// Drop the wait, and with it a wake already sent.
    fn cancel(&mut self) {
        self.generation += 1;
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for ReloginTimer {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// The wait before the login after a removal is over.
#[doc(hidden)]
pub(crate) struct ReloginWake(u64);

impl Message<ReloginWake> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, wake: ReloginWake, ctx: &mut Context<Self, Self::Reply>) {
        // A map or a login of the program can have ended the wait.
        if wake.0 != self.relogin.generation || !self.backend.awaits_relogin() {
            return;
        }
        let was_blocked = self.backend.blocked();
        self.send_relogin(ctx.actor_ref().downgrade());
        self.block_if_flipped(was_blocked).await;
    }
}

/// Publish [`Block`] under the tracker's input order.
async fn publish_block(env: &crate::Env, epoch: Epoch) {
    let _order = env.tracker_input_order().await;
    if let Err(e) = env.publish(Block { epoch }).await {
        tracing::error!(error = %e, "publishing the block");
    }
}

/// When to judge `node`'s key, if it is live at `now` and expires: its expiry plus the tracker's slack.
fn expiry_deadline(
    node: Arc<Node>,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<(Arc<Node>, chrono::DateTime<chrono::Utc>)> {
    if node.key_expired_at_unix(now.timestamp()) {
        return None;
    }
    // An expiry too far out to add the slack to has no timer.
    let slack = chrono::TimeDelta::seconds(ts_control::EXPIRY_TIMER_SLACK_SECS);
    let at = node.node_key_expiry?.checked_add_signed(slack)?;
    Some((node, at))
}

/// The self node's expiry timer fired.
pub(crate) struct SelfExpiryWake {
    epoch: Epoch,
    generation: u64,
}

impl Message<SelfExpiryWake> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, wake: SelfExpiryWake, ctx: &mut Context<Self, Self::Reply>) {
        if wake.epoch != self.backend.epoch() || wake.generation != self.self_expiry.generation {
            return;
        }
        let now = local_now();
        if self.judge_self_expiry(now).await {
            self.maybe_auto_login();
        } else {
            // Early: the clock has not reached the instant yet.
            self.self_expiry
                .sleep(wake.epoch, now, ctx.actor_ref().downgrade());
        }
    }
}

/// The outcome of a spawned TKA bootstrap+sync task, delivered back to the actor thread so the
/// result can be applied to actor state (which a spawned task cannot touch directly). Sent by
/// [`ControlRunner::maybe_sync_tka`]; handled by applying via
/// [`ControlRunner::apply_tka_synced`](ControlRunner).
#[doc(hidden)]
pub struct TkaSynced {
    pub(crate) result: crate::tka_chain::SyncResult,
    /// The authority generation captured when this sync was spawned; the handler discards the
    /// result if the task was finished before it arrived ([`TkaAuthority::accept`]).
    pub(crate) generation: u64,
}

impl Message<TkaSynced> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: TkaSynced, ctx: &mut Context<Self, Self::Reply>) {
        self.apply_tka_synced(msg.result, msg.generation, ctx.actor_ref().clone())
            .await;
    }
}

/// The netstack has the addresses of the map that started this hold ([`Backend::hold_running`]).
struct ReleaseRunning(u64);

impl Message<ReleaseRunning> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: ReleaseRunning, _: &mut Context<Self, Self::Reply>) {
        self.backend.release_running(msg.0);
    }
}

impl Message<DerpLatencyMeasurement> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: DerpLatencyMeasurement, _ctx: &mut Context<Self, Self::Reply>) {
        let measurements = msg.measurement.as_ref().clone();
        if let Some(ipv6) = msg.ipv6 {
            self.client.handle().set_ipv6(ipv6);
        }
        if let Some(working) = msg.icmpv4 {
            self.client.handle().set_working_icmpv4(working);
        }

        // Record this cycle into the rolling history and evict reports older than the smoothing
        // window, then compute each region's `bestRecent` (5-min min). `tokio::time::Instant::now()`
        // is converted to `std::time::Instant` so paused Tokio time advances consistently with
        // `DerpActivity` frame timestamps.
        let now = tokio::time::Instant::now().into_std();
        if !measurements.is_empty() {
            self.derp_report_history
                .push((now, msg.measurement.clone()));
        }
        self.derp_report_history
            .retain(|(stamp, _)| now.saturating_duration_since(*stamp) <= DERP_HISTORY_MAX_AGE);
        let best_recent = best_recent(&self.derp_report_history, now, DERP_HISTORY_MAX_AGE);

        let current = self.home_region;
        // Pass `None` as the current home to latency selection while the current home is only a
        // fallback (never measured), matching Go where fallback does not make a region sticky.
        let current_for_choice = (!self.home_is_fallback).then_some(current).flatten();
        let silent_for = current_for_choice
            .and_then(|id| self.params.env.derp_activity.last_heard(id))
            .map(|heard| now.saturating_duration_since(heard));
        let derp_map = self.params.env.derp_map.borrow().clone();
        let previous_home = *self.params.home_region.borrow();
        let selected = publish_home_report(
            &self.netcheck,
            current_for_choice,
            silent_for,
            &measurements,
            &best_recent,
            derp_map.as_deref(),
        );
        let fallback_seed = u64::from_le_bytes(
            self.handoff.keys().node_keys.public.to_bytes()[..8]
                .try_into()
                .expect("node public key is 32 bytes"),
        );
        let (selected_id, is_fallback) = match selected {
            Some(id) => (id, false),
            None => match pick_derp_fallback(
                previous_home.or(current),
                derp_map.as_deref(),
                fallback_seed,
            ) {
                Some(id) => (id, true),
                None => {
                    tracing::debug!(
                        "derp latency measurements empty and no fallback region in map"
                    );
                    return;
                }
            },
        };

        let iter = measurements.iter().map(|result| {
            (
                result.latency_map_key.as_str(),
                result.latency.as_secs_f64(),
            )
        });

        if current != Some(selected_id) {
            tracing::debug!(selected_region_id = ?selected_id, "updating home region");
        }
        self.home_region = Some(selected_id);
        self.home_is_fallback = is_fallback;
        // Without a live map poll, keep the home region the relay has: peers could not learn of a
        // new one (Go `maybeSetNearestDERP`, which a cached home region relies on).
        let home = relay_home(selected_id, previous_home, self.client.is_connected());
        if home != selected_id {
            tracing::debug!(
                home_region_id = %home,
                selected_region_id = %selected_id,
                "not connected to control; keeping the home region"
            );
        }
        // Advertise the home to control AND drive the local DERP relay to the same region
        // (Go `report.PreferredDERP` feeds both). `send_replace` wakes the watch on every send (it
        // does NOT coalesce same-value writes), so Multiderp's bridge sees a `SetHomeRegion` each
        // cycle; the de-dup is one layer down — `home_transition` returns `Unchanged` for a
        // re-selection of the current home, so the relay only churns on an actual home change.
        self.client.set_home_region(home, iter).await;
        self.params.home_region.send_replace(Some(home));

        // Record a new home region in the netmap cache (Go magicsock publishes `HomeDERPChanged`
        // and `onHomeDERPUpdate` writes it to the cached self node, `local.go:811-856`).
        if previous_home != Some(home)
            && let Some(cache) = self.client.netmap_cache()
        {
            cache
                .on_home_derp_update(previous_home.map_or(0, |id| id.0.get()), home.0.get())
                .await;
        }
    }
}

/// Pick a fallback home DERP region when latency probing returned no usable region
/// (Go `Conn.pickDERPFallback`, `wgengine/magicsock/derp.go:114-152`).
///
/// Keeps `current` if it is still an eligible DERP region in `map`; otherwise picks a stable
/// region from the eligible regions in `map` using `seed`.
fn pick_derp_fallback(
    current: Option<ts_derp::RegionId>,
    map: Option<&ts_control::FoldedDerpMap>,
    seed: u64,
) -> Option<ts_derp::RegionId> {
    let regions = map?.regions.as_ref()?;
    let eligible: Vec<ts_derp::RegionId> = regions
        .iter()
        .filter(|(_, r)| ts_netcheck::region_can_serve_derp(r))
        .map(|(&id, _)| id)
        .collect();
    if eligible.is_empty() {
        return None;
    }
    if let Some(id) = current.filter(|id| eligible.contains(id)) {
        return Some(id);
    }
    Some(eligible[(seed as usize) % eligible.len()])
}

/// The home DERP region the relay uses after a measurement selected `selected`.
///
/// Go `maybeSetNearestDERP` (`wgengine/magicsock/derp.go:159-195`): without a live map poll the
/// node keeps a home region it already has, because control could not tell peers about a new one
/// and they would lose it. A node with no home region yet takes the selection anyway, since any
/// region beats none. This is what keeps a home region restored from the netmap cache in place
/// until control answers.
fn relay_home(
    selected: ts_derp::RegionId,
    previous: Option<ts_derp::RegionId>,
    connected: bool,
) -> ts_derp::RegionId {
    match previous {
        Some(previous) if !connected => previous,
        _ => selected,
    }
}

/// The smoothing window basis matching Go netcheck's `fullReportInterval` (5 minutes):
/// [`DERP_HISTORY_MAX_AGE`] is sized from this plus [`ts_netcheck::REPORT_TIMEOUT`]. Periodic
/// re-measurements run alongside the 20-26 s active-peer STUN sweeps (and on rebind, DERP errors,
/// and DERP map updates) via [`MeasureNow`](crate::derp_latency::MeasureNow).
const FULL_REPORT_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// The window over which the rolling DERP-latency history is retained: it feeds both `best_recent`
/// (the home-region smoothing) and [`ControlRunner::recent_region_latency`] (the exit-node
/// suggestion's per-region ranking), exactly as Go's one `netcheck.Client.prev` history feeds both
/// `bestRecent` and `RecentRegionLatency`.
///
/// Sized as Go sizes it — `maxAge = fullReportInterval + ReportTimeout` — so the window covers a
/// whole re-measure cycle *plus* the time one measurement is allowed to take, and a report cannot
/// age out before its successor exists. Go's stronger guarantee ("the window always holds one
/// *full* report") does not carry over: `ts_netcheck`'s `complete_threshold` means **every**
/// measurement here is partial, so the window holds a union of partial reports rather than one
/// complete one — which is precisely why the union is what the suggestion ranks on.
const DERP_HISTORY_MAX_AGE: Duration =
    FULL_REPORT_INTERVAL.saturating_add(ts_netcheck::REPORT_TIMEOUT);

/// Compute each region's `bestRecent` — its **minimum** latency over the reports within
/// `max_age` of `now` (Go `addReportHistoryAndSetPreferredDERP`'s `bestRecent` map). Reports older
/// than the window are ignored. `now` and `max_age` are parameters (not clock-read) so this is
/// deterministically unit-testable. A region absent from every in-window report is absent from the
/// result.
///
/// This is also the body of Go's `netcheck.Client.RecentRegionLatency()` — the same "lowest latency
/// seen per region across the retained history" map — which is why
/// [`ControlRunner::recent_region_latency`] serves the exit-node suggestion straight out of it
/// rather than keeping a second history.
fn best_recent(
    history: &[(Instant, Arc<Vec<ts_netcheck::RegionResult>>)],
    now: Instant,
    max_age: Duration,
) -> HashMap<ts_derp::RegionId, Duration> {
    let mut best: HashMap<ts_derp::RegionId, Duration> = HashMap::new();
    for (stamp, report) in history {
        // Skip reports outside the window. `saturating_duration_since` guards a `stamp` that is
        // somehow after `now` (clock skew): age 0, always in-window.
        if now.saturating_duration_since(*stamp) > max_age {
            continue;
        }
        for r in report.iter() {
            best.entry(r.id)
                .and_modify(|d| {
                    if r.latency < *d {
                        *d = r.latency;
                    }
                })
                .or_insert(r.latency);
        }
    }
    best
}

/// Commit the netcheck decision before applying the separate disconnected relay hold.
/// Control and the latency history always receive unweighted samples. `silent_for` is the time
/// since the current home region last sent a DERP frame.
fn publish_home_report(
    watch: &watch::Sender<crate::status::NetcheckReport>,
    current: Option<ts_derp::RegionId>,
    silent_for: Option<Duration>,
    measurements: &[ts_netcheck::RegionResult],
    best_recent: &HashMap<ts_derp::RegionId, Duration>,
    map: Option<&ts_control::FoldedDerpMap>,
) -> Option<ts_derp::RegionId> {
    let (selected, mut report) =
        crate::status::NetcheckReport::select_home(current, measurements, best_recent, map);
    let kept = current
        .filter(|&id| crate::derp_latency::keeps_unprobed_home(id, silent_for, measurements, map));
    let home = kept.or(selected.map(|m| m.id));
    report.preferred_derp = home.map(|id| id.0.get());
    watch.send_replace(report);
    home
}

#[cfg(test)]
fn select_home_region(
    current: Option<ts_derp::RegionId>,
    measurements: &[ts_netcheck::RegionResult],
    best_recent: &HashMap<ts_derp::RegionId, Duration>,
) -> Option<ts_derp::RegionId> {
    crate::derp_latency::select_home_region(current, measurements, best_recent, None).map(|m| m.id)
}

/// The wire form of our endpoints, in the advertised (priority) order.
pub(crate) fn wire_endpoints(eps: &[ts_magicsock::SelfEndpoint]) -> Vec<Endpoint> {
    eps.iter()
        .map(|ep| Endpoint {
            endpoint: ep.addr,
            ty: match ep.ty {
                SelfEndpointType::Local => EndpointType::Local,
                SelfEndpointType::Stun => EndpointType::Stun,
                SelfEndpointType::Stun4LocalPort => EndpointType::Stun4LocalPort,
                SelfEndpointType::PortMapped => EndpointType::PortMapped,
            },
        })
        .collect()
}

/// Tell control which firewall this node uses, now and when it changes. Go reads it into each
/// NetInfo (`wgengine/magicsock/magicsock.go:1097`), and builds one with every netcheck report;
/// reporting changes directly here avoids waiting for the next netcheck report when the firewall
/// comes up after the first map.
fn report_firewall_mode(
    mut mode: watch::Receiver<&'static str>,
    client: ts_control::ControlHandle,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            client.set_firewall_mode(*mode.borrow_and_update());
            if mode.changed().await.is_err() {
                return;
            }
        }
    })
}

/// Keep the control client informed whether the host refused the node's network settings (Go
/// `health.RouterHealth`).
fn report_router_health(
    mut health: crate::failure::FailureRx,
    client: ts_control::ControlHandle,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            client.set_router_unhealthy(health.borrow_and_update().is_some());
            if health.changed().await.is_err() {
                return;
            }
        }
    })
}

/// Tell control which exit node this node uses, now and when it changes (Go
/// `applyPrefsToHostinfoLocked`, `ipn/ipnlocal/local.go:7225-7243`).
fn report_exit_node(
    mut selected: watch::Receiver<Option<ts_control::ExitNodeSelector>>,
    mut resolved: watch::Receiver<Option<crate::env::ResolvedExitNode>>,
    client: ts_control::ControlHandle,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let id = selected_exit_node_id(
                selected.borrow_and_update().as_ref(),
                resolved.borrow_and_update().as_ref(),
            );
            client.set_exit_node_id(id);
            let changed = tokio::select! {
                changed = selected.changed() => changed,
                changed = resolved.changed() => changed,
            };
            if changed.is_err() {
                return;
            }
        }
    })
}

/// The ID of the exit node that `selected` names. For an address or a name, that is the peer it was
/// last resolved to; before that there is no ID, and Go sends none either.
fn selected_exit_node_id(
    selected: Option<&ts_control::ExitNodeSelector>,
    resolved: Option<&crate::env::ResolvedExitNode>,
) -> Option<ts_control::StableNodeId> {
    match selected? {
        ts_control::ExitNodeSelector::StableId(id) => Some(id.clone()),
        selector => resolved
            .filter(|(of, _)| of == selector)
            .map(|(_, id)| id.clone()),
    }
}

/// Subscribe the runner to the bus messages it acts on. Both start-up paths call this, once the
/// control client exists.
async fn subscribe_inputs(
    env: &crate::Env,
    slf: &ActorRef<ControlRunner>,
) -> Result<(), crate::Error> {
    env.subscribe::<DerpLatencyMeasurement>(slf).await?;
    env.subscribe::<EndpointAdvertisement>(slf).await?;
    env.subscribe::<LinkState>(slf).await
}

/// Published when the host's network link goes down or comes back, by the opt-in network monitor or
/// by the embedder through [`Runtime::set_network_up`](crate::Runtime::set_network_up). The runner
/// pauses the control client while it is down (Go `LocalBackend.pauseOrResumeControlClientLocked`,
/// `ipn/ipnlocal/local.go:1159-1165`).
///
/// The bus has no replay: a subscriber also reads `Env::network_up` as it starts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkState {
    /// Whether any usable network path is up.
    pub up: bool,
}

impl Message<LinkState> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: LinkState, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!(up = msg.up, "host link state");
        self.client.handle().set_paused(!msg.up);
    }
}

/// Take `0` as the self node, as a netmap would.
#[cfg(test)]
pub(crate) struct SetSelfNode(pub(crate) Node);

#[cfg(test)]
impl Message<SetSelfNode> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: SetSelfNode, _: &mut Context<Self, Self::Reply>) {
        self.self_node.send_replace(Some(msg.0));
    }
}

/// Whether the control client is paused for a lost network.
#[cfg(test)]
pub(crate) struct LinkPaused;

#[cfg(test)]
impl Message<LinkPaused> for ControlRunner {
    type Reply = bool;

    async fn handle(&mut self, _: LinkPaused, _: &mut Context<Self, Self::Reply>) -> bool {
        self.client.handle().link_paused()
    }
}

impl Message<EndpointAdvertisement> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: EndpointAdvertisement, _ctx: &mut Context<Self, Self::Reply>) {
        let endpoints = wire_endpoints(&msg.endpoints);

        tracing::debug!(
            n_endpoints = endpoints.len(),
            "advertising endpoints to control"
        );

        self.client
            .set_endpoints(endpoints, msg.stun, msg.port_map)
            .await;
    }
}

/// Re-advertise this node's routable IP prefixes (`Hostinfo.RoutableIPs`) to control — the wire
/// half of a runtime [`Runtime::set_advertise_routes`](crate::Runtime::set_advertise_routes). Sent
/// as a direct `ask` from the runtime (not over the bus), so the route change reaches the live
/// map-poll client. `routes` is the final advertised set the caller wants control to grant.
#[derive(Debug)]
pub struct SetAdvertiseRoutes {
    /// The prefixes to advertise to control (already filtered to the final set).
    pub routes: Vec<ipnet::IpNet>,
}

impl Message<SetAdvertiseRoutes> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: SetAdvertiseRoutes, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!(n_routes = msg.routes.len(), "advertising routes to control");
        self.client.set_routable_ips(msg.routes).await;
    }
}

/// Update this node's `Hostinfo.Hostname` at control — the wire half of a runtime
/// [`Runtime::set_hostname`](crate::Runtime::set_hostname). A direct `ask` from the runtime, so the
/// change reaches the live map-poll client.
#[derive(Debug)]
pub struct SetHostname {
    /// The new hostname to report to control.
    pub hostname: String,
}

impl Message<SetHostname> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: SetHostname, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!("updating hostname at control");
        self.client.set_hostname(msg.hostname).await;
    }
}

/// Update this node's `Hostinfo.PeerRelay` at control — the wire half of
/// [`Runtime::set_relay_server_port`](crate::Runtime::set_relay_server_port).
#[derive(Debug)]
pub struct SetPeerRelay(pub bool);

impl Message<SetPeerRelay> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: SetPeerRelay, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::debug!(peer_relay = msg.0, "updating peer_relay at control");
        self.client.set_peer_relay(msg.0).await;
    }
}

/// A held test registration ended ([`Params::registered`]).
#[cfg(test)]
pub(crate) struct RegisteredForTest(bool);

#[cfg(test)]
impl Message<RegisteredForTest> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: RegisteredForTest, ctx: &mut Context<Self, Self::Reply>) {
        if msg.0 {
            self.on_first_registration().await;
        } else {
            ctx.stop();
        }
    }
}

/// A result of the first registration, as the control client reports it.
#[cfg(test)]
pub(crate) struct FirstAuthForTest(pub(crate) AuthKind);

#[cfg(test)]
impl Message<FirstAuthForTest> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: FirstAuthForTest, _: &mut Context<Self, Self::Reply>) {
        self.on_first_auth(msg.0).await;
    }
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) struct PeerRelayForTest;

#[cfg(test)]
impl Message<PeerRelayForTest> for ControlRunner {
    type Reply = bool;

    async fn handle(
        &mut self,
        _msg: PeerRelayForTest,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.client.peer_relay()
    }
}

/// Reads the routes in this node's outgoing `Hostinfo`.
#[cfg(test)]
pub(crate) struct RoutableIpsForTest;

#[cfg(test)]
impl Message<RoutableIpsForTest> for ControlRunner {
    type Reply = Option<Vec<ipnet::IpNet>>;

    async fn handle(
        &mut self,
        _msg: RoutableIpsForTest,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.client.routable_ips_for_test()
    }
}

/// Run a web-client auth RPC until it completes or `cancel` closes (caller dropped or outer
/// deadline fired), cancelling the in-flight future so abandoned polls do not leak.
async fn run_cancellable_web_client<F, S>(
    mut cancel: tokio::sync::oneshot::Receiver<()>,
    send: S,
    rpc: F,
) where
    S: FnOnce(Result<ts_control::WebClientAuthResponse, ts_control::WebClientError>),
    F: core::future::Future<
            Output = Result<ts_control::WebClientAuthResponse, ts_control::WebClientError>,
        >,
{
    tokio::select! {
        biased;
        _ = &mut cancel => {}
        result = rpc => {
            send(result);
        }
    }
}

#[cfg(test)]
mod web_client_cancel_tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use super::*;

    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn dropping_caller_cancels_inflight_web_client_rpc() {
        let dropped = Arc::new(AtomicBool::new(false));
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let (reply_tx, _reply_rx) = tokio::sync::oneshot::channel();

        let flag = DropFlag(dropped.clone());
        let task = tokio::spawn(run_cancellable_web_client(
            cancel_rx,
            move |res| {
                drop(reply_tx.send(res));
            },
            async move {
                let _hold = flag;
                std::future::pending::<()>().await;
                unreachable!()
            },
        ));

        tokio::task::yield_now().await;
        assert!(!dropped.load(Ordering::SeqCst));
        drop(cancel_tx);
        task.await.unwrap();
        assert!(
            dropped.load(Ordering::SeqCst),
            "in-flight web-client RPC must be dropped when caller goes away"
        );
    }
}

#[cfg(all(test, feature = "acme"))]
mod cert_owner_tests {
    use std::sync::Arc;

    use tokio::sync::watch;
    use ts_control::CertIssuer as _;

    use super::{
        ACME_DIRECTORY, AcmeSetDnsIssuer, CertScope, FAKE_CA, RenewalIssuer, issue_cert_pair_inner,
    };

    /// A CA on this host that refuses every order. It keeps the payload of each. Returns its directory.
    async fn refusing_ca(orders: Arc<std::sync::Mutex<Vec<serde_json::Value>>>) -> url::Url {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let directory = format!("{base}/directory").parse().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut request = Vec::new();
                let (path, body) = loop {
                    assert_ne!(sock.read_buf(&mut request).await.unwrap(), 0);
                    let text = String::from_utf8_lossy(&request);
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let length = head.lines().find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        let found = name.eq_ignore_ascii_case("content-length");
                        found.then(|| value.trim().parse::<usize>().unwrap())
                    });
                    if body.len() >= length.unwrap_or(0) {
                        let path = head.split_whitespace().nth(1).unwrap();
                        break (path.to_owned(), body.to_owned());
                    }
                };
                let (status, answer) = match path.as_str() {
                    "/directory" => (
                        "200 OK",
                        serde_json::json!({
                            "newNonce": format!("{base}/nonce"),
                            "newAccount": format!("{base}/account"),
                            "newOrder": format!("{base}/order"),
                            "renewalInfo": format!("{base}/renewal"),
                        }),
                    ),
                    "/nonce" | "/account" => ("200 OK", serde_json::json!({})),
                    "/renewal/old.id" => {
                        let window = serde_json::json!({
                            "start": "2026-01-02T00:00:00Z",
                            "end": "2026-01-03T00:00:00Z",
                        });
                        ("200 OK", serde_json::json!({"suggestedWindow": window}))
                    }
                    "/order" => {
                        let jws: serde_json::Value = serde_json::from_str(&body).unwrap();
                        let payload = jws["payload"].as_str().unwrap();
                        let payload = URL_SAFE_NO_PAD.decode(payload).unwrap();
                        let payload = serde_json::from_slice(&payload).unwrap();
                        orders.lock().unwrap().push(payload);
                        ("403 Forbidden", serde_json::json!({}))
                    }
                    other => panic!("{other}"),
                };
                let answer = answer.to_string();
                let answer = format!(
                    "HTTP/1.1 {status}\r\nReplay-Nonce: n\r\nLocation: {base}/account/1\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                );
                sock.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        directory
    }

    /// The issuer of the loop and that of a call both take the ID of the old certificate to the CA, and
    /// name none in a first order. The trait has a default for a renewal, so a lost ID shows nowhere else.
    #[tokio::test]
    async fn a_renewal_takes_the_old_certificate_to_the_ca() {
        const NAME: &str = "self.example.ts.net";
        let issuer = || {
            let config = ts_control::Config {
                server_url: "http://127.0.0.1:1".parse().unwrap(),
                ..Default::default()
            };
            let keys = Arc::new(ts_keys::NodeState::generate());
            let scope = CertScope {
                netmap: true,
                live: true,
                domains: vec![NAME.to_owned()],
                wildcards: false,
            };
            AcmeSetDnsIssuer {
                config,
                keys: Arc::new(std::sync::RwLock::new(keys)),
                scope: watch::channel(scope).1,
            }
        };
        let issuers: [(&str, Box<dyn ts_control::CertIssuer>); 2] = [
            ("a call", Box::new(issuer())),
            ("the loop", Box::new(RenewalIssuer(issuer()))),
        ];
        for (who, issuer) in issuers {
            let orders = Arc::default();
            let ca = refusing_ca(Arc::clone(&orders)).await;
            FAKE_CA
                .scope(ca, async {
                    let info = issuer.renewal_info("old.id").await.unwrap();
                    assert!(info.is_some(), "{who}");
                    assert!(issuer.renew(NAME, "old.id").await.is_err());
                    assert!(issuer.issue(NAME).await.is_err());
                })
                .await;
            let orders = orders.lock().unwrap();
            let replaces: Vec<_> = orders.iter().map(|o| o["replaces"].as_str()).collect();
            // The CA refuses the renewal, so the order without the ID follows. The last one is the first order.
            assert_eq!(replaces, [Some("old.id"), None, None], "{who}");
        }
    }

    /// An order that a test starts with a good account key ends on this host.
    #[tokio::test]
    async fn no_order_of_a_test_reaches_a_real_ca() {
        // First, so that nothing leaves this host if the address is wrong.
        let directory: url::Url = ACME_DIRECTORY.parse().unwrap();
        assert_eq!(directory.host_str(), Some("127.0.0.1"));

        let config = ts_control::Config {
            server_url: "http://127.0.0.1:1".parse().unwrap(),
            ..Default::default()
        };
        let keys = ts_keys::NodeState::generate();
        let order = issue_cert_pair_inner(&config, &keys, "self.example.ts.net", None);
        let order = tokio::time::timeout(core::time::Duration::from_secs(5), order).await;
        assert!(order.expect("it ends at once").is_err());

        // The question for the renewal time goes to the same place, also through the issuer of the loop.
        let (_scope, scope) = watch::channel(CertScope::default());
        let keys = Arc::new(std::sync::RwLock::new(Arc::new(keys)));
        let issuer = RenewalIssuer(AcmeSetDnsIssuer {
            config,
            keys,
            scope,
        });
        let answer = issuer.renewal_info("a.b");
        let answer = tokio::time::timeout(core::time::Duration::from_secs(5), answer).await;
        assert!(matches!(
            answer.expect("it ends at once"),
            Err(ts_control::CertError::Io(_))
        ));
    }

    /// The runtime's issuer owns its `CertDomains` and the wildcard over each (Go
    /// `resolveCertDomain`, `feature/acme/cert.go:736-774`), so its renewal loop leaves another
    /// runtime's domains in a shared cache alone.
    #[test]
    fn the_issuer_owns_only_this_nodes_cert_domains() {
        let (scope_tx, scope) = watch::channel(CertScope::default());
        let me = || vec!["me.tail.ts.net".to_owned()];
        let issuer = AcmeSetDnsIssuer {
            config: ts_control::Config::default(),
            keys: Arc::new(std::sync::RwLock::new(Arc::new(
                ts_keys::NodeState::generate(),
            ))),
            scope,
        };
        assert!(
            !issuer.owns("me.tail.ts.net"),
            "nothing before control's DNS config"
        );
        scope_tx.send_replace(CertScope {
            netmap: true,
            live: true,
            domains: me(),
            wildcards: false,
        });
        assert!(issuer.owns("me.tail.ts.net"));
        assert!(issuer.owns("ME.tail.ts.net."));
        assert!(!issuer.owns("other.tail.ts.net"));
        assert!(!issuer.owns("sub.me.tail.ts.net"));

        // A wildcard needs `dns-subdomain-resolve` on the self node (Go `cert.go:751-759`).
        assert!(!issuer.owns("*.me.tail.ts.net"), "capability missing");
        scope_tx.send_replace(CertScope {
            netmap: true,
            live: true,
            domains: me(),
            wildcards: true,
        });
        assert!(issuer.owns("*.me.tail.ts.net"));
        assert!(!issuer.owns("*.other.tail.ts.net"));

        // Control can withdraw the names again.
        scope_tx.send_replace(CertScope {
            netmap: true,
            live: true,
            ..CertScope::default()
        });
        assert!(!issuer.owns("me.tail.ts.net"));
        assert!(!issuer.owns("*.me.tail.ts.net"));
    }

    /// The runtime's cert entry points go through `get_or_issue`, which refuses a wildcard the
    /// node may not hold before it reads the cache or reaches control.
    #[tokio::test]
    async fn a_denied_wildcard_is_refused_before_issuance() {
        let (_scope_tx, scope) = watch::channel(CertScope {
            netmap: true,
            live: true,
            domains: vec!["me.tail.ts.net".to_owned()],
            wildcards: false,
        });
        let issuer = AcmeSetDnsIssuer {
            config: ts_control::Config::default(),
            keys: Arc::new(std::sync::RwLock::new(Arc::new(
                ts_keys::NodeState::generate(),
            ))),
            scope,
        };
        let cache = ts_control::CertCache::new();
        let err = cache.get_or_issue("*.me.tail.ts.net", None, &issuer).await;
        assert!(matches!(err, Err(ts_control::CertError::NotCertDomain(_))));
    }
}

#[cfg(test)]
mod status_acceptance_tests {
    use ts_control::{AuthKind, AuthOutcome, Epoch, LoginGen, Status, StatusError, StatusSource};

    use super::accepts;

    fn status(epoch: Epoch) -> Status {
        Status {
            source: StatusSource::Client,
            epoch,
            auth: None,
            err: None,
            logged_in: true,
            auth_cant_continue: false,
            in_map_poll: true,
            map: None,
            persist: None,
        }
    }

    /// Go `TestLogoutDuringTKASyncIgnoresStaleNetmap`'s shape: everything the client produced
    /// before it learned of a logout carries the old epoch and is dropped after it, whatever it
    /// is: facts, a node removal, a poll error, and a login result for the goal that was current.
    #[test]
    fn statuses_queued_before_a_logout_are_dropped_after_it() {
        let before = Epoch::initial();
        let goal = LoginGen::next();
        let queued = [
            status(before),
            Status {
                err: Some(StatusError::NodeRemoved),
                ..status(before)
            },
            Status {
                err: Some(StatusError::Poll(std::sync::Arc::new(
                    ts_control::Error::NetworkError(ts_control::Operation::MapRequest),
                ))),
                ..status(before)
            },
            Status {
                auth: Some(AuthOutcome {
                    login_gen: goal,
                    kind: AuthKind::Url("https://login.example/a".parse().unwrap()),
                }),
                ..status(before)
            },
        ];
        for st in &queued {
            assert!(accepts(st, before, Some(goal)), "{st:?}");
            assert!(!accepts(st, before.next(), None), "{st:?}");
        }
        assert!(accepts(&status(before.next()), before.next(), None));
    }

    /// A login result is accepted only for the goal submitted last: a superseded goal's result is
    /// dropped, and a success that arrives right after the goal was sent is accepted, because the
    /// goal is recorded before it is sent.
    #[test]
    fn only_the_current_goals_results_are_accepted() {
        let epoch = Epoch::initial();
        let (old, current) = (LoginGen::next(), LoginGen::next());
        let succeeded = |login_gen| Status {
            auth: Some(AuthOutcome {
                login_gen,
                kind: AuthKind::Succeeded,
            }),
            ..status(epoch)
        };
        assert!(!accepts(&succeeded(old), epoch, Some(current)));
        assert!(accepts(&succeeded(current), epoch, Some(current)));
        assert!(!accepts(&succeeded(current), epoch, None), "logged out");
    }
}

#[cfg(test)]
mod retain_dns_config_tests {
    use tokio::sync::watch;

    use super::retain_dns_config;

    fn cfg(cert_domains: &[&str]) -> ts_control::DnsConfig {
        ts_control::DnsConfig {
            magic_dns: true,
            cert_domains: cert_domains.iter().map(|d| (*d).to_owned()).collect(),
            ..Default::default()
        }
    }

    /// A delta without a DNS config keeps the config and cert domains from the last response that
    /// carried one (Go `ms.lastDNSConfig`); a later config replaces both, even an empty one.
    #[test]
    fn delta_without_dns_config_keeps_the_last_one() {
        let (dns_tx, dns_rx) = watch::channel(None);
        let (cert_tx, cert_rx) = watch::channel(Vec::new());

        let full = cfg(&["host.tail0123.ts.net"]);
        retain_dns_config(&dns_tx, &cert_tx, Some(&full));
        retain_dns_config(&dns_tx, &cert_tx, None);
        assert_eq!(*dns_rx.borrow(), Some(full));
        assert_eq!(*cert_rx.borrow(), vec!["host.tail0123.ts.net".to_owned()]);

        let emptied = cfg(&[]);
        retain_dns_config(&dns_tx, &cert_tx, Some(&emptied));
        assert_eq!(*dns_rx.borrow(), Some(emptied));
        assert!(cert_rx.borrow().is_empty());
    }
}

#[cfg(test)]
mod retain_tka_status_tests {
    use tokio::sync::watch;
    use ts_control::TkaStatus;

    use super::retain_tka_status;

    /// CodeRabbit on #740: `Device::tka_status` reads the folded map's lock status, so a new map
    /// session that sends no `TKAInfo` reports `None`, not the last session's head; an unchanged
    /// status wakes no watcher.
    #[test]
    fn the_reported_status_follows_the_folded_map() {
        let (cell, mut watcher) = watch::channel(None);
        let on = TkaStatus {
            head: "HEAD".into(),
            disabled: false,
        };
        retain_tka_status(&cell, Some(&on));
        assert_eq!(*watcher.borrow_and_update(), Some(on.clone()));
        retain_tka_status(&cell, Some(&on));
        assert!(!watcher.has_changed().unwrap(), "unchanged");
        retain_tka_status(&cell, None);
        assert_eq!(
            *watcher.borrow_and_update(),
            None,
            "a session without TKAInfo"
        );
    }
}

#[cfg(test)]
mod publish_authority_change_tests {
    use std::sync::Arc;

    use tokio::sync::watch;
    use ts_tka::{AumHash, Authority, State};

    use super::publish_authority_change;
    use crate::tka_chain::AuthorityChange;

    /// The peer tracker's enforcement cell follows what the authority asks for, from a finished
    /// task as from one a logout stopped: a verified chain is enforced, and a verified
    /// disablement clears the cell, so the tracker admits its peers with no lock.
    #[tokio::test]
    async fn a_verified_disablement_clears_the_enforced_authority() {
        let (cell, enforced) = watch::channel(None);
        let authority = Arc::new(Authority::from_state(AumHash([1; 32]), State::default()));
        publish_authority_change(None, &cell, AuthorityChange::Enforce(authority)).await;
        assert!(enforced.borrow().is_some(), "the chain is enforced");
        publish_authority_change(None, &cell, AuthorityChange::Disable).await;
        assert!(enforced.borrow().is_none(), "the lock is off");
    }
}

#[cfg(test)]
mod node_key_held_tests {
    use super::*;

    /// A logout is acknowledged on a task of its own, so a login after it can store a key first.
    /// The late answer must not delete that key; the next logout's does.
    #[test]
    fn a_late_logout_answer_leaves_the_key_of_the_next_login() {
        let cell = watch::Sender::new(None);
        let held = || cell.borrow().map(NodeKeyHeld::held);
        let first = Epoch::initial();
        let (second, third) = (first.next(), first.next().next());
        NodeKeyHeld::stored(&cell, first);
        assert_eq!(held(), Some(true));
        NodeKeyHeld::deleted(&cell, second);
        assert_eq!(held(), Some(false));
        NodeKeyHeld::stored(&cell, second);
        NodeKeyHeld::deleted(&cell, second);
        assert_eq!(held(), Some(true), "the key of the next login");
        NodeKeyHeld::deleted(&cell, third);
        assert_eq!(held(), Some(false));
    }
}

#[cfg(test)]
mod retain_self_node_tests {
    use tokio::sync::watch;
    use ts_control::Node;

    use super::retain_self_node;

    /// A self node named `foo` (Go's `someNode`), decoded from the wire like a map response's.
    fn self_node(stable_tailnet_id: Option<&str>) -> Node {
        let id = stable_tailnet_id.map_or(String::new(), |id| {
            format!(r#", "StableTailnetID": "{id}""#)
        });
        let json = format!(r#"{{"ID": 1, "StableID": "nself", "Name": "foo."{id}}}"#);
        let wire: ts_control_serde::Node = serde_json::from_str(&json).unwrap();
        Node::from(&wire)
    }

    /// Go `control/controlclient/map_test.go:TestNetmapForResponse/implicit_node`: a response
    /// without `Node` keeps the self node of the last response that carried one, here with its
    /// `StableTailnetID` (capability version 148). A later node replaces it whole, so one without
    /// the id clears it.
    #[test]
    fn response_without_node_keeps_the_last_self_node() {
        let (tx, rx) = watch::channel(None);

        let first = self_node(Some("tailnet-abcd"));
        retain_self_node(&tx, Some(&first));
        assert_eq!(*rx.borrow(), Some(first.clone()), "1st netmap");

        retain_self_node(&tx, None);
        assert_eq!(
            *rx.borrow(),
            Some(first),
            "2nd netmap, no Node in the response"
        );
        assert_eq!(
            rx.borrow()
                .as_ref()
                .and_then(|n| n.stable_tailnet_id.as_ref())
                .map(|id| id.0.as_str()),
            Some("tailnet-abcd")
        );

        let replaced = self_node(None);
        retain_self_node(&tx, Some(&replaced));
        assert_eq!(*rx.borrow(), Some(replaced));
        assert_eq!(
            rx.borrow()
                .as_ref()
                .and_then(|n| n.stable_tailnet_id.clone()),
            None
        );
    }
}

#[cfg(test)]
mod valid_pop_browser_url_tests {
    /// Go's `TestValidPopBrowserURL` (`ipn/ipnlocal/local_test.go:6093-6124`).
    #[test]
    fn matches_go() {
        for (server, url, want) in [
            (
                "https://login.tailscale.com",
                "https://login.tailscale.com/a/foo",
                true,
            ),
            (
                "https://controlplane.tailscale.com",
                "https://controlplane.tailscale.com/a/foo",
                true,
            ),
            (
                "https://login.tailscale.com",
                "https://tailscale.com/a/foo",
                true,
            ),
            (
                "https://login.tailscale.com",
                "https://example.com/a/foo",
                false,
            ),
            (
                "https://login.tailscale.com",
                "https://eviltailscale.com/a/foo",
                false,
            ),
            (
                "https://login.tailscale.com",
                "http://login.tailscale.com/a/foo",
                false,
            ),
            ("http://localhost", "http://localhost/a/foo", true),
            (
                "https://example.com",
                "https://login.example.com/a/foo",
                true,
            ),
            ("https://example.com", "https://other.com/a/foo", true),
            ("http://example.com", "http://login.example.com/a/foo", true),
            ("http://example.com", "http://other.com/a/foo", true),
            (
                "https://example.com",
                "http://login.example.com/a/foo",
                false,
            ),
            ("https://example.com", "javascript:alert(1)", false),
            ("https://example.com", "/a/foo", false),
            ("https://example.com", "", false),
            // Headscale, OIDC, custom ports, and IPv6 login URLs remain valid.
            (
                "https://headscale.example.com:8443",
                "https://headscale.example.com:8443/register/mkey:abc",
                true,
            ),
            (
                "https://headscale.example.com",
                "https://accounts.google.com/o/oauth2/v2/auth?client_id=x&redirect_uri=https%3A%2F%2Fheadscale.example.com%2Foidc%2Fcallback",
                true,
            ),
            (
                "https://[::1]:8443",
                "https://[::1]:8443/register/nodekey",
                true,
            ),
            (
                "https://controlplane.tailscale.com",
                "https://login.tailscale.com:443/a/foo",
                true,
            ),
        ] {
            assert_eq!(
                super::valid_pop_browser_url(url, &server.parse().unwrap()),
                want,
                "{server} {url:?}"
            );
        }
    }

    /// The parser takes these out or leaves them in, and health shows the text as it came.
    #[test]
    fn refuses_what_a_terminal_could_act_on() {
        let server = "https://controlplane.tailscale.com".parse().unwrap();
        assert!(super::valid_pop_browser_url(
            "https://tailscale.com/a",
            &server
        ));
        for url in [
            "ht\ntps://tailscale.com/a",
            "https://tailscale.com/a\r\nmore",
            "https://tailscale.com/a\t",
            "https://tailscale.com/a\x1b[31m",
            "https://tailscale.com/a\x7f",
            "https://tailscale.com/a\u{9b}31m",
            "\0https://tailscale.com/a",
            " https://tailscale.com/a",
            "https://tailscale.com/\u{202e}a",
            // For some programs the host is `evil.example`.
            r"https://tailscale.com\@evil.example/a",
            r"https://tailscale.com\a",
        ] {
            assert!(!super::valid_pop_browser_url(url, &server), "{url:?}");
        }
    }

    #[test]
    fn refuses_userinfo_missing_slashes_and_percent_hosts() {
        let ts_server: url::Url = "https://controlplane.tailscale.com".parse().unwrap();
        let custom_server: url::Url = "https://example.com".parse().unwrap();

        for server in [&ts_server, &custom_server] {
            for bad in [
                "https://user@tailscale.com/a",
                "https://user:pass@tailscale.com/a",
                "https://:pass@tailscale.com/a",
                "https://@tailscale.com/a",
                "https://evil.example@tailscale.com/a",
                "https:tailscale.com/a",
                "https:/tailscale.com/a",
                "https:///tailscale.com/a",
                "https://%74ailscale.com/a",
                "https://tailscale.com%2e/a",
                "https://foo%20bar.tailscale.com/a",
            ] {
                assert!(
                    !super::valid_pop_browser_url(bad, server),
                    "server={server} url={bad:?}"
                );
            }
        }

        // Normal URLs, including `@` and `%` outside the authority, remain valid.
        for (server, ok) in [
            (
                &ts_server,
                "https://login.tailscale.com/a/user@example.com?next=%2Fadmin#frag@1",
            ),
            (&ts_server, "https://tailscale.com:443/a"),
            (&custom_server, "https://login.example.com/a?x=%20"),
            (&custom_server, "https://[::1]:8443/a"),
        ] {
            assert!(
                super::valid_pop_browser_url(ok, server),
                "server={server} url={ok:?}"
            );
        }
    }

    /// Health is printed as it is, so no part of a message may carry a terminal sequence.
    #[test]
    fn a_message_is_plain_text() {
        const RAW: &str = "a\x1b]52;c;YQ==\x07\r\n\u{9b}31m\u{202e}\u{2066}é";
        const PLAIN: &str = "a ]52;c;YQ==    31m  é";
        let url = "https://login.tailscale.com/a".to_owned();
        let message = |text: &str| ts_control::DisplayMessage {
            title: text.to_owned(),
            text: text.to_owned(),
            primary_action: Some((url.clone(), text.to_owned())),
            ..Default::default()
        };
        let map = ts_control::FoldedMap {
            display_messages: std::sync::Arc::new(
                ["a b", "a\u{202e}b", "a\x1bb", r"a\u{1b}b"]
                    .map(|id| (id.to_owned(), message(RAW)))
                    .into(),
            ),
            ..Default::default()
        };
        let got = super::control_health(&map, &ts_control::DEFAULT_CONTROL_SERVER);
        // No two IDs become one.
        let ids = ["a b", r"a\u{202e}b", r"a\u{1b}b", r"a\u{5c}u{1b}b"];
        assert_eq!(got, ids.map(|id| (id.to_owned(), message(PLAIN))).into());
    }

    /// Go's `TestDisplayMessagesURLFilter` (`ipn/ipnlocal/local_test.go:9162-9201`): the message
    /// stays and its action goes.
    #[test]
    fn a_message_loses_an_action_with_a_bad_url() {
        let message = |url: &str| ts_control::DisplayMessage {
            title: "Testing".to_owned(),
            primary_action: Some((url.to_owned(), "Open".to_owned())),
            ..Default::default()
        };
        let good = message("https://login.tailscale.com/a/foo");
        let map = ts_control::FoldedMap {
            display_messages: std::sync::Arc::new(
                [
                    ("bad".to_owned(), message("https://www.evil.com")),
                    ("good".to_owned(), good.clone()),
                ]
                .into(),
            ),
            ..Default::default()
        };
        let got = super::control_health(&map, &ts_control::DEFAULT_CONTROL_SERVER);
        assert_eq!(got["good"], good);
        assert_eq!(got["bad"].title, "Testing");
        assert_eq!(got["bad"].primary_action, None);
    }
}

#[cfg(test)]
mod sticky_pop_browser_url_tests {
    use tokio::sync::watch;

    use super::sticky_update_pop_browser_url;

    fn url(s: &str) -> url::Url {
        s.parse().unwrap()
    }

    /// A non-empty URL publishes to the cell.
    #[test]
    fn non_empty_url_publishes() {
        let (tx, rx) = watch::channel(None);
        let u = url("https://login.example/consent");
        sticky_update_pop_browser_url(&tx, Some(&u));
        assert_eq!(*rx.borrow(), Some(u));
    }

    /// An absent (`None`) update — the common netmap tick — must NOT reset the cell. This is the
    /// regression guard for the thrash bug (a reset-every-tick would coalesce the URL away on the bus).
    #[test]
    fn absent_update_does_not_reset() {
        let u = url("https://login.example/consent");
        let (tx, rx) = watch::channel(Some(u.clone()));
        // Simulate many empty netmap updates.
        for _ in 0..5 {
            sticky_update_pop_browser_url(&tx, None);
        }
        assert_eq!(
            *rx.borrow(),
            Some(u),
            "empty updates must not clear the URL"
        );
    }

    /// The same URL repeated does not re-fire the watch (in-place dedupe via `send_if_modified`), so
    /// a subscriber isn't woken spuriously. Proven by the borrow not having been marked changed.
    #[test]
    fn repeated_same_url_does_not_refire() {
        let u = url("https://login.example/consent");
        let (tx, mut rx) = watch::channel(None);
        sticky_update_pop_browser_url(&tx, Some(&u)); // first: fires
        assert!(rx.has_changed().unwrap(), "first non-empty URL fires");
        rx.mark_unchanged();
        sticky_update_pop_browser_url(&tx, Some(&u)); // same: deduped
        assert!(
            !rx.has_changed().unwrap(),
            "repeating the same URL must not re-fire the watch"
        );
    }

    /// A genuinely new URL after a prior one fires again (sticky but tracks changes).
    #[test]
    fn new_url_after_prior_fires() {
        let a = url("https://login.example/a");
        let b = url("https://login.example/b");
        let (tx, rx) = watch::channel(None);
        sticky_update_pop_browser_url(&tx, Some(&a));
        sticky_update_pop_browser_url(&tx, Some(&b));
        assert_eq!(*rx.borrow(), Some(b));
    }

    /// The realistic session sequence: a URL stays sticky through a run of `None` ticks, and a
    /// *different* URL after that gap still fires. Chains the legs the other tests cover in isolation
    /// (the actual control cadence is "URL, then many empty updates, then maybe a new URL").
    #[test]
    fn sticky_through_none_gap_then_new_url_fires() {
        let a = url("https://login.example/a");
        let b = url("https://login.example/b");
        let (tx, rx) = watch::channel(None);
        sticky_update_pop_browser_url(&tx, Some(&a));
        for _ in 0..3 {
            sticky_update_pop_browser_url(&tx, None);
        }
        assert_eq!(*rx.borrow(), Some(a), "stayed sticky through the None gap");
        sticky_update_pop_browser_url(&tx, Some(&b));
        assert_eq!(
            *rx.borrow(),
            Some(b),
            "a new URL after a None gap still fires"
        );
    }

    /// Returning to a previously-seen URL (A → B → A) re-fires: the dedupe is against the cell's
    /// *current* value, not a full history, so A after B is a genuine change.
    #[test]
    fn returning_to_prior_url_refires() {
        let a = url("https://login.example/a");
        let b = url("https://login.example/b");
        let (tx, mut rx) = watch::channel(None);
        sticky_update_pop_browser_url(&tx, Some(&a));
        sticky_update_pop_browser_url(&tx, Some(&b));
        rx.mark_unchanged();
        sticky_update_pop_browser_url(&tx, Some(&a)); // back to A: differs from current (B) → fires
        assert!(
            rx.has_changed().unwrap(),
            "returning to a prior URL re-fires"
        );
        assert_eq!(*rx.borrow(), Some(a));
    }

    /// End-to-end de-thrash: feed a realistic netmap cadence (empty, empty, URL, empty, empty)
    /// through the producer into a cell, and count the changes a `run_bus`-style subscriber would
    /// observe via `changed()`. The whole point of the fix is that exactly ONE change survives the
    /// surrounding `None` thrash — the pre-fix code (`send_replace` every tick) would have woken the
    /// subscriber on every empty tick and coalesced the URL away. This exercises the producer + the
    /// watch-subscribe path together (the two halves the unit tests cover in isolation).
    #[tokio::test]
    async fn end_to_end_one_change_survives_none_thrash() {
        let u = url("https://login.example/consent");
        let (tx, mut rx) = watch::channel(None);
        // The cadence control actually sends: mostly-empty MapResponses with one carrying the URL.
        let cadence = [None, None, Some(&u), None, None];
        for incoming in cadence {
            sticky_update_pop_browser_url(&tx, incoming);
        }
        // A subscriber sees exactly one change, and it carries the URL (not a coalesced `None`).
        let mut changes = 0;
        while rx.has_changed().unwrap() {
            let v = rx.borrow_and_update().clone();
            changes += 1;
            assert_eq!(v, Some(u.clone()), "the surviving change carries the URL");
        }
        assert_eq!(changes, 1, "exactly one change survives the None thrash");
    }
}

#[cfg(test)]
mod home_region_hysteresis_tests {
    use core::time::Duration;
    use std::{collections::HashMap, sync::Arc, time::Instant};

    use ts_derp::RegionId;
    use ts_netcheck::RegionResult;

    use super::{DERP_HISTORY_MAX_AGE, best_recent, select_home_region};

    fn region(id: u32, latency_ms: u64) -> RegionResult {
        RegionResult {
            latency: Duration::from_millis(latency_ms),
            id: RegionId(core::num::NonZeroU32::new(id).unwrap()),
            latency_map_key: format!("region-{id}"),
            connected_remote: "127.0.0.1:0".parse().unwrap(),
        }
    }

    fn rid(id: u32) -> RegionId {
        RegionId(core::num::NonZeroU32::new(id).unwrap())
    }

    /// Call `select_home_region` with NO smoothing history — `best_recent` empty, so each region's
    /// smoothed latency falls back to its current sample, reproducing the original raw-vs-raw
    /// hysteresis these tests pin. (The smoothing-specific tests below pass a populated map.)
    fn sel(current: Option<RegionId>, m: &[RegionResult]) -> Option<RegionId> {
        select_home_region(current, m, &HashMap::new())
    }

    #[test]
    fn runner_reports_the_home_it_keeps_after_a_second_cycle() {
        let (tx, rx) = tokio::sync::watch::channel(crate::status::NetcheckReport::default());
        let first = [region(1, 4), region(2, 5)];
        let home = super::publish_home_report(&tx, None, None, &first, &HashMap::new(), None);
        let second = [region(2, 1), region(1, 4)];
        let choice = super::publish_home_report(&tx, home, None, &second, &HashMap::new(), None);
        assert_eq!(choice, Some(rid(1)));
        assert_eq!(rx.borrow().preferred_derp, Some(1));
        assert_eq!(rx.borrow().region_latencies[0].region_id, 2);
    }

    /// A lost probe answer does not move the home region while its DERP connection is alive.
    #[test]
    fn a_home_that_still_sends_frames_is_kept_without_a_measurement() {
        let map = ts_control::FoldedMap::default()
            .with_response(
                br#"{"DERPMap":{"Regions":{
                    "1":{"RegionID":1,"RegionCode":"a","RegionName":"A","Nodes":[{"Name":"n","RegionID":1,"HostName":"n.example"}]},
                    "2":{"RegionID":2,"RegionCode":"b","RegionName":"B","Nodes":[{"Name":"n","RegionID":2,"HostName":"n.example"}]},
                    "4":{"RegionID":4,"RegionCode":"d","RegionName":"D","NoMeasureNoHome":true,
                        "Nodes":[{"Name":"n","RegionID":4,"HostName":"n.example"}]}}}}"#,
            )
            .unwrap();
        let other = [region(2, 4)];
        let choose = |home, silent: Option<u64>, measured: &[RegionResult]| {
            let (tx, rx) = tokio::sync::watch::channel(Default::default());
            let choice = super::publish_home_report(
                &tx,
                Some(rid(home)),
                silent.map(Duration::from_secs),
                measured,
                &HashMap::new(),
                map.derp_map.as_deref(),
            );
            assert_eq!(rx.borrow().preferred_derp, choice.map(|id| id.0.get()));
            choice.map(|id| id.0.get())
        };
        assert_eq!(choose(1, Some(7), &other), Some(1));
        assert_eq!(choose(1, Some(8), &other), Some(2));
        assert_eq!(choose(1, None, &other), Some(2));
        // Nothing answered: two KeepAlive periods.
        assert_eq!(choose(1, Some(119), &[]), Some(1));
        assert_eq!(choose(1, Some(120), &[]), None);
        // The region left the map.
        assert_eq!(choose(3, Some(1), &other), Some(2));
        assert_eq!(choose(3, Some(1), &[]), None);
        // Control no longer allows the region as home.
        assert_eq!(choose(4, Some(1), &other), Some(2));
        assert_eq!(choose(4, Some(1), &[]), None);
    }

    /// Empty measurements yield no selection.
    #[test]
    fn empty_measurements_select_none() {
        assert!(sel(Some(rid(1)), &[]).is_none());
        assert!(sel(None, &[]).is_none());
    }

    /// First selection (no current home region) takes the best (lowest-latency) region directly.
    #[test]
    fn first_selection_takes_best() {
        let m = [region(1, 20), region(2, 50)];
        assert_eq!(sel(None, &m).unwrap(), rid(1));
    }

    /// Jitter within the 10ms absolute-diff band keeps the current region (no flap). Current=region 2
    /// at 25ms; new best=region 1 at 20ms (only 5ms better) -> keep region 2.
    #[test]
    fn keeps_current_when_within_absolute_diff() {
        let m = [region(1, 20), region(2, 25)];
        assert_eq!(
            sel(Some(rid(2)), &m).unwrap(),
            rid(2),
            "a 5ms improvement (< 10ms) must not flap the home region"
        );
    }

    /// A meaningful improvement (>10ms AND best <= 2/3 of current) switches. Current=region 2 at
    /// 100ms; new best=region 1 at 20ms -> switch to region 1.
    #[test]
    fn switches_on_meaningful_improvement() {
        let m = [region(1, 20), region(2, 100)];
        assert_eq!(
            sel(Some(rid(2)), &m).unwrap(),
            rid(1),
            "a large improvement must switch the home region"
        );
    }

    /// The two-thirds rule: even past the 10ms absolute diff, an improvement that does not beat 2/3
    /// of the current latency keeps the current region. current=60ms, best=45ms: diff=15ms (>10ms,
    /// so the absolute test alone would switch), but 45 > 60*2/3=40, so keep.
    #[test]
    fn keeps_current_when_two_thirds_rule_not_met() {
        let m = [region(1, 45), region(2, 60)];
        assert_eq!(
            sel(Some(rid(2)), &m).unwrap(),
            rid(2),
            "best (45ms) is not <= 2/3 of current (40ms), so keep current despite >10ms diff"
        );
    }

    /// When the current home region is no longer present in the measurements, take the new best.
    #[test]
    fn switches_when_current_region_absent() {
        let m = [region(1, 20), region(3, 25)];
        assert_eq!(
            sel(Some(rid(2)), &m).unwrap(),
            rid(1),
            "a current region absent from the measurements falls through to the best"
        );
    }

    /// When the best already IS the current home region, it is kept (no spurious change).
    #[test]
    fn keeps_current_when_it_is_already_best() {
        let m = [region(2, 20), region(1, 50)];
        assert_eq!(sel(Some(rid(2)), &m).unwrap(), rid(2));
    }

    /// The exit-node suggestion ranks on the *union* of the retained partial measurements, not on
    /// the newest one — this fork's form of upstream's `TestRecentReportsRetainFullNetcheck`.
    ///
    /// Go retains reports for `fullReportInterval + ReportTimeout` so the history is guaranteed to
    /// hold one *full* netcheck. This fork never produces a full one: `complete_threshold` ends
    /// every measurement once three regions have answered, so the window instead has to hold enough
    /// *partial* reports for their union to cover every region. Both halves are asserted against
    /// the production code — `best_recent`, which `ControlRunner::recent_region_latency` serves the
    /// suggestion from, and `suggest_exit_node`, the ranking itself.
    #[test]
    fn partial_reports_union_keeps_every_region_rankable() {
        use ts_control::StableNodeId;

        use crate::exit_node_suggest::{ExitNodeCandidate, suggest_exit_node};

        let now = Instant::now();

        // Six measurement cycles, each naming only three regions — what a `complete_threshold: 3`
        // measurement produces against a real derp map. The nearby regions 1/2/3 answer nearly every
        // cycle; region 9 (far away, 300ms) got in exactly ONE cycle, four minutes ago; region 7 has
        // never been measured at all. The 10-minute-old cycle is outside the retention window and
        // its absurdly good 5ms sample for region 9 must not survive into the ranking.
        let history = vec![
            (now - Duration::from_secs(600), Arc::new(vec![region(9, 5)])),
            (
                now - Duration::from_secs(240),
                Arc::new(vec![region(1, 13), region(2, 20), region(9, 300)]),
            ),
            (
                now - Duration::from_secs(180),
                Arc::new(vec![region(1, 11), region(2, 21), region(3, 30)]),
            ),
            (
                now - Duration::from_secs(120),
                Arc::new(vec![region(1, 14), region(2, 19), region(3, 31)]),
            ),
            (
                now - Duration::from_secs(60),
                Arc::new(vec![region(1, 10), region(2, 23), region(3, 29)]),
            ),
            (
                now,
                Arc::new(vec![region(1, 12), region(2, 18), region(3, 28)]),
            ),
        ];

        // Half one: every region any in-window cycle reached still has a latency to rank on, at its
        // lowest in-window sample. Region 9's stale 5ms is evicted; its 300ms stands.
        let recent = best_recent(&history, now, DERP_HISTORY_MAX_AGE);
        for (id, want_ms) in [(1, 10), (2, 18), (3, 28), (9, 300)] {
            assert_eq!(
                recent.get(&rid(id)).copied(),
                Some(Duration::from_millis(want_ms)),
                "region {id} must still be rankable off the retained history"
            );
        }
        assert!(
            !recent.contains_key(&rid(7)),
            "a region no in-window cycle ever measured has no latency"
        );

        fn exit_node(id: u32, derp: u32) -> ExitNodeCandidate {
            ExitNodeCandidate {
                node_id: i64::from(id),
                stable_id: StableNodeId(format!("stable{id}")),
                name: format!("peer{id}"),
                derp_region: Some(rid(derp)),
                online: Some(true),
                advertises_exit_route: true,
                has_suggest_cap: true,
                location: None,
            }
        }
        // One exit node in the far-but-measured region 9, one in the never-measured region 7.
        let candidates = [exit_node(9, 9), exit_node(7, 7)];
        let first_node = |nodes: &[ExitNodeCandidate], _: Option<&StableNodeId>| nodes[0].clone();

        // Half two: ranked on the history, region 9's four-minute-old 300ms beats region 7's nothing,
        // and the uniform region pick is never reached.
        let no_random = |_: &[RegionId]| panic!("select_region must not be reached");
        let got = suggest_exit_node(Some(1), &recent, &candidates, None, &no_random, &first_node)
            .expect("ok")
            .expect("some");
        assert_eq!(
            got.id,
            StableNodeId("stable9".to_owned()),
            "a region measured four minutes ago must still beat an unmeasured one"
        );

        // The regression this replaces: ranked on the NEWEST report alone — regions 1/2/3, the only
        // ones that cycle answered — neither candidate's region has a latency, so the suggestion
        // falls through to the uniform random pick and the unmeasured region 7 can win the coin flip.
        let newest: HashMap<RegionId, Duration> = history
            .last()
            .unwrap()
            .1
            .iter()
            .map(|r| (r.id, r.latency))
            .collect();
        let pick_seven = |regions: &[RegionId]| {
            assert!(regions.contains(&rid(7)) && regions.contains(&rid(9)));
            rid(7)
        };
        let got = suggest_exit_node(
            Some(1),
            &newest,
            &candidates,
            None,
            &pick_seven,
            &first_node,
        )
        .expect("ok")
        .expect("some");
        assert_eq!(
            got.id,
            StableNodeId("stable7".to_owned()),
            "ranking on one partial report leaves both candidates unmeasured and picks at random"
        );
    }

    /// `best_recent` is each region's MINIMUM latency over the in-window reports; a report older than
    /// `max_age` is excluded.
    #[test]
    fn best_recent_is_min_over_window_and_evicts_aged() {
        let now = Instant::now();
        // Two in-window reports for region 1 (50ms then 20ms) → min 20ms; region 2 once at 30ms.
        // One aged report (region 1 at 5ms) outside the window must be ignored.
        let history = vec![
            (
                now - Duration::from_secs(10 * 60), // aged out (> 5min)
                Arc::new(vec![region(1, 5)]),
            ),
            (
                now - Duration::from_secs(60),
                Arc::new(vec![region(1, 50), region(2, 30)]),
            ),
            (now, Arc::new(vec![region(1, 20)])),
        ];
        let br = best_recent(&history, now, DERP_HISTORY_MAX_AGE);
        assert_eq!(
            br.get(&rid(1)).copied(),
            Some(Duration::from_millis(20)),
            "region 1 min over the window is 20ms (the aged 5ms is excluded)"
        );
        assert_eq!(br.get(&rid(2)).copied(), Some(Duration::from_millis(30)));
    }

    /// The asymmetric comparison: the new best is chosen by its SMOOTHED (best_recent) latency while
    /// the old region is compared on its RAW current latency. A best region whose CURRENT sample
    /// looks much better but whose 5-min MIN is only marginally better must NOT flap the home region
    /// — exactly the oscillation the raw-vs-raw comparison would have switched on.
    #[test]
    fn smoothed_best_damps_oscillation_across_boundary() {
        // Current home = region 2, raw 60ms this cycle. Region 1's CURRENT sample is 20ms (a >2/3,
        // >10ms improvement → raw-vs-raw would SWITCH), but its 5-min MIN (best_recent) is 50ms
        // (it oscillates). Smoothed-best 50ms vs raw-old 60ms: diff 10ms is NOT < 10ms, but
        // 50 > 60*2/3=40 → keepOld. So we KEEP region 2, where the raw comparison would have flapped.
        let m = [region(1, 20), region(2, 60)];
        let mut br = HashMap::new();
        br.insert(rid(1), Duration::from_millis(50)); // smoothed best is worse than its raw sample
        br.insert(rid(2), Duration::from_millis(60));
        assert_eq!(
            select_home_region(Some(rid(2)), &m, &br).unwrap(),
            rid(2),
            "a best region whose 5-min min is only marginally better must not flap the home region"
        );

        // Sanity: with NO smoothing (raw 20ms best), the same inputs WOULD switch — proving the
        // smoothing is what holds it.
        assert_eq!(
            select_home_region(Some(rid(2)), &m, &HashMap::new()).unwrap(),
            rid(1),
            "raw-vs-raw (no smoothing) switches on the 20ms-vs-60ms current samples"
        );
    }

    /// Smoothing can reorder which region is "best": `measurements` is sorted by raw latency, but the
    /// smoothed minimum may favor a different region. `select_home_region` must pick by smoothed
    /// latency, not blindly trust `measurements[0]`.
    #[test]
    fn smoothed_best_may_differ_from_raw_first() {
        // Raw order: region 1 (10ms) is first. But region 2's 5-min min is 5ms while region 1's is
        // 40ms (region 1's 10ms was a lucky low sample). Smoothed-best is region 2. First selection.
        let m = [region(1, 10), region(2, 12)];
        let mut br = HashMap::new();
        br.insert(rid(1), Duration::from_millis(40));
        br.insert(rid(2), Duration::from_millis(5));
        assert_eq!(
            select_home_region(None, &m, &br).unwrap(),
            rid(2),
            "the smoothed-best region wins even when it is not the raw-latency first"
        );
    }

    /// Byte-faithful integer two-thirds boundary (the float-vs-integer divergence): at exactly
    /// `best == old * 2/3` (old=36ms, best=24ms), Go's integer `bestAny > old/3*2` = `24ms > 24ms`
    /// is FALSE, so it does NOT keep on the 2/3 arm; and `cond_a` `36-24=12ms < 10ms` is also false,
    /// so Go SWITCHES. A float `0.024 > 0.036*2.0/3.0 = 0.0239999997` would wrongly KEEP. This test
    /// pins the integer math: it must switch to the best.
    #[test]
    fn two_thirds_boundary_is_integer_not_float() {
        let m = [region(1, 24), region(2, 36)];
        // No smoothing (raw == smoothed): isolates the 2/3 arithmetic at the exact boundary.
        assert_eq!(
            sel(Some(rid(2)), &m).unwrap(),
            rid(1),
            "at best == old*2/3 the integer rule does NOT keep (Go switches); a float rule would keep"
        );
    }

    /// The `cond_a` (absolute-diff) arm via `saturating_sub`: when the old region's RAW current
    /// latency is FASTER than the smoothed-best (old=20ms raw, smoothed-best=50ms), `old - best_any`
    /// underflows. Go's signed subtraction is negative (`< 10ms` → keepOld); `saturating_sub` floors
    /// to 0 (`< 10ms` → keepOld) — same outcome. The old region is kept.
    #[test]
    fn old_faster_than_smoothed_best_keeps_via_absolute_diff() {
        // Current home = region 2, raw 20ms. Region 1 is the raw-best at 15ms but its smoothed min is
        // 50ms (it oscillates badly). smoothed-best candidate by min = region 2 (raw 20 == smoothed
        // 20, since br[2]=20) vs region 1 smoothed 50 → best is region 2 itself → already-best path.
        // To exercise the old<best_any underflow we need best != old: make region 1 the smoothed best
        // at 18ms but the OLD region's raw 20ms... use: old=region2 raw 20, best=region1 smoothed 18.
        let m = [region(1, 15), region(2, 20)];
        let mut br = HashMap::new();
        br.insert(rid(1), Duration::from_millis(18)); // smoothed-best = region 1 at 18ms
        br.insert(rid(2), Duration::from_millis(25)); // region 2 smoothed worse than its raw 20ms
        // best_any = 18ms (region 1). old (region 2) RAW = 20ms. 20 - 18 = 2ms < 10ms → keepOld.
        assert_eq!(
            select_home_region(Some(rid(2)), &m, &br).unwrap(),
            rid(2),
            "old raw (20ms) within 10ms of smoothed-best (18ms) keeps via the absolute-diff arm"
        );
    }
}

#[cfg(test)]
mod self_lockout_tests {
    use ts_tka::{AumHash, Authority, State};

    use super::{SelfLockVerdict, self_lock_verdict};

    fn node_key() -> ts_keys::NodePublicKey {
        ts_keys::NodePrivateKey::random().public_key()
    }

    /// An empty key-signature is the "not signed yet" case: `Unsigned`, never a lockout warning —
    /// so a tailnet that simply has not signed this node does not spam a `warn`.
    #[test]
    fn empty_signature_is_unsigned_not_locked_out() {
        let authority = Authority::from_state(AumHash([0; 32]), State::default());
        assert_eq!(
            self_lock_verdict(&node_key(), &[], &authority),
            SelfLockVerdict::Unsigned
        );
    }

    /// The self node of a Go-signed netmap, decoded from the wire as the map poll decodes it, is
    /// `Authorized` by the lock Go created (Go `tkaFilterNetmapLocked`'s self check passes); the
    /// same signature for another key is `LockedOut`.
    #[test]
    fn a_go_signed_self_node_is_authorized() {
        let go = crate::peer_tracker::tka_wire_tests::go_signed_netmap();
        let frame: ts_control_serde::MapResponse =
            serde_json::from_str(&go.full_map).expect("Go's frame decodes");
        let wire = frame.node.expect("the self node");
        let self_node = ts_control::Node::from(&wire);
        let authority = go.authority();
        assert_eq!(
            self_lock_verdict(&self_node.node_key, &self_node.key_signature, &authority),
            SelfLockVerdict::Authorized
        );
        assert!(matches!(
            self_lock_verdict(&node_key(), &self_node.key_signature, &authority),
            SelfLockVerdict::LockedOut(_)
        ));
    }

    /// A non-empty key-signature that does not authorize self classifies as `LockedOut` — the
    /// operator-facing condition — and the verdict carries the verify error string for the log. Here
    /// the blob is non-empty (so we attempt verification rather than short-circuiting to `Unsigned`)
    /// but is not a valid NodeKeySignature CBOR (`0x01` decodes as a bare uint with trailing bytes),
    /// so `node_key_authorized` returns a `Decode` error → `LockedOut`. The cryptographic-rejection
    /// arms (`UntrustedKey` / `BadSignature` for a well-formed-but-untrusted NKS) are covered by
    /// `ts_tka`'s own `node_key_authorized` tests; this only needs to prove the runtime classifier
    /// routes a verify `Err` to `LockedOut`.
    #[test]
    fn unverifiable_signature_is_locked_out() {
        let authority = Authority::from_state(AumHash([0; 32]), State::default());
        let verdict = self_lock_verdict(&node_key(), &[0x01, 0x02, 0x03], &authority);
        assert!(
            matches!(verdict, SelfLockVerdict::LockedOut(_)),
            "a signature the lock cannot authorize must classify as LockedOut, got {verdict:?}"
        );
    }

    #[test]
    fn health_state_clears_warnings_when_authority_removed_and_respects_state_dir() {
        let go = crate::peer_tracker::tka_wire_tests::go_signed_netmap();
        let frame: ts_control_serde::MapResponse =
            serde_json::from_str(&go.full_map).expect("Go's frame decodes");
        let signed_self = ts_control::Node::from(&frame.node.expect("the self node"));
        let mut unsigned_self = signed_self.clone();
        unsigned_self.key_signature.clear();
        let authority = go.authority();
        let health = crate::health::HealthTracker::new();

        // With a state dir on disk, unsigned self raises only tailnet-lock, not no-statedir.
        super::update_tka_health_state(&health, Some(&authority), Some(&unsigned_self), true);
        let state = health.current_state();
        assert!(
            state
                .warnings
                .contains_key(crate::health::codes::TAILNET_LOCK)
        );
        assert!(
            !state
                .warnings
                .contains_key(crate::health::codes::NO_TAILNET_LOCK_STATE_DIR)
        );

        // Without a state dir, both warnings are present.
        super::update_tka_health_state(&health, Some(&authority), Some(&unsigned_self), false);
        let state = health.current_state();
        assert!(
            state
                .warnings
                .contains_key(crate::health::codes::TAILNET_LOCK)
        );
        assert!(
            state
                .warnings
                .contains_key(crate::health::codes::NO_TAILNET_LOCK_STATE_DIR)
        );

        // Removing the authority (lock disabled) clears both warnings.
        super::update_tka_health_state(&health, None, Some(&unsigned_self), false);
        assert!(health.current_state().warnings.is_empty());
    }
}

#[cfg(test)]
mod netmap_cache_cold_start_tests {
    //! The cold start from the netmap cache, against a real bus and peer tracker, and the home
    //! region held while control is unreachable.

    #[cfg(unix)]
    use std::sync::{Arc, Mutex};

    #[cfg(unix)]
    use kameo::{actor::Spawn as _, message::Context, prelude::Message};
    #[cfg(unix)]
    use tokio::sync::watch;

    use super::relay_home;
    #[cfg(unix)]
    use super::replay_netmap_cache;
    #[cfg(unix)]
    use crate::peer_tracker::{
        PeerState, PeerTracker,
        tka_tests::{await_peer_count, test_env},
    };

    /// A netmap subscriber that records the `silent_disco` knob of every peer snapshot the tracker
    /// publishes: the knob the direct manager reads, set from the self node's `silent-disco`.
    #[cfg(unix)]
    struct KnobTap(Arc<Mutex<Vec<bool>>>);
    #[cfg(unix)]
    impl kameo::Actor for KnobTap {
        type Args = Arc<Mutex<Vec<bool>>>;
        type Error = crate::Error;
        async fn on_start(
            seen: Self::Args,
            _: kameo::actor::ActorRef<Self>,
        ) -> Result<Self, Self::Error> {
            Ok(Self(seen))
        }
    }
    #[cfg(unix)]
    impl Message<Arc<PeerState>> for KnobTap {
        type Reply = ();
        async fn handle(&mut self, m: Arc<PeerState>, _: &mut Context<Self, Self::Reply>) {
            self.0.lock().unwrap().push(m.silent_disco);
        }
    }

    fn region(id: u32) -> ts_derp::RegionId {
        ts_derp::RegionId(core::num::NonZeroU32::new(id).unwrap())
    }

    /// What a cold start's replay left: the tracker and bus it ran on, the home region it restored
    /// (and the relay's), and the `silent_disco` values of the peer snapshots it published.
    #[cfg(unix)]
    struct ColdStart {
        tracker: kameo::actor::ActorRef<PeerTracker>,
        restored: Option<ts_derp::RegionId>,
        relay_home: Option<ts_derp::RegionId>,
        knobs: Arc<Mutex<Vec<bool>>>,
    }

    /// Cold-start from a cache written by the cache writer whose self node carries `cached_self`
    /// (`None`: the key the node boots under) and one peer, against a real bus and tracker. Returns
    /// once the tracker's netmap watch has advanced for the replayed update.
    #[cfg(unix)]
    async fn cold_start(
        label: &str,
        env: crate::Env,
        cached_self: Option<ts_keys::NodePublicKey>,
    ) -> ColdStart {
        let dir = std::env::temp_dir().join(format!(
            "ts-rs-netmap-cache-cold-start-{label}-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        let cache = ts_control::NetmapCache::new(&dir);
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());
        writer.restore_home_derp(3);
        let self_key = cached_self.unwrap_or(env.keys.node_keys.public);
        let frame = r#"{
            "Node": {"ID": 1, "StableID": "self-1", "Addresses": ["100.64.0.1/32"],
                     "Key": "SELF_KEY", "CapMap": {"cache-network-maps": null, "silent-disco": null}},
            "Peers": [{"ID": 2, "StableID": "peer-2", "Addresses": ["100.64.0.2/32"],
                       "Key": "nodekey:0202020202020202020202020202020202020202020202020202020202020202"}],
            "DERPMap": {"HomeParams": {"RegionScore": {"3": 0.5}},
                        "Regions": {"3": {"RegionID": 3, "RegionCode": "tst", "RegionName": "Test",
                                          "Latitude": 40.4, "Nodes": []}}}
        }"#
        .replace("SELF_KEY", &self_key.to_string());
        writer
            .fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH)
            .expect("an acknowledgement")
            .installed()
            .await;

        let (_tka_tx, tka_rx) = watch::channel(None);
        let tracker = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        assert!(
            tracker
                .ask(crate::peer_tracker::AllPeers)
                .await
                .expect("peer tracker started")
                .is_empty()
        );
        let mut watch = tracker
            .ask(crate::peer_tracker::WatchNetmap)
            .await
            .expect("the netmap watch");
        let knobs: Arc<Mutex<Vec<bool>>> = Arc::default();
        let tap = KnobTap::spawn(knobs.clone());
        env.subscribe::<Arc<PeerState>>(&tap)
            .await
            .expect("subscribe the tap");
        let (home_tx, home_rx) = watch::channel(None);

        // Put a query in the mailbox before the cache reaches the tracker.
        let lookup = tracker
            .ask(crate::peer_tracker::PeerByName {
                name: "peer".into(),
            })
            .enqueue()
            .await
            .expect("queued");
        let restored = replay_netmap_cache(
            &ts_control::NetmapCache::new(&dir),
            &crate::tka_chain::ChainState::None,
            &env,
            &home_tx,
        )
        .await;
        tokio::time::timeout(std::time::Duration::from_secs(10), watch.changed())
            .await
            .expect("the tracker processed the replayed update")
            .expect("the tracker is alive");
        let lookup = std::pin::pin!(async move { lookup.await.unwrap() });
        assert_eq!(
            futures::poll!(lookup).is_pending(),
            self_key != env.keys.node_keys.public,
            "only a cache under the boot key can answer the parked lookup"
        );
        std::fs::remove_dir_all(&dir).ok();
        let relay_home = *home_rx.borrow();
        ColdStart {
            tracker,
            restored: restored.home,
            relay_home,
            knobs,
        }
    }

    /// Go `TestLoadCachedNetMap` starts the backend and checks the netmap it ends up with, and that
    /// the knobs were set from the cached self node; here a cold start replays the cache onto a real
    /// bus, the peer tracker installs the cached peer and publishes the self node's `silent-disco`
    /// knob to its subscribers, and the relay's home region is the one the cached self node records
    /// (Go `ForceSetNearestDERP(cachedHome)`). The cache is written by the cache writer, as a live
    /// node writes it, under the key the node boots with (the positive control of the self-key
    /// gate).
    #[cfg(unix)]
    #[tokio::test]
    async fn a_cold_start_installs_the_cached_netmap_and_home_region() {
        let env = test_env();
        let start = cold_start("match", env.clone(), None).await;
        // Go's `DERPMap` answers from the cached netmap, with every field and the region scores.
        let map = env.derp_map.borrow().clone().expect("the cached DERP map");
        assert_eq!(map.go_regions.as_ref().unwrap()[&region(3)].latitude, 40.4);
        let scores = map.home_params.as_ref().unwrap().region_score.as_ref();
        assert_eq!(scores.unwrap()[&region(3)], 0.5);
        assert_eq!(start.restored, Some(region(3)));
        assert_eq!(
            start.relay_home,
            Some(region(3)),
            "the relay's home is the cached one"
        );
        let peers = await_peer_count(&start.tracker, 1).await;
        assert_eq!(
            peers[0].stable_id.0, "peer-2",
            "the cached peer is installed"
        );
        assert_cached_silent_disco(&start).await;
    }

    #[cfg(unix)]
    async fn assert_cached_silent_disco(start: &ColdStart) {
        let knob = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if let Some(knob) = start.knobs.lock().unwrap().last().copied() {
                    return knob;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a peer snapshot");
        assert!(
            knob,
            "the cached self node's silent-disco reaches the subscribers"
        );
    }

    /// The cache was written under another node key than the one this start boots with
    /// (a K2 the store never committed). Go zeroes the engine's key when it is not the netmap's
    /// (`local.go:6486-6497`); here the cached peers are withheld. The self node, its knob and the
    /// home region still replay, and the engine stays on the boot key. The tracker's watch has
    /// advanced for the replay before the peers are counted.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_cache_written_under_another_node_key_supplies_no_peers() {
        let stack = crate::key_handoff::tests::Stack::start().await;
        let other = ts_keys::NodeKeyPair::new().public;
        let start = cold_start("mismatch", stack.env.clone(), Some(other)).await;
        assert_eq!(start.restored, Some(region(3)), "the home region replays");
        assert_eq!(start.relay_home, Some(region(3)));
        let peers = start
            .tracker
            .ask(crate::peer_tracker::AllPeers)
            .await
            .expect("peer tracker is alive");
        assert!(peers.is_empty(), "no cached peer is installed: {peers:?}");
        assert_cached_silent_disco(&start).await;
        assert_eq!(stack.engine_keys().await, [stack.startup; 4]);
    }

    /// A cached self node under another key tells us nothing about a retained peer. The
    /// first live map answers both a parked lookup and Taildrop's immediate refresh.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_key_mismatch_leaves_peer_queries_waiting_for_the_first_live_map() {
        use crate::peer_tracker::{PeerByName, PeerRefresh, RefreshPeer, tka_tests::peer_node};

        for present in [true, false] {
            let env = test_env();
            let mut me = peer_node("self-1", [1; 32], vec![]);
            me.node_key = env.keys.node_keys.public;
            let other = ts_keys::NodeKeyPair::new().public;
            let tracker = cold_start("mismatch-queries", env, Some(other))
                .await
                .tracker;
            let mut peer = peer_node("peer-2", [2; 32], vec![]);
            peer.id = 2;
            let lookup = tracker
                .ask(PeerByName {
                    name: peer.hostname.clone(),
                })
                .enqueue()
                .await
                .expect("queued");
            // The refresh runs behind the lookup in the mailbox.
            let refresh = tracker.ask(RefreshPeer::from(&peer)).await.unwrap();
            let mut lookup = std::pin::pin!(async move { lookup.await.unwrap() });
            assert_eq!(
                (futures::poll!(lookup.as_mut()), refresh),
                (std::task::Poll::Pending, PeerRefresh::NoNetmap)
            );

            let mut map = ts_control::FoldedMap {
                self_node: Some(Arc::new(me)),
                ..Default::default()
            };
            if present {
                Arc::make_mut(&mut map.peers).insert(peer.id, Arc::new(peer.clone()));
            }
            let (_, install) = super::map_messages(
                &mut Default::default(),
                ts_control::SessionOpen::Fresh,
                Arc::new(map),
                None,
                ts_control::Epoch::initial(),
            );
            tracker.ask(install).await.unwrap();
            let found = tokio::time::timeout(std::time::Duration::from_secs(5), lookup)
                .await
                .expect("the live map answers the lookup");
            assert_eq!(found.as_ref(), present.then_some(&peer));
            let refresh = tracker.ask(RefreshPeer::from(&peer)).await.unwrap();
            if present {
                assert_eq!(refresh, PeerRefresh::Current(Box::new(peer)));
            } else {
                assert_eq!(refresh, PeerRefresh::Withdrawn);
            }
        }
    }

    /// The same replay, read before publication: a mismatched cache has no peer rows and no patches
    /// but keeps its self node and DERP map; a matching one keeps its peers.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_self_key_gate_clears_rows_and_patches_only_on_a_mismatch() {
        let boot = ts_keys::NodeKeyPair::new().public;
        let other = ts_keys::NodeKeyPair::new().public;
        let dir = std::env::temp_dir().join(format!("ts-rs-self-key-gate-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let cache = ts_control::NetmapCache::new(&dir);
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());
        let frame = r#"{
            "Node": {"ID": 1, "StableID": "self-1", "Addresses": ["100.64.0.1/32"],
                     "Key": "SELF_KEY", "CapMap": {"cache-network-maps": null}},
            "Peers": [{"ID": 2, "StableID": "peer-2", "Addresses": ["100.64.0.2/32"],
                       "Key": "nodekey:0202020202020202020202020202020202020202020202020202020202020202"}],
            "DERPMap": {"Regions": {"3": {"RegionID": 3, "RegionCode": "tst", "RegionName": "Test",
                                          "Nodes": []}}}
        }"#
        .replace("SELF_KEY", &other.to_string());
        writer
            .fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH)
            .expect("an acknowledgement")
            .installed()
            .await;

        let none = crate::tka_chain::ChainState::None;
        let (mismatched, _) = super::load_cached_netmap(&cache, &none, boot)
            .await
            .expect("the cache loads");
        assert!(mismatched.peer_update.is_none(), "no peer rows");
        assert!(mismatched.peer_patches.is_empty(), "no patches");
        assert_eq!(mismatched.node.map(|n| n.node_key), Some(other));
        assert!(mismatched.derp.is_some(), "the DERP map replays");

        let (matching, _) = super::load_cached_netmap(&cache, &none, other)
            .await
            .expect("the cache loads");
        assert!(matches!(
            matching.peer_update,
            Some(ts_control::PeerUpdate::Full(ref peers)) if peers.len() == 1
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A cache file the cache writer never produces (it folds patches into the peers): a self node
    /// under `self_key` and a patch for peer 2, with no `Peers`. The reader accepts it, and an
    /// unlocked tailnet replays its patches whole.
    #[cfg(unix)]
    fn patch_only_cache(label: &str, self_key: ts_keys::NodePublicKey) -> std::path::PathBuf {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let dir = std::env::temp_dir().join(format!(
            "ts-rs-patch-only-cache-{label}-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("scratch dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let body = format!(
            r#"{{"Node": {{"ID": 1, "StableID": "self-1", "Addresses": ["100.64.0.1/32"],
                          "Key": "{self_key}", "CapMap": {{"cache-network-maps": null}}}},
                "PeersChangedPatch": [{{"NodeID": 2, "Online": true}}]}}"#
        );
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(ts_control::NETMAP_CACHE_FILE))
            .expect("cache file");
        std::io::Write::write_all(&mut file, body.as_bytes()).expect("write cached netmap");
        dir
    }

    /// The gate clears the patches too: a patch-only cache keeps them under the boot key and loses
    /// them, with its self node, under another.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_self_key_gate_clears_patches_of_a_patch_only_cache() {
        let boot = ts_keys::NodeKeyPair::new().public;
        let other = ts_keys::NodeKeyPair::new().public;
        let none = crate::tka_chain::ChainState::None;
        for (label, cached, patches) in [("match", boot, 1), ("mismatch", other, 0)] {
            let dir = patch_only_cache(label, cached);
            let (update, _) =
                super::load_cached_netmap(&ts_control::NetmapCache::new(&dir), &none, boot)
                    .await
                    .expect("the cache loads");
            std::fs::remove_dir_all(&dir).ok();
            assert_eq!(update.peer_patches.len(), patches, "{label}");
            assert_eq!(update.node.map(|n| n.node_key), Some(cached), "{label}");
        }
    }

    /// Go `maybeSetNearestDERP`'s cases: connected, the selection wins; not connected with a home
    /// region (a restored one, say), it is kept; not connected without one, the selection wins.
    #[test]
    fn the_home_region_is_held_without_control() {
        assert_eq!(relay_home(region(11), Some(region(7)), true), region(11));
        assert_eq!(relay_home(region(11), Some(region(7)), false), region(7));
        assert_eq!(relay_home(region(11), None, false), region(11));
        assert_eq!(relay_home(region(11), None, true), region(11));
    }
}

#[cfg(test)]
mod cached_replay_tests {
    //! The cold-start replay of a netmap cached under Tailnet Lock: which of its peers this node
    //! dials before control has answered.
    //!
    //! Go replays its cached map through `setNetMapLocked`, so `tkaFilterNetmapLocked`
    //! (`ipn/ipnlocal/tailnet-lock.go`, upstream `9ea7cba44591e0cd840c6c94d23274dd222059bf`) runs
    //! over it against the authority it re-opened from disk, and the peers holding a valid signature
    //! survive. These cover the same outcome here, over a chain persisted beside the netmap.

    use ed25519_dalek::SigningKey;
    use ts_tka::{Aum, AumHash, AumKey, Authority, KeyKind, MemAumStore, NodeKeySignature};

    use super::{TkaStatus, vouch_cached_peers};
    use crate::peer_tracker::{PeerTracker, tka_tests::peer_node};

    /// The node key of the peer the lock authorizes in these tests.
    const SIGNED_PEER_KEY: [u8; 32] = [9u8; 32];
    /// The node key of the peer that presents nothing.
    const UNSIGNED_PEER_KEY: [u8; 32] = [10u8; 32];

    /// A locked tailnet: a genesis checkpoint trusting `signer` (signed by it, so the chain verifies),
    /// plus the store and the [`Authority`] a completed sync would hold.
    fn locked_tailnet(signer: &SigningKey) -> (MemAumStore, AumHash, Authority) {
        let key = AumKey {
            kind: KeyKind::Ed25519,
            votes: 1,
            public: signer.verifying_key().to_bytes().to_vec(),
            meta: Vec::new(),
        };
        let mut genesis = Aum::new_genesis_checkpoint(vec![key], vec![vec![0x11; 32]])
            .expect("a well-formed genesis checkpoint");
        genesis.sign(signer);
        let oldest = genesis.hash();
        let store = MemAumStore::from_aums([genesis]);
        let authority = crate::tka_sync::authority_from_encoded_chain(
            &crate::tka_sync::encode_chain(&store, oldest).expect("encode"),
        )
        .expect("the chain verifies");
        (store, oldest, authority)
    }

    /// The status control stamped on the netmap that was cached under `authority`.
    fn cached_lock(authority: &Authority) -> TkaStatus {
        TkaStatus {
            head: authority.head().to_base32(),
            disabled: false,
        }
    }

    /// The headline: with the authority those peers were cached under, the cold start hands every
    /// cached peer to the tracker's admission, which installs the peer that authority authorizes
    /// and drops the one it does not.
    ///
    /// Without the persisted authority this replays **nothing** — which is what made a locked
    /// tailnet lose the cache entirely, while Go kept dialing its authorized peers.
    #[tokio::test]
    async fn a_persisted_authority_replays_the_peers_it_authorizes() {
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let (_store, _oldest, authority) = locked_tailnet(&signer);

        let signed = peer_node(
            "signed-peer",
            SIGNED_PEER_KEY,
            NodeKeySignature::sign_direct(&SIGNED_PEER_KEY, &signer).serialize(),
        );
        let unsigned = ts_control::Node {
            id: 2,
            ..peer_node("unsigned-peer", UNSIGNED_PEER_KEY, Vec::new())
        };

        let replayed = vouch_cached_peers(
            Some(&authority),
            &cached_lock(&authority),
            vec![signed, unsigned],
        );
        assert_eq!(replayed.len(), 2, "the gate passes the whole candidate");

        assert_eq!(
            PeerTracker::admitted_for_test(Some(authority), replayed),
            ["signed-peer"],
            "the peer the lock authorizes is dialed at cold start; the unsigned one is dropped"
        );
    }

    /// Review 88 H4 (design F2a-1 on the replay path): the cache holds signed A and its valid
    /// rotation successor B, and the node restarts after B expired on the local clock, unflagged by
    /// control. The replay runs no lock pass of its own over the raw rows; the tracker's admission
    /// breaks B's key before the lock pass reads its rotation, so B is absent and A stays. Before the
    /// fix the replay's own pass let raw B obsolete A, and the tracker then dropped B for its expiry:
    /// neither was installed.
    #[tokio::test]
    async fn a_cached_successor_that_expired_offline_keeps_its_predecessor() {
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let (_store, _oldest, authority) = locked_tailnet(&signer);
        let pivot = SigningKey::from_bytes(&[9u8; 32]);
        let a_key = pivot.verifying_key().to_bytes();
        let a = peer_node(
            "a",
            a_key,
            NodeKeySignature::sign_direct(&a_key, &signer).serialize(),
        );
        let b_key = [4u8; 32];
        let mut b = ts_control::Node {
            id: 2,
            ..peer_node(
                "b",
                b_key,
                NodeKeySignature::sign_rotation(&b_key, &signer, &pivot).serialize(),
            )
        };
        let now = chrono::DateTime::from_timestamp(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("after the epoch")
                .as_secs() as i64,
            0,
        )
        .expect("a valid time");
        b.node_key_expiry = Some(now - chrono::TimeDelta::hours(1));

        let fresh = PeerTracker::admitted_for_test(Some(authority.clone()), {
            let mut live_b = b.clone();
            live_b.node_key_expiry = None;
            vec![a.clone(), live_b]
        });
        assert_eq!(fresh, ["b"], "while B is live its rotation obsoletes A");

        let replayed = vouch_cached_peers(Some(&authority), &cached_lock(&authority), vec![a, b]);
        assert_eq!(
            PeerTracker::admitted_for_test(Some(authority), replayed),
            ["a"],
            "A survives B's offline expiry; B is absent under the lock"
        );
    }

    /// No persisted authority (this node has never completed a sync, or the chain did not verify) ⇒
    /// no peers. There is nothing to check a signature against, and a peer the lock revoked while
    /// this node was off must not be dialed on the strength of a cache entry.
    #[test]
    fn without_an_authority_no_cached_peer_is_replayed() {
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let (_store, _oldest, authority) = locked_tailnet(&signer);
        let signed = peer_node(
            "signed-peer",
            SIGNED_PEER_KEY,
            NodeKeySignature::sign_direct(&SIGNED_PEER_KEY, &signer).serialize(),
        );

        assert!(
            vouch_cached_peers(None, &cached_lock(&authority), vec![signed]).is_empty(),
            "a peer nothing can vouch for waits for control's first netmap"
        );
    }

    /// A netmap cached on disk (raw `MapResponse` JSON, exactly what `NetmapCache` persists), in a
    /// directory private to this user so the cache's own vetting accepts it.
    fn cache_dir_with(label: &str, tka_info: &str, peers: &str) -> std::path::PathBuf {
        #[cfg(unix)]
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let dir = std::env::temp_dir().join(format!(
            "ts-rs-cached-replay-{}-{label}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("scratch dir");
        #[cfg(unix)]
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");

        let body = format!(
            r#"{{
                {tka_info}
                "Node": {{
                    "ID": 1,
                    "StableID": "self-1",
                    "Key": "nodekey:0101010101010101010101010101010101010101010101010101010101010101",
                    "Name": "self.example.ts.net.",
                    "Addresses": ["100.64.0.1/32"],
                    "CapMap": {{"cache-network-maps": null}}
                }},
                "Peers": [{peers}],
                "DERPMap": {{ "Regions": {{ "3": {{
                    "RegionID": 3, "RegionCode": "tst", "RegionName": "Test", "Nodes": []
                }} }} }}
            }}"#
        );
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options
            .open(dir.join(ts_control::NETMAP_CACHE_FILE))
            .expect("cache file");
        std::io::Write::write_all(&mut file, body.as_bytes()).expect("write cached netmap");
        dir
    }

    /// One cached peer, with no `KeySignature` — an unsigned peer, which a lock drops.
    #[cfg(unix)]
    const UNSIGNED_CACHED_PEER: &str = r#"{
        "ID": 2,
        "StableID": "peer-2",
        "Name": "peer.example.ts.net.",
        "Addresses": ["100.64.0.2/32"],
        "Endpoints": ["192.0.2.7:41641"],
        "HomeDERP": 3
    }"#;

    /// End to end over the files a cold start actually finds: the chain start-up opens from the
    /// cache directory is at the cached frame's head, so the cached peers go to the tracker's
    /// admission under it, which drops the unsigned one while the rest of the netmap replays. The
    /// admit side, over a cache holding Go's signatures, is
    /// [`a_cold_start_admits_the_go_signed_peers_of_the_cache`].
    #[cfg(unix)]
    #[tokio::test]
    async fn a_cold_start_judges_the_cached_peers_against_the_persisted_chain() {
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let (store, oldest, authority) = locked_tailnet(&signer);
        let dir = cache_dir_with(
            "with-chain",
            &format!(
                r#""TKAInfo": {{ "Head": "{}", "Disabled": false }},"#,
                authority.head().to_base32()
            ),
            UNSIGNED_CACHED_PEER,
        );
        let cache = ts_control::NetmapCache::new(&dir);
        crate::tka_chain::store_chain_fixture(
            &cache,
            &crate::tka_sync::encode_chain(&store, oldest).expect("encode"),
        );

        let mut replayed = super::replay_from_disk(&cache)
            .await
            .expect("the cached netmap replays");

        let Some(ts_control::PeerUpdate::Full(peers)) = replayed.peer_update.take() else {
            panic!(
                "the chain speaks for the cached peers: {:?}",
                replayed.peer_update
            );
        };
        assert!(
            PeerTracker::admitted_for_test(Some(authority), peers).is_empty(),
            "an unsigned peer is dropped by the same admission the live netmap runs"
        );
        assert!(
            replayed.node.is_some() && replayed.derp.is_some(),
            "the rest of the netmap carries no peer identity and still replays"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Up to 0.71.0 the folder of the cache on Windows took its rights from its parent, so others could
    /// change the chain and the netmap. A start in such a folder trusts neither: no cached peer is dialed
    /// before the next sync, also if a netmap is there again. The same files in a folder that others can
    /// only read bring the peer back.
    #[cfg(windows)]
    #[tokio::test]
    async fn no_peer_is_trusted_from_a_folder_that_others_could_write() {
        use base64::Engine as _;

        use crate::tka_chain::{ChainState, TkaChainStore};

        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let (store, oldest, authority) = locked_tailnet(&signer);
        let signature = NodeKeySignature::sign_direct(&SIGNED_PEER_KEY, &signer).serialize();
        let peer = format!(
            r#"{{"ID": 2, "StableID": "peer-2", "Name": "peer.example.ts.net.",
                "Key": "nodekey:{}", "Addresses": ["100.64.0.2/32"], "KeySignature": "{}"}}"#,
            "09".repeat(32),
            base64::engine::general_purpose::STANDARD.encode(signature)
        );
        let tka_info = format!(
            r#""TKAInfo": {{ "Head": "{}", "Disabled": false }},"#,
            authority.head().to_base32()
        );
        let boot = ts_keys::NodePublicKey::from([1u8; 32]);
        let peers = |update: &ts_control::StateUpdate| match &update.peer_update {
            Some(ts_control::PeerUpdate::Full(peers)) => peers.len(),
            None => 0,
            other => panic!("{other:?}"),
        };

        for (label, rights, trusted) in [
            ("others-read", "*S-1-1-0:(OI)(CI)R", true),
            ("others-write", "*S-1-1-0:(OI)(CI)F", false),
        ] {
            let dir = cache_dir_with(label, &tka_info, &peer);
            let cache = ts_control::NetmapCache::new(&dir);
            crate::tka_chain::store_chain_fixture(
                &cache,
                &crate::tka_sync::encode_chain(&store, oldest).expect("encode"),
            );
            let map = std::fs::read(cache.path()).unwrap();
            let granted = std::process::Command::new("icacls")
                .arg(&dir)
                .args(["/grant", rights])
                .output()
                .unwrap();
            assert!(granted.status.success(), "{granted:?}");

            let opened = TkaChainStore::open(Some(&dir)).await.expect("the lease");
            let chain = opened.load().await;
            let replayed = super::load_cached_netmap(&cache, &chain, boot).await;
            if trusted {
                assert!(matches!(chain, ChainState::Verified(_)), "{label}");
                let (update, _) = replayed.expect("the netmap is still there");
                assert_eq!(peers(&update), 1, "{label}");
            } else {
                assert!(matches!(chain, ChainState::Unverifiable), "{label}");
                assert!(replayed.is_none(), "the netmap is gone");
                std::fs::write(cache.path(), &map).unwrap();
                let (update, _) = super::load_cached_netmap(&cache, &chain, boot)
                    .await
                    .expect("the netmap loads");
                assert_eq!(peers(&update), 0, "the old chain vouches for nobody");
            }
            drop(opened);
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// A cached netmap with peers and no self node cannot be installed (the tracker's backend needs
    /// the self node), so its peers are not replayed to anyone: the legacy update carries none and
    /// the tracker installs none, as for a list the chain does not vouch for.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_cached_netmap_with_peers_and_no_self_node_replays_no_peers() {
        use kameo::actor::Spawn as _;
        use tokio::sync::watch;

        use super::replay_netmap_cache;
        use crate::peer_tracker::{PeerTracker, tka_tests::test_env};

        let dir = cache_dir_with("no-self-node", "", UNSIGNED_CACHED_PEER);
        let file = dir.join(ts_control::NETMAP_CACHE_FILE);
        let body = std::fs::read_to_string(&file).expect("cache file");
        let (node, peers) = (
            body.find("\"Node\"").unwrap(),
            body.find("\"Peers\"").unwrap(),
        );
        std::fs::write(&file, format!("{}{}", &body[..node], &body[peers..])).expect("rewrite");
        let cache = ts_control::NetmapCache::new(&dir);

        let replayed = super::replay_from_disk(&cache).await.expect("replays");
        assert!(replayed.node.is_none());
        assert!(
            replayed.peer_update.is_none(),
            "the peers of a map with no self node are withheld: {:?}",
            replayed.peer_update
        );

        let env = test_env();
        let tracker = PeerTracker::spawn((
            env.clone(),
            watch::channel(None).1,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        assert!(
            tracker
                .ask(crate::peer_tracker::AllPeers)
                .await
                .unwrap()
                .is_empty()
        );
        let (home_tx, _home_rx) = watch::channel(None);
        replay_netmap_cache(&cache, &crate::tka_chain::ChainState::None, &env, &home_tx).await;
        let installed = tracker.ask(crate::peer_tracker::AllPeers).await.unwrap();
        assert!(installed.is_empty(), "{installed:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A raw cache from before the cache stored folded maps can list one node ID twice. A map holds
    /// one row per ID and the order of the rows is gone, so such a list is not replayed (the same
    /// as a list the chain does not vouch for): neither the signed row nor the unsigned one
    /// stands for the peer until control's first map. The rest of the netmap still replays.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_cached_peer_list_that_repeats_an_id_is_not_replayed() {
        use base64::Engine as _;
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let (store, oldest, authority) = locked_tailnet(&signer);
        let row = |key: [u8; 32], signature: Option<Vec<u8>>| {
            let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
            let signature = signature
                .map(|sig| {
                    format!(
                        r#", "KeySignature": "{}""#,
                        base64::engine::general_purpose::STANDARD.encode(sig)
                    )
                })
                .unwrap_or_default();
            format!(
                r#"{{"ID": 2, "StableID": "peer-2", "Name": "peer.example.ts.net.",
                    "Key": "nodekey:{hex}", "Addresses": ["100.64.0.2/32"]{signature}}}"#
            )
        };
        let signed = row(
            SIGNED_PEER_KEY,
            Some(NodeKeySignature::sign_direct(&SIGNED_PEER_KEY, &signer).serialize()),
        );
        let unsigned = row(UNSIGNED_PEER_KEY, None);
        let tka_info = format!(
            r#""TKAInfo": {{ "Head": "{}", "Disabled": false }},"#,
            authority.head().to_base32()
        );
        let replay = |label: &str, peers: String| {
            let dir = cache_dir_with(label, &tka_info, &peers);
            let cache = ts_control::NetmapCache::new(&dir);
            crate::tka_chain::store_chain_fixture(
                &cache,
                &crate::tka_sync::encode_chain(&store, oldest).expect("encode"),
            );
            (dir, cache)
        };

        let (dir, cache) = replay("repeat-once", signed.clone());
        let once = super::replay_from_disk(&cache).await.expect("replays");
        assert!(
            matches!(&once.peer_update, Some(ts_control::PeerUpdate::Full(rows)) if rows.len() == 1),
            "a list with one row per ID is replayed: {:?}",
            once.peer_update
        );
        std::fs::remove_dir_all(&dir).ok();

        let (dir, cache) = replay("repeat-twice", format!("{signed}, {unsigned}"));
        let twice = super::replay_from_disk(&cache).await.expect("replays");
        assert!(twice.peer_update.is_none(), "{:?}", twice.peer_update);
        assert!(twice.node.is_some() && twice.derp.is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The cold start over a netmap Go's control encoded, with Go's node-key signatures, cached
    /// beside the chain of the lock Go created (`tests/vectors/gen/tka_wire`): at the head the
    /// frame recorded, the tracker's admission installs exactly the peers Go admits; at any other
    /// head none of them is replayed. A cached `KeySignature` that is not base64 refuses the frame,
    /// and one whose CBOR the decoder refuses drops only its peer, as on the live path. Before #760
    /// a cached `KeySignature` decoded to the bytes of its base64 text, so no signed peer survived a
    /// cold start.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_cold_start_admits_the_go_signed_peers_of_the_cache() {
        let go = crate::peer_tracker::tka_wire_tests::go_signed_netmap();
        let authority = go.authority();
        let store = MemAumStore::from_aums([go.genesis.clone()]);
        let oldest = go.genesis.hash();
        let frame: serde_json::Value = serde_json::from_str(&go.full_map).expect("Go's frame");
        // Go's peers, with the first (`signed`) peer's `KeySignature` replaced by `signature`.
        let peers = |signature: Option<serde_json::Value>| {
            let mut peers = frame["Peers"].as_array().expect("Go's peers").clone();
            if let Some(signature) = signature {
                peers[0]["KeySignature"] = signature;
            }
            peers
                .iter()
                .map(serde_json::Value::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        let with_trailing_byte = {
            use base64::Engine as _;
            let b64 = base64::engine::general_purpose::STANDARD;
            let mut cbor = b64
                .decode(
                    frame["Peers"][0]["KeySignature"]
                        .as_str()
                        .expect("a signature"),
                )
                .expect("base64");
            cbor.push(0);
            serde_json::Value::from(b64.encode(cbor))
        };
        let head = authority.head().to_base32();

        for (label, head, peers, want) in [
            (
                "go-signed",
                head.clone(),
                peers(None),
                Some(&["signed", "credential"][..]),
            ),
            (
                "go-signed-other-head",
                AumHash([7; 32]).to_base32(),
                peers(None),
                Some(&[][..]),
            ),
            // A signature that is not base64 refuses the cached frame, as it refuses a live one.
            (
                "go-signed-bad-base64",
                head.clone(),
                peers(Some("!!".into())),
                None,
            ),
            // CBOR the decoder refuses drops only that peer.
            (
                "go-signed-bad-cbor",
                head.clone(),
                peers(Some(with_trailing_byte.clone())),
                Some(&["credential"][..]),
            ),
        ] {
            let dir = cache_dir_with(
                label,
                &format!(r#""TKAInfo": {{ "Head": "{head}", "Disabled": false }},"#),
                &peers,
            );
            let cache = ts_control::NetmapCache::new(&dir);
            crate::tka_chain::store_chain_fixture(
                &cache,
                &crate::tka_sync::encode_chain(&store, oldest).expect("encode"),
            );
            let replayed = super::replay_from_disk(&cache).await;
            std::fs::remove_dir_all(&dir).ok();
            let Some(want) = want else {
                assert!(replayed.is_none(), "{label}: the frame is refused");
                continue;
            };
            let replayed = replayed.expect("the cached netmap replays");

            let peers = match replayed.peer_update {
                Some(ts_control::PeerUpdate::Full(peers)) => peers,
                None => Vec::new(),
                other => panic!("{label}: {other:?}"),
            };
            assert_eq!(
                PeerTracker::admitted_for_test(Some(authority.clone()), peers),
                want,
                "{label}"
            );
        }
    }

    /// The same cold start through start-up's own step, [`super::open_stored_state`], which
    /// `on_start` runs, with a real peer tracker on a real bus: it opens the chain stored beside
    /// Go's cached netmap, puts it in the tracker's cell and replays the cache. Before control sends
    /// any map, the tracker holds exactly the peers Go admits; the unsigned peer and the one
    /// presenting another node's signature are absent. With no authority in the cell it would hold
    /// all four.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_cold_start_enforces_the_stored_chain_on_the_replayed_go_peers() {
        use kameo::actor::Spawn as _;

        let go = crate::peer_tracker::tka_wire_tests::go_signed_netmap();
        let authority = go.authority();
        let store = MemAumStore::from_aums([go.genesis.clone()]);
        let frame: serde_json::Value = serde_json::from_str(&go.full_map).expect("Go's frame");
        let peers = frame["Peers"]
            .as_array()
            .expect("Go's peers")
            .iter()
            .map(serde_json::Value::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let dir = cache_dir_with(
            "start-up",
            &format!(
                r#""TKAInfo": {{ "Head": "{}", "Disabled": false }},"#,
                authority.head().to_base32()
            ),
            &peers,
        );
        let cache = ts_control::NetmapCache::new(&dir);
        crate::tka_chain::store_chain_fixture(
            &cache,
            &crate::tka_sync::encode_chain(&store, go.genesis.hash()).expect("encode"),
        );

        // Booted under the key the cached self node carries.
        let mut env = crate::peer_tracker::tka_tests::test_env();
        let mut keys = (*env.keys).clone();
        keys.node_keys.public = super::BOOT_KEY.into();
        env.keys = std::sync::Arc::new(keys);
        let (tka_tx, tka_rx) = tokio::sync::watch::channel(None);
        let tracker = PeerTracker::spawn((
            env.clone(),
            tka_rx,
            tokio::sync::watch::channel(None).1,
            crate::peer_tracker::tka_tests::no_logout(),
        ));
        let (home_tx, _home_rx) = tokio::sync::watch::channel(None);
        // The bus has no replay: the tracker must have subscribed before the cache is published,
        // as `Runtime::spawn` ensures for the real subscribers.
        tracker.wait_for_startup().await;

        let store = crate::tka_chain::TkaChainStore::open(Some(&dir))
            .await
            .expect("the lease");
        super::open_stored_state(store, Some(&cache), &env, &home_tx, &tka_tx).await;

        let mut installed = crate::peer_tracker::tka_tests::await_peer_count(&tracker, 2)
            .await
            .into_iter()
            .map(|peer| peer.stable_id.0)
            .collect::<Vec<_>>();
        installed.sort();
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(installed, ["credential", "signed"]);
    }

    /// A peer set written under the authority being replaced stays fail-closed on a cold start. The
    /// runner removes the cache before it publishes a new authority (`enforce_tka_authority`), and
    /// the tracker can still acknowledge an update it installed under the old one in between. That
    /// write is the newest netmap the map poll folded, which carries the `TKAInfo` that started the
    /// sync, so a cold start vouches for its peers with the chain persisted at that head: before
    /// the chain is persisted no peer replays, and after it the peer the new authority rejects does
    /// not.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_peer_set_written_under_the_old_authority_replays_no_rejected_peer() {
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let (store, oldest, authority) = locked_tailnet(&signer);
        let dir =
            std::env::temp_dir().join(format!("ts-rs-old-authority-write-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let cache = ts_control::NetmapCache::new(&dir);
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());

        // Control's netmap that turns the lock on, as the map poll folds it.
        let frame = format!(
            r#"{{"Node": {{"ID": 1, "StableID": "self-1", "Addresses": ["100.64.0.1/32"],
                          "Key": "nodekey:0101010101010101010101010101010101010101010101010101010101010101", "CapMap": {{"cache-network-maps": null}}}},
                "TKAInfo": {{"Head": "{}", "Disabled": false}},
                "Peers": [{UNSIGNED_CACHED_PEER}]}}"#,
            authority.head().to_base32()
        );
        let ack = writer
            .fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH)
            .expect("an acknowledgement");

        // The runner starts enforcing, and the tracker, still without an authority, then
        // acknowledges the update with the unsigned peer it admitted.
        writer.invalidate_peers().await;
        ack.installed_with_peers(std::collections::BTreeSet::from([2]))
            .await;
        let on_disk = match cache
            .load_state_update_vouched(|_, peers| peers)
            .await
            .and_then(|update| update.peer_update)
        {
            Some(ts_control::PeerUpdate::Full(peers)) => peers.len(),
            _ => 0,
        };

        let before_chain = super::replay_from_disk(&cache)
            .await
            .expect("the cached netmap replays");
        crate::tka_chain::store_chain_fixture(
            &cache,
            &crate::tka_sync::encode_chain(&store, oldest).expect("encode"),
        );
        let after_chain = super::replay_from_disk(&cache)
            .await
            .expect("the cached netmap replays");
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(on_disk, 1, "the old authority's peer set was written");
        assert!(
            before_chain.peer_update.is_none(),
            "replayed without a chain: {:?}",
            before_chain.peer_update
        );
        let candidate = match after_chain.peer_update {
            Some(ts_control::PeerUpdate::Full(peers)) => peers,
            _ => Vec::new(),
        };
        assert!(
            PeerTracker::admitted_for_test(Some(authority), candidate).is_empty(),
            "the new authority's chain admitted the unsigned peer"
        );
    }

    /// A netmap cached while the lock was **off** replays whole: there is no authority to consult and
    /// nothing to enforce (Go's filter returns early on `b.tka == nil`).
    #[cfg(unix)]
    #[tokio::test]
    async fn a_cold_start_without_a_lock_replays_every_cached_peer() {
        let dir = cache_dir_with("no-lock", "", UNSIGNED_CACHED_PEER);

        let replayed = super::replay_from_disk(&ts_control::NetmapCache::new(&dir))
            .await
            .expect("the cached netmap replays");

        assert!(
            matches!(replayed.peer_update, Some(ts_control::PeerUpdate::Full(ref p)) if p.len() == 1),
            "an unlocked tailnet replays its cached peers untouched: {:?}",
            replayed.peer_update
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A netmap cached with the lock **off** next to a persisted chain: written before the lock came
    /// on, or while control reported the lock off without a disablement the chain verifies (the
    /// chain outlives that). Its peers were never judged by the lock, so none of them replays; the
    /// rest of the netmap still does.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_lock_off_netmap_beside_a_persisted_chain_replays_no_peer() {
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let (store, oldest, _authority) = locked_tailnet(&signer);

        let dir = cache_dir_with("lock-off-with-chain", "", UNSIGNED_CACHED_PEER);
        let cache = ts_control::NetmapCache::new(&dir);
        crate::tka_chain::store_chain_fixture(
            &cache,
            &crate::tka_sync::encode_chain(&store, oldest).expect("encode"),
        );

        let replayed = super::replay_from_disk(&cache)
            .await
            .expect("the cached netmap replays");
        assert!(
            replayed.peer_update.is_none(),
            "a peer cached before the lock came on must not be dialed: {:?}",
            replayed.peer_update
        );
        assert!(replayed.peer_patches.is_empty());
        assert!(replayed.node.is_some());

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Only a lock-off frame beside a chain predates the lock. A locked frame beside its chain is
    /// judged by [`vouch_cached_peers`] instead, and a lock-off frame with no chain replays whole.
    #[test]
    fn only_a_lock_off_frame_beside_a_chain_predates_the_lock() {
        let on = TkaStatus {
            head: "head".into(),
            disabled: false,
        };
        let off = TkaStatus {
            head: "head".into(),
            disabled: true,
        };
        assert!(super::peers_predate_the_lock(true, None));
        assert!(super::peers_predate_the_lock(true, Some(&off)));
        assert!(!super::peers_predate_the_lock(true, Some(&on)));
        assert!(!super::peers_predate_the_lock(false, None));
        assert!(!super::peers_predate_the_lock(false, Some(&off)));
    }

    /// A chain that does not verify is no authority at all, so the cached peers are withheld — the
    /// same outcome as never having persisted one. The netmap around them still replays.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_cold_start_withholds_peers_when_the_persisted_chain_does_not_verify() {
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let (_store, _oldest, authority) = locked_tailnet(&signer);
        let tka_info = format!(
            r#""TKAInfo": {{ "Head": "{}", "Disabled": false }},"#,
            authority.head().to_base32()
        );

        // No chain at all.
        let dir = cache_dir_with("no-chain", &tka_info, UNSIGNED_CACHED_PEER);
        let replayed = super::replay_from_disk(&ts_control::NetmapCache::new(&dir))
            .await
            .expect("the cached netmap replays");
        assert!(replayed.peer_update.is_none());
        assert!(replayed.node.is_some());
        std::fs::remove_dir_all(&dir).ok();

        // A chain blob that is not a verified chain.
        let dir = cache_dir_with("bad-chain", &tka_info, UNSIGNED_CACHED_PEER);
        let cache = ts_control::NetmapCache::new(&dir);
        crate::tka_chain::store_chain_fixture(&cache, b"ts-tka-chain-v1\nAQID");
        let replayed = super::replay_from_disk(&cache)
            .await
            .expect("the cached netmap replays");
        assert!(replayed.peer_update.is_none());
        assert!(replayed.node.is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A chain that is not at the head the cached frame recorded describes a different lock — a
    /// disable-and-re-enable under a fresh genesis, or a crash between writing the netmap and syncing
    /// the chain that followed it. It vouches for nothing.
    #[test]
    fn a_chain_at_another_head_vouches_for_nothing() {
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let (_store, _oldest, authority) = locked_tailnet(&signer);
        let signed = peer_node(
            "signed-peer",
            SIGNED_PEER_KEY,
            NodeKeySignature::sign_direct(&SIGNED_PEER_KEY, &signer).serialize(),
        );

        // Another lock's head: valid base32, not ours.
        let other = TkaStatus {
            head: AumHash([0x5a; 32]).to_base32(),
            disabled: false,
        };
        assert!(vouch_cached_peers(Some(&authority), &other, vec![signed.clone()]).is_empty());

        // A head control did not send, or one this node cannot parse, is not a match either.
        for head in ["", "not base32"] {
            let malformed = TkaStatus {
                head: head.to_string(),
                disabled: false,
            };
            assert!(
                vouch_cached_peers(Some(&authority), &malformed, vec![signed.clone()]).is_empty(),
                "a head that does not parse must not be treated as matching ({head:?})"
            );
        }
    }
}

#[cfg(test)]
mod locked_restart_tests {
    //! Design F2a-2 across the pieces a restart wires together: the chain store, the boot
    //! authority, the cache replay, the compatibility projection and the tracker's admission.

    use std::sync::Arc;

    use ed25519_dalek::SigningKey;
    use ts_control::SessionOpen;

    use crate::{
        peer_tracker::PeerTracker,
        tka_chain::{ChainState, TkaAuthority, TkaChainStore},
    };

    /// Review 88 M11 / design F2a-2: a locked profile whose netmap cache an owed rebuild discarded
    /// restarts with only its chain on disk. Start-up opens and enforces the chain apart from the
    /// (absent) netmap, the replay has nothing to install, and control's first map, which says
    /// the lock is disabled without a verified disablement, starts no change: the unsigned peer it
    /// lists is not admitted, while a signed one is.
    #[tokio::test]
    async fn a_locked_restart_without_a_cache_keeps_an_unsigned_peer_out() {
        let dir = std::env::temp_dir().join(format!("ts-rs-locked-restart-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let signer = SigningKey::from_bytes(&[42u8; 32]);
        let key = ts_tka::AumKey {
            kind: ts_tka::KeyKind::Ed25519,
            votes: 1,
            public: signer.verifying_key().to_bytes().to_vec(),
            meta: Vec::new(),
        };
        let mut genesis = ts_tka::Aum::new_genesis_checkpoint(vec![key], vec![vec![0x11; 32]])
            .expect("a genesis checkpoint");
        genesis.sign(&signer);
        let oldest = genesis.hash();
        let store = ts_tka::MemAumStore::from_aums([genesis]);
        let cache = ts_control::NetmapCache::new(&dir);
        crate::tka_chain::store_chain_fixture(
            &cache,
            &crate::tka_sync::encode_chain(&store, oldest).unwrap(),
        );
        assert!(!cache.path().exists(), "no netmap is cached");

        // Start-up: the chain, then the replay, as `on_start` orders them.
        let authority =
            TkaAuthority::open(TkaChainStore::open(Some(&dir)).await.expect("the lease")).await;
        let ChainState::Verified(synced) = authority.chain() else {
            panic!("the stored chain verifies");
        };
        assert!(
            super::load_cached_netmap(&cache, authority.chain(), super::BOOT_KEY.into())
                .await
                .is_none()
        );

        // Control's first map: the lock reported disabled, a signed and an unsigned peer.
        let disabled = ts_control::TkaStatus {
            head: String::new(),
            disabled: true,
        };
        assert_eq!(
            authority.sync_kind(&disabled),
            Some(crate::tka_chain::SyncKind::Disable),
            "a disabled bit asks for the disablement secret, and changes nothing until the chain \
             verifies it"
        );
        let signed_key = [9u8; 32];
        let signed = crate::peer_tracker::tka_tests::peer_node(
            "signed",
            signed_key,
            ts_tka::NodeKeySignature::sign_direct(&signed_key, &signer).serialize(),
        );
        let unsigned =
            crate::peer_tracker::tka_tests::peer_node("unsigned", [10u8; 32], Vec::new());
        let first = ts_control::FoldedMap {
            tka: Some(disabled),
            peers: Arc::new(
                [signed, unsigned]
                    .into_iter()
                    .enumerate()
                    .map(|(i, mut n)| {
                        n.id = 2 + i as i64;
                        (n.id, Arc::new(n))
                    })
                    .collect(),
            ),
            ..Default::default()
        };
        let update = crate::compat::LegacyProjection::default().project(SessionOpen::Fresh, &first);
        let Some(ts_control::PeerUpdate::Full(peers)) = update.peer_update else {
            panic!("a session's first map restates its peers");
        };
        assert_eq!(
            PeerTracker::admitted_for_test(Some((*synced.authority).clone()), peers),
            ["signed"],
            "the unsigned peer stays out of the tunnel"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod first_sync_hold_tests {
    //! GeiserX #752: with the lock on and no chain in force, a map waits for the lock's sync and
    //! is filtered by the chain it commits, as Go runs `tkaSyncIfNeeded` before
    //! `tkaFilterNetmapLocked` (`ipn/ipnlocal/local.go:2107`, `:2131`). Driven through the runner's
    //! own steps, `MapHold::take_map` (`on_map_frame`'s `maybe_sync_tka`),
    //! `MapHold::take_task_result` (`apply_tka_synced`) and `MapHold::finish` (`enter_epoch`'s
    //! `finish_tka_task`), with a live peer tracker on the bus.

    use std::{
        collections::BTreeSet,
        sync::{Arc, Mutex, atomic::Ordering},
    };

    use ed25519_dalek::SigningKey;
    use kameo::{
        actor::{ActorRef, Spawn as _},
        message::{Context, Message},
    };
    use tokio::sync::{Notify, mpsc, oneshot, watch};
    use ts_control::{Node, StateUpdate, TkaStatus};

    use super::{HeldMap, MapHold, enforce_stored_chain, take_lock_status};
    use crate::key_handoff::tests::Stack;

    /// Adopt `pair` as the latest `Persist` key, as its status does when it arrives, and return
    /// the self key of a map whose self node is `pair`'s key.
    fn rotate(
        stack: &mut Stack,
        pair: &Arc<ts_keys::NodeKeyPair>,
    ) -> Option<ts_keys::NodePublicKey> {
        let persist = crate::key_handoff::tests::persist(pair);
        stack.handoff.adopt(Some(&persist));
        Some(pair.public)
    }
    use crate::{
        peer_tracker::{AllPeers, Install, PeerState, PeerTracker, tka_tests},
        tka_chain::{ChainState, SyncKind, SyncOutcome, SyncResult, TkaAuthority, TkaChainStore},
        tka_sync::{SyncedTka, TkaSyncDriverError, test_control::StubControl},
    };

    const LOCK_OFF: TkaStatus = TkaStatus {
        head: String::new(),
        disabled: true,
    };

    /// A verified one-AUM chain and the key it trusts.
    fn lock(seed: u8) -> (SyncedTka, SigningKey) {
        let signer = SigningKey::from_bytes(&[seed; 32]);
        let key = ts_tka::AumKey {
            kind: ts_tka::KeyKind::Ed25519,
            votes: 1,
            public: signer.verifying_key().to_bytes().to_vec(),
            meta: Vec::new(),
        };
        let mut genesis = ts_tka::Aum::new_genesis_checkpoint(vec![key], vec![vec![0x11; 32]])
            .expect("a genesis checkpoint");
        genesis.sign(&signer);
        let oldest = genesis.hash();
        let store = ts_tka::MemAumStore::from_aums([genesis]);
        let blob = crate::tka_sync::encode_chain(&store, oldest).expect("encode");
        let synced = crate::tka_sync::synced_from_encoded_chain(&blob).expect("the chain verifies");
        (synced, signer)
    }

    fn lock_on(at: &SyncedTka) -> TkaStatus {
        TkaStatus {
            head: at.authority.head().to_base32(),
            disabled: false,
        }
    }

    /// A peer whose node key `signer` signed, or an unsigned one.
    fn peer(name: &str, id: i64, key: u8, signer: Option<&SigningKey>) -> Node {
        let node_key = [key; 32];
        let signature = signer
            .map(|signer| ts_tka::NodeKeySignature::sign_direct(&node_key, signer).serialize())
            .unwrap_or_default();
        let mut node = tka_tests::peer_node(name, node_key, signature);
        node.id = id;
        node
    }

    /// A map that reports `lock` and lists `peers`, as the runner hands it over.
    fn map(lock: &TkaStatus, peers: Vec<Node>) -> (Arc<StateUpdate>, Install) {
        pair(Some(lock), peers)
    }

    /// The runner's own pair for a fresh session's map that reports `lock` (`None`: no `TKAInfo`)
    /// and lists `peers` beside a self node: its update and its [`Install`], as `on_map_frame`
    /// hands them to [`MapHold::take_map`] ([`map_messages`](super::map_messages)).
    fn pair(lock: Option<&TkaStatus>, peers: Vec<Node>) -> (Arc<StateUpdate>, Install) {
        let map = ts_control::FoldedMap {
            self_node: Some(Arc::new(tka_tests::peer_node(
                "self",
                [0xee; 32],
                Vec::new(),
            ))),
            peers: Arc::new(peers.into_iter().map(|p| (p.id, Arc::new(p))).collect()),
            tka: lock.cloned(),
            ..Default::default()
        };
        let (update, install) = super::map_messages(
            &mut Default::default(),
            ts_control::SessionOpen::Fresh,
            Arc::new(map),
            None,
            ts_control::Epoch::initial(),
        );
        (Arc::new(update), install)
    }

    /// A `start` that runs a task returning `result` once `gate` opens, reporting into `reports`.
    fn starter(
        reports: &mpsc::UnboundedSender<(SyncResult, u64)>,
        gate: oneshot::Receiver<()>,
        result: SyncResult,
    ) -> impl FnOnce(&mut TkaAuthority, SyncKind) {
        async fn after(gate: oneshot::Receiver<()>, result: SyncResult) -> SyncResult {
            gate.await.ok();
            result
        }
        async fn send(tx: mpsc::UnboundedSender<(SyncResult, u64)>, report: (SyncResult, u64)) {
            tx.send(report).ok();
        }
        let reports = reports.clone();
        move |owner, kind| {
            owner.start(
                kind,
                move |_current| after(gate, result),
                move |result, generation| send(reports, (result, generation)),
            );
        }
    }

    /// A `start` for a step that must start no task.
    fn no_task(_: &mut TkaAuthority, kind: SyncKind) {
        panic!("no task starts here, but a {kind:?} task did");
    }

    /// Control's TKA endpoints did not answer.
    fn unreachable() -> SyncResult {
        Err(TkaSyncDriverError::Rpc(
            ts_control::TkaSyncError::NetworkError,
        ))
    }

    /// What the bus delivered to the [`Tap`]: the netmap updates published, and every stable ID a
    /// published peer snapshot held.
    #[derive(Default)]
    struct Seen {
        updates: usize,
        remeasurements: usize,
        peers: BTreeSet<String>,
        /// The self node key each update carries.
        self_keys: Vec<Option<ts_keys::NodePublicKey>>,
    }

    struct Tap(Arc<Mutex<Seen>>);

    impl kameo::Actor for Tap {
        type Args = Arc<Mutex<Seen>>;
        type Error = crate::Error;
        async fn on_start(seen: Self::Args, _: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(Self(seen))
        }
    }

    impl Message<crate::derp_latency::MeasureNow> for Tap {
        type Reply = ();
        async fn handle(
            &mut self,
            _: crate::derp_latency::MeasureNow,
            _: &mut Context<Self, Self::Reply>,
        ) {
            self.0.lock().unwrap().remeasurements += 1;
        }
    }

    impl Message<Arc<StateUpdate>> for Tap {
        type Reply = ();
        async fn handle(&mut self, m: Arc<StateUpdate>, _: &mut Context<Self, Self::Reply>) {
            let mut seen = self.0.lock().unwrap();
            seen.updates += 1;
            seen.self_keys.push(m.node.as_ref().map(|n| n.node_key));
        }
    }

    impl Message<Arc<PeerState>> for Tap {
        type Reply = ();
        async fn handle(&mut self, m: Arc<PeerState>, _: &mut Context<Self, Self::Reply>) {
            let names = m.peers.peers().values().map(|n| n.stable_id.0.clone());
            self.0.lock().unwrap().peers.extend(names);
        }
    }

    /// A delivery barrier: the bus delivers to each subscriber in order.
    #[derive(Clone)]
    struct Barrier(Arc<Notify>);

    impl Message<Barrier> for Tap {
        type Reply = ();
        async fn handle(&mut self, m: Barrier, _: &mut Context<Self, Self::Reply>) {
            m.0.notify_one();
        }
    }

    #[tokio::test]
    async fn score_only_updates_trigger_measurement_only_after_publication() {
        let mut harness = Harness::start().await;
        let mut projection = crate::compat::LegacyProjection::default();
        let regions = Arc::new(ts_control::DerpMap::default());
        let mut frame = |open, score: Option<f64>| {
            let derp_map = ts_control::FoldedDerpMap {
                regions: Some(regions.clone()),
                home_params: Some(ts_control::DerpHomeParams {
                    region_score: score.map(|s| {
                        [(ts_derp::RegionId(std::num::NonZeroU32::new(1).unwrap()), s)].into()
                    }),
                }),
                ..Default::default()
            };
            let map = ts_control::FoldedMap {
                derp_map: Some(Arc::new(derp_map)),
                ..Default::default()
            };
            let (update, install) = super::map_messages(
                &mut projection,
                open,
                Arc::new(map),
                None,
                ts_control::Epoch::initial(),
            );
            HeldMap::from((Arc::new(update), install))
        };
        use ts_control::SessionOpen::{Continuing, Fresh};
        let first = frame(Fresh, Some(0.75));
        assert!(first.update.derp.is_some());
        assert!(harness.hold.send(first, None).await);
        let later = frame(Continuing, Some(0.5));
        assert!(later.update.derp.is_none());
        let expected = later.install.map.derp_map.clone();
        harness.hold.hold(later);
        harness.seen().await;
        assert_eq!(harness.seen.lock().unwrap().remeasurements, 0);
        assert_ne!(*harness.env.derp_map.borrow(), expected);
        harness.hold.release(None).await;
        assert_eq!(*harness.env.derp_map.borrow(), expected);
        harness.seen().await;
        assert_eq!(harness.seen.lock().unwrap().remeasurements, 1);
        assert!(harness.hold.send(frame(Continuing, Some(0.5)), None).await);
        harness.seen().await;
        assert_eq!(harness.seen.lock().unwrap().remeasurements, 1);
        assert!(harness.hold.send(frame(Continuing, None), None).await);
        harness.seen().await;
        assert_eq!(harness.seen.lock().unwrap().remeasurements, 2);
    }

    /// A runtime's bus with a live peer tracker reading `cell`, the runner's map hold, and a tap.
    struct Harness {
        env: crate::Env,
        tracker: ActorRef<PeerTracker>,
        cell: watch::Sender<Option<Arc<ts_tka::Authority>>>,
        hold: MapHold,
        seen: Arc<Mutex<Seen>>,
    }

    impl Harness {
        async fn start() -> Self {
            let env = tka_tests::test_env();
            let (cell, tka_rx) = watch::channel(None);
            let tracker = PeerTracker::spawn((
                env.clone(),
                tka_rx,
                watch::channel(None).1,
                tka_tests::no_logout(),
            ));
            // Started, and so subscribed to the bus, before anything is published.
            let peers = tracker.ask(AllPeers).await.expect("peer tracker started");
            assert!(peers.is_empty());
            let seen = Arc::new(Mutex::new(Seen::default()));
            let tap = Tap::spawn(seen.clone());
            env.subscribe::<Arc<StateUpdate>>(&tap).await.unwrap();
            env.subscribe::<Arc<PeerState>>(&tap).await.unwrap();
            env.subscribe::<Barrier>(&tap).await.unwrap();
            env.subscribe::<crate::derp_latency::MeasureNow>(&tap)
                .await
                .unwrap();
            Self {
                hold: MapHold::new(env.clone()),
                env,
                tracker,
                cell,
                seen,
            }
        }

        /// The netmap updates published so far, and every peer a published snapshot held.
        async fn seen(&self) -> (usize, BTreeSet<String>) {
            let delivered = Arc::new(Notify::new());
            self.env.publish(Barrier(delivered.clone())).await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(10), delivered.notified())
                .await
                .expect("the tap sees the barrier");
            let seen = self.seen.lock().unwrap();
            (seen.updates, seen.peers.clone())
        }

        /// The stable IDs of the peers the tracker installed from every map published so far.
        async fn installed_now(&self) -> Vec<String> {
            // The bus hands each message to every subscriber before the next one, so once the tap
            // has the barrier, the tracker has every map published before it in its mailbox.
            self.seen().await;
            let peers = self
                .tracker
                .ask(AllPeers)
                .await
                .expect("peer tracker is alive");
            let mut names: Vec<String> = peers.into_iter().map(|n| n.stable_id.0).collect();
            names.sort();
            names
        }

        /// The stable IDs of the installed peers, once the tracker holds `count` of them.
        async fn installed(&self, count: usize) -> Vec<String> {
            let mut names: Vec<String> = tka_tests::await_peer_count(&self.tracker, count)
                .await
                .into_iter()
                .map(|n| n.stable_id.0)
                .collect();
            names.sort();
            names
        }
    }

    /// No chain is stored and control reports the lock on: the map waits for the sync, and the
    /// peer the synced chain does not sign is never installed. Before, the map was published at
    /// once and its unsigned peer installed until the sync committed. The runner has a netmap
    /// cache, as a node with a profile directory has: enforcing the chain removes the cache first
    /// and yields to the tracker meanwhile, so a held map released before the chain is in the cell
    /// would be installed unchecked.
    #[tokio::test]
    async fn a_lock_on_map_waits_for_the_first_chain() {
        let dir =
            std::env::temp_dir().join(format!("ts-rs-first-sync-cache-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let writer = ts_control::NetmapCacheWriter::new(ts_control::NetmapCache::new(&dir));
        let cache = Some(&writer);
        let mut rt = Harness::start().await;
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (chain, signer) = lock(1);
        let on = lock_on(&chain);
        let (tx, mut reports) = mpsc::unbounded_channel();
        let (open, gate) = oneshot::channel();
        let sync = starter(&tx, gate, Ok(SyncOutcome::Chain(chain.clone())));
        let peers = vec![
            peer("signed", 2, 9, Some(&signer)),
            peer("unsigned", 3, 10, None),
        ];
        let first = map(&on, peers);
        rt.hold
            .take_map(
                &mut owner,
                cache,
                &rt.cell,
                Some(&on),
                first,
                None,
                None,
                sync,
            )
            .await;
        assert_eq!(
            rt.installed_now().await,
            Vec::<String>::new(),
            "no peer is installed while the sync runs"
        );
        assert_eq!(rt.seen().await.0, 0, "the map waits for the sync");

        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        let enforced = rt
            .hold
            .take_task_result(
                &mut owner, cache, &rt.cell, result, generation, None, no_task,
            )
            .await;
        assert!(enforced.is_some_and(|a| a.head_matches(&chain.authority.head())));
        assert_eq!(rt.installed(1).await, ["signed"]);
        let (updates, peers) = rt.seen().await;
        assert_eq!(
            updates, 1,
            "the held map is published once the chain is in force"
        );
        assert_eq!(peers, BTreeSet::from(["signed".to_string()]));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// With no `TKAInfo`, or the lock reported off, and no chain, no sync runs: each map is
    /// published at once and its peers installed with no check, as Go's `b.tka == nil` admits them
    /// (`ipn/ipnlocal/tailnet-lock.go:189-197`). A hold here would keep every peer of a tailnet
    /// with no lock out for good.
    #[tokio::test]
    async fn with_no_lock_and_no_chain_each_map_is_published_at_once() {
        let mut rt = Harness::start().await;
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let no_info = pair(None, vec![peer("unsigned", 3, 10, None)]);
        rt.hold
            .take_map(
                &mut owner, None, &rt.cell, None, no_info, None, None, no_task,
            )
            .await;
        assert_eq!(rt.installed(1).await, ["unsigned"]);
        assert_eq!(
            rt.seen().await.0,
            1,
            "a map with no TKAInfo goes out at once"
        );

        let peers = vec![peer("unsigned", 3, 10, None), peer("other", 4, 11, None)];
        let off = map(&LOCK_OFF, peers);
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&LOCK_OFF),
                off,
                None,
                None,
                no_task,
            )
            .await;
        assert_eq!(rt.installed(2).await, ["other", "unsigned"]);
        assert_eq!(
            rt.seen().await.0,
            2,
            "a map with the lock off goes out at once"
        );
    }

    /// With a chain in force, a lock-on map is published at once and filtered by that chain, both
    /// when control reports the chain's own head (no sync runs) and when it reports a newer head
    /// (a sync runs, and the peer tracker's `tka_reevaluate_peer_db` re-checks its peers once
    /// the newer chain commits).
    #[tokio::test]
    async fn with_a_chain_in_force_a_lock_on_map_is_filtered_at_once() {
        let mut rt = Harness::start().await;
        let (h, h_signer) = lock(1);
        let (h2, h2_signer) = lock(2);
        let dir =
            std::env::temp_dir().join(format!("ts-rs-first-sync-chain-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let store = TkaChainStore::open(Some(&dir)).await.expect("the lease");
        store.commit(&h).await.expect("H commits");
        let mut owner = TkaAuthority::open(store).await;
        enforce_stored_chain(owner.chain(), &rt.cell);
        assert!(rt.cell.borrow().is_some(), "H is in force");
        let peers = || {
            vec![
                peer("new-lock", 2, 9, Some(&h2_signer)),
                peer("old-lock", 3, 10, Some(&h_signer)),
                peer("unsigned", 4, 11, None),
            ]
        };

        let on_h = lock_on(&h);
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on_h),
                map(&on_h, peers()),
                None,
                None,
                no_task,
            )
            .await;
        assert_eq!(rt.installed(1).await, ["old-lock"]);
        assert_eq!(
            rt.seen().await.0,
            1,
            "the map goes out at once, filtered by H"
        );

        let (tx, _reports) = mpsc::unbounded_channel();
        let (_h2_pending, gate) = oneshot::channel();
        let sync_h2 = starter(&tx, gate, Ok(SyncOutcome::Chain(h2.clone())));
        let on_h2 = lock_on(&h2);
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on_h2),
                map(&on_h2, peers()),
                None,
                None,
                sync_h2,
            )
            .await;
        assert!(owner.syncs_lock(), "H2 syncs");
        assert_eq!(
            rt.seen().await.0,
            2,
            "the map goes out while H2 syncs, filtered by H"
        );
        assert_eq!(rt.installed_now().await, ["old-lock"]);
        owner.finish().await;
        drop(owner);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Go's failed bootstrap: `b.tka` stays nil, so the map's peers are admitted
    /// (`ipn/ipnlocal/tailnet-lock.go:189-197`). Here control's lock endpoints do not answer, so
    /// the bootstrap fails as in Go. The maps held for a sync that fails go out with no
    /// check, even when a map that arrived during it starts the next sync at once, so a map waits
    /// for one sync at most. A map that arrives during that retry waits for it. The two maps held
    /// for the first sync go out as one update, the newer map's.
    #[tokio::test]
    async fn a_failed_first_sync_admits_the_held_maps_and_the_next_map_waits_for_the_retry() {
        first_sync_ends_with(unreachable()).await;
    }

    /// A panic before a chain was verified is no different from control not answering.
    #[tokio::test]
    async fn a_first_sync_that_panics_ends_like_one_that_control_does_not_answer() {
        first_sync_ends_with(Err(TkaSyncDriverError::Panicked)).await;
    }

    async fn first_sync_ends_with(failure: SyncResult) {
        let mut rt = Harness::start().await;
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (chain, signer) = lock(1);
        let on = lock_on(&chain);
        let peers = || {
            vec![
                peer("signed", 2, 9, Some(&signer)),
                peer("unsigned", 3, 10, None),
            ]
        };
        let (tx, mut reports) = mpsc::unbounded_channel();
        let (open, gate) = oneshot::channel();
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on),
                map(&on, peers()),
                None,
                None,
                starter(&tx, gate, failure),
            )
            .await;
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on),
                map(&on, peers()),
                None,
                None,
                no_task,
            )
            .await;
        assert_eq!(rt.seen().await.0, 0, "both maps wait for the sync");

        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        let (retry, gate) = oneshot::channel();
        let sync = starter(&tx, gate, Ok(SyncOutcome::Chain(chain.clone())));
        let enforced = rt
            .hold
            .take_task_result(&mut owner, None, &rt.cell, result, generation, None, sync)
            .await;
        assert!(enforced.is_none());
        assert!(
            owner.syncs_lock(),
            "the second map's status starts the retry"
        );
        assert_eq!(rt.installed(2).await, ["signed", "unsigned"]);
        assert_eq!(
            rt.seen().await.0,
            1,
            "the held maps are published unchecked, merged"
        );

        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on),
                map(&on, peers()),
                None,
                None,
                no_task,
            )
            .await;
        assert_eq!(rt.seen().await.0, 1, "the next map waits for the retry");
        retry.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        rt.hold
            .take_task_result(
                &mut owner, None, &rt.cell, result, generation, None, no_task,
            )
            .await;
        assert_eq!(rt.installed(1).await, ["signed"]);
        assert_eq!(rt.seen().await.0, 2);
    }

    /// The map stream keeps running while the hold waits for the sync, so on a large tailnet a
    /// long sync would hold one whole peer set per frame. The hold merges each map into the one
    /// before it, as Go's status queue keeps only the newer of two netmaps (`canSkipStatus`,
    /// `control/controlclient/auto.go:797-835`): however many maps arrive, one update is held,
    /// and it installs what the newest map lists.
    #[tokio::test]
    async fn the_maps_held_for_a_sync_are_merged_into_one() {
        let mut rt = Harness::start().await;
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (chain, signer) = lock(1);
        let on = lock_on(&chain);
        let (tx, mut reports) = mpsc::unbounded_channel();
        let (open, gate) = oneshot::channel();
        let sync = starter(&tx, gate, Ok(SyncOutcome::Chain(chain.clone())));
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on),
                map(&on, vec![peer("first", 2, 9, Some(&signer))]),
                None,
                None,
                sync,
            )
            .await;
        for n in 0..50 {
            let peers = vec![
                peer("first", 2, 9, Some(&signer)),
                peer(&format!("peer-{n}"), 3 + n, 10, Some(&signer)),
            ];
            rt.hold
                .take_map(
                    &mut owner,
                    None,
                    &rt.cell,
                    Some(&on),
                    map(&on, peers),
                    None,
                    None,
                    no_task,
                )
                .await;
        }
        assert_eq!(rt.hold.held.len(), 1, "one update held for 51 maps");

        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        rt.hold
            .take_task_result(
                &mut owner, None, &rt.cell, result, generation, None, no_task,
            )
            .await;
        assert_eq!(rt.installed(2).await, ["first", "peer-49"]);
        assert_eq!(rt.seen().await.0, 1, "one update published");
    }

    /// The restart in the middle of a lock change (GeiserX #752, from the review of #740). A
    /// disablement check verifies and removes chain H from disk while control already reports a
    /// new lock H2, so H stays in force until H2 commits. The process restarts before H2 commits:
    /// the new runtime opens no chain, and control's first H2 map waits for H2's sync. Neither the
    /// peer only H signs nor the unsigned one is ever installed.
    #[tokio::test]
    async fn a_restart_before_the_new_lock_commits_waits_for_its_chain() {
        let dir =
            std::env::temp_dir().join(format!("ts-rs-first-sync-hold-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let (h, h_signer) = lock(1);
        let (h2, h2_signer) = lock(2);
        let peers = || {
            vec![
                peer("new-lock", 2, 9, Some(&h2_signer)),
                peer("old-lock", 3, 10, Some(&h_signer)),
                peer("unsigned", 4, 11, None),
            ]
        };

        {
            let store = TkaChainStore::open(Some(&dir)).await.expect("the lease");
            store.commit(&h).await.expect("H commits");
            let mut owner = TkaAuthority::open(store).await;
            let mut rt = Harness::start().await;
            enforce_stored_chain(owner.chain(), &rt.cell);
            let (tx, mut reports) = mpsc::unbounded_channel();
            let (open, gate) = oneshot::channel();
            let check = starter(&tx, gate, Ok(SyncOutcome::Disabled));
            take_lock_status(&mut owner, None, &rt.cell, Some(&LOCK_OFF), check).await;
            take_lock_status(&mut owner, None, &rt.cell, Some(&lock_on(&h2)), no_task).await;
            open.send(()).unwrap();
            let (result, generation) = reports.recv().await.unwrap();
            let (_h2_pending, gate) = oneshot::channel();
            let sync_h2 = starter(&tx, gate, Ok(SyncOutcome::Chain(h2.clone())));
            rt.hold
                .take_task_result(
                    &mut owner, None, &rt.cell, result, generation, None, sync_h2,
                )
                .await;
            assert!(owner.syncs_lock(), "H2 syncs");
            assert!(
                rt.cell
                    .borrow()
                    .as_ref()
                    .is_some_and(|a| a.head_matches(&h.authority.head())),
                "H stays in force"
            );
            let on_h2 = lock_on(&h2);
            rt.hold
                .take_map(
                    &mut owner,
                    None,
                    &rt.cell,
                    Some(&on_h2),
                    map(&on_h2, peers()),
                    None,
                    None,
                    no_task,
                )
                .await;
            assert_eq!(rt.installed(1).await, ["old-lock"], "filtered under H");

            // The process stops before H2's sync ends.
            owner.finish().await;
        }
        let on_disk = crate::tka_chain::read_chain(&ts_control::NetmapCache::new(&dir)).await;
        assert!(
            matches!(on_disk, ChainState::None),
            "H was removed, H2 never stored"
        );

        let store = TkaChainStore::open(Some(&dir)).await.expect("the lease");
        let mut owner = TkaAuthority::open(store).await;
        let mut rt = Harness::start().await;
        enforce_stored_chain(owner.chain(), &rt.cell);
        assert!(rt.cell.borrow().is_none(), "no chain is in force");
        let (tx, mut reports) = mpsc::unbounded_channel();
        let (open, gate) = oneshot::channel();
        let sync_h2 = starter(&tx, gate, Ok(SyncOutcome::Chain(h2.clone())));
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&lock_on(&h2)),
                map(&lock_on(&h2), peers()),
                None,
                None,
                sync_h2,
            )
            .await;
        assert_eq!(
            rt.installed_now().await,
            Vec::<String>::new(),
            "no peer is installed while H2 syncs"
        );
        assert_eq!(
            rt.seen().await.0,
            0,
            "the first H2 map waits for H2's chain"
        );

        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        rt.hold
            .take_task_result(
                &mut owner, None, &rt.cell, result, generation, None, no_task,
            )
            .await;
        assert_eq!(rt.installed(1).await, ["new-lock"]);
        let (updates, peers) = rt.seen().await;
        assert_eq!(updates, 1);
        assert_eq!(peers, BTreeSet::from(["new-lock".to_string()]));
        let on_disk = crate::tka_chain::read_chain(&ts_control::NetmapCache::new(&dir)).await;
        assert!(
            on_disk
                .verified()
                .is_some_and(|synced| synced.authority.head() == h2.authority.head()),
            "H2 is stored"
        );
        drop(owner);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A logout drops the maps held for the sync it stops, and a result that sync reported before
    /// the stop releases nothing: the next session's map waits for its own sync.
    #[tokio::test]
    async fn a_logout_drops_the_held_maps_and_a_stale_result_releases_nothing() {
        let mut rt = Harness::start().await;
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (chain, signer) = lock(1);
        let on = lock_on(&chain);
        let peers = || {
            vec![
                peer("signed", 2, 9, Some(&signer)),
                peer("unsigned", 3, 10, None),
            ]
        };
        let (tx, mut reports) = mpsc::unbounded_channel();
        let (open, gate) = oneshot::channel();
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on),
                map(&on, peers()),
                None,
                None,
                starter(&tx, gate, unreachable()),
            )
            .await;
        open.send(()).unwrap();
        let (stale, stale_generation) = reports.recv().await.unwrap();

        // The logout (`enter_epoch`): the sync is stopped and the held map dropped.
        rt.hold.finish(&mut owner, None, &rt.cell).await;
        assert!(rt.cell.borrow().is_none(), "the failed sync stored nothing");
        assert!(
            rt.hold.held.is_empty() && rt.hold.held_maps == 0,
            "the logout ended the session the held map belonged to"
        );

        let (open, gate) = oneshot::channel();
        let sync = starter(&tx, gate, Ok(SyncOutcome::Chain(chain.clone())));
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on),
                map(&on, peers()),
                None,
                None,
                sync,
            )
            .await;
        rt.hold
            .take_task_result(
                &mut owner,
                None,
                &rt.cell,
                stale,
                stale_generation,
                None,
                no_task,
            )
            .await;
        assert_eq!(rt.seen().await.0, 0, "the stale result releases nothing");

        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        rt.hold
            .take_task_result(
                &mut owner, None, &rt.cell, result, generation, None, no_task,
            )
            .await;
        assert_eq!(rt.installed(1).await, ["signed"]);
        let (updates, peers) = rt.seen().await;
        assert_eq!(updates, 1, "only the new session's map is published");
        assert_eq!(peers, BTreeSet::from(["signed".to_string()]));
    }

    /// GeiserX #781: control answers the bootstrap with the lock's genesis, then fails the offer.
    /// Go has set `b.tka` to the genesis chain before its offer (`ipn/ipnlocal/tailnet-lock.go:578`,
    /// then `:423-426`) and filters the map with it, so the held map's unsigned peer is never
    /// installed. Control reports a newer head than the genesis, so the next map syncs again, as
    /// Go's next netmap does. Before, the sync committed nothing and the held map went out
    /// unchecked.
    #[tokio::test]
    async fn a_failed_sync_after_the_bootstrap_filters_the_held_maps_with_the_genesis_chain() {
        let mut rt = Harness::start().await;
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (chain, signer) = lock(1);
        let genesis = chain
            .store
            .linear_chain_from(chain.oldest)
            .expect("the chain walks")
            .remove(0);
        let control = Arc::new(StubControl::offer_fails_after(&genesis));
        let on = TkaStatus {
            head: ts_tka::AumHash([0x42; 32]).to_base32(),
            disabled: false,
        };
        let peers = vec![
            peer("signed", 2, 9, Some(&signer)),
            peer("unsigned", 3, 10, None),
        ];
        let (tx, mut reports) = mpsc::unbounded_channel();
        let sync = {
            let control = control.clone();
            let node_key = ts_keys::NodePrivateKey::random().public_key();
            move |owner: &mut TkaAuthority, kind: SyncKind| {
                assert_eq!(kind, SyncKind::Sync);
                owner.start(
                    kind,
                    async move |current| {
                        crate::tka_sync::sync_tka_with(&*control, node_key, &[], current)
                            .await
                            .map(|synced| synced.map_or(SyncOutcome::NoGenesis, SyncOutcome::Chain))
                    },
                    async move |result, generation| {
                        tx.send((result, generation)).ok();
                    },
                );
            }
        };
        let mut stack = Stack::start().await;
        let new = Arc::new(ts_keys::NodeKeyPair::new());
        let self_key = rotate(&mut stack, &new);
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on),
                map(&on, peers),
                self_key,
                Some(&mut stack.handoff),
                sync,
            )
            .await;
        let (result, generation) = reports.recv().await.unwrap();
        let enforced = rt
            .hold
            .take_task_result(
                &mut owner,
                None,
                &rt.cell,
                result,
                generation,
                Some(&mut stack.handoff),
                no_task,
            )
            .await;

        assert_eq!(control.offers.load(Ordering::SeqCst), 1, "the offer ran");
        assert_eq!(
            stack.engine_keys().await,
            [new.public; 4],
            "the map released under the genesis chain hands its key off"
        );
        assert!(
            enforced.is_some_and(|a| a.head_matches(&genesis.hash())),
            "the genesis chain is in force"
        );
        assert_eq!(rt.installed(1).await, ["signed"]);
        let (updates, peers) = rt.seen().await;
        assert_eq!(updates, 1, "the held map is published under the genesis");
        assert_eq!(peers, BTreeSet::from(["signed".to_string()]));
        assert_eq!(
            owner.sync_kind(&on),
            Some(SyncKind::Sync),
            "control's head is not the genesis, so the next map syncs again"
        );
    }

    /// Order: a map's `Persist` is published before the frame's tailnet-lock sync
    /// starts, as Go stores it (`SetPrefs`) before `tkaSyncIfNeeded`. The sync's starter reads the
    /// key-state watch when it runs.
    #[tokio::test]
    async fn the_identity_is_published_before_the_lock_sync_starts() {
        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (chain, _signer) = lock(1);
        let on = lock_on(&chain);
        let new = Arc::new(ts_keys::NodeKeyPair::new());
        let node = Arc::new(tka_tests::peer_node(
            "self",
            new.public.to_bytes(),
            Vec::new(),
        ));
        let mut legacy = Default::default();
        let status = crate::key_handoff::tests::map_status(
            Some(&crate::key_handoff::tests::persist(&new)),
            &node,
        );
        let taken = super::status_map(
            &mut stack.handoff,
            &mut legacy,
            ts_control::Epoch::initial(),
            status,
        )
        .unwrap();

        let at_start = Arc::new(Mutex::new(None));
        let key_rx = stack.key_rx.clone();
        let started = at_start.clone();
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on),
                map(&on, Vec::new()),
                taken.self_key,
                Some(&mut stack.handoff),
                move |_: &mut TkaAuthority, _: SyncKind| {
                    *started.lock().unwrap() = Some(key_rx.borrow().node_key.public_key());
                },
            )
            .await;
        assert_eq!(*at_start.lock().unwrap(), Some(new.public));
    }

    /// The engine's node key follows the map hold: a map held for the lock's first sync hands its
    /// key off only when the sync ends and the map is sent, not while it is held.
    #[tokio::test]
    async fn a_held_map_hands_off_the_node_key_when_it_is_released() {
        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (chain, signer) = lock(1);
        let on = lock_on(&chain);
        let (tx, mut reports) = mpsc::unbounded_channel();
        let (open, gate) = oneshot::channel();
        let sync = starter(&tx, gate, Ok(SyncOutcome::Chain(chain.clone())));
        let new = Arc::new(ts_keys::NodeKeyPair::new());
        let self_key = rotate(&mut stack, &new);
        let held = map(&on, vec![peer("signed", 2, 9, Some(&signer))]);
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on),
                held,
                self_key,
                Some(&mut stack.handoff),
                sync,
            )
            .await;
        assert!(stack.steps().is_empty(), "no handoff while the map is held");
        assert_eq!(stack.engine_keys().await, [stack.startup; 4]);

        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        rt.hold
            .take_task_result(
                &mut owner,
                None,
                &rt.cell,
                result,
                generation,
                Some(&mut stack.handoff),
                no_task,
            )
            .await;
        assert_eq!(rt.seen().await.0, 1, "the held map was sent");
        assert_eq!(stack.steps(), ["magicsock", "derp", "tunnel"]);
        assert_eq!(stack.engine_keys().await, [new.public; 4]);
    }

    /// A release the bus refuses sends nothing, so the engine keeps its key.
    #[tokio::test]
    async fn a_release_the_bus_refuses_hands_off_nothing() {
        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (chain, signer) = lock(1);
        let on = lock_on(&chain);
        let (tx, mut reports) = mpsc::unbounded_channel();
        let (open, gate) = oneshot::channel();
        let sync = starter(&tx, gate, Ok(SyncOutcome::Chain(chain.clone())));
        let new = Arc::new(ts_keys::NodeKeyPair::new());
        let self_key = rotate(&mut stack, &new);
        let held = map(&on, vec![peer("signed", 2, 9, Some(&signer))]);
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on),
                held,
                self_key,
                Some(&mut stack.handoff),
                sync,
            )
            .await;
        rt.env.bus.stop_gracefully().await.unwrap();
        rt.env.bus.wait_for_shutdown().await;

        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        rt.hold
            .take_task_result(
                &mut owner,
                None,
                &rt.cell,
                result,
                generation,
                Some(&mut stack.handoff),
                no_task,
            )
            .await;
        assert!(stack.steps().is_empty());
        assert_eq!(stack.engine_keys().await, [stack.startup; 4]);
    }

    /// Hold one map per `self_keys` entry for a lock-on sync, each with that self node key, then
    /// end the sync with the engine attached. The caller adopts each map's `Persist` first, in
    /// arrival order, as the runner does when each status arrives. With `split`, no two maps can
    /// merge (each carries a sequence number the merge refuses), so each stays its own held update.
    async fn hold_then_release(
        rt: &mut Harness,
        stack: &mut Stack,
        self_keys: Vec<Option<ts_keys::NodePublicKey>>,
        split: bool,
    ) {
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (chain, signer) = lock(1);
        let on = lock_on(&chain);
        let (tx, mut reports) = mpsc::unbounded_channel();
        let (open, gate) = oneshot::channel();
        let mut sync = Some(starter(&tx, gate, Ok(SyncOutcome::Chain(chain.clone()))));
        for (n, self_key) in self_keys.into_iter().enumerate() {
            let (mut update, install) = pair(Some(&on), vec![peer("signed", 2, 9, Some(&signer))]);
            let held = Arc::get_mut(&mut update).expect("the pair's update is unshared");
            held.seq = if split { n as i64 + 1 } else { 0 };
            let update = (update, install);
            let engine = Some(&mut stack.handoff);
            match sync.take() {
                Some(sync) => {
                    rt.hold
                        .take_map(
                            &mut owner,
                            None,
                            &rt.cell,
                            Some(&on),
                            update,
                            self_key,
                            engine,
                            sync,
                        )
                        .await
                }
                None => {
                    rt.hold
                        .take_map(
                            &mut owner,
                            None,
                            &rt.cell,
                            Some(&on),
                            update,
                            self_key,
                            engine,
                            no_task,
                        )
                        .await
                }
            }
        }
        assert!(stack.steps().is_empty(), "every map is held");
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        rt.hold
            .take_task_result(
                &mut owner,
                None,
                &rt.cell,
                result,
                generation,
                Some(&mut stack.handoff),
                no_task,
            )
            .await;
    }

    /// Send one map with self node key `self_key` at once, with no lock in force.
    async fn send_now(
        rt: &mut Harness,
        stack: &mut Stack,
        self_key: Option<ts_keys::NodePublicKey>,
    ) {
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let later = pair(None, vec![]);
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                None,
                later,
                self_key,
                Some(&mut stack.handoff),
                no_task,
            )
            .await;
    }

    /// Go's `authReconfig` takes the latest `Persist` key, and only when it is the netmap's node
    /// key (`ipn/ipnlocal/local.go:6486-6489`). A has self K under `Persist` K, B has self K under
    /// `Persist` K2: they merge into one map whose self key is K while the latest `Persist` is K2,
    /// so the engine is handed nothing and RPCs follow K2. The next map whose self key is K2 hands
    /// K2 off.
    #[tokio::test]
    async fn a_merged_map_whose_self_key_is_not_the_latest_persist_key_hands_off_nothing() {
        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let (k, k2) = (
            Arc::new(ts_keys::NodeKeyPair::new()),
            Arc::new(ts_keys::NodeKeyPair::new()),
        );
        let a = rotate(&mut stack, &k);
        let k2_key = rotate(&mut stack, &k2);
        let b = Some(k.public);
        hold_then_release(&mut rt, &mut stack, vec![a, b], false).await;
        assert_eq!(rt.seen().await.0, 1, "the two maps merged into one update");
        assert!(stack.steps().is_empty(), "K is not the latest Persist key");
        assert_eq!(stack.engine_keys().await, [stack.startup; 4]);
        assert_eq!(
            stack.handoff.keys().node_keys.public,
            k2.public,
            "RPCs follow K2"
        );

        send_now(&mut rt, &mut stack, k2_key).await;
        assert_eq!(stack.steps(), ["magicsock", "derp", "tunnel"]);
        assert_eq!(stack.engine_keys().await, [k2.public; 4]);
    }

    /// A merged pair whose maps carry K1 then K2 is sent once, with the newer self node, so only K2
    /// reaches the engine, in one handoff.
    #[tokio::test]
    async fn merged_held_maps_hand_off_only_the_newer_key() {
        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let (k1, k2) = (
            Arc::new(ts_keys::NodeKeyPair::new()),
            Arc::new(ts_keys::NodeKeyPair::new()),
        );
        let keys = vec![rotate(&mut stack, &k1), rotate(&mut stack, &k2)];
        hold_then_release(&mut rt, &mut stack, keys, false).await;
        assert_eq!(rt.seen().await.0, 1, "one update");
        assert_eq!(
            stack.steps(),
            ["magicsock", "derp", "tunnel"],
            "one handoff"
        );
        assert_eq!(stack.engine_keys().await, [k2.public; 4]);
    }

    /// A merged pair whose newer map has another self node hands off nothing: the merged map's
    /// self node is not the `Persist` key K. The next map whose self node is K hands it off.
    #[tokio::test]
    async fn a_merged_map_whose_self_node_is_not_the_persist_key_hands_off_nothing() {
        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let k = Arc::new(ts_keys::NodeKeyPair::new());
        let other = ts_keys::NodeKeyPair::new().public;
        let a = rotate(&mut stack, &k);
        hold_then_release(&mut rt, &mut stack, vec![a, Some(other)], false).await;
        assert_eq!(rt.seen().await.0, 1, "one merged update");
        assert!(stack.steps().is_empty(), "the merged self key is not K");
        assert_eq!(stack.engine_keys().await, [stack.startup; 4]);

        send_now(&mut rt, &mut stack, Some(k.public)).await;
        assert_eq!(stack.steps(), ["magicsock", "derp", "tunnel"]);
        assert_eq!(stack.engine_keys().await, [k.public; 4]);
    }

    /// Held maps that name K, then K2, then K merge into one map whose self node is K, and K is
    /// the latest `Persist` key. Only K is handed off, once.
    #[tokio::test]
    async fn merged_held_maps_that_return_to_a_key_hand_off_only_that_key() {
        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let (k, k2) = (
            Arc::new(ts_keys::NodeKeyPair::new()),
            Arc::new(ts_keys::NodeKeyPair::new()),
        );
        let keys = vec![
            rotate(&mut stack, &k),
            rotate(&mut stack, &k2),
            rotate(&mut stack, &k),
        ];
        hold_then_release(&mut rt, &mut stack, keys, false).await;
        assert_eq!(
            rt.seen().await.0,
            1,
            "the three maps merged into one update"
        );
        assert_eq!(
            stack.steps(),
            ["magicsock", "derp", "tunnel"],
            "exactly one handoff"
        );
        assert_eq!(stack.engine_keys().await, [k.public; 4], "to K, not K2");
    }

    /// Updates the merge refuses stay separate, and each hands off right after its own send. The
    /// first map's handoff is held open at its tunnel step, and while it is, the bus has delivered
    /// only the first update: the second is sent after the first map's handoff, not before. The
    /// second map names the key already applied, so it asks nothing.
    #[tokio::test]
    async fn held_updates_that_do_not_merge_hand_off_in_order() {
        use crate::dataplane::test_support::Park;

        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let k = Arc::new(ts_keys::NodeKeyPair::new());
        let keys = vec![rotate(&mut stack, &k), Some(k.public)];
        // The tunnel actor is busy until `unpark`, so the first handoff waits at its last step.
        let (unpark, parked) = oneshot::channel();
        stack.dataplane.tell(Park(parked)).await.unwrap();
        let (env, seen, steps) = (rt.env.clone(), rt.seen.clone(), stack.handoff.steps.clone());
        let observe = async {
            while steps.lock().unwrap().len() < 3 {
                tokio::task::yield_now().await;
            }
            let delivered = Arc::new(Notify::new());
            env.publish(Barrier(delivered.clone())).await.unwrap();
            delivered.notified().await;
            assert_eq!(
                seen.lock().unwrap().updates,
                1,
                "only the first map is sent while its handoff is at the tunnel step"
            );
            unpark.send(()).unwrap();
        };
        let release = hold_then_release(&mut rt, &mut stack, keys, true);
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            tokio::join!(observe, release)
        })
        .await
        .expect("the release finishes once the tunnel step is let go");
        assert_eq!(rt.seen().await.0, 2, "both updates were sent");
        assert_eq!(
            stack.steps(),
            ["magicsock", "derp", "tunnel"],
            "one handoff, after the first send"
        );
        assert_eq!(stack.engine_keys().await, [k.public; 4]);
    }

    /// Held updates the merge refuses, for K1 then K2, are sent in order, but only the latest
    /// `Persist` key reaches the engine: when the K1 map is sent the latest key is already K2, so
    /// Go's `authReconfig` would refuse K1 too. The engine goes from the start-up key to K2 in one
    /// handoff, never through K1.
    #[tokio::test]
    async fn held_updates_for_two_keys_hand_off_only_the_latest() {
        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let (k1, k2) = (
            Arc::new(ts_keys::NodeKeyPair::new()),
            Arc::new(ts_keys::NodeKeyPair::new()),
        );
        let keys = vec![rotate(&mut stack, &k1), rotate(&mut stack, &k2)];
        hold_then_release(&mut rt, &mut stack, keys, true).await;
        assert_eq!(rt.seen().await.0, 2, "both updates were sent");
        assert_eq!(
            stack.steps(),
            ["magicsock", "derp", "tunnel"],
            "one handoff, to K2"
        );
        assert_eq!(stack.engine_keys().await, [k2.public; 4]);
    }

    /// Two held maps whose merge is refused (their sequence numbers differ) stay two entries, each
    /// with the self key of its own folded map, in arrival order; the release then sends them in
    /// that order, so the engine ends on the later map's key.
    #[tokio::test]
    async fn a_refused_merge_keeps_each_maps_own_self_key() {
        type Start<'a> = Box<dyn FnOnce(&mut TkaAuthority, SyncKind) + 'a>;
        use crate::{
            control_runner::status_map,
            key_handoff::tests::{map_status, persist},
        };

        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let mut legacy = crate::compat::LegacyProjection::default();
        let (k1, k2) = (
            Arc::new(ts_keys::NodeKeyPair::new()),
            Arc::new(ts_keys::NodeKeyPair::new()),
        );
        let node_of = |pair: &Arc<ts_keys::NodeKeyPair>| {
            Arc::new(tka_tests::peer_node(
                "self",
                pair.public.to_bytes(),
                Vec::new(),
            ))
        };
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (chain, _) = lock(1);
        let on = lock_on(&chain);
        let (tx, mut reports) = mpsc::unbounded_channel();
        let (open, gate) = oneshot::channel();
        let mut sync = Some(starter(&tx, gate, Ok(SyncOutcome::Chain(chain.clone()))));

        for (n, pair) in [&k1, &k2].into_iter().enumerate() {
            let status = map_status(Some(&persist(pair)), &node_of(pair));
            let mut m = status_map(
                &mut stack.handoff,
                &mut legacy,
                ts_control::Epoch::initial(),
                status,
            )
            .unwrap();
            let update = Arc::get_mut(&mut m.update).unwrap();
            update.tka = Some(on.clone());
            update.seq = n as i64 + 1;
            let start: Start<'_> = match sync.take() {
                Some(sync) => Box::new(sync),
                None => Box::new(no_task),
            };
            rt.hold
                .take_map(
                    &mut owner,
                    None,
                    &rt.cell,
                    Some(&on),
                    (m.update, m.install),
                    m.self_key,
                    Some(&mut stack.handoff),
                    start,
                )
                .await;
        }

        let held: Vec<_> = rt
            .hold
            .held
            .iter()
            .map(|map| {
                let own = map.install.map.self_node.as_ref().map(|node| node.node_key);
                (map.self_key, own)
            })
            .collect();
        assert_eq!(
            held,
            [
                (Some(k1.public), Some(k1.public)),
                (Some(k2.public), Some(k2.public)),
            ],
            "two entries, each with its own map's self key, in arrival order"
        );

        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        rt.hold
            .take_task_result(
                &mut owner,
                None,
                &rt.cell,
                result,
                generation,
                Some(&mut stack.handoff),
                no_task,
            )
            .await;
        assert_eq!(rt.seen().await.0, 2, "both updates were sent");
        assert_eq!(
            stack.steps(),
            ["magicsock", "derp", "tunnel"],
            "one handoff: the first map's key is not the latest Persist key"
        );
        assert_eq!(stack.engine_keys().await, [k2.public; 4]);
    }

    /// Held projected statuses whose merged self node is not the `Persist` key hand off nothing.
    /// The merged update is published with the later self node, and the next status that confirms
    /// that key hands it off.
    #[tokio::test]
    async fn a_merge_off_the_persist_key_waits_for_the_next_matching_status() {
        type Start<'a> = Box<dyn FnOnce(&mut TkaAuthority, SyncKind) + 'a>;
        use crate::{
            control_runner::status_map,
            key_handoff::tests::{map_status, persist},
        };

        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let mut legacy = crate::compat::LegacyProjection::default();
        let (k1, k2) = (
            Arc::new(ts_keys::NodeKeyPair::new()),
            Arc::new(ts_keys::NodeKeyPair::new()),
        );
        let node_of = |pair: &Arc<ts_keys::NodeKeyPair>| {
            Arc::new(tka_tests::peer_node(
                "self",
                pair.public.to_bytes(),
                Vec::new(),
            ))
        };
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (chain, _) = lock(1);
        let on = lock_on(&chain);
        let (tx, mut reports) = mpsc::unbounded_channel();
        let (open, gate) = oneshot::channel();
        let mut sync = Some(starter(&tx, gate, Ok(SyncOutcome::Chain(chain.clone()))));

        // Map 1: self K1 and `Persist` K1. Map 2: self K2 under a `Persist` that still names K1.
        for self_pair in [&k1, &k2] {
            let status = map_status(Some(&persist(&k1)), &node_of(self_pair));
            let mut m = status_map(
                &mut stack.handoff,
                &mut legacy,
                ts_control::Epoch::initial(),
                status,
            )
            .unwrap();
            Arc::get_mut(&mut m.update).unwrap().tka = Some(on.clone());
            let start: Start<'_> = match sync.take() {
                Some(sync) => Box::new(sync),
                None => Box::new(no_task),
            };
            rt.hold
                .take_map(
                    &mut owner,
                    None,
                    &rt.cell,
                    Some(&on),
                    (m.update, m.install),
                    m.self_key,
                    Some(&mut stack.handoff),
                    start,
                )
                .await;
        }
        assert_eq!(rt.seen().await.0, 0, "both maps are held");
        open.send(()).unwrap();
        let (result, generation) = reports.recv().await.unwrap();
        rt.hold
            .take_task_result(
                &mut owner,
                None,
                &rt.cell,
                result,
                generation,
                Some(&mut stack.handoff),
                no_task,
            )
            .await;
        assert_eq!(rt.seen().await.0, 1, "one merged update");
        assert_eq!(
            rt.seen.lock().unwrap().self_keys,
            [Some(k2.public)],
            "published with the later self node"
        );
        assert!(stack.steps().is_empty(), "K2 is not the Persist key");
        assert_eq!(stack.engine_keys().await, [stack.startup; 4]);

        // The next status carries K2 as both its self key and its `Persist` key.
        let status = map_status(Some(&persist(&k2)), &node_of(&k2));
        let mut m = status_map(
            &mut stack.handoff,
            &mut legacy,
            ts_control::Epoch::initial(),
            status,
        )
        .unwrap();
        Arc::get_mut(&mut m.update).unwrap().tka = Some(on.clone());
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on),
                (m.update, m.install),
                m.self_key,
                Some(&mut stack.handoff),
                no_task,
            )
            .await;
        assert_eq!(rt.seen().await.0, 2);
        assert_eq!(stack.steps(), ["magicsock", "derp", "tunnel"]);
        assert_eq!(stack.engine_keys().await, [k2.public; 4]);
    }

    /// A failed handoff does not stop the release: with DERP stopped, both held updates are sent,
    /// and each map that names K attempts the handoff right after its own send.
    #[tokio::test]
    async fn a_failed_handoff_does_not_stop_the_release() {
        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let k = Arc::new(ts_keys::NodeKeyPair::new());
        stack.multiderp.stop_gracefully().await.unwrap();
        stack.multiderp.wait_for_shutdown().await;
        let keys = vec![rotate(&mut stack, &k), Some(k.public)];
        hold_then_release(&mut rt, &mut stack, keys, true).await;
        assert_eq!(rt.seen().await.0, 2, "both updates were sent");
        assert_eq!(
            stack.steps(),
            ["magicsock", "derp", "magicsock", "derp"],
            "each map's handoff is attempted after its own send"
        );
    }

    /// A handoff that failed is tried again by a later sent map that names the same key: with DERP
    /// stopped, the release attempts K and fails, and the next map, sent at once under the chain
    /// the release left in force, attempts it again; the tunnel keeps the start-up key.
    #[tokio::test]
    async fn a_failed_handoff_is_tried_again_by_a_later_map_that_names_the_key() {
        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let k = Arc::new(ts_keys::NodeKeyPair::new());
        stack.multiderp.stop_gracefully().await.unwrap();
        stack.multiderp.wait_for_shutdown().await;
        let keys = vec![rotate(&mut stack, &k)];
        hold_then_release(&mut rt, &mut stack, keys, false).await;
        assert_eq!(
            stack.steps(),
            ["magicsock", "derp"],
            "the release attempt fails"
        );

        send_now(&mut rt, &mut stack, Some(k.public)).await;
        assert_eq!(rt.seen().await.0, 2, "both maps reach the bus");
        assert_eq!(
            stack.steps(),
            ["magicsock", "derp", "magicsock", "derp"],
            "the later map retries the handoff"
        );
        let tunnel = stack
            .dataplane
            .ask(crate::dataplane::test_support::TunnelKey)
            .await;
        assert_eq!(
            tunnel.unwrap(),
            Some(stack.startup),
            "the tunnel keeps the old key"
        );
    }

    /// A logout drops the held maps: nothing is handed off after it, not by a result the stopped
    /// sync reports late, and not by the next map, which goes out alone.
    #[tokio::test]
    async fn a_logout_drops_the_handoffs_of_the_held_maps() {
        let mut rt = Harness::start().await;
        let mut stack = Stack::start().await;
        let mut owner = TkaAuthority::open(TkaChainStore::memory()).await;
        let (chain, signer) = lock(1);
        let on = lock_on(&chain);
        let (tx, mut reports) = mpsc::unbounded_channel();
        let (open, gate) = oneshot::channel();
        let sync = starter(&tx, gate, Ok(SyncOutcome::Chain(chain.clone())));
        let new = Arc::new(ts_keys::NodeKeyPair::new());
        let self_key = rotate(&mut stack, &new);
        let held = map(&on, vec![peer("signed", 2, 9, Some(&signer))]);
        rt.hold
            .take_map(
                &mut owner,
                None,
                &rt.cell,
                Some(&on),
                held,
                self_key,
                Some(&mut stack.handoff),
                sync,
            )
            .await;
        open.send(()).unwrap();
        let (late, generation) = reports.recv().await.unwrap();

        rt.hold.finish(&mut owner, None, &rt.cell).await;
        assert!(stack.steps().is_empty(), "the logout hands nothing off");
        rt.hold
            .take_task_result(
                &mut owner,
                None,
                &rt.cell,
                late,
                generation,
                Some(&mut stack.handoff),
                no_task,
            )
            .await;
        assert!(stack.steps().is_empty(), "a late result hands nothing off");
        assert_eq!(rt.seen().await.0, 0);
        assert_eq!(stack.engine_keys().await, [stack.startup; 4]);

        // The next map goes out alone: the dropped map is not released before it.
        send_now(&mut rt, &mut stack, None).await;
        assert_eq!(rt.seen().await.0, 1, "only the next map is published");
        assert!(
            stack.steps().is_empty(),
            "the dropped map hands nothing off"
        );
        assert_eq!(stack.engine_keys().await, [stack.startup; 4]);
    }

    /// The pair of a map of `epoch` that opens a session (`open`) or continues it.
    fn pair_in(
        epoch: ts_control::Epoch,
        open: ts_control::SessionOpen,
        peers: Vec<Node>,
    ) -> (Arc<StateUpdate>, Install) {
        let map = ts_control::FoldedMap {
            self_node: Some(Arc::new(tka_tests::peer_node(
                "self",
                [0xee; 32],
                Vec::new(),
            ))),
            peers: Arc::new(peers.into_iter().map(|p| (p.id, Arc::new(p))).collect()),
            ..Default::default()
        };
        let (update, install) =
            super::map_messages(&mut Default::default(), open, Arc::new(map), None, epoch);
        (Arc::new(update), install)
    }

    /// A logout withdraws the old session's peers before it waits for the authority task to end:
    /// with the stop still pending (a chain write in flight) the tracker has already deleted every
    /// peer, and the logout finishes once the stop does.
    #[tokio::test]
    async fn a_logout_withdraws_the_peers_before_the_authority_task_has_ended() {
        use ts_control::SessionOpen;

        let rt = Harness::start().await;
        let first = ts_control::Epoch::initial();
        let (update, install) = pair_in(
            first,
            SessionOpen::Fresh,
            vec![peer("a", 2, 2, None), peer("b", 3, 3, None)],
        );
        assert!(super::publish_map(&rt.env, update, install, false).await);
        assert_eq!(rt.installed(2).await, ["a", "b"]);
        rt.env.derp_map.send_replace(Some(Arc::default()));

        let (open, gate) = oneshot::channel::<()>();
        let (entered_tx, entered) = oneshot::channel::<()>();
        let logout = tokio::spawn({
            let env = rt.env.clone();
            async move {
                super::end_epoch(&env, first.next(), async move {
                    // `end_epoch` publishes `Reset` before it first polls this future, so once
                    // the signal arrives the reset is on the bus.
                    entered_tx.send(()).ok();
                    gate.await.ok();
                })
                .await;
            }
        });
        entered.await.expect("the logout reached the stop");
        assert_eq!(
            rt.installed_now().await,
            Vec::<String>::new(),
            "the peers are gone while the stop is still pending"
        );
        assert!(
            rt.env.derp_map.borrow().is_none(),
            "so is the DERP map the device answers with"
        );
        assert!(!logout.is_finished(), "the logout waits for the stop");
        open.send(()).unwrap();
        logout.await.expect("the logout ends");
    }

    /// Disabling Tailnet Lock on this node stops the authority task as a logout does, but the node
    /// stays logged in: its DERP map stays.
    #[tokio::test]
    async fn a_local_disable_of_tailnet_lock_keeps_the_derp_map() {
        let mut rt = Harness::start().await;
        let store = TkaChainStore::memory();
        store.commit(&lock(1).0).await.expect("commit");
        let mut owner = TkaAuthority::open(store).await;
        rt.env.derp_map.send_replace(Some(Arc::default()));

        // The steps of `ControlRunner::tka_force_local_disable`.
        rt.hold.finish(&mut owner, None, &rt.cell).await;
        let change = owner.force_local_disable().await.expect("the lock is on");
        super::publish_authority_change(None, &rt.cell, change).await;

        assert!(rt.env.derp_map.borrow().is_some());
    }

    /// Held maps of one epoch merge, both halves together: the update and the `Install` the
    /// tracker takes (which opens the session when the earlier one did). Maps of two epochs are
    /// held apart, whatever they would merge to: the merged `Install` would carry one epoch for
    /// both sessions' peers.
    #[tokio::test]
    async fn held_maps_merge_within_an_epoch_and_never_across_epochs() {
        use ts_control::SessionOpen;

        let mut hold = MapHold::new(tka_tests::test_env());
        let first = ts_control::Epoch::initial();
        let peers = |id: i64| vec![peer("p", id, id as u8, None)];

        hold.hold(HeldMap::from(pair_in(first, SessionOpen::Fresh, peers(2))));
        hold.hold(HeldMap::from(pair_in(
            first,
            SessionOpen::Continuing,
            peers(3),
        )));
        assert_eq!(hold.held.len(), 1, "two maps of one epoch are one entry");
        assert_eq!(hold.held[0].install.open, SessionOpen::Fresh);
        assert_eq!(hold.held[0].install.epoch, first);
        assert_eq!(hold.held_maps, 2);

        hold.hold(HeldMap::from(pair_in(
            first.next(),
            SessionOpen::Fresh,
            peers(4),
        )));
        assert_eq!(hold.held.len(), 2, "a map of another epoch is held beside");
        assert_eq!(hold.held[1].install.epoch, first.next());
        assert_eq!(hold.held[0].install.epoch, first);
        assert_eq!(hold.held_maps, 3);
    }
}

#[cfg(test)]
mod sideband_reader_tests {
    use super::*;

    /// The client version crosses to the runtime's cell in any epoch, and the end of a client does
    /// not clear it (Go never clears `lastClientVersion`, `ipn/ipnlocal/local.go:4738-4749`).
    #[tokio::test]
    async fn the_client_version_reaches_its_cell_and_outlives_the_client() {
        let clock = watch::Sender::new(None);
        let (urls, consent_urls) = tokio::sync::mpsc::channel(1);
        let version = watch::Sender::new(None);
        let cell = watch::Sender::new(None);
        let reader = spawn_sideband_reader(
            Sideband {
                control_time: clock.subscribe(),
                consent_urls,
                client_version: version.subscribe(),
            },
            watch::channel(Epoch::initial().next()).1,
            "https://controlplane.tailscale.com".parse().unwrap(),
            watch::Sender::new(None),
            watch::Sender::new(None),
            cell.clone(),
        );
        let mut offered = ClientVersion::default();
        offered.latest_version = "1.110.0".into();
        version.send_replace(Some(offered.clone()));
        drop((clock, urls, version));
        reader.await.unwrap();
        assert_eq!(*cell.borrow(), Some(offered));
    }

    /// `spawn_sideband_reader` must refuse `PopBrowserURL` values that fail
    /// `valid_pop_browser_url` for the configured control server and forward valid ones.
    #[tokio::test]
    async fn sideband_reader_filters_invalid_pop_browser_urls() {
        // First, send ONLY invalid URLs and confirm the cell stays `None` after each one.
        for bad in [
            "https://evil.example/phish",
            "https://user@tailscale.com/a",
            "http://login.tailscale.com/a/consent",
        ] {
            let clock = watch::Sender::new(None);
            let (urls, consent_urls) = tokio::sync::mpsc::channel(2);
            let version = watch::Sender::new(None);
            let pop_cell = watch::Sender::new(None);
            let epoch = Epoch::initial();
            let reader = spawn_sideband_reader(
                Sideband {
                    control_time: clock.subscribe(),
                    consent_urls,
                    client_version: version.subscribe(),
                },
                watch::channel(epoch).1,
                "https://controlplane.tailscale.com".parse().unwrap(),
                watch::Sender::new(None),
                pop_cell.clone(),
                watch::Sender::new(None),
            );
            urls.send((epoch, bad.parse().unwrap())).await.unwrap();
            drop((clock, urls, version));
            reader.await.unwrap();
            assert_eq!(
                *pop_cell.borrow(),
                None,
                "bad PopBrowserURL {bad:?} must not be stored in the cell"
            );
        }

        // Next, send a valid URL and confirm it is forwarded.
        let clock = watch::Sender::new(None);
        let (urls, consent_urls) = tokio::sync::mpsc::channel(2);
        let version = watch::Sender::new(None);
        let pop_cell = watch::Sender::new(None);
        let epoch = Epoch::initial();
        let reader = spawn_sideband_reader(
            Sideband {
                control_time: clock.subscribe(),
                consent_urls,
                client_version: version.subscribe(),
            },
            watch::channel(epoch).1,
            "https://controlplane.tailscale.com".parse().unwrap(),
            watch::Sender::new(None),
            pop_cell.clone(),
            watch::Sender::new(None),
        );
        let valid: url::Url = "https://login.tailscale.com/a/consent".parse().unwrap();
        urls.send((epoch, valid.clone())).await.unwrap();
        drop((clock, urls, version));
        reader.await.unwrap();
        assert_eq!(*pop_cell.borrow(), Some(valid));
    }
}

#[cfg(test)]
mod forward_control_time_tests {
    use super::*;

    fn sample(epoch: Epoch, secs: i64) -> ControlTimeSample {
        let at = chrono::DateTime::from_timestamp(secs, 0).unwrap();
        ControlTimeSample {
            epoch,
            control: at,
            local_at_receive: at,
        }
    }

    /// The cell takes the client's latest sample of the current epoch, in the order the client
    /// received them, whichever writer copies it, and a second copy of the same sample is not
    /// a new change for the peer tracker.
    #[test]
    fn the_cell_takes_the_clients_latest_sample_of_the_current_epoch() {
        let epoch = Epoch::initial();
        let (client, mut reader) = watch::channel(None);
        let mut runner = client.subscribe();
        let (cell, mut tracker) = watch::channel(None);

        // Control's clock stepped back two hours between these two frames.
        client.send_replace(Some(sample(epoch, 10_000)));
        client.send_replace(Some(sample(epoch, 2_800)));
        forward_control_time(&mut runner, &cell, || epoch);
        assert_eq!(
            *tracker.borrow_and_update(),
            Some(sample(epoch, 2_800)),
            "the sample received last, not the larger control time"
        );

        // The sideband reader copies the same sample after the runner did.
        forward_control_time(&mut reader, &cell, || epoch);
        assert!(!tracker.has_changed().unwrap(), "no second notice");

        // A sample of another epoch is not copied.
        client.send_replace(Some(sample(epoch.next(), 20_000)));
        forward_control_time(&mut reader, &cell, || epoch);
        assert_eq!(*tracker.borrow(), Some(sample(epoch, 2_800)));
    }
}

#[cfg(test)]
pub(crate) mod status_handoff_tests {
    //! The runner's own wiring of the node-key handoff, on the real actor with no control behind
    //! it: the `Status` handler, the socket handle the runner takes as it starts, and the keys its
    //! RPCs read. The handoff's rules are tested in `key_handoff` and `first_sync_hold_tests`.

    use std::sync::Arc;

    use kameo::actor::Spawn as _;
    use ts_keys::NodeKeyPair;

    use super::*;
    use crate::key_handoff::tests::{Stack, map_status, persist};

    /// A runner over `stack`'s actors and bus, past registration.
    pub(crate) async fn runner(
        stack: &Stack,
    ) -> (ActorRef<ControlRunner>, watch::Receiver<crate::DeviceState>) {
        runner_with(stack, ts_control::Config::default()).await
    }

    async fn runner_with(
        stack: &Stack,
        config: ts_control::Config,
    ) -> (ActorRef<ControlRunner>, watch::Receiver<crate::DeviceState>) {
        let (state_tx, state_rx) = watch::channel(crate::DeviceState::Connecting);
        let registered = AsyncControlClient::unstarted_for_test(
            &config,
            &stack.env.keys,
            Epoch::initial(),
            LoginGen::next(),
        );
        let runner = ControlRunner::spawn_with_mailbox(
            Params {
                config,
                auth_key: None,
                login: Default::default(),
                env: stack.env.clone(),
                state_tx,
                key_tx: stack.key_tx.clone(),
                key_held: watch::Sender::new(None),
                tka_authority: watch::Sender::new(None),
                home_region: watch::Sender::new(None),
                control_time: watch::Sender::new(None),
                client_version: watch::Sender::new(None),
                epoch: watch::Sender::new(Epoch::initial()),
                tka_store: TkaChainStore::memory(),
                direct: stack.direct.clone(),
                multiderp: stack.multiderp.clone(),
                dataplane: stack.dataplane.clone(),
                health: crate::health::HealthTracker::new(),
                registered: Some((registered.0, registered.1, registered.2, None)),
            },
            kameo::mailbox::unbounded(),
        );
        runner.wait_for_startup().await;
        assert!(runner.is_alive(), "the runner starts");
        (runner, state_rx)
    }

    #[tokio::test]
    async fn set_relay_server_port_updates_direct_and_control_peer_relay() {
        let stack = Stack::start().await;
        let (runner, _state) = runner(&stack).await;

        assert!(
            !runner.ask(PeerRelayForTest).await.unwrap(),
            "PeerRelay starts false when relay_server_port is None"
        );
        assert_eq!(
            stack
                .direct
                .ask(crate::direct::PeerRelayServerStatus)
                .await
                .unwrap()
                .udp_port,
            None
        );

        crate::apply_relay_server_port(&stack.direct, &runner, Some(0))
            .await
            .unwrap();
        assert_eq!(
            stack
                .direct
                .ask(crate::direct::PeerRelayServerStatus)
                .await
                .unwrap()
                .udp_port,
            Some(0)
        );
        assert!(
            runner.ask(PeerRelayForTest).await.unwrap(),
            "Hostinfo.PeerRelay must become true when relay_server_port is set"
        );

        crate::apply_relay_server_port(&stack.direct, &runner, None)
            .await
            .unwrap();
        assert_eq!(
            stack
                .direct
                .ask(crate::direct::PeerRelayServerStatus)
                .await
                .unwrap()
                .udp_port,
            None
        );
        assert!(
            !runner.ask(PeerRelayForTest).await.unwrap(),
            "Hostinfo.PeerRelay must become false when relay_server_port is cleared"
        );
    }

    /// A network that is reported lost before the control runner has started: nothing dials control
    /// until the first report that it is back, and then the registration goes out.
    #[tokio::test]
    async fn a_network_lost_before_the_start_holds_the_first_control_dial() {
        let control = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stack = Stack::start().await;
        let health = crate::health::HealthTracker::new();
        stack.env.report_network(&health, false).await.unwrap();
        let config = ts_control::Config {
            server_url: format!("http://{}", control.local_addr().unwrap())
                .parse()
                .unwrap(),
            ..Default::default()
        };
        let runner = ControlRunner::spawn_with_mailbox(
            Params {
                config,
                auth_key: None,
                login: Default::default(),
                env: stack.env.clone(),
                state_tx: watch::Sender::new(crate::DeviceState::Connecting),
                key_tx: stack.key_tx.clone(),
                tka_authority: watch::Sender::new(None),
                home_region: watch::Sender::new(None),
                control_time: watch::Sender::new(None),
                client_version: watch::Sender::new(None),
                epoch: watch::Sender::new(Epoch::initial()),
                tka_store: TkaChainStore::memory(),
                direct: stack.direct.clone(),
                multiderp: stack.multiderp.clone(),
                dataplane: stack.dataplane.clone(),
                health: health.clone(),
                key_held: watch::Sender::new(None),
                registered: None,
            },
            kameo::mailbox::unbounded(),
        );
        runner.wait_for_startup().await;
        let early = tokio::time::timeout(Duration::from_millis(300), control.accept()).await;
        assert!(early.is_err(), "control was dialed without a network");
        stack.env.report_network(&health, true).await.unwrap();
        let dialed = tokio::time::timeout(Duration::from_secs(5), control.accept()).await;
        assert!(dialed.is_ok(), "the network came back");
        runner.kill();
        runner.wait_for_shutdown().await;
    }

    #[tokio::test]
    async fn only_a_current_removal_changes_state_and_an_unchanged_self_recovers() {
        use crate::DeviceState;
        let stack = Stack::start().await;
        let (runner, mut state) = runner(&stack).await;
        let node = Arc::new(crate::peer_tracker::tka_tests::peer_node(
            "self",
            stack.startup.to_bytes(),
            Vec::new(),
        ));
        let map = map_status(None, &node);
        runner.ask(map.clone()).await.unwrap();
        running(&mut state).await;
        let mut failure = Status {
            epoch: Epoch::initial().next(),
            err: Some(ts_control::StatusError::NodeRemoved),
            in_map_poll: false,
            map: None,
            ..map.clone()
        };
        runner.ask(failure.clone()).await.unwrap();
        assert_eq!(*state.borrow(), DeviceState::Running);
        failure.epoch = Epoch::initial();
        runner.ask(failure.clone()).await.unwrap();
        assert_eq!(*state.borrow(), DeviceState::NodeRemoved);
        failure.err = None;
        runner.ask(failure).await.unwrap();
        assert_eq!(*state.borrow(), DeviceState::NodeRemoved);
        runner.ask(map).await.unwrap();
        running(&mut state).await;
    }

    async fn running(state: &mut watch::Receiver<crate::DeviceState>) {
        let running = state.wait_for(|s| *s == crate::DeviceState::Running);
        drop(
            tokio::time::timeout(Duration::from_secs(10), running)
                .await
                .expect("the node runs")
                .unwrap(),
        );
    }

    /// Takes the place of the netstack and hands each message on, so the test says when it has the
    /// addresses.
    struct Netstack(tokio::sync::mpsc::UnboundedSender<Arc<tokio::sync::oneshot::Sender<()>>>);

    impl kameo::Actor for Netstack {
        type Args = Self;
        type Error = crate::Error;
        async fn on_start(this: Self, _: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(this)
        }
    }

    impl Message<crate::netstack_actor::AddressesApplied> for Netstack {
        type Reply = ();
        async fn handle(
            &mut self,
            msg: crate::netstack_actor::AddressesApplied,
            _: &mut Context<Self, Self::Reply>,
        ) {
            self.0.send(msg.0).unwrap();
        }
    }

    /// The next question for the netstack's addresses.
    async fn asked<T>(pending: &mut tokio::sync::mpsc::UnboundedReceiver<T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), pending.recv())
            .await
            .expect("the runner asks for the addresses")
            .unwrap()
    }

    /// A program that sees `Running` may dial at once, so the netstack has the addresses first. That
    /// also holds when the node comes back, and the addresses of an older map do not count.
    #[tokio::test]
    async fn running_waits_for_the_addresses_of_its_map() {
        use crate::DeviceState;
        let stack = Stack::start().await;
        let (tx, mut pending) = tokio::sync::mpsc::unbounded_channel();
        let netstack = Netstack::spawn(Netstack(tx));
        stack
            .env
            .subscribe::<crate::netstack_actor::AddressesApplied>(&netstack)
            .await
            .unwrap();
        let (runner, mut state) = runner(&stack).await;
        let node = Arc::new(crate::peer_tracker::tka_tests::peer_node(
            "self",
            stack.startup.to_bytes(),
            Vec::new(),
        ));
        let map = map_status(None, &node);
        let removal = Status {
            err: Some(ts_control::StatusError::NodeRemoved),
            in_map_poll: false,
            map: None,
            ..map.clone()
        };
        let settled = Duration::from_millis(100);

        runner.ask(map.clone()).await.unwrap();
        let first = asked(&mut pending).await;
        tokio::time::sleep(settled).await;
        assert_eq!(*state.borrow(), DeviceState::Connecting);
        drop(first);
        running(&mut state).await;

        // A map for a node that runs asks for nothing.
        runner.ask(map.clone()).await.unwrap();
        tokio::time::sleep(settled).await;
        assert!(pending.try_recv().is_err());

        runner.ask(removal.clone()).await.unwrap();
        runner.ask(map.clone()).await.unwrap();
        let old = asked(&mut pending).await;
        runner.ask(removal).await.unwrap();
        runner.ask(map).await.unwrap();
        let new = asked(&mut pending).await;
        drop(old);
        tokio::time::sleep(settled).await;
        assert_eq!(*state.borrow(), DeviceState::NodeRemoved);
        drop(new);
        running(&mut state).await;
    }

    /// A logout during the first registration expires the node key at control, as Go `Logout` calls
    /// `TryLogout`, instead of leaving a key that control may have accepted.
    #[tokio::test]
    async fn a_logout_during_start_up_sends_the_expiry() {
        let stack = Stack::start().await;
        let control = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (state_tx, _state_rx) = watch::channel(crate::DeviceState::Connecting);
        let config = ts_control::Config {
            server_url: format!("http://{}", control.local_addr().unwrap())
                .parse()
                .unwrap(),
            allow_http_key_fetch: true,
            ..Default::default()
        };
        let registered = AsyncControlClient::unstarted_for_test(
            &config,
            &stack.env.keys,
            Epoch::initial(),
            LoginGen::next(),
        );
        let runner = ControlRunner::spawn_with_mailbox(
            Params {
                config,
                auth_key: None,
                login: Default::default(),
                env: stack.env.clone(),
                state_tx,
                key_tx: stack.key_tx.clone(),
                key_held: watch::Sender::new(None),
                tka_authority: watch::Sender::new(None),
                home_region: watch::Sender::new(None),
                control_time: watch::Sender::new(None),
                client_version: watch::Sender::new(None),
                epoch: watch::Sender::new(Epoch::initial()),
                tka_store: TkaChainStore::memory(),
                direct: stack.direct.clone(),
                multiderp: stack.multiderp.clone(),
                dataplane: stack.dataplane.clone(),
                health: crate::health::HealthTracker::new(),
                registered: Some((
                    registered.0,
                    registered.1,
                    registered.2,
                    Some((hold_rx, entered_tx)),
                )),
            },
            kameo::mailbox::unbounded(),
        );
        entered_rx.await.unwrap();

        let logout = tokio::spawn({
            let runner = runner.clone();
            async move { runner.ask(Logout).await.is_ok() }
        });
        let expiry = tokio::time::timeout(Duration::from_secs(10), control.accept()).await;
        assert!(expiry.is_ok(), "the expiry reaches control");
        // Close the listener too, or a reconnect waits out the logout timeout.
        drop((expiry, control));
        assert!(!logout.await.unwrap(), "control did not answer the expiry");
        drop(hold_tx);
    }

    /// While the first registration waits, the runner answers messages, and health shows
    /// packet-filter and DNS warnings but nothing about the map poll, which has not started.
    #[tokio::test]
    async fn health_and_the_runner_answer_during_the_first_registration() {
        tokio::time::pause();
        let stack = Stack::start().await;
        let clock = Arc::new(crate::health::test_clock::ManualClock::new());
        let health = crate::health::HealthTracker::with_clock(clock.clone());
        let (invalid_filter_tx, invalid_filter_rx) = watch::channel(None);
        let (dns_health_tx, dns_health_rx) = watch::channel(None);
        health.attach_invalid_filter(invalid_filter_rx);
        health.attach_dns_health(dns_health_rx);

        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (state_tx, mut state_rx) = watch::channel(crate::DeviceState::Connecting);
        let config = ts_control::Config::default();
        let registered = AsyncControlClient::unstarted_for_test(
            &config,
            &stack.env.keys,
            Epoch::initial(),
            LoginGen::next(),
        );
        let runner = ControlRunner::spawn_with_mailbox(
            Params {
                config,
                auth_key: None,
                login: Default::default(),
                env: stack.env.clone(),
                state_tx,
                key_tx: stack.key_tx.clone(),
                key_held: watch::Sender::new(None),
                tka_authority: watch::Sender::new(None),
                home_region: watch::Sender::new(None),
                control_time: watch::Sender::new(None),
                client_version: watch::Sender::new(None),
                epoch: watch::Sender::new(Epoch::initial()),
                tka_store: TkaChainStore::memory(),
                direct: stack.direct.clone(),
                multiderp: stack.multiderp.clone(),
                dataplane: stack.dataplane.clone(),
                health: health.clone(),
                registered: Some((
                    registered.0,
                    registered.1,
                    registered.2,
                    Some((hold_rx, entered_tx)),
                )),
            },
            kameo::mailbox::unbounded(),
        );

        entered_rx.await.unwrap();
        assert!(!runner.ask(ControlConnected).await.unwrap());

        // Synchronous, non-blocking health reads answer immediately with zero wait.
        assert!(health.current_state().warnings.is_empty());
        assert!(health.strings().is_empty());

        crate::failure::publish_failure(&invalid_filter_tx, Some("rejected".to_string()));
        crate::failure::publish_failure(&dns_health_tx, Some("resolv.conf failed".to_string()));
        let state = health.current_state();
        assert!(
            state
                .warnings
                .contains_key(crate::health::codes::INVALID_PACKET_FILTER)
        );
        assert!(state.warnings.contains_key(crate::health::codes::DNS));
        assert!(
            state
                .warnings
                .contains_key(crate::health::codes::DNS_SET_OS_CONFIG_FAILED)
        );
        assert_eq!(health.strings().len(), 3);

        // Finish the registration: `ControlRunner` attaches the `ControlHandle`, which is the single
        // authoritative source for map-poll health. Because `unstarted_for_test` is never
        // connected (`is_connected() == false`), a queued `Status` carrying `in_map_poll: true`
        // cannot override it, and `not-in-map-poll` becomes visible after the 8-minute
        // `TimeToVisible` threshold (`health/health.go:1177-1182`).
        hold_tx.send(true).expect("runner waiting on hold");
        state_rx.changed().await.unwrap();
        invalid_filter_tx.send_replace(None);
        dns_health_tx.send_replace(None);

        let node = Arc::new(crate::peer_tracker::tka_tests::peer_node(
            "self",
            stack.startup.to_bytes(),
            Vec::new(),
        ));
        let map = map_status(None, &node);
        runner.ask(map.clone()).await.unwrap();
        clock.advance(Duration::from_secs(7 * 60 + 59));
        assert!(
            health.strings().is_empty(),
            "not-in-map-poll must stay hidden before 8m"
        );
        clock.advance(Duration::from_secs(1));
        assert!(
            health
                .current_state()
                .warnings
                .contains_key(crate::health::codes::NOT_IN_MAP_POLL),
            "not-in-map-poll must become visible at 8m"
        );
    }

    /// With Tailnet Lock active and an unsigned own key, health reports the lock-out warning (and
    /// the in-memory warning when no state dir is configured); once a map arrives with a valid
    /// signature for self, the lock-out warning clears.
    #[tokio::test]
    async fn tailnet_lock_health_reports_lockout_and_in_memory_state() {
        tokio::time::pause();
        let stack = Stack::start().await;
        let health = crate::health::HealthTracker::new();

        let go = crate::peer_tracker::tka_wire_tests::go_signed_netmap();
        let frame: ts_control_serde::MapResponse =
            serde_json::from_str(&go.full_map).expect("Go's frame decodes");
        let signed_self = Arc::new(ts_control::Node::from(&frame.node.expect("the self node")));
        let mut unsigned_self = (*signed_self).clone();
        unsigned_self.key_signature.clear();
        let unsigned_self = Arc::new(unsigned_self);

        let authority = Arc::new(go.authority());
        let tka_authority = watch::Sender::new(Some(authority));

        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (state_tx, mut state_rx) = watch::channel(crate::DeviceState::Connecting);
        let config = ts_control::Config::default();
        let registered =
            AsyncControlClient::with_logout_responder_for_test(&config, &stack.env.keys, || Ok(()));
        let runner = ControlRunner::spawn_with_mailbox(
            Params {
                config,
                auth_key: None,
                login: Default::default(),
                env: stack.env.clone(),
                state_tx,
                key_tx: stack.key_tx.clone(),
                key_held: watch::Sender::new(None),
                tka_authority,
                home_region: watch::Sender::new(None),
                control_time: watch::Sender::new(None),
                client_version: watch::Sender::new(None),
                epoch: watch::Sender::new(Epoch::initial()),
                tka_store: TkaChainStore::memory(),
                direct: stack.direct.clone(),
                multiderp: stack.multiderp.clone(),
                dataplane: stack.dataplane.clone(),
                health: health.clone(),
                registered: Some((
                    registered.0,
                    registered.1,
                    registered.2,
                    Some((hold_rx, entered_tx)),
                )),
            },
            kameo::mailbox::unbounded(),
        );

        entered_rx.await.unwrap();
        hold_tx.send(true).expect("runner waiting on hold");
        state_rx.changed().await.unwrap();

        // Map with an unsigned self node while Tailnet Lock is active: both lock-out and
        // in-memory state warnings must appear.
        runner.ask(map_status(None, &unsigned_self)).await.unwrap();
        let state = health.current_state();
        let lock_warn = state
            .warnings
            .get(crate::health::codes::TAILNET_LOCK)
            .expect("unsigned own key under active Tailnet Lock must raise tailnet-lock warning");
        assert_eq!(lock_warn.text, crate::health::LOCKED_OUT_TEXT);
        let mem_warn = state
            .warnings
            .get(crate::health::codes::NO_TAILNET_LOCK_STATE_DIR)
            .expect("in-memory Tailnet Lock store must raise no-tailnet-lock-state-dir warning");
        assert_eq!(
            mem_warn.text,
            crate::health::IN_MEMORY_TAILNET_LOCK_STATE_TEXT
        );

        // Next map carries a valid signature for self: lock-out clears, in-memory warning stays.
        runner.ask(map_status(None, &signed_self)).await.unwrap();
        let state = health.current_state();
        assert!(
            !state
                .warnings
                .contains_key(crate::health::codes::TAILNET_LOCK),
            "signed own key must clear tailnet-lock warning"
        );
        assert!(
            state
                .warnings
                .contains_key(crate::health::codes::NO_TAILNET_LOCK_STATE_DIR),
            "in-memory warning must stay while lock is active without a state dir"
        );

        // After a logout, a sync result from before it does not bring the warning back.
        runner.ask(map_status(None, &unsigned_self)).await.unwrap();
        let locked_out = || {
            let state = health.current_state();
            state
                .warnings
                .contains_key(crate::health::codes::TAILNET_LOCK)
        };
        assert!(locked_out());
        runner.ask(Logout).await.expect("logged out");
        assert!(!locked_out(), "the logout clears the warning");
        runner
            .ask(TkaSynced {
                result: Ok(crate::tka_chain::SyncOutcome::Unchanged),
                generation: 0,
            })
            .await
            .unwrap();
        assert!(!locked_out(), "a stale sync result restored the warning");
    }

    /// A saved netmap must not survive a successful logout into the next user's login on the same
    /// profile directory: after user A logs out, user B's cold start sees no DERP map and no peer
    /// from user A's tailnet before control sends user B's first map.
    #[cfg(unix)]
    #[tokio::test]
    async fn logout_clears_saved_netmap_before_next_user_logs_in() {
        let dir =
            std::env::temp_dir().join(format!("ts-rs-logout-clears-netmap-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let cache = ts_control::NetmapCache::new(&dir);
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());
        writer.restore_home_derp(3);

        // User A logs in and caches their tailnet's DERP map and peer.
        let user_a_keys = ts_keys::NodeState::generate();
        let frame = r#"{
            "Node": {"ID": 1, "StableID": "user-a", "Addresses": ["100.64.0.1/32"],
                     "Key": "SELF_KEY", "CapMap": {"cache-network-maps": null}},
            "Peers": [{"ID": 2, "StableID": "user-a-peer", "Addresses": ["100.64.0.2/32"],
                       "Key": "nodekey:0202020202020202020202020202020202020202020202020202020202020202"}],
            "DERPMap": {"Regions": {"3": {"RegionID": 3, "RegionCode": "a", "RegionName": "UserA",
                                          "Latitude": 40.4, "Nodes": []}}}
        }"#
        .replace("SELF_KEY", &user_a_keys.node_keys.public.to_string());
        writer
            .fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH)
            .expect("an acknowledgement")
            .installed()
            .await;
        assert!(
            cache.load_state_update().await.is_some(),
            "user A's netmap must be cached on disk"
        );

        // A failed logout leaves the cache intact.
        let held = watch::Sender::new(None);
        let epoch = Epoch::initial().next();
        let err = super::finish_logout(
            Err(ts_control::LogoutError::NetworkError),
            &held,
            epoch,
            Some(&writer),
        )
        .await;
        assert!(err.is_err());
        assert!(
            cache.load_state_update().await.is_some(),
            "failed logout must not discard the cache"
        );

        // A successful logout clears the saved netmap.
        super::finish_logout(Ok(()), &held, epoch, Some(&writer))
            .await
            .expect("logout succeeded");
        assert!(
            cache.load_state_update().await.is_none(),
            "successful logout must remove user A's cached netmap from disk"
        );

        // User B opens a new device on the same profile directory before control sends a map:
        // neither user A's DERP map nor user A's peer may be replayed.
        let user_b_env = crate::peer_tracker::tka_tests::test_env();
        let home_tx = watch::Sender::new(None);
        let replayed = super::replay_netmap_cache(
            &cache,
            &crate::tka_chain::ChainState::None,
            &user_b_env,
            &home_tx,
        )
        .await;
        assert!(
            user_b_env.derp_map.borrow().is_none(),
            "user B must not see user A's cached DERP map"
        );
        assert!(
            replayed.home.is_none(),
            "user B must not inherit user A's cached home DERP"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// When every latency probe fails (empty measurement) and no home region is chosen yet,
    /// `ControlRunner` must pick a stable fallback home DERP region from the current DERP map
    /// (Go `pickDERPFallback`), and keep it on subsequent empty measurements.
    #[tokio::test]
    async fn empty_derp_measurement_picks_and_keeps_fallback_home_region() {
        use std::collections::BTreeMap;
        use std::num::NonZeroU32;
        use ts_control::{DerpRegion, FoldedDerpMap};
        use ts_derp::{RegionId, RegionInfo, ServerConnInfo};

        tokio::time::pause();
        let stack = Stack::start().await;

        let region = |id: u32, code: &str| {
            let rid = RegionId(NonZeroU32::new(id).unwrap());
            let url = url::Url::parse(&format!("https://derp{id}.example.com")).unwrap();
            let server = ServerConnInfo::default_from_url(&url).unwrap();
            (
                rid,
                DerpRegion {
                    info: RegionInfo {
                        code: code.to_string(),
                        name: format!("Region {id}"),
                        no_measure_no_home: false,
                        avoid: false,
                    },
                    servers: vec![server],
                },
            )
        };
        let r1 = RegionId(NonZeroU32::new(1).unwrap());
        let r2 = RegionId(NonZeroU32::new(2).unwrap());
        let mut regions = BTreeMap::new();
        let (k1, v1) = region(1, "nyc");
        let (k2, v2) = region(2, "sfo");
        regions.insert(k1, v1);
        regions.insert(k2, v2);
        stack
            .env
            .derp_map
            .send_replace(Some(Arc::new(FoldedDerpMap {
                omit_default_regions: false,
                home_params: None,
                regions: Some(Arc::new(regions)),
                go_regions: None,
            })));

        let home_tx = watch::Sender::new(None);
        let home_rx = home_tx.subscribe();
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (state_tx, mut state_rx) = watch::channel(crate::DeviceState::Connecting);
        let config = ts_control::Config::default();
        let registered = AsyncControlClient::unstarted_for_test(
            &config,
            &stack.env.keys,
            Epoch::initial(),
            LoginGen::next(),
        );
        let runner = ControlRunner::spawn_with_mailbox(
            Params {
                config,
                auth_key: None,
                login: Default::default(),
                env: stack.env.clone(),
                state_tx,
                key_tx: stack.key_tx.clone(),
                key_held: watch::Sender::new(None),
                tka_authority: watch::Sender::new(None),
                home_region: home_tx,
                control_time: watch::Sender::new(None),
                client_version: watch::Sender::new(None),
                epoch: watch::Sender::new(Epoch::initial()),
                tka_store: TkaChainStore::memory(),
                direct: stack.direct.clone(),
                multiderp: stack.multiderp.clone(),
                dataplane: stack.dataplane.clone(),
                health: crate::health::HealthTracker::new(),
                registered: Some((
                    registered.0,
                    registered.1,
                    registered.2,
                    Some((hold_rx, entered_tx)),
                )),
            },
            kameo::mailbox::unbounded(),
        );
        entered_rx.await.unwrap();
        hold_tx.send(true).expect("runner waiting on hold");
        state_rx.changed().await.unwrap();

        assert_eq!(*home_rx.borrow(), None);
        runner
            .ask(crate::derp_latency::DerpLatencyMeasurement {
                measurement: Arc::new(Vec::new()),
                ipv6: None,
                icmpv4: None,
            })
            .await
            .unwrap();
        let first = home_rx
            .borrow()
            .expect("empty measurement with a two-region map must pick a fallback home region");
        assert!(first == r1 || first == r2, "unexpected region {first}");

        // A second empty measurement keeps the chosen home region.
        runner
            .ask(crate::derp_latency::DerpLatencyMeasurement {
                measurement: Arc::new(Vec::new()),
                ipv6: None,
                icmpv4: None,
            })
            .await
            .unwrap();
        assert_eq!(*home_rx.borrow(), Some(first));

        // Because `first` is only a fallback (never measured), a subsequent measurement where the
        // other region is slightly faster (within the 10 ms / 2/3 stickiness band) must switch
        // away from `first` immediately (passing `None` as current home while on fallback).
        let other = if first == r1 { r2 } else { r1 };
        runner
            .ask(crate::derp_latency::DerpLatencyMeasurement {
                measurement: Arc::new(vec![
                    ts_netcheck::RegionResult {
                        id: first,
                        latency: Duration::from_millis(50),
                        latency_map_key: format!("{}-v4", first.0),
                        connected_remote: "192.0.2.1:443".parse().unwrap(),
                    },
                    ts_netcheck::RegionResult {
                        id: other,
                        latency: Duration::from_millis(45),
                        latency_map_key: format!("{}-v4", other.0),
                        connected_remote: "192.0.2.2:443".parse().unwrap(),
                    },
                ]),
                ipv6: None,
                icmpv4: None,
            })
            .await
            .unwrap();
        assert_eq!(
            runner.ask(Netcheck).await.unwrap().preferred_derp,
            Some(other.0.get()),
            "fallback home must not be sticky when a faster measured region answers"
        );
    }

    #[cfg(test)]
    struct HomeRegionForTest;

    #[cfg(test)]
    impl Message<HomeRegionForTest> for ControlRunner {
        type Reply = Option<ts_derp::RegionId>;

        async fn handle(
            &mut self,
            _msg: HomeRegionForTest,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.home_region
        }
    }

    #[cfg(test)]
    struct CurrentLoginForTest;

    #[cfg(test)]
    impl Message<CurrentLoginForTest> for ControlRunner {
        type Reply = Option<LoginGen>;

        async fn handle(
            &mut self,
            _msg: CurrentLoginForTest,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.backend.current_login()
        }
    }

    /// When disconnected from control, `relay_home` keeps the relay's active home (`previous_home`)
    /// even if a measurement selects another region (`self.home_region` / `current`). A subsequent
    /// empty measurement must keep `previous_home` (Go `c.myDerp`), not `current`.
    #[tokio::test]
    async fn fallback_home_prefers_relay_home_over_last_measured_home() {
        use std::collections::BTreeMap;
        use std::num::NonZeroU32;
        use ts_control::{DerpRegion, FoldedDerpMap};
        use ts_derp::{RegionId, RegionInfo, ServerConnInfo};

        tokio::time::pause();
        let stack = Stack::start().await;

        let region = |id: u32, code: &str| {
            let rid = RegionId(NonZeroU32::new(id).unwrap());
            let url = url::Url::parse(&format!("https://derp{id}.example.com")).unwrap();
            let server = ServerConnInfo::default_from_url(&url).unwrap();
            (
                rid,
                DerpRegion {
                    info: RegionInfo {
                        code: code.to_string(),
                        name: format!("Region {id}"),
                        no_measure_no_home: false,
                        avoid: false,
                    },
                    servers: vec![server],
                },
            )
        };
        let r1 = RegionId(NonZeroU32::new(1).unwrap());
        let r2 = RegionId(NonZeroU32::new(2).unwrap());
        let mut regions = BTreeMap::new();
        let (k1, v1) = region(1, "nyc");
        let (k2, v2) = region(2, "sfo");
        regions.insert(k1, v1);
        regions.insert(k2, v2);
        stack
            .env
            .derp_map
            .send_replace(Some(Arc::new(FoldedDerpMap {
                omit_default_regions: false,
                home_params: None,
                regions: Some(Arc::new(regions)),
                go_regions: None,
            })));

        // Relay already has home region 1 (e.g. restored from cache) while disconnected.
        let home_tx = watch::Sender::new(Some(r1));
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (state_tx, mut state_rx) = watch::channel(crate::DeviceState::Connecting);
        let config = ts_control::Config::default();
        let registered = AsyncControlClient::unstarted_for_test(
            &config,
            &stack.env.keys,
            Epoch::initial(),
            LoginGen::next(),
        );
        let runner = ControlRunner::spawn_with_mailbox(
            Params {
                config,
                auth_key: None,
                login: Default::default(),
                env: stack.env.clone(),
                state_tx,
                key_tx: stack.key_tx.clone(),
                key_held: watch::Sender::new(None),
                tka_authority: watch::Sender::new(None),
                home_region: home_tx,
                control_time: watch::Sender::new(None),
                client_version: watch::Sender::new(None),
                epoch: watch::Sender::new(Epoch::initial()),
                tka_store: TkaChainStore::memory(),
                direct: stack.direct.clone(),
                multiderp: stack.multiderp.clone(),
                dataplane: stack.dataplane.clone(),
                health: crate::health::HealthTracker::new(),
                registered: Some((
                    registered.0,
                    registered.1,
                    registered.2,
                    Some((hold_rx, entered_tx)),
                )),
            },
            kameo::mailbox::unbounded(),
        );
        entered_rx.await.unwrap();
        hold_tx.send(true).expect("runner waiting on hold");
        state_rx.changed().await.unwrap();

        // First measurement while disconnected picks region 2 as `self.home_region` (`current`),
        // while `relay_home` keeps `params.home_region` (`previous_home`) at region 1.
        runner
            .ask(crate::derp_latency::DerpLatencyMeasurement {
                measurement: Arc::new(vec![ts_netcheck::RegionResult {
                    id: r2,
                    latency: Duration::from_millis(10),
                    latency_map_key: "2-v4".to_string(),
                    connected_remote: "192.0.2.2:443".parse().unwrap(),
                }]),
                ipv6: None,
                icmpv4: None,
            })
            .await
            .unwrap();
        assert_eq!(runner.ask(Netcheck).await.unwrap().preferred_derp, Some(2));

        // Now an empty measurement arrives: fallback must prefer `previous_home` (region 1,
        // Go `c.myDerp`) over `current` (`self.home_region` = region 2).
        runner
            .ask(crate::derp_latency::DerpLatencyMeasurement {
                measurement: Arc::new(Vec::new()),
                ipv6: None,
                icmpv4: None,
            })
            .await
            .unwrap();
        assert_eq!(
            runner.ask(HomeRegionForTest).await.unwrap(),
            Some(r1),
            "fallback must prefer previous_home (relay's active home) over current"
        );
    }

    /// A refused login URL on first registration must fail startup with
    /// `RegistrationError::Control` (without leaking the URL) instead of staying `Connecting`.
    #[tokio::test]
    async fn refused_first_login_url_fails_startup_without_leaking_url() {
        let stack = Stack::start().await;
        let (state_tx, state_rx) = watch::channel(crate::DeviceState::Connecting);
        let config = ts_control::Config {
            server_url: "https://headscale.example.com".parse().unwrap(),
            ..ts_control::Config::default()
        };
        let login_gen = LoginGen::next();
        let registered = AsyncControlClient::unstarted_for_test(
            &config,
            &stack.env.keys,
            Epoch::initial(),
            login_gen,
        );
        let (_hold_tx, hold_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let runner = ControlRunner::spawn_with_mailbox(
            Params {
                config,
                auth_key: None,
                login: Default::default(),
                env: stack.env.clone(),
                state_tx,
                key_tx: stack.key_tx.clone(),
                key_held: watch::Sender::new(None),
                tka_authority: watch::Sender::new(None),
                home_region: watch::Sender::new(None),
                control_time: watch::Sender::new(None),
                client_version: watch::Sender::new(None),
                epoch: watch::Sender::new(Epoch::initial()),
                tka_store: TkaChainStore::memory(),
                direct: stack.direct.clone(),
                multiderp: stack.multiderp.clone(),
                dataplane: stack.dataplane.clone(),
                health: crate::health::HealthTracker::new(),
                registered: Some((
                    registered.0,
                    registered.1,
                    registered.2,
                    Some((hold_rx, entered_tx)),
                )),
            },
            kameo::mailbox::unbounded(),
        );
        entered_rx.await.unwrap();
        let login_gen = runner.ask(CurrentLoginForTest).await.unwrap().unwrap();

        let bad_url: url::Url = "http://headscale.example.com/register/abc".parse().unwrap();
        runner
            .ask(ts_control::Status {
                source: ts_control::StatusSource::Client,
                epoch: Epoch::initial(),
                logged_in: false,
                auth_cant_continue: false,
                in_map_poll: false,
                err: None,
                auth: Some(ts_control::AuthOutcome {
                    login_gen,
                    kind: ts_control::AuthKind::Url(bad_url),
                }),
                map: None,
                persist: None,
            })
            .await
            .unwrap();

        match state_rx.borrow().clone() {
            crate::DeviceState::Failed(crate::RegistrationError::Control(msg)) => {
                assert_eq!(msg, "control sent a login URL that this node may not open");
                assert!(
                    !msg.contains("http://"),
                    "error must not include refused URL"
                );
            }
            other => panic!(
                "refused first login URL must fail startup with RegistrationError::Control, got {other:?}"
            ),
        }
    }

    /// A refused login URL on a later interactive login must reject the login with
    /// `AuthKind::Rejected` (without leaking the URL) instead of hanging forever.
    #[tokio::test]
    async fn refused_later_login_url_rejects_interactive_login_without_leaking_url() {
        a_refused_url_rejects_the_login(false).await;
    }

    /// The same for a login that takes the place of a first registration that control refused.
    #[tokio::test]
    async fn refused_login_url_rejects_the_login_after_a_refused_start() {
        a_refused_url_rejects_the_login(true).await;
    }

    async fn a_refused_url_rejects_the_login(start_refused: bool) {
        let stack = Stack::start().await;
        let (state_tx, mut state_rx) = watch::channel(crate::DeviceState::Connecting);
        let config = ts_control::Config {
            server_url: "https://headscale.example.com".parse().unwrap(),
            ..ts_control::Config::default()
        };
        let registered = AsyncControlClient::unstarted_with_open_commands_for_test(
            &config,
            &stack.env.keys,
            Epoch::initial(),
            LoginGen::next(),
        );
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let runner = ControlRunner::spawn_with_mailbox(
            Params {
                config,
                auth_key: None,
                login: Default::default(),
                env: stack.env.clone(),
                state_tx,
                key_tx: stack.key_tx.clone(),
                key_held: watch::Sender::new(None),
                tka_authority: watch::Sender::new(None),
                home_region: watch::Sender::new(None),
                control_time: watch::Sender::new(None),
                client_version: watch::Sender::new(None),
                epoch: watch::Sender::new(Epoch::initial()),
                tka_store: TkaChainStore::memory(),
                direct: stack.direct.clone(),
                multiderp: stack.multiderp.clone(),
                dataplane: stack.dataplane.clone(),
                health: crate::health::HealthTracker::new(),
                registered: Some((
                    registered.0,
                    registered.1,
                    registered.2,
                    Some((hold_rx, entered_tx)),
                )),
            },
            kameo::mailbox::unbounded(),
        );
        entered_rx.await.unwrap();
        let answer = |login_gen, kind| ts_control::Status {
            source: ts_control::StatusSource::Client,
            epoch: Epoch::initial(),
            logged_in: !start_refused,
            auth_cant_continue: false,
            in_map_poll: !start_refused,
            err: None,
            auth: Some(ts_control::AuthOutcome { login_gen, kind }),
            map: None,
            persist: None,
        };
        let mut hold_tx = Some(hold_tx);
        if start_refused {
            let refused = ts_control::AuthKind::Rejected("invalid key".into());
            let start = runner.ask(CurrentLoginForTest).await.unwrap().unwrap();
            runner.ask(answer(start, refused)).await.unwrap();
        } else {
            hold_tx.take().unwrap().send(true).unwrap();
            state_rx.changed().await.unwrap();
        }

        let mut progress = runner
            .ask(Login {
                flags: ts_control::LoginFlags::INTERACTIVE,
                resume: true,
            })
            .await
            .unwrap();
        let goal = runner.ask(CurrentLoginForTest).await.unwrap().unwrap();

        let bad_url: url::Url = "http://headscale.example.com/register/abc".parse().unwrap();
        runner
            .ask(answer(goal, ts_control::AuthKind::Url(bad_url)))
            .await
            .unwrap();

        if start_refused {
            let shown = "control sent a login URL that this node may not open".into();
            let shown = crate::DeviceState::Failed(crate::RegistrationError::Control(shown));
            assert_eq!(*state_rx.borrow(), shown);
        }
        // One event, and then the login is over.
        tokio::time::timeout(core::time::Duration::from_secs(5), progress.changed())
            .await
            .expect("the program hears nothing of its login")
            .unwrap();
        assert!(progress.has_changed().is_err());
        match progress.borrow().clone() {
            Some(ts_control::AuthKind::Rejected(msg)) => {
                assert_eq!(msg, "control sent a login URL that this node may not open");
                assert!(
                    !msg.contains("http://"),
                    "error must not include refused URL"
                );
            }
            other => panic!(
                "refused later login URL must reject interactive login with AuthKind::Rejected, got {other:?}"
            ),
        }
    }

    /// Exercise the real `ControlRunner::logout` handler with a profile cache directory:
    /// 1. When control rejects/fails the logout, the cached netmap stays on disk.
    /// 2. When control confirms the logout but the file cannot be removed (simulated by a
    ///    non-empty directory at the cache path, which fails `remove_file` even as root), logout
    ///    returns the distinct `LogoutError::CacheClearFailed`.
    /// 3. A second logout after the obstruction clears finishes removing the cached netmap.
    #[tokio::test]
    async fn logout_handler_clears_cache_after_control_confirms_and_retries_on_delete_failure() {
        let dir =
            std::env::temp_dir().join(format!("ts-rs-logout-handler-cache-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();

        let stack = Stack::start().await;
        let cache = ts_control::NetmapCache::new(&dir);
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());
        let frame = r#"{
            "Node": {"ID": 1, "StableID": "u1", "Addresses": ["100.64.0.1/32"],
                     "Key": "SELF_KEY", "CapMap": {"cache-network-maps": null}},
            "DERPMap": {"Regions": {"3": {"RegionID": 3, "RegionCode": "a", "RegionName": "A",
                                          "Latitude": 40.4, "Nodes": []}}}
        }"#
        .replace("SELF_KEY", &stack.env.keys.node_keys.public.to_string());
        writer
            .fold(frame.as_bytes(), chrono::DateTime::UNIX_EPOCH)
            .expect("an acknowledgement")
            .installed()
            .await;
        assert!(
            cache.path().exists(),
            "cached netmap must exist before logout"
        );

        let next_response = Arc::new(std::sync::Mutex::new(Err(
            ts_control::LogoutError::NetworkError,
        )));
        let responder_state = next_response.clone();
        let config = ts_control::Config {
            netmap_cache_dir: Some(dir.clone()),
            ..ts_control::Config::default()
        };
        let registered = AsyncControlClient::with_logout_responder_for_test(
            &config,
            &stack.env.keys,
            move || responder_state.lock().unwrap().clone(),
        );
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (state_tx, _state_rx) = watch::channel(crate::DeviceState::Connecting);
        let runner = ControlRunner::spawn_with_mailbox(
            Params {
                config,
                auth_key: None,
                login: Default::default(),
                env: stack.env.clone(),
                state_tx,
                key_tx: stack.key_tx.clone(),
                key_held: watch::Sender::new(None),
                tka_authority: watch::Sender::new(None),
                home_region: watch::Sender::new(None),
                control_time: watch::Sender::new(None),
                client_version: watch::Sender::new(None),
                epoch: watch::Sender::new(Epoch::initial()),
                tka_store: TkaChainStore::memory(),
                direct: stack.direct.clone(),
                multiderp: stack.multiderp.clone(),
                dataplane: stack.dataplane.clone(),
                health: crate::health::HealthTracker::new(),
                registered: Some((
                    registered.0,
                    registered.1,
                    registered.2,
                    Some((hold_rx, entered_tx)),
                )),
            },
            kameo::mailbox::unbounded(),
        );
        entered_rx.await.unwrap();
        hold_tx.send(true).expect("runner waiting on hold");

        // 1. Control fails the logout: cache must NOT have been deleted beforehand.
        let err = runner.ask(Logout).await;
        assert!(
            matches!(
                err,
                Err(kameo::error::SendError::HandlerError(
                    ts_control::LogoutError::NetworkError
                ))
            ),
            "expected NetworkError, got {err:?}"
        );
        assert!(
            cache.path().exists(),
            "cache must remain on disk when control does not confirm logout"
        );

        // 2. Replace the cache file with a non-empty directory so `remove_file` fails even as root.
        std::fs::remove_file(cache.path()).unwrap();
        std::fs::create_dir_all(cache.path().join("blocker")).unwrap();
        *next_response.lock().unwrap() = Ok(());
        let err = runner.ask(Logout).await;
        assert!(
            matches!(
                err,
                Err(kameo::error::SendError::HandlerError(
                    ts_control::LogoutError::CacheClearFailed
                ))
            ),
            "expected distinct CacheClearFailed when control confirms but removal fails, got {err:?}"
        );

        // 3. Clear the obstruction, restore a regular cache file, and verify a second logout
        //    finishes removing it.
        std::fs::remove_dir_all(cache.path()).unwrap();
        std::fs::write(cache.path(), b"{}").unwrap();
        assert!(cache.path().exists());
        runner
            .ask(Logout)
            .await
            .expect("second logout must finish removing the cached netmap");
        assert!(
            !cache.path().exists(),
            "second logout must have removed the cached netmap from disk"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A brief blip on the home DERP region must not immediately move the home while a frame was
    /// received within the last 8 s (Go `netcheck.go:1487-1522`), and once the region has been
    /// silent past 8 s, the home must move to a reachable region.
    #[tokio::test]
    async fn dead_home_derp_stays_for_8s_on_blip_and_moves_after_8s() {
        use std::collections::BTreeMap;
        use std::num::NonZeroU32;
        use ts_control::{DerpRegion, FoldedDerpMap};
        use ts_derp::{RegionId, RegionInfo, ServerConnInfo};

        tokio::time::pause();
        let stack = Stack::start().await;

        let region = |id: u32, code: &str| {
            let rid = RegionId(NonZeroU32::new(id).unwrap());
            let url = url::Url::parse(&format!("https://derp{id}.example.com")).unwrap();
            let server = ServerConnInfo::default_from_url(&url).unwrap();
            (
                rid,
                DerpRegion {
                    info: RegionInfo {
                        code: code.to_string(),
                        name: format!("Region {id}"),
                        no_measure_no_home: false,
                        avoid: false,
                    },
                    servers: vec![server],
                },
            )
        };
        let r1 = RegionId(NonZeroU32::new(1).unwrap());
        let r2 = RegionId(NonZeroU32::new(2).unwrap());
        let mut regions = BTreeMap::new();
        let (k1, v1) = region(1, "nyc");
        let (k2, v2) = region(2, "sfo");
        regions.insert(k1, v1);
        regions.insert(k2, v2);
        stack
            .env
            .derp_map
            .send_replace(Some(Arc::new(FoldedDerpMap {
                omit_default_regions: false,
                home_params: None,
                regions: Some(Arc::new(regions)),
                go_regions: None,
            })));

        let home_tx = watch::Sender::new(None);
        let home_rx = home_tx.subscribe();
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (state_tx, mut state_rx) = watch::channel(crate::DeviceState::Connecting);
        let config = ts_control::Config::default();
        let registered = AsyncControlClient::unstarted_for_test(
            &config,
            &stack.env.keys,
            Epoch::initial(),
            LoginGen::next(),
        );
        let runner = ControlRunner::spawn_with_mailbox(
            Params {
                config,
                auth_key: None,
                login: Default::default(),
                env: stack.env.clone(),
                state_tx,
                key_tx: stack.key_tx.clone(),
                key_held: watch::Sender::new(None),
                tka_authority: watch::Sender::new(None),
                home_region: home_tx,
                control_time: watch::Sender::new(None),
                client_version: watch::Sender::new(None),
                epoch: watch::Sender::new(Epoch::initial()),
                tka_store: TkaChainStore::memory(),
                direct: stack.direct.clone(),
                multiderp: stack.multiderp.clone(),
                dataplane: stack.dataplane.clone(),
                health: crate::health::HealthTracker::new(),
                registered: Some((
                    registered.0,
                    registered.1,
                    registered.2,
                    Some((hold_rx, entered_tx)),
                )),
            },
            kameo::mailbox::unbounded(),
        );
        entered_rx.await.unwrap();
        hold_tx.send(true).expect("runner waiting on hold");
        state_rx.changed().await.unwrap();

        // Establish region 1 as home and record a fresh frame on region 1.
        runner
            .ask(crate::derp_latency::DerpLatencyMeasurement {
                measurement: Arc::new(vec![ts_netcheck::RegionResult {
                    id: r1,
                    latency: Duration::from_millis(20),
                    latency_map_key: "1-v4".to_owned(),
                    connected_remote: "192.0.2.1:443".parse().unwrap(),
                }]),
                ipv6: None,
                icmpv4: None,
            })
            .await
            .unwrap();
        assert_eq!(*home_rx.borrow(), Some(r1));
        let (_frame_tx, frame_rx) = watch::channel(tokio::time::Instant::now());
        stack.env.derp_activity.connected(r1, frame_rx);

        // Within 8 s of the last frame on region 1, a probe where only region 2 answers keeps r1.
        tokio::time::advance(Duration::from_secs(3)).await;
        runner
            .ask(crate::derp_latency::DerpLatencyMeasurement {
                measurement: Arc::new(vec![ts_netcheck::RegionResult {
                    id: r2,
                    latency: Duration::from_millis(30),
                    latency_map_key: "2-v4".to_owned(),
                    connected_remote: "192.0.2.2:443".parse().unwrap(),
                }]),
                ipv6: None,
                icmpv4: None,
            })
            .await
            .unwrap();
        assert_eq!(
            runner.ask(Netcheck).await.unwrap().preferred_derp,
            Some(r1.0.get()),
            "home DERP must stay on r1 within 8 s of its last received frame"
        );

        // Once 8 s have elapsed without a frame from r1, the home moves to r2.
        tokio::time::advance(Duration::from_secs(6)).await;
        runner
            .ask(crate::derp_latency::DerpLatencyMeasurement {
                measurement: Arc::new(vec![ts_netcheck::RegionResult {
                    id: r2,
                    latency: Duration::from_millis(30),
                    latency_map_key: "2-v4".to_owned(),
                    connected_remote: "192.0.2.2:443".parse().unwrap(),
                }]),
                ipv6: None,
                icmpv4: None,
            })
            .await
            .unwrap();
        assert_eq!(
            runner.ask(Netcheck).await.unwrap().preferred_derp,
            Some(r2.0.get()),
            "dead home DERP must move to r2 once 8 s have passed without a frame"
        );
    }

    /// Each newly initialized Tailnet Lock genesis must carry distinct random `(state_id1,
    /// state_id2)` (Go `ipn/ipnlocal/tailnet-lock.go:720-734`), so disabling one lock locally
    /// never blocks bootstrapping a fresh lock created by this client.
    #[test]
    fn build_genesis_aum_generates_distinct_state_ids() {
        let keys = ts_keys::NodeState::generate();
        let g1 = build_genesis_aum(&keys, b"secret-one").expect("first genesis");
        let g2 = build_genesis_aum(&keys, b"secret-two").expect("second genesis");
        let s1 = g1.state.as_ref().expect("genesis 1 state");
        let s2 = g2.state.as_ref().expect("genesis 2 state");
        let id1 = (s1.state_id1, s1.state_id2);
        let id2 = (s2.state_id1, s2.state_id2);
        assert_ne!(id1, (0, 0), "first genesis must not reuse 0:0");
        assert_ne!(id2, (0, 0), "second genesis must not reuse 0:0");
        assert_ne!(id1, id2, "fresh locks must receive distinct state IDs");
    }

    /// A login to another tailnet that ends between the call and its turn at the runner: the audit record
    /// of the old node does not go to the new tailnet.
    #[tokio::test]
    async fn an_audit_record_goes_out_only_as_the_expected_node() {
        let stack = Stack::start().await;
        let control = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = ts_control::Config {
            server_url: format!("http://{}", control.local_addr().unwrap())
                .parse()
                .unwrap(),
            allow_http_key_fetch: true,
            ..Default::default()
        };
        let (runner, _state) = runner_with(&stack, config).await;
        let new = Arc::new(NodeKeyPair::new());
        let node = Arc::new(crate::peer_tracker::tka_tests::peer_node(
            "self",
            new.public.to_bytes(),
            Vec::new(),
        ));
        let record = async |node_key| {
            let (_cancel_tx, cancel) = tokio::sync::oneshot::channel();
            let action = ts_control::ClientAuditAction::node_disconnect();
            let details = "reason".into();
            let timestamp = None;
            match node_key {
                Some(node_key) => {
                    let record = SendAuditLogAs {
                        node_key,
                        action,
                        details,
                        timestamp,
                        cancel,
                    };
                    runner.ask(record).await
                }
                None => {
                    let record = SendAuditLog {
                        action,
                        details,
                        timestamp,
                        cancel,
                    };
                    (runner.ask(record).await).map_err(|e| e.map_msg(|_| unreachable!()))
                }
            }
        };
        let reaches_control = async |expected| {
            tokio::select! {
                biased;
                _ = control.accept() => None,
                answer = record(expected) => Some(answer),
            }
        };
        assert!(reaches_control(Some(stack.startup)).await.is_none());

        // The runner takes the messages in this order.
        runner
            .tell(map_status(Some(&persist(&new)), &node))
            .await
            .unwrap();
        let refused = tokio::time::timeout(
            Duration::from_secs(10),
            reaches_control(Some(stack.startup)),
        )
        .await
        .unwrap()
        .expect("nothing reaches control");
        let Err(kameo::error::SendError::HandlerError(e)) = refused else {
            panic!("the record of the old node was sent");
        };
        assert!(e.is_retryable(), "{e}");
        for expected in [Some(new.public), None] {
            assert!(reaches_control(expected).await.is_none());
        }
    }

    /// A map-bearing status sent to the runner hands the engine its `Persist` key once the map's
    /// self node names it: the magicsock cell (through the handle the runner took at start-up),
    /// every DERP region and the tunnel. A status whose map names another key moves nothing.
    #[tokio::test]
    async fn a_status_the_runner_accepts_hands_its_persist_key_to_the_engine() {
        let mut stack = Stack::start().await;
        let (runner, _state) = runner(&stack).await;
        let new = Arc::new(NodeKeyPair::new());
        let node_of = |pair: &Arc<NodeKeyPair>| {
            Arc::new(crate::peer_tracker::tka_tests::peer_node(
                "self",
                pair.public.to_bytes(),
                Vec::new(),
            ))
        };

        // `Persist` names the new key, but the map's self node is still the start-up key.
        let startup = Arc::new(stack.env.keys.node_keys.clone());
        runner
            .ask(map_status(Some(&persist(&new)), &node_of(&startup)))
            .await
            .unwrap();
        assert_eq!(stack.engine_keys().await, [stack.startup; 4]);
        // The identity is published as soon as the status is taken, while the engine
        // still holds the old key; the other keys are the start-up ones.
        assert!(stack.key_rx.has_changed().unwrap());
        let published = stack.key_rx.borrow_and_update().clone();
        assert_eq!(published.node_key.public_key(), new.public);
        assert_eq!(published.old_node_key, None);
        let boot = ts_keys::PersistState::from(&*stack.env.keys);
        let bytes = |s: &ts_keys::PersistState| {
            serde_json::to_vec(&(&s.machine_key, &s.network_lock_key, &s.acme_account_key)).unwrap()
        };
        assert!(
            published.acme_account_key.is_some(),
            "the ACME account key is kept"
        );
        assert!(
            bytes(&published) == bytes(&boot),
            "the machine, network-lock and ACME keys are the start-up ones"
        );

        // The map whose self node is the new key.
        runner
            .ask(map_status(Some(&persist(&new)), &node_of(&new)))
            .await
            .unwrap();
        assert_eq!(stack.engine_keys().await, [new.public; 4]);
    }

    /// A status from another epoch is dropped before `adopt`, so nothing is published and
    /// the RPC keys stay.
    #[tokio::test]
    async fn a_status_from_another_epoch_publishes_no_key() {
        let stack = Stack::start().await;
        let (runner, _state) = runner(&stack).await;
        let new = Arc::new(NodeKeyPair::new());
        let node = Arc::new(crate::peer_tracker::tka_tests::peer_node(
            "self",
            new.public.to_bytes(),
            Vec::new(),
        ));
        let stale = Status {
            epoch: Epoch::initial().next(),
            ..map_status(Some(&persist(&new)), &node)
        };
        runner.ask(stale).await.unwrap();
        // The next status of the right epoch runs after the stale one, so it has been handled.
        runner.ask(map_status(None, &node)).await.unwrap();
        assert!(!stack.key_rx.has_changed().unwrap(), "nothing published");
        assert_eq!(stack.key_rx.borrow().node_key.public_key(), stack.startup);
        assert_eq!(stack.engine_keys().await, [stack.startup; 4]);
    }

    /// After start-up the runner reads node keys only from its handoff, so every control RPC
    /// and Tailnet-Lock sync uses the latest `Persist` key. The start-up keys are read only to
    /// start the client and to seed the handoff. The scan covers the file up to its first test
    /// module.
    #[test]
    fn after_start_up_the_runner_reads_node_keys_only_from_its_handoff() {
        let source = include_str!("control_runner.rs");
        let end = source.find("\n#[cfg(test)]\nmod ").expect("a test module");
        let reads: Vec<&str> = source[..end]
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("//") && line.contains("env.keys"))
            .collect();
        assert_eq!(
            reads,
            [
                "&params.env.keys,",
                "&params.env.keys,",
                "params.env.keys.clone(),",
                "let Some((update, legacy)) = load_cached_netmap(cache, chain, env.keys.node_keys.public).await",
            ],
            "a new read of the start-up keys: use `self.handoff.keys()`"
        );
    }
}

#[cfg(test)]
mod link_pause_tests;

#[cfg(test)]
pub(crate) mod test_support {
    //! The runner's own cold-start replay, for the differential test of the peer tracker
    //! (`peer_tracker/differential_tests.rs`): it needs the private function.

    use kameo::actor::ActorRef;

    use crate::peer_tracker::PeerTracker;

    /// The runner's own hand-over of an accepted map: the update, then the `Install`, on the bus.
    pub(crate) async fn publish_map(
        env: &crate::Env,
        update: std::sync::Arc<ts_control::StateUpdate>,
        install: crate::peer_tracker::Install,
    ) -> bool {
        super::publish_map(env, update, install, false).await
    }

    /// The runner's hold of maps behind a first sync, for the boundary tests: the maps it keeps and
    /// what it publishes when it lets them go.
    pub(crate) struct Hold(super::MapHold);

    impl Hold {
        pub(crate) fn new(env: crate::Env) -> Self {
            Self(super::MapHold::new(env))
        }

        /// Hold one map, merged into the last held when the pair can be.
        pub(crate) fn hold(
            &mut self,
            update: std::sync::Arc<ts_control::StateUpdate>,
            install: crate::peer_tracker::Install,
        ) {
            self.0.hold(super::HeldMap::from((update, install)));
        }

        /// The held entries, oldest first.
        pub(crate) fn held(
            &self,
        ) -> Vec<(&ts_control::StateUpdate, &crate::peer_tracker::Install)> {
            (self.0.held.iter())
                .map(|map| (map.update.as_ref(), &map.install))
                .collect()
        }

        /// How many maps the held entries stand for.
        pub(crate) fn held_maps(&self) -> usize {
            self.0.held_maps
        }

        /// Publish the held maps in order.
        pub(crate) async fn release(&mut self) {
            self.0.release(None).await;
        }
    }

    /// Run the runner's replay over the netmap cache in `dir`, with no chain stored.
    pub(crate) async fn replay(
        dir: &std::path::Path,
        env: &crate::Env,
        _tracker: &ActorRef<PeerTracker>,
    ) -> Option<ts_derp::RegionId> {
        let (home_tx, _home_rx) = tokio::sync::watch::channel(None);
        super::replay_netmap_cache(
            &ts_control::NetmapCache::new(dir),
            &crate::tka_chain::ChainState::None,
            env,
            &home_tx,
        )
        .await
        .home
    }
}

#[cfg(test)]
mod withdrawal_tests;

#[cfg(test)]
pub(crate) fn reported_exit_node_id(env: &crate::Env) -> Option<ts_control::StableNodeId> {
    selected_exit_node_id(
        env.exit_node_rx.borrow().as_ref(),
        env.resolved_exit_node.borrow().as_ref(),
    )
}

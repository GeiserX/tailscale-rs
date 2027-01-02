#![doc = include_str!("../README.md")]

extern crate ts_netstack_smoltcp as netstack;

use core::time::Duration;
use std::sync::Arc;

use kameo::{
    actor::{ActorRef, ReplyRecipient, Spawn, WeakActorRef},
    mailbox::Signal,
};
use netstack::netcore::Channel;
use tokio::sync::watch;
#[cfg(feature = "tun")]
pub use ts_host_net::{HostNetError, clean_up_dns};

use crate::{
    control_runner::ControlRunner, dataplane::DataplaneActor, direct::DirectManager,
    forwarder_actor::ForwarderActor, multiderp::Multiderp, netstack_actor::NetstackActor,
};

mod app_connector;
pub mod audit_log;
mod backend;
/// Pcap stream framer for debug packet capture (`CapturePcap`).
pub mod capture;
mod compat;
mod control_pinger;
/// Control runner.
pub mod control_runner;
mod dataplane;
mod derp_latency;
/// Device connection-state tracking ([`DeviceState`]) and typed registration outcome
/// ([`RegistrationError`]).
pub mod device_state;
mod direct;
mod dns_forward_encrypted;
/// DNS over TCP for the MagicDNS service IP: the transport a stub resolver retries on when a UDP
/// answer comes back truncated. Only the TUN application data path serves it today, so it is
/// compiled with `tun`.
#[cfg(feature = "tun")]
mod dns_over_tcp;
mod env;
mod error;
/// Exit-node suggestion algorithm (the classic DERP-region-latency path, Go
/// `suggestExitNodeUsingDERP`) and its result/error types.
pub mod exit_node_suggest;
mod failure;
/// Fallback TCP handler registry (`tsnet.Server.RegisterFallbackTCPHandler` parity).
pub mod fallback_tcp;
mod forwarder_actor;
mod forwarder_limits;
/// Client-side Funnel ingress termination (`tsnet`'s `ListenFunnel` data path).
pub mod funnel;
pub mod health;
/// Unified IPN notification bus ([`Notify`] / [`watch_ipn_bus`](Runtime::watch_ipn_bus)), mirroring
/// Go `ipn` `LocalBackend.WatchNotifications` / the `WatchIPNBus` LocalAPI.
pub mod ipn_bus;
mod key_handoff;
mod lan_dns;
mod latest;
mod magic_dns;
pub use magic_dns::DnsQueryResult;
/// What the crate's benches reach inside it. Not API: see the module docs.
#[cfg(feature = "bench-hooks")]
#[doc(hidden)]
pub mod bench_hooks;
mod multiderp;
/// OS network-link-change supervisor (opt-in `network-monitor` feature): re-binds + re-probes
/// connectivity on a link change. Compiled out entirely when the feature is off.
#[cfg(any(feature = "network-monitor", feature = "tun"))]
mod netmon;
mod netstack_actor;
mod overlay_dialer;
mod packetfilter;
mod peer_state;
pub mod peer_tracker;
mod peerapi;
mod peerapi_doh;
#[cfg(feature = "portmapper")]
mod portmap;
mod proxymap;
mod reply;
mod route_updater;
pub mod routecheck;
mod security;
/// Stored Serve config + accept-loop runtime (`tsnet`'s `Get/SetServeConfig` + serving runtime).
pub mod serve;
mod src_filter;
/// Netmap status snapshot, WhoIs, and watcher types.
pub mod status;
/// Taildrop peer-to-peer file transfer store.
pub mod taildrop;
pub mod taildrop_send;
/// The profile's Tailnet-Lock chain store and the authority task that advances it.
mod tka_chain;
/// Tailnet-Lock (TKA) chain-sync orchestration: bootstrap + offer/send driver (the runtime layer
/// that bridges the `ts_control` sync RPCs and the `ts_tka` chain logic).
mod tka_sync;
#[cfg(feature = "tun")]
mod tun_actor;
#[cfg_attr(not(feature = "tun"), allow(dead_code))]
mod tun_endpoints;

pub use app_connector::AppConnectorRouteSnapshot;
pub use control_pinger::PingError;
pub use device_state::{DeviceState, RegistrationError};
pub use direct::{RelayClientInfo, RelayServerSession, RelayServerStatus};
pub(crate) use env::Env;
pub use error::{Error, ErrorKind};
pub use exit_node_suggest::{ExitNodeSuggestion, SuggestExitNodeError};
pub use health::{
    HealthState, HealthTracker, Severity, UnhealthyState, UnhealthyStateAction, WarnableCode,
};
pub use ipn_bus::{
    IpnBusResumeHandle, IpnBusWatcher, Notify, NotifyWatchOpt, PeerPatch, WatchError,
};
pub use peer_state::{PeerState, SessionProtocol};
pub use proxymap::WhoIsProto;
pub use status::{
    BackendState, EngineStatus, FileTarget, Location, NetcheckReport, PeerTraffic, RegionLatency,
    Status, StatusNode, TaildropTargetStatus, TailnetStatus, WhoIs,
};
pub use tka_sync::{TkaLogEntry, TkaWriteError};
pub use ts_control::{PortMapFacets, StunFacts};
pub use ts_dataplane::{CaptureHook, CapturePath};
pub use ts_netcheck::{
    BindParseError, PortMapProbeResult, ProbeBindConfig, Report as FullNetcheckReport,
    ReportConfig as NetcheckReportConfig, ReportError as NetcheckReportError,
};
pub use ts_tunnel::PeerWireGuardState;

use crate::peer_tracker::PeerTracker;

/// Fix `config`'s profile directory for the runtime's lifetime ([`tka_chain::freeze_profile_dir`]),
/// so the chain store, the cache replay and the cache writer all use the one path the lease was
/// taken on, whatever the working directory later becomes. On an error the configured path stays,
/// so the start-up warning can name it.
fn freeze_profile_dir(config: &mut ts_control::Config) -> std::io::Result<()> {
    if let Some(dir) = &config.netmap_cache_dir {
        let frozen = tka_chain::freeze_profile_dir(dir)?;
        config.netmap_cache_dir = Some(frozen);
    }
    Ok(())
}

/// Bus signal published by `NetmonSupervisor` on a major online link change (Go v1.106.0
/// `wgengine/userspace.go:1183-1215`). `TunActor` subscribes to re-apply the last host DNS config
/// in case NetworkManager or suspend/resume wiped per-link resolver state.
#[cfg_attr(
    not(any(feature = "tun", feature = "network-monitor")),
    allow(dead_code)
)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct MajorLinkChange;

/// The runtime for a tailscale device.
pub struct Runtime {
    /// Reference to the control actor.
    pub control: ActorRef<ControlRunner>,
    dataplane: ActorRef<DataplaneActor>,
    /// Reference to the direct (disco/UDP underlay) manager, retained so [`Runtime::rebind`] can
    /// ask it to re-bind the underlay socket on a network/link change.
    direct: ActorRef<DirectManager>,
    /// Reference to the application netstack actor. `None` in TUN transport mode, where the
    /// application data path is a real kernel TUN device.
    netstack: Option<WeakActorRef<NetstackActor>>,
    /// In TUN transport mode, the netstack with the sockets of this process. It shares the node's
    /// addresses with the kernel, see [`tun_endpoints`].
    tun_netstack: Option<WeakActorRef<NetstackActor>>,
    /// Reference to the TUN actor in TUN transport mode, retained so [`Runtime::set_exit_node`]
    /// can verify that host exit routes were actually installed before returning `Ok`.
    #[cfg(feature = "tun")]
    tun: Option<WeakActorRef<tun_actor::TunActor>>,
    /// Reference to the peer tracker for peer lookups.
    pub peer_tracker: WeakActorRef<PeerTracker>,
    /// Fallback TCP handler registry, bound to the application netstack. `None` in TUN transport
    /// mode (no application netstack exists to attach it to).
    fallback_tcp: Option<fallback_tcp::FallbackTcpManager>,
    /// The actor that answers for `100.100.100.100`, so that [`Runtime::query_dns`] asks what the
    /// programs of the tailnet ask: the `MagicDnsActor`, or the `TunActor` in TUN transport mode.
    magic_dns: ReplyRecipient<magic_dns::Query, magic_dns::DnsQueryResult>,
    /// Reference to the forwarder actor, retained so [`Runtime::set_advertise_routes`] can push a
    /// new accept/dial route table onto the running forwarder (the local half of advertising
    /// routes). Without this the strong ref would drop after the startup `GetChannel` and the
    /// forwarder would be reachable only via the message bus.
    forwarder: ActorRef<ForwarderActor>,
    /// Reference to the multiderp manager, retained so [`Runtime::status`] can resolve each
    /// relayed peer's DERP region id to its region **code** (`ipnstate.PeerStatus.Relay`). Without
    /// this the strong ref would drop after startup (it is cloned into the direct manager + route
    /// updater) and the region-code map would be unreachable.
    multiderp: ActorRef<Multiderp>,
    env: Env,
    /// Shared live VIP-service registry, cloned from `ts_control::Config::hosted_services` so
    /// `Device::listen_service` can advertise and withdraw service ports dynamically.
    hosted_services: Arc<ts_control::HostedServices>,
    /// Shared live SSH-server registry, cloned from `ts_control::Config::ssh_servers`.
    ssh_servers: Arc<ts_control::SshServers>,
    /// Live `Config::auto_update_check`, changed by [`Runtime::set_auto_update_check`].
    auto_update_check: watch::Sender<bool>,
    shutdown: watch::Sender<bool>,
    _security: security::SecurityGuard,
    /// Sender side of the exit-node selector `watch` cell. Held privately here (not on the cloned
    /// `Env`, which keeps only the read side) so that only `Runtime::set_exit_node` can mutate the
    /// selection; the route updater and source filter re-read it via [`Env::exit_node`].
    exit_node_tx: watch::Sender<Option<ts_control::ExitNodeSelector>>,
    /// Whether the built-in network monitor runs. It is then the only one that reports the state
    /// of the network.
    built_in_monitor: bool,
    /// Serializes [`Runtime::set_exit_node`] calls so a failed selection or dropped caller cannot
    /// race with a concurrent selection or clear and roll back over it.
    exit_node_lock: tokio::sync::Mutex<()>,
    /// Updated independently of the control-provided DNS view.
    exit_node_dns_tx: watch::Sender<Option<core::net::SocketAddr>>,
    /// Sender side of the exit-node LAN access `watch` cell. Held privately here so that only
    /// [`Runtime::set_exit_node_allow_lan_access`] can toggle it; `TunActor` re-reads it via
    /// [`Env::exit_node_allow_lan_access`].
    exit_node_allow_lan_access_tx: watch::Sender<bool>,
    linux_netfilter_tx: watch::Sender<ts_control::LinuxNetfilter>,
    /// Sender side of the accept-routes preference `watch` cell. Held privately here (same rationale
    /// as [`exit_node_tx`](Self::exit_node_tx)) so that only [`Runtime::set_accept_routes`] can
    /// toggle it; the route updater and source filter re-read it via [`Env::accept_routes`].
    accept_routes_tx: watch::Sender<bool>,
    /// Sender side of the accept-dns preference `watch` cell. Held privately here (same rationale as
    /// [`accept_routes_tx`](Self::accept_routes_tx)) so that only [`Runtime::set_accept_dns`] can
    /// toggle it; the MagicDNS responder re-reads it via [`Env::accept_dns`] when it rebuilds its
    /// view (the republish that `set_accept_dns` triggers).
    accept_dns_tx: watch::Sender<bool>,
    /// Receiver mirroring the *active* (resolved + fail-closed) exit node's stable id, fed by the
    /// route updater. Read by [`Runtime::status`] / [`Runtime::active_exit_node`] to report which
    /// exit node traffic is actually egressing through (vs. the merely-configured selector).
    active_exit_rx: watch::Receiver<Option<ts_control::StableNodeId>>,
    /// Receiver for the device connection-state cell, fed by the control runner. Read by
    /// [`Runtime::watch_state`] and [`Runtime::wait_until_running`].
    state_rx: watch::Receiver<DeviceState>,
    /// Receiver for the node's identity, fed by the control runner's key handoff. Read by
    /// [`Runtime::watch_key_state`].
    key_rx: watch::Receiver<ts_keys::PersistState>,
    /// Receiver for whether this node has a node key, fed by the control runner. Read by
    /// [`Runtime::watch_node_key_held`].
    key_held_rx: watch::Receiver<Option<control_runner::NodeKeyHeld>>,
    /// Receiver for the retained peer-capability grants, fed by the packet-filter updater. Read by
    /// [`Runtime::whois`] to resolve the flow-scoped cap map (Go `apitype.WhoIsResponse.CapMap`).
    cap_grants_rx: watch::Receiver<packetfilter::CapGrants>,
    /// Receiver for the invalid-packet-filter health flag, fed by the packet-filter updater. Read by
    /// [`Runtime::whois`] and sampled by [`health`](Self::health).
    invalid_filter_rx: packetfilter::InvalidPacketFilterRx,
    /// Structured, non-blocking health tracker (Go `health.Tracker`). Read by [`Runtime::health`],
    /// [`Runtime::health_state`], [`Runtime::is_node_removed`], and [`Runtime::status`].
    health: health::HealthTracker,
    /// The last client version control sent. Read by [`Runtime::watch_client_version`].
    client_version_rx: watch::Receiver<Option<ts_control::ClientVersion>>,
    /// Live advertised-route preference (explicit subnet routes + the exit-node flag), seeded from
    /// the startup config. [`Runtime::set_advertise_routes`] and [`set_advertise_exit_node`] each
    /// mutate their part under this lock then re-send the composed set, so the two compose.
    /// Shared (`Arc`) with the c2n `/debug/prefs` state adapter so live updates are visible there.
    advertise: Arc<std::sync::Mutex<AdvertiseState>>,
    /// Held across a change of `advertise` and its apply to the forwarder and to control, so an
    /// older route set never overwrites a newer one.
    advertise_apply: Arc<tokio::sync::Mutex<()>>,
    /// Held by [`Runtime::set_hostname`] across its two updates, so concurrent calls leave control
    /// and [`advertise`](Self::advertise) with the same name.
    hostname_update: tokio::sync::Mutex<()>,
    /// Keep the server port and Hostinfo.PeerRelay updates in the same order.
    relay_port_update: tokio::sync::Mutex<()>,
    /// The most recent exit-node suggestion's stable id (Go `LocalBackend.lastSuggestedExitNode`),
    /// remembered across calls so [`Runtime::suggest_exit_node`] can apply *stickiness* — if the
    /// previously-suggested node is still an eligible candidate in the winning region it is kept, to
    /// avoid the suggestion flapping between equally-good ties on each call. `None` until the first
    /// suggestion. Held behind a `Mutex` (same rationale as [`advertise`](Self::advertise): a
    /// cheap, infrequently-touched bit of mutable runtime state, not worth an actor round-trip).
    prev_suggestion: std::sync::Mutex<Option<ts_control::StableNodeId>>,
    /// The peers behind the connections Serve proxies to local backends, for
    /// [`whois`](Self::whois) (Go `sys.ProxyMapper()`).
    proxy_map: proxymap::ProxyMapper,
    /// Background task that periodically reaps abandoned taildrop `.partial` files (Go
    /// `feature/taildrop/delete.go` `fileDeleter`). `None` when no taildrop store is configured.
    /// Aborted on [`Drop`] so it cannot outlive the runtime (the `reauth_bridge` pattern).
    taildrop_reaper: Option<tokio::task::JoinHandle<()>>,
    /// The cached route-reachability report (Go `routecheck.Client.report`).
    route_check: Arc<routecheck::RouteCheck>,
    /// The background routecheck refresh; aborted on [`Drop`] like `taildrop_reaper`.
    routecheck_task: Option<tokio::task::JoinHandle<()>>,
    /// The subnet-mode App Connector, when this node advertises itself as one.
    app_connector: Option<Arc<app_connector::AppConnector>>,
    /// The task that applies the connector's routes; aborted on [`Drop`].
    app_connector_routes: Option<tokio::task::JoinHandle<()>>,
    /// The NAT port mapper's client, when it runs, behind its release guard:
    /// [`graceful_shutdown`](Self::graceful_shutdown) closes it (bounded, deletes acknowledged),
    /// and dropping the guard, which every drop of the runtime does, sends one unacknowledged
    /// delete per rule with no runtime needed (a no-op after the close).
    #[cfg(feature = "portmapper")]
    portmap: portmap::PortmapRelease,
    /// The certificate cache shared with the control runner, c2n `/tls-cert-status` and the TLS
    /// listeners, read by [`Runtime::cert_status`] (`acme` feature).
    #[cfg(feature = "acme")]
    cert_cache: Arc<ts_control::CertCache>,
    /// DERP latency & full netcheck actor (`DerpLatencyMeasurer`), kept so
    /// [`Runtime::run_netcheck`] can trigger on-demand probes with custom bind options.
    latency: ActorRef<derp_latency::DerpLatencyMeasurer>,
    /// What [`stop`](Self::stop) hands to the task that ends the runtime; `None` once it did.
    teardown: std::sync::Mutex<Option<Teardown>>,
    /// That task. Aborted on [`Drop`].
    teardown_task: std::sync::OnceLock<tokio::task::AbortHandle>,
    /// `true` once the teardown has finished.
    ended: watch::Receiver<bool>,
    /// Where the teardown runs: [`stop`](Self::stop) may be called from any thread.
    tokio: tokio::runtime::Handle,
}

/// What ends a [`Runtime`] without owning it, so a caller that still holds the runtime keeps
/// neither its actors nor its profile directory.
struct Teardown {
    control: ActorRef<ControlRunner>,
    dataplane: ActorRef<DataplaneActor>,
    bus: ActorRef<kameo_actors::message_bus::MessageBus>,
    peer_tracker: WeakActorRef<PeerTracker>,
    /// `Some` in TUN mode: its host teardown is waited for.
    #[cfg(feature = "tun")]
    tun: Option<WeakActorRef<tun_actor::TunActor>>,
    #[cfg(feature = "portmapper")]
    portmap: Option<Arc<dyn ts_portmapper::PortMapper>>,
    /// Ends every other actor.
    failure: Arc<security::FailureState>,
    /// The OS network-link-change supervisor ([`should_start_netmon`]). Retained so the actor, and
    /// thus the `LinkMonitorHandle` it holds, which aborts the monitor's watcher task on drop, lives
    /// until the teardown or the runtime's drop. `None` when it does not run.
    #[cfg(any(feature = "network-monitor", feature = "tun"))]
    netmon_supervisor: Option<ActorRef<netmon::NetmonSupervisor>>,
    /// The runtime's own hold on its profile directory's lease (design F2a-3), so the directory
    /// stays this runtime's until it is torn down, even when the control runner has stopped (a
    /// registration that failed). `None` without a configured directory.
    profile_lease: Option<Arc<tka_chain::ProfileLease>>,
    /// Fails `changed` once the lease is released by every holder: this runtime, the control
    /// runner's authority and a chain write it admitted.
    lease_released: Option<watch::Receiver<()>>,
    /// The runtime's hold on its chain store's owner token, in memory as on disk.
    store_owner: Arc<tka_chain::StoreOwner>,
    /// Fails `changed` once the chain store has been dropped by the control runner (its stop
    /// joined the authority task) and the runtime has dropped its own hold.
    store_released: watch::Receiver<()>,
    ended: watch::Sender<bool>,
}

impl Teardown {
    /// End the runtime. `timeout` bounds only the port mapper's share ([`close_portmap`]).
    async fn run(self, timeout: Option<Duration>) {
        // Lookups that wait for a first netmap get their error now, not after the steps below. A
        // tracker too busy to take the message drops them when it ends.
        if let Some(tracker) = self.peer_tracker.upgrade() {
            let _ignore = tracker.tell(peer_tracker::ReleaseLookups).try_send();
        }

        // The port mapper's `close` stops new mapping work before it awaits anything, then deletes
        // its router rules over its own LAN sockets (never the underlay socket). Its budget is at
        // most 1 s and never more than `timeout`.
        #[cfg(feature = "portmapper")]
        let portmap = close_portmap(self.portmap.as_ref(), timeout);
        #[cfg(not(feature = "portmapper"))]
        let portmap = async {
            let _ = timeout;
        };
        // See the note in the runtime's `Drop` for why these actors come first.
        tokio::join!(portmap, async {
            let _ignore = self.control.stop_gracefully().await;
            let _ignore = self.dataplane.stop_gracefully().await;
            let _ignore = self.bus.stop_gracefully().await;
            tokio::join![
                self.control.wait_for_shutdown(),
                self.dataplane.wait_for_shutdown(),
                self.bus.wait_for_shutdown(),
            ];
        });

        // The removal of the host's routes and DNS settings has ended when this returns.
        #[cfg(feature = "tun")]
        if let Some(tun) = self.tun.as_ref().and_then(WeakActorRef::upgrade) {
            tun_actor::TunActor::stop(&tun).await;
        }

        // Nothing feeds the peer tracker now, and every update the bus handed it is ahead of this
        // message: wait for the netmap cache writes and removals it queued. The cache lives in the
        // profile directory, so this comes before the lease below is released and a new runtime can
        // take the directory.
        if let Some(tracker) = self.peer_tracker.upgrade() {
            let _ignore = tracker.ask(peer_tracker::FlushNetmapCache).await;
        }

        // The other actors serve nobody now, and a caller that waits for one gets its error.
        self.failure.stop();
        #[cfg(any(feature = "network-monitor", feature = "tun"))]
        if let Some(netmon) = &self.netmon_supervisor {
            netmon.kill();
            netmon.wait_for_shutdown_with_result(|_| ()).await;
        }
        // Their sockets are closed when this returns.
        self.failure.ended().await;

        // An actor's mailbox closes before its `on_stop` has run, so the control runner may still
        // be joining its Tailnet-Lock task here. It is done when it has dropped the chain store, in
        // memory as on disk; the profile is handed on when its lease is released after that, by a
        // chain write the task was admitted to last. The runtime's own holds go first.
        drop(self.store_owner);
        drop(self.profile_lease);
        let mut released = self.store_released;
        while released.changed().await.is_ok() {}
        if let Some(mut released) = self.lease_released {
            while released.changed().await.is_ok() {}
        }
        self.ended.send_replace(true);
    }
}

/// The port mapper's state, for status lines (Go's netcheck `portmap=` plus the mapping).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMapStatus {
    /// The NetInfo facets as sent to control.
    pub facets: ts_control::PortMapFacets,
    /// The current mapping's external address, if one is held (advertised or not).
    pub external: Option<core::net::SocketAddrV4>,
    /// The protocol holding it (`"pmp"` or `"pcp"`).
    pub proto: Option<&'static str>,
    /// Whether the mapping is offered to peers.
    pub advertised: bool,
}

impl PortMapStatus {
    /// Go's `portmap=` summary, e.g. `active-_MC`.
    pub fn summary(&self) -> String {
        self.facets.summary()
    }
}

/// How long [`Runtime::graceful_shutdown`] gives the port mapper to release its router rules, at
/// most (always within the caller's timeout).
#[cfg(feature = "portmapper")]
const PORTMAP_RELEASE_BUDGET: Duration = Duration::from_secs(1);

/// The port mapper's share of a shutdown with `timeout`: at most [`PORTMAP_RELEASE_BUDGET`], never
/// more than `timeout`.
#[cfg(feature = "portmapper")]
fn portmap_budget(timeout: Option<Duration>) -> Duration {
    timeout.map_or(PORTMAP_RELEASE_BUDGET, |t| t.min(PORTMAP_RELEASE_BUDGET))
}

/// The port mapper's part of a [`Teardown`]: close it within its budget.
#[cfg(feature = "portmapper")]
async fn close_portmap(pm: Option<&Arc<dyn ts_portmapper::PortMapper>>, timeout: Option<Duration>) {
    if let Some(pm) = pm {
        pm.close(portmap_budget(timeout)).await;
    }
}

impl Runtime {
    /// Spawn a new runtime with the given parameters for connecting to a tailnet.
    ///
    /// With a [`netmap_cache_dir`](ts_control::Config::netmap_cache_dir) configured, the runtime
    /// first fixes that directory's path (absolute against the working directory at this call, so
    /// the chain, the cache replay and the cache writer all use the same directory), then takes
    /// the exclusive lease on its Tailnet-Lock chain (`tka-chain.lock`) and holds it for its
    /// lifetime; [`graceful_shutdown`](Self::graceful_shutdown) reports success only once the
    /// lease is released. A runtime that another runtime, or a chain write it admitted before it
    /// stopped, still holds the directory from after a short wait starts nothing and returns
    /// [`ErrorKind::ProfileBusy`] (retry once it has released it). A directory or lock entry that
    /// cannot be created, vetted (private to this user, not a link), opened or locked is logged,
    /// and the runtime starts without a netmap cache and keeps the Tailnet-Lock chain in memory
    /// only, as it does with no directory configured. The guarantee assumes that
    /// the directory, the links among its ancestors and the lock entry stay the same from the start
    /// of this call to the lease's final release, and covers cooperating runtimes on supported
    /// local filesystems.
    pub async fn spawn(
        config: ts_control::Config,
        auth_key: Option<String>,
        keys: ts_keys::NodeState,
    ) -> Result<Self, Error> {
        Self::spawn_with_login(config, auth_key, keys, Default::default()).await
    }

    /// Like [`spawn`](Self::spawn), with the flags of the first login. With
    /// [`new_node_key`](ts_control::LoginFlags::new_node_key) that login sends a new node key at once,
    /// and the one in `keys` only as the old key.
    pub async fn spawn_with_login(
        config: ts_control::Config,
        auth_key: Option<String>,
        keys: ts_keys::NodeState,
        login: ts_control::LoginFlags,
    ) -> Result<Self, Error> {
        config.validate()?;

        let start_netmon = should_start_netmon(
            &config.transport_mode,
            config.network_monitor,
            cfg!(windows),
        );

        // The Tailnet-Lock chain's lease comes first, before any actor starts, so a start that
        // cannot own the profile replays no cached netmap and never reaches control (design F2a-3).
        let lease_error = |kind, e: &dyn core::fmt::Display| {
            tracing::error!(error = %e, "the runtime cannot own its tailnet-lock chain");
            Error {
                kind,
                message_ty: None,
                target_actor: None,
            }
        };
        let mut config = config;
        // The certificate cache the control runner issues into and c2n reads; held here too so
        // `cert_status` reads it without a round trip to the runner.
        #[cfg(feature = "acme")]
        let cert_cache = config.shared_cert_cache();
        let opened = match freeze_profile_dir(&mut config) {
            Ok(()) => tka_chain::TkaChainStore::open(config.netmap_cache_dir.as_deref()).await,
            Err(source) => Err(tka_chain::LeaseError::Unavailable {
                path: config.netmap_cache_dir.clone().unwrap_or_default(),
                source,
            }),
        };
        let tka_store = match opened {
            Ok(store) => store,
            Err(e @ tka_chain::LeaseError::Busy(_)) => {
                return Err(lease_error(ErrorKind::ProfileBusy, &e));
            }
            // Before the chain store, a directory the cache could not use was refused and the node
            // ran without a cache. It still does: a node must not stop starting because a state
            // directory was copied with the wrong mode or lives on a filesystem without locks.
            Err(e @ tka_chain::LeaseError::Unavailable { .. }) => {
                tracing::warn!(
                    error = %e,
                    "the profile directory cannot be used; running without a netmap cache, \
                     with the tailnet-lock chain in memory only"
                );
                config.netmap_cache_dir = None;
                tka_chain::TkaChainStore::memory()
            }
        };
        let profile_lease = tka_store.lease();
        let lease_released = profile_lease.as_ref().map(|lease| lease.released());
        let store_owner = tka_store.owner();
        let store_released = store_owner.released();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // The exit-node selector, accept-routes, and accept-dns preferences are live `watch` cells so
        // `Device::set_exit_node` / `set_accept_routes` / `set_accept_dns` can change them at runtime.
        // `new_with_runtime_txs` returns each `Sender` (mutation capability) grouped in `pref_cells`
        // so they are retained privately on the `Runtime`, while only the `Receiver`s (the readers'
        // contract) live on the cloned `Env`. Initial values come from `ForwarderConfig`.
        // Environment knobs are read once, here (Go caches its `envknob`s too).
        let hosted_services = config.hosted_services.clone();
        let ssh_servers = config.ssh_servers.clone();
        let auto_update_check = watch::Sender::new(config.auto_update_check);
        let mut forwarding = env::ForwarderConfig::from_control_config(&config);
        forwarding.apply_env_knobs(|k| std::env::var(k).ok());
        let (mut env, pref_cells) = Env::new_with_runtime_txs(keys, shutdown_rx, forwarding);
        env.tailnet_ipv6 |= matches!(config.transport_mode, ts_control::TransportMode::Tun(_));
        env.relay_server_port = config.relay_server_port;
        env.relay_server_static_endpoints = config.relay_server_static_endpoints.clone();
        pref_cells
            .linux_netfilter
            .send_replace(config.linux_netfilter);

        let mut security = security::SecurityGuard::new(shutdown_tx.clone());
        security.watch(&env.bus);
        security.ready(&env.bus).await?;

        // Go v1.106.0 cmd/tailscaled/tailscaled.go:880-882 turns underlay socket bypass off in
        // userspace-networking mode: there are no host routes to bypass, and a root netstack
        // process must not mark or interface-bind its sockets. The setting is process-wide, and a
        // TUN runtime started earlier in this process keeps it on. Decide before any underlay
        // socket (magicsock, DERP) is created below. A TUN start in a build without the `tun`
        // feature fails with `TunUnavailable` below, and one that asks for the network monitor in
        // a build without `network-monitor` fails with `NetworkMonitorUnavailable`, so neither may
        // latch the bypass on for later netstack runtimes.
        configure_underlay_bypass(
            wants_underlay_bypass(&config.transport_mode, config.network_monitor),
            &NETNS_TUN_SEEN,
            ts_netns::set_enabled,
        );

        // Both userspace netstacks (application + forwarder) share one netstack config. Honor the
        // per-deployment TCP buffer knob, and set the netstack MTU to the overlay/tunnel MTU so the
        // advertised MSS fits the tunnel — leaving it at the netstack's generic 1500 default would
        // emit over-1280 segments into the WireGuard path. The MTU comes from a `Tun` transport's
        // `TunConfig` when one is configured (so the netstack and the TUN agree), else the 1280
        // overlay default (the `Netstack` userspace mode — the common case — has no per-OS MTU knob,
        // but the tailnet overlay MTU is still 1280).
        let configured_mtu = match &config.transport_mode {
            ts_control::TransportMode::Tun(tun_cfg) => tun_cfg.mtu,
            ts_control::TransportMode::Netstack => None,
        };
        let netstack_config = netstack_config_from(
            config.tcp_buffer_size,
            config.tcp_receive_buffer_size,
            configured_mtu,
        );
        // Go passes the MTU of its TUN device, real or not, to wireguard-go.
        env.overlay_mtu = netstack_config.mtu;

        let dataplane = DataplaneActor::spawn(env.clone());
        security.watch(&dataplane);
        security.ready(&dataplane).await?;
        security.packet_pump(dataplane.ask(dataplane::PacketPumpAbortHandle).await?);

        let (netstack_id, netstack_up, netstack_down) =
            dataplane.ask(dataplane::NewOverlayTransport).await?;

        // A second overlay transport feeds the dedicated any-IP forwarder netstack. Inbound packets
        // for advertised subnet routes / the exit-node default route are routed here (see
        // `route_updater`), keeping forwarded flows off the application netstack.
        let (forwarder_id, forwarder_up, forwarder_down) =
            dataplane.ask(dataplane::NewOverlayTransport).await?;

        // The selected DERP home region (Go `report.PreferredDERP`): the control runner is the sole
        // writer (it applies the netcheck `bestRecent` + hysteresis smoothing), and `Multiderp`
        // reads it to drive the local home relay — so the relay follows the SAME smoothed home the
        // runner advertises to control, instead of picking it from the raw per-cycle latency minimum
        // (which flapped on jitter and could disagree with the advertised home). Created here so it
        // outlives both actors; `None` until the first home is chosen.
        let (home_region_tx, home_region_rx) = watch::channel::<Option<ts_derp::RegionId>>(None);

        let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_region_rx));
        security.watch(&multiderp);
        security.ready(&multiderp).await?;

        // Spawn the direct (disco) underlay manager before the route updater. Its `on_start`
        // binds the UDP socket and registers its transport synchronously, so by the time the
        // route updater asks it for the direct transport id it is guaranteed to be available.
        let direct = DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));
        security.watch(&direct);
        security.ready(&direct).await?;
        #[cfg(feature = "portmapper")]
        let portmap = portmap::PortmapRelease::new(direct.ask(direct::PortmapClient).await?);

        // Spawn the forwarder before the route updater. Its `on_start` builds the forwarder
        // netstack, enables any-IP acceptance, and starts the per-port accept loops synchronously,
        // so by the time the route updater begins delivering advertised prefixes to
        // `forwarder_id` the netstack is already draining its transport.
        let forwarder = ForwarderActor::spawn((
            env.clone(),
            netstack_config.clone(),
            config.forward_memory,
            forwarder_up,
            forwarder_down,
        ));
        security.watch(&forwarder);
        security.ready(&forwarder).await?;
        // Force `on_start` to finish (any-IP enabled, accept loops live) before the route updater
        // can route the first inbound flow to `forwarder_id`: an `ask` blocks until the actor has
        // started.
        forwarder.ask(forwarder_actor::GetChannel).await?;

        // The route updater is the single authoritative resolver of the active (resolved,
        // fail-closed) exit node; it publishes the resolved stable id into this watch cell so
        // `Runtime::status` can report which exit is actually engaged (not just configured).
        let (active_exit_tx, active_exit_rx) = watch::channel(None);
        let route_updater = route_updater::RouteUpdater::spawn((
            multiderp.clone(),
            direct.clone(),
            env.clone(),
            netstack_id,
            forwarder_id,
            active_exit_tx,
        ));
        security.watch(&route_updater);
        security.ready(&route_updater).await?;
        // The packet-filter updater also surfaces the retained cap-grants (for flow-scoped WhoIs)
        // through a `watch` cell whose receiver the `Runtime` holds — the bus has no replay, so a
        // `watch` is how `Runtime::whois` reads the current grants on demand.
        let (cap_grants_tx, cap_grants_rx) = watch::channel(Default::default());
        // The peer-relay allocation client reads the same grants: a peer holding `relay-target` on
        // us is a relay server we may use (Go `Conn.updateRelayServersSet`).
        direct
            .tell(direct::StartRelayClient(cap_grants_rx.clone()))
            .await?;
        // The live compiled filter for the peerAPI DoH source gate. Created here — before either
        // actor spawns — so the updater (sole writer) and the MagicDNS responder (reader, which
        // hands the receiver to its peerAPI server task) share one cell no matter which `on_start`
        // runs first. The gate is fail-closed, so a filter that never reaches it means refusing
        // peers control's ACL admits. The bus has no replay for late readers (see
        // `packetfilter::LiveFilterRx`).
        let (live_filter_tx, live_filter_rx) = watch::channel(None);
        let (invalid_filter_tx, invalid_filter_rx) = watch::channel(None);
        let (dns_health_tx, dns_health_rx) = watch::channel::<Option<failure::Failure>>(None);
        let (router_health_tx, router_health_rx) = watch::channel::<Option<failure::Failure>>(None);
        #[cfg(not(feature = "tun"))]
        drop((dns_health_tx, router_health_tx));
        let packetfilter = packetfilter::PacketfilterUpdater::spawn((
            env.clone(),
            cap_grants_tx,
            live_filter_tx,
            invalid_filter_tx,
        ));
        security.watch(&packetfilter);
        security.ready(&packetfilter).await?;
        let source_filter = src_filter::SourceFilterUpdater::spawn(env.clone());
        security.watch(&source_filter);
        security.ready(&source_filter).await?;
        // TKA enforcement-authority cell (Go `tkaFilterNetmapLocked`). Created here — before both
        // actors spawn — so the control runner (sole writer, `Sender`) and the peer tracker (reader,
        // `Receiver`) share one `watch` cell. A `watch` (not a bus message) is the transport for this
        // security-critical state: last-write-wins, never dropped under load, ordered by the control
        // runner's writes, so a disable (`None`) can never be reordered behind or dropped before a
        // stale `Some`. `None` = no lock synced / disabled (admit all).
        let (tka_authority_tx, tka_authority_rx) =
            watch::channel::<Option<std::sync::Arc<ts_tka::Authority>>>(None);
        // The control runner forwards control's clock (Go `onControlTime`) to the peer tracker,
        // which judges peer expiry against it.
        let (control_time_tx, control_time_rx) = watch::channel(None);
        // The control runner's epoch (Go's `b.cc`), which a logout moves: the peer tracker judges
        // its installed map again only within the epoch that offered it.
        let (control_epoch_tx, control_epoch_rx) = watch::channel(ts_control::Epoch::initial());
        let peer_tracker = PeerTracker::spawn((
            env.clone(),
            tka_authority_rx,
            control_time_rx,
            control_epoch_rx,
        ));
        security.watch(&peer_tracker);
        security.ready(&peer_tracker).await?;

        // Select the application data path from the transport mode. The forwarder/egress path
        // above is UNCHANGED in both modes — TUN mode only swaps the application data path, never
        // the forwarder. `config` is moved into `ControlRunner::spawn` below, so branch on a
        // borrow and clone the small `TunConfig` where needed before the move.
        //
        // - Netstack (the default, and the only reachable arm when the `tun` feature is off):
        //   spawn the application netstack + MagicDNS responder + fallback-TCP registry, all on
        //   the `netstack_up`/`netstack_down` overlay seam.
        // - Tun: spawn `TunActor` on that same overlay seam instead, and a netstack for the sockets
        //   of this process behind it (`tun_netstack`). No MagicDNS responder exists, and
        //   `netstack`/`fallback_tcp` are `None`.
        // - Tun requested but built without the `tun` feature: hard-error (a config/build
        //   mismatch knowable at spawn time). NEVER silently fall back to netstack.
        #[cfg(feature = "tun")]
        let mut tun = None;
        #[cfg_attr(not(feature = "tun"), allow(unused_mut))]
        let mut tun_netstack = None;
        let app_connector = if config.advertise_app_connector {
            let connector = Arc::new(app_connector::AppConnector::from_initial_routes(
                config.app_connector_initial_routes.clone(),
            ));
            let observer =
                c2n_state::AppConnectorObserver::spawn((env.clone(), Arc::clone(&connector)));
            security.watch(&observer);
            security.ready(&observer).await?;
            Some(connector)
        } else {
            None
        };
        let (netstack, fallback_tcp, magic_dns) = match &config.transport_mode {
            ts_control::TransportMode::Netstack => {
                let netstack = NetstackActor::spawn((
                    env.clone(),
                    netstack_config,
                    netstack_up,
                    netstack_down,
                    None,
                ));

                security.watch(&netstack);
                security.ready(&netstack).await?;
                // Fetch the netstack channel while we still hold the strong ActorRef, then spawn
                // the MagicDNS responder on it. Its ActorRef is retained on `Runtime` so
                // `query_dns` can drive the live forward path; the serve loop itself is owned by the
                // actor's internal JoinSet.
                let (channel,) = netstack.ask(netstack_actor::GetChannel).await?;
                // The fallback-TCP registry attaches to the application netstack — the same one
                // that carries the embedder's explicit `Device::tcp_listen` sockets — so a
                // fallback handler sees exactly the inbound flows no explicit listener matched.
                let fallback_tcp = fallback_tcp::FallbackTcpManager::new(channel.clone());
                let magic_dns = magic_dns::MagicDnsActor::spawn((
                    env.clone(),
                    channel,
                    live_filter_rx,
                    cap_grants_rx.clone(),
                    app_connector.clone(),
                ));
                security.watch(&magic_dns);
                security.ready(&magic_dns).await?;

                (
                    Some(netstack.downgrade()),
                    Some(fallback_tcp),
                    magic_dns.reply_recipient(),
                )
            }

            #[cfg(feature = "tun")]
            ts_control::TransportMode::Tun(tun_cfg) => {
                // Before control is contacted: a primary resolver left by a crash points at an
                // interface that is gone, and control's own name would not resolve (Go v1.106.0
                // `cmd/tailscaled/tailscaled.go:561-564`). Go only logs a failure too. Not in unit
                // tests, which must leave the DNS settings of their machine alone.
                #[cfg(not(test))]
                match tokio::task::spawn_blocking(ts_host_net::clean_up_dns).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "could not remove the DNS settings of an earlier run");
                    }
                    Err(e) => tracing::warn!(error = %e, "the DNS clean-up did not finish"),
                }
                // Also before that: these routes can be the reason why control is out of reach.
                #[cfg(all(target_os = "linux", not(test)))]
                {
                    let name = tun_actor::tun_name(tun_cfg);
                    let check = move || ts_host_net::check_old_exit_routes(&name);
                    match tokio::task::spawn_blocking(check).await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            tracing::warn!(error = %e, "could not look for exit node routes of an earlier run");
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "the look for old routes did not finish")
                        }
                    }
                }

                // Reuse the same `netstack_up`/`netstack_down` overlay-transport pair that would
                // have fed the netstack — it is just the application-side overlay seam (the name
                // is historical). The TUN actor passes the packets for the sockets of this process
                // on to their own netstack. No MagicDnsActor is spawned.
                let endpoints = tun_endpoints::TunEndpoints::default();
                dataplane
                    .ask(dataplane::ShareWithNetstack {
                        endpoints: endpoints.clone(),
                    })
                    .await?;
                let (queue, from_tun) = dataplane::overlay_queue();
                let sockets = NetstackActor::spawn((
                    env.clone(),
                    netstack_config,
                    netstack_up.clone(),
                    from_tun,
                    Some(endpoints.clone()),
                ));
                security.watch(&sockets);
                security.ready(&sockets).await?;
                tun_netstack = Some(sockets.downgrade());
                let peerapi = match env.peerapi_port {
                    Some(port) => Some(peerapi::Server {
                        port,
                        channel: sockets.ask(netstack_actor::GetChannel).await?.0,
                        filter_rx: live_filter_rx,
                        cap_grants_rx: cap_grants_rx.clone(),
                        app_connector: app_connector.clone(),
                    }),
                    None => None,
                };
                let actor = tun_actor::TunActor::spawn((
                    env.clone(),
                    tun_cfg.clone(),
                    netstack_up,
                    netstack_down,
                    // Host-route gating (subnet routes gated on `--accept-routes`, the host `/0` from
                    // the selected exit peer) is no longer snapshotted here: `TunActor` reads the live
                    // `Env` cells (`accept_routes`/`exit_node`) on every host-FIB apply — both the
                    // device-build path and the `PeerState` re-apply path — and folds the union of
                    // peers' AllowedIPs (see `tun_actor::host_routes_from_node`). A runtime
                    // `set_accept_routes` / `set_exit_node` toggle re-broadcasts the peer state, so the
                    // host routing table is re-steered live (no device rebuild needed).
                    dns_health_tx,
                    router_health_tx,
                    tun_endpoints::ToNetstack { endpoints, queue },
                    peerapi,
                ));
                security.watch(&actor);
                security.ready(&actor).await?;
                tun = Some(actor.downgrade());

                (None, None, actor.reply_recipient())
            }

            #[cfg(not(feature = "tun"))]
            ts_control::TransportMode::Tun(_) => {
                return Err(Error {
                    kind: ErrorKind::TunUnavailable,
                    target_actor: None,
                    message_ty: None,
                });
            }
        };

        // Device connection-state cell. Created here (not inside the actor) so the control runner's
        // `on_start` can publish `Failed`/`NeedsLogin` and still return `Err` without the sender
        // being tied to a `Self` that never gets constructed on a hard registration failure.
        let (state_tx, state_rx) = watch::channel(DeviceState::Connecting);
        // The identity the node runs under, republished when control accepts another; the runtime
        // keeps this receiver, which has already seen the start-up value.
        let (key_tx, key_rx) = watch::channel(ts_keys::PersistState::from(&*env.keys));
        let (key_held, key_held_rx) = watch::channel(None);

        // Seed the live advertised-route preference from the startup config before `config` moves
        // into the control runner, so the runtime setters compose against the configured baseline.
        let advertise = Arc::new(std::sync::Mutex::new(AdvertiseState {
            routes: config.advertise_routes.clone(),
            connector_routes: Vec::new(),
            exit_node: config.advertise_exit_node,
            hostname: config.hostname.clone().unwrap_or_default(),
        }));

        // This telemetry subscriber also has a bounded mailbox and multiple subscriptions.
        // Starting it after control publishes could deadlock its second Register behind
        // delivery to its first subscription while on_start cannot drain its mailbox.
        let sock = direct.ask(direct::SockHandle).await?;
        let latency = derp_latency::DerpLatencyMeasurer::spawn((
            env.clone(),
            sock,
            home_region_tx.subscribe(),
        ));
        security.watch(&latency);
        security.ready(&latency).await?;

        // Every security subscriber is now registered. Control on_start may replay a cached
        // map immediately; spawning it earlier would lose state even with guaranteed delivery.
        // Control self-messages (stream pump and TKA sync results), so keep its mailbox
        // unbounded too. Publishers never wait for broker handling or subscriber capacity.
        // A stalled handler can accumulate inputs; supervision covers death, not stalls.
        let health = health::HealthTracker::new();
        health.attach_invalid_filter(invalid_filter_rx.clone());
        health.attach_dns_health(dns_health_rx);
        health.attach_router_health(router_health_rx);
        health.attach_exit_node_bypassed(env.exit_node_bypassed.subscribe());
        if netstack.is_none() && health::RELAY_FOLLOWS_HOST_ROUTES {
            health.attach_relay_and_exit_node(
                env.relay_server_running.subscribe(),
                env.exit_node_rx.clone(),
            );
        }
        // The last client version control sent. Go shows it, in the status and as a warning, only
        // while update checks are on (`ipn/ipnlocal/local.go:1566-1568`,
        // `health/health.go:1271-1274`).
        let (client_version_tx, client_version_rx) = watch::channel(None);
        health.attach_client_version(
            client_version_rx.clone(),
            auto_update_check.subscribe(),
            config.auto_update_apply == Some(true),
        );

        // Control's disco, ICMP and PeerAPI pings run against this runtime (Go passes
        // `LocalBackend` as `controlclient.Options.Pinger`, `ipn/ipnlocal/local.go:3464`). An
        // embedder's own pinger wins. The control runner is set once it exists.
        let pinger_control = Arc::new(std::sync::OnceLock::new());
        let pinger = control_pinger::ControlPinger {
            peer_tracker: peer_tracker.downgrade(),
            dataplane: dataplane.downgrade(),
            direct: direct.downgrade(),
            multiderp: multiderp.downgrade(),
            netstack: netstack.clone(),
            control: pinger_control.clone(),
            enable_ipv6: env.tailnet_ipv6,
            tun_iface: env.tun_iface.subscribe(),
            #[cfg(test)]
            test_self_node: None,
        };
        if config.pinger.is_none() {
            config.pinger = Some(Arc::new(pinger.clone()));
        }

        // Install the runtime c2n debug state adapter (`/debug/prefs`, `/debug/component-logging`,
        // `/debug/netmap`, `/debug/health`; Go `ipn/ipnlocal/c2n.go:59,61,63-64`) unless the
        // caller already supplied a custom one. The observer subscribes to `env.bus` before
        // `ControlRunner` starts so it sees the first netmap without blocking the map poll.
        if config.c2n_state.is_none() {
            let snapshot = Arc::new(std::sync::Mutex::new(
                c2n_state::C2nNetmapSnapshot::default(),
            ));
            let observer =
                c2n_state::C2nNetmapObserver::spawn((env.clone(), Arc::clone(&snapshot)));
            security.watch(&observer);
            security.ready(&observer).await?;
            config.c2n_state = Some(Arc::new(c2n_state::RuntimeC2nState::new(
                &config,
                &env,
                Arc::clone(&hosted_services),
                Arc::clone(&advertise),
                active_exit_rx.clone(),
                state_rx.clone(),
                health.clone(),
                snapshot,
                auto_update_check.subscribe(),
                app_connector.clone(),
            )));
        }

        let control = ControlRunner::spawn_with_mailbox(
            control_runner::Params {
                config,
                auth_key,
                login,
                env: env.clone(),
                state_tx,
                key_tx,
                key_held,
                tka_authority: tka_authority_tx,
                home_region: home_region_tx,
                control_time: control_time_tx,
                client_version: client_version_tx,
                epoch: control_epoch_tx,
                tka_store,
                direct: direct.clone(),
                multiderp: multiderp.clone(),
                dataplane: dataplane.clone(),
                health: health.clone(),
                #[cfg(test)]
                registered: None,
            },
            kameo::mailbox::unbounded(),
        );
        // Only `set` here, once, so it cannot already hold a value.
        drop(pinger_control.set(control.downgrade()));

        security.watch(&control);

        // Spawn the taildrop partial-reaper if a store is configured; it sweeps abandoned `.partial`
        // files every `DELETE_DELAY` and exits on shutdown (the handle is aborted in `Drop`).
        let taildrop_reaper = env.taildrop_store.as_ref().map(|store| {
            crate::taildrop::spawn_partial_reaper(store.clone(), shutdown_tx.subscribe())
        });

        // Route reachability for overlapping routers (Go `feature/routecheck`): a background task
        // that refreshes the cached report when the overlapping routers change, while control
        // enables it. Aborted in `Drop`, like the reaper.
        let advertise_apply = Arc::new(tokio::sync::Mutex::new(()));
        let route_check = Arc::new(routecheck::RouteCheck::default());
        let app_connector_routes = app_connector.as_ref().map(|connector| {
            tokio::spawn(app_connector_routes_loop(
                Arc::clone(connector),
                Arc::clone(&advertise),
                Arc::clone(&advertise_apply),
                forwarder.downgrade(),
                control.downgrade(),
            ))
        });
        let routecheck_task = match peer_tracker.ask(peer_tracker::WatchNetmap).await {
            Ok(netmap_rx) => Some(tokio::spawn(routecheck_loop(
                control.downgrade(),
                peer_tracker.downgrade(),
                pinger,
                route_check.clone(),
                netmap_rx,
                std::env::var(routecheck::FORCE_ENV).ok(),
            ))),
            Err(e) => {
                tracing::warn!(error = %e, "routecheck: no netmap watch; background refresh off");
                None
            }
        };

        // Opt-in OS network-link monitor (`Config::network_monitor`, default off). When enabled it
        // spawns a `NetmonSupervisor` that, on a coalesced link change, asks the direct manager to
        // rebind + re-probe and republishes `MeasureNow` for a re-netcheck — the auto-recovery a
        // real `tailscaled` performs and the engine otherwise leaves to the embedder. When the flag
        // is off this is a complete no-op: zero extra threads/sockets, byte-for-byte today's
        // behavior. The manual `Device::rebind` path is unchanged either way.
        //
        // Feature gating is strict and never silent: with the `network-monitor` feature ON the
        // supervisor (and its `ts_netmon` dep) compile in and spawn when the flag is set; with the
        // feature OFF, setting the flag is a HARD error at spawn (mirrors the `TransportMode::Tun`
        // without-`tun`-feature error above), so a build that cannot honor the request fails loudly
        // rather than booting a node that silently won't auto-recover.
        #[cfg(not(feature = "network-monitor"))]
        if env.network_monitor {
            // The flag is set but this build cannot honor it. Fail loudly (never a silent no-op).
            return Err(Error {
                kind: ErrorKind::NetworkMonitorUnavailable,
                target_actor: None,
                message_ty: None,
            });
        }

        #[cfg(any(feature = "network-monitor", feature = "tun"))]
        let netmon_supervisor = if start_netmon {
            Some(netmon::NetmonSupervisor::spawn(
                netmon::NetmonSupervisorArgs::from((direct.clone(), env.clone(), health.clone())),
            ))
        } else {
            None
        };

        let (ended_tx, ended) = watch::channel(false);
        let teardown = Teardown {
            control: control.clone(),
            dataplane: dataplane.clone(),
            bus: env.bus.clone(),
            peer_tracker: peer_tracker.downgrade(),
            #[cfg(feature = "tun")]
            tun: tun.clone(),
            #[cfg(feature = "portmapper")]
            portmap: portmap.get().cloned(),
            failure: security.failure(),
            #[cfg(any(feature = "network-monitor", feature = "tun"))]
            netmon_supervisor,
            profile_lease,
            lease_released,
            store_owner,
            store_released,
            ended: ended_tx,
        };

        Ok(Self {
            control,
            dataplane,
            direct,
            peer_tracker: peer_tracker.downgrade(),
            fallback_tcp,
            magic_dns,
            forwarder,
            multiderp,
            netstack,
            tun_netstack,
            #[cfg(feature = "tun")]
            tun,
            env,
            hosted_services,
            ssh_servers,
            auto_update_check,
            shutdown: shutdown_tx,
            _security: security,
            exit_node_tx: pref_cells.exit_node,
            built_in_monitor: start_netmon,
            exit_node_lock: tokio::sync::Mutex::new(()),
            exit_node_dns_tx: pref_cells.exit_node_dns,
            exit_node_allow_lan_access_tx: pref_cells.exit_node_allow_lan_access,
            linux_netfilter_tx: pref_cells.linux_netfilter,
            accept_routes_tx: pref_cells.accept_routes,
            accept_dns_tx: pref_cells.accept_dns,
            active_exit_rx,
            state_rx,
            key_rx,
            key_held_rx,
            cap_grants_rx,
            invalid_filter_rx,
            health,
            client_version_rx,
            advertise,
            advertise_apply,
            hostname_update: tokio::sync::Mutex::new(()),
            relay_port_update: tokio::sync::Mutex::new(()),
            prev_suggestion: std::sync::Mutex::new(None),
            proxy_map: Default::default(),
            taildrop_reaper,
            route_check,
            routecheck_task,
            app_connector,
            app_connector_routes,
            #[cfg(feature = "portmapper")]
            portmap,
            #[cfg(feature = "acme")]
            cert_cache,
            latency,
            teardown: std::sync::Mutex::new(Some(teardown)),
            teardown_task: Default::default(),
            ended,
            tokio: tokio::runtime::Handle::current(),
        })
    }

    /// The port mapper's state, or `None` when it does not run (disabled, or a build without the
    /// `portmapper` feature).
    pub fn port_map_status(&self) -> Option<PortMapStatus> {
        #[cfg(feature = "portmapper")]
        {
            let pm = self.portmap.get()?;
            let state = pm.subscribe().borrow().clone();
            Some(PortMapStatus {
                facets: portmap::facets(&state),
                external: state.mapping.map(|m| m.external),
                proto: state.mapping.map(|m| match m.proto {
                    ts_portmapper::oneshot::Proto::Pmp => "pmp",
                    ts_portmapper::oneshot::Proto::Pcp => "pcp",
                    ts_portmapper::oneshot::Proto::Upnp => "upnp",
                }),
                advertised: state.advertised().is_some(),
            })
        }
        #[cfg(not(feature = "portmapper"))]
        None
    }

    /// Snapshot of the latest full netcheck report (Go v1.106.0 `MagicConn.GetLastNetcheckReport`),
    /// enriched with the live port-mapper discovery flags when present. Non-blocking; returns
    /// `None` before the first measurement completes.
    pub fn last_netcheck_report(&self) -> Option<FullNetcheckReport> {
        let mut report = (*self.env.last_netcheck_report()?).clone();
        if !report.any_port_mapping_checked()
            && let Some(pm) = self.port_map_status()
        {
            report.upnp = pm.facets.upnp;
            report.pmp = pm.facets.pmp;
            report.pcp = pm.facets.pcp;
        }
        Some(report)
    }

    /// Live prefer-IPv6 signal for DERP dials (Go v1.106.0 `derpAddrFamSelector.PreferIPv6`,
    /// `wgengine/magicsock/derp.go:1070-1075`).
    pub fn prefer_ipv6(&self) -> bool {
        self.env.prefer_ipv6()
    }

    /// Run an on-demand full netcheck against the cached DERP map using `config` (supporting
    /// `--bind-address` / `--bind-port` via [`NetcheckReportConfig::bind`]).
    pub async fn run_netcheck(
        &self,
        mut config: NetcheckReportConfig,
    ) -> Result<FullNetcheckReport, NetcheckReportError> {
        if config.port_map.is_none()
            && let Some(pm) = self.port_map_status()
        {
            config.port_map = Some(PortMapProbeResult {
                upnp: pm.facets.upnp,
                pmp: pm.facets.pmp,
                pcp: pm.facets.pcp,
            });
        }
        self.latency
            .ask(derp_latency::RunNetcheck(config))
            .await
            .map_err(|e| match e {
                kameo::error::SendError::HandlerError(err) => err,
                _ => NetcheckReportError::RuntimeClosed,
            })
    }

    /// Register a fallback TCP handler consulted for every inbound TCP flow that matches no
    /// explicit listener (`tsnet.Server.RegisterFallbackTCPHandler` parity).
    ///
    /// The returned [`fallback_tcp::FallbackTcpHandle`] deregisters the handler when dropped. See
    /// [`fallback_tcp`] for the dispatch contract and anti-leak guarantees.
    ///
    /// Returns [`ErrorKind::UnsupportedInTunMode`] in TUN transport mode, where there is no
    /// application netstack to attach a fallback handler to.
    pub fn register_fallback_tcp_handler(
        &self,
        cb: Arc<
            dyn Fn(core::net::SocketAddr, core::net::SocketAddr) -> fallback_tcp::FallbackDecision
                + Send
                + Sync,
        >,
    ) -> Result<fallback_tcp::FallbackTcpHandle, Error> {
        Ok(self
            .fallback_tcp
            .as_ref()
            .ok_or(Error {
                kind: ErrorKind::UnsupportedInTunMode,
                target_actor: None,
                message_ty: None,
            })?
            .register(cb))
    }

    /// Shared live VIP-service registry, mirroring `ts_control::Config::hosted_services`.
    /// `Device::listen_service` registers each bound `(service, port)` here and withdraws it on
    /// listener drop.
    pub fn hosted_services(&self) -> Arc<ts_control::HostedServices> {
        Arc::clone(&self.hosted_services)
    }

    /// Shared live SSH-server registry, mirroring `ts_control::Config::ssh_servers`.
    /// `Device::serve_ssh` registers its host keys here while it listens, so control has them.
    pub fn ssh_servers(&self) -> Arc<ts_control::SshServers> {
        Arc::clone(&self.ssh_servers)
    }

    /// Turn the update-check preference on or off (Go `EditPrefs` with `AutoUpdate.Check`). The
    /// status and the health warnings follow it. Control reads it over c2n `/debug/prefs`.
    pub fn set_auto_update_check(&self, check: bool) {
        self.auto_update_check.send_replace(check);
    }

    /// The update-check preference, `Config::auto_update_check` until it is changed.
    pub fn auto_update_check(&self) -> bool {
        *self.auto_update_check.borrow()
    }

    /// Whether the node runs over a kernel TUN device.
    pub fn tun_mode(&self) -> bool {
        self.netstack.is_none()
    }

    /// Whether the node has a PeerAPI ([`peerapi_port`](ts_control::Config::peerapi_port)), over
    /// which public Funnel connections come.
    pub fn serves_peerapi(&self) -> bool {
        self.env.peerapi_port.is_some()
    }

    /// Get a channel to send commands to the netstack.
    ///
    /// In TUN transport mode this netstack has only the sockets that are opened over the channel.
    /// It takes their packets from peers and leaves all others to the kernel.
    pub async fn channel(&self) -> Result<Channel, Error> {
        let (channel,) = self
            .netstack
            .as_ref()
            .or(self.tun_netstack.as_ref())
            .ok_or(Error {
                kind: ErrorKind::UnsupportedInTunMode,
                target_actor: None,
                message_ty: None,
            })?
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(netstack_actor::GetChannel)
            .await?;

        Ok(channel)
    }

    /// Resolve `name` for `qtype` through the live MagicDNS responder (the `100.100.100.100`
    /// forward path), returning the raw DNS response, its RCODE, and the upstream resolver(s)
    /// consulted (analogue of Go `LocalClient.QueryDNS`).
    ///
    /// This drives the *real* responder — the same `decide`/forward logic an on-the-wire query
    /// hits — so the answer and its anti-leak posture (a tailnet-suffix name never egresses; a
    /// recursive forward delegates to the active exit node's DoH; only IPv4 upstreams are dialed)
    /// match exactly what a tailnet client observes. `qtype` is the raw RFC 1035 TYPE (`1`=A,
    /// `28`=AAAA, `12`=PTR, or any other).
    ///
    /// The same holds in TUN transport mode (Go v1.106.0 `ipn/ipnlocal/local.go:989-1031`). There, on
    /// a Linux host that cannot split DNS, the node can ask the DNS servers of the host for a name
    /// outside the tailnet (see `docs/caveats.md`). As in Go, the query counts as one over TCP, so
    /// the answer has no UDP size limit.
    ///
    /// Returns [`ErrorKind::ActorGone`] if the responder has shut down.
    pub async fn query_dns(
        &self,
        name: &str,
        qtype: u16,
    ) -> Result<magic_dns::DnsQueryResult, Error> {
        self.query_dns_with_transport(name, qtype, magic_dns::ClientTransport::Tcp)
            .await
    }

    /// Run an internal DNS query without UDP datagram truncation limits, for dial-by-name
    /// resolution where large local or upstream answers (including 253-byte search-expanded names)
    /// must not be truncated at 512 bytes.
    pub async fn query_dns_tcp(
        &self,
        name: &str,
        qtype: u16,
    ) -> Result<magic_dns::DnsQueryResult, Error> {
        self.query_dns_with_transport(name, qtype, magic_dns::ClientTransport::Tcp)
            .await
    }

    async fn query_dns_with_transport(
        &self,
        name: &str,
        qtype: u16,
        transport: magic_dns::ClientTransport,
    ) -> Result<magic_dns::DnsQueryResult, Error> {
        let result = self
            .magic_dns
            .ask(magic_dns::Query {
                name: name.to_owned(),
                qtype,
                transport,
            })
            .await?;

        Ok(result)
    }

    /// The Taildrop file store, if Taildrop is enabled (`taildrop_dir` configured and the store
    /// initialized). `None` when disabled — fail-closed. Shared with the peerAPI Taildrop server so
    /// the embedder's read APIs and the receive path see the same on-disk store.
    pub fn taildrop_store(&self) -> Option<Arc<crate::taildrop::TaildropStore>> {
        self.env.taildrop_store.clone()
    }

    /// The shared Funnel ingress slot the peerAPI `/v0/ingress` route reads per connection.
    ///
    /// `Device::listen_funnel` installs a [`FunnelManager`](crate::funnel::FunnelManager)'s sink here
    /// to make the route live (the peerAPI server is already running from startup). Returns a clone of
    /// the runtime-lifetime `Arc` so the device can write the slot without restarting the server. See
    /// [`crate::funnel`] for the ingress data path.
    pub fn funnel_ingress_slot(&self) -> crate::funnel::FunnelIngressSlot {
        self.env.funnel_ingress.clone()
    }

    /// The shared "Funnel ingress listener active" flag (the same `Arc` the control session reads to
    /// set `HostInfo.IngressEnabled`). `Device::listen_funnel` flips it `true` while a funnel listener
    /// is up so control routes Funnel traffic to this node; clearing it advertises no live endpoint.
    pub fn ingress_active_flag(&self) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        self.env.ingress_active.clone()
    }

    /// The live [`ts_control::ControlHandle`], once the control runner has started.
    pub fn control_handle(&self) -> Option<ts_control::ControlHandle> {
        self.health.control_handle()
    }

    /// Install (`Some`) or clear (`None`) the debug packet-capture hook on the running dataplane.
    /// `Some(hook)` tees every plaintext packet crossing the datapath to `hook` until it is cleared;
    /// `None` stops capture. Mirrors Go `tstun.Wrapper.InstallCaptureHook` / `ClearCaptureSink`.
    pub async fn install_capture(
        &self,
        hook: Option<ts_dataplane::CaptureHook>,
    ) -> Result<(), Error> {
        self.dataplane
            .ask(dataplane::InstallCapture { hook })
            .await
            .map_err(Into::into)
    }

    /// Re-bind the underlay UDP socket after a network/link change (Wi-Fi switch, sleep/wake). The
    /// embedder's own link monitor calls this (the engine owns the socket re-bind; the embedder owns
    /// OS netmon). Re-binds the socket (same-port-preferred, IPv4-only invariant preserved) and
    /// resets the now-stale local NAT mapping — clearing learned reflexive addresses and every
    /// confirmed direct path while keeping candidate endpoints, so peers re-probe over the new socket
    /// and relay over DERP (never a direct host dial) until a path re-confirms. Peers, control, the
    /// netmap, disco state, and DERP are untouched. A no-op when the underlay is inert (bind failed
    /// at startup, DERP-only). Mirrors Go magicsock `Conn.Rebind` + `resetEndpointStates`.
    pub async fn rebind(&self) -> Result<(), Error> {
        self.direct.ask(direct::Rebind).await.map_err(Error::from)
    }

    /// Force an immediate STUN / endpoint re-probe **without** rebinding the underlay socket —
    /// Go magicsock's `Conn.ReSTUN`. Asks the `DirectManager` to run one STUN sweep now (re-learn
    /// our reflexive/public address) while leaving the socket, its NAT mapping, learned paths, peers,
    /// control, and DERP untouched. Lighter than [`rebind`](Self::rebind): no socket swap, no
    /// re-ping. A no-op when the underlay is inert (bind failed at startup, DERP-only). No control
    /// round-trip.
    pub async fn re_stun(&self) -> Result<(), Error> {
        self.direct.ask(direct::ReStun).await.map_err(Error::from)
    }

    /// Report whether the host has any usable network, for an embedder with its own link monitor.
    /// Until the first report the network counts as up.
    ///
    /// While it is down, the control client and the DERP connections pause instead of retrying, and
    /// [`health_state`](Self::health_state) shows `network-status`.
    ///
    /// The built-in monitor reports the same state. It runs with `Config::network_monitor`, and
    /// always in TUN mode on Windows. While it runs, it is the only reporter: this changes nothing
    /// then and fails with
    /// [`ErrorKind::NetworkMonitorActive`]. Go has one monitor, too (`tsd.System.NetMon`).
    pub async fn set_network_up(&self, up: bool) -> Result<(), Error> {
        if self.built_in_monitor {
            return Err(Error {
                kind: ErrorKind::NetworkMonitorActive,
                target_actor: None,
                message_ty: None,
            });
        }
        self.env.report_network(&self.health, up).await
    }

    /// A snapshot of the local netmap: this node plus every known peer.
    ///
    /// Combines the self node held by the control runner with the peer set held by the peer
    /// tracker. Mirrors tsnet's `LocalClient::Status`.
    ///
    /// Answers at once in every [`DeviceState`], as Go does (`LocalBackend.Status`,
    /// `ipn/ipnlocal/local.go:1310`). Before the first netmap there is no self node in it, and no
    /// peers but those of a cached netmap.
    pub async fn status(&self) -> Result<Status, Error> {
        let tun = self.tun_mode();
        let self_node_domain = self.current_self_node().await?;

        let tracker = self.peer_tracker.upgrade().ok_or(Error {
            kind: ErrorKind::ActorGone,
            target_actor: None,
            message_ty: None,
        })?;
        let status::StatusSnapshot {
            peers: mut peers_with_ids,
            unsigned_peers,
            facts,
            usable,
        } = tracker.ask(peer_tracker::GetStatus).await?;

        let counted = self.dataplane.ask(dataplane::EnginePeers).await;
        status::join_traffic(&mut peers_with_ids, &counted.unwrap_or_default());
        let protocols = self.env.peer_states.protocols().await;
        status::join_protocols(&mut peers_with_ids, &protocols);

        let state = self.device_state();
        let backend_state = BackendState::new(&state, usable);
        let grants = self.cap_grants_rx.borrow().clone();
        let grants_apply = !self.env.block_incoming && self.invalid_filter_rx.borrow().is_none();
        for (id, peer) in &mut peers_with_ids {
            let unsigned = unsigned_peers.contains(id);
            peer.taildrop_target = status::taildrop_target_status(
                backend_state,
                self_node_domain.as_ref(),
                self.env.tailnet_ipv6,
                peer,
                || {
                    grants_apply
                        && self_node_domain.as_ref().is_some_and(|self_node| {
                            status::peer_status_has_cap(
                                &grants,
                                peer,
                                unsigned,
                                self_node,
                                status::PEER_CAPABILITY_FILE_SHARING_TARGET,
                            )
                        })
                },
            );
        }

        let peers = peer_path_state(
            &self.direct,
            &self.multiderp,
            &self.env.peer_activity,
            peers_with_ids,
        )
        .await;

        let mut status = Status {
            backend_state,
            state,
            tun,
            client_version: self.status_client_version(),
            ..Status::from_parts(
                self_node_domain.as_ref(),
                peers,
                self.active_exit_node(),
                self.health.strings(),
                facts,
            )
        };
        // Go does not ask control about this node (`ipn/ipnlocal/local.go:1618`).
        if let Some(me) = &mut status.self_node {
            me.online = Some(self.in_map_poll());
        }
        Ok(status)
    }

    /// Whether control answers this node's map poll now, which is what Go calls this node online
    /// (`ipn/ipnlocal/local.go:1618`, `health/health.go:738-747`). [`status`](Self::status) says it
    /// of [`Status::self_node`], which it does not have before the first netmap.
    pub fn in_map_poll(&self) -> bool {
        self.health.in_map_poll()
    }

    /// The self node of the last netmap, without waiting for the first one.
    async fn current_self_node(&self) -> Result<Option<ts_control::Node>, Error> {
        let cell = self.control.ask(control_runner::WatchSelfNode).await?;
        let node = cell.borrow().clone();
        Ok(node)
    }

    /// The WireGuard engine's byte counts, peers with a handshake and DERP connections (Go
    /// `ipn.EngineStatus`, from `userspaceEngine.getStatus`, `wgengine/userspace.go:1042-1089`).
    ///
    /// A snapshot, answered in every [`DeviceState`]. Go sends one to each
    /// `NotifyWatchEngineUpdates` watcher every 2 s (`ipn/ipnlocal/local.go:4239-4252`).
    pub async fn engine_status(&self) -> Result<EngineStatus, Error> {
        let peers = self.dataplane.ask(dataplane::EnginePeers).await?;
        let live_derps = self.multiderp.ask(multiderp::LiveConnections).await?;
        Ok(EngineStatus::new(peers.into_values(), live_derps))
    }

    /// Suggest a reasonably good exit node to use (Go `LocalBackend.SuggestExitNode`). It is ranked by
    /// recent DERP latency, by distance and priority, or by priority alone if control turns traffic
    /// steering on; see the [`exit_node_suggest`] module. A node must offer both `0.0.0.0/0` and
    /// `::/0`.
    ///
    /// Gathers the inputs the way [`status`](Self::status) and [`file_targets`](Self::file_targets)
    /// do — from the control runner, the latest [`NetcheckReport`]'s preferred DERP region plus the
    /// recent per-region latencies (both immediate, non-blocking borrows), and every peer
    /// [`Node`](ts_control::Node) from the peer tracker — then runs the pure algorithm with the
    /// production uniform-random selectors (`random_region` / `random_node`). The returned
    /// suggestion's id is remembered in the runtime's `prev_suggestion` cell so the next call is
    /// *sticky* (Go `lastSuggestedExitNode`).
    ///
    /// Returns `Ok(None)` when no peer is an eligible candidate (Go's empty response), and
    /// `Err(`[`SuggestExitNodeError::NoPreferredDerp`]`)` when there is no netcheck report yet (Go's
    /// `ErrNoPreferredDERP`, "try again later").
    ///
    /// To restrict eligible peers by `AllowedSuggestedExitNodes`, use
    /// [`suggest_exit_node_allowed`](Self::suggest_exit_node_allowed).
    pub async fn suggest_exit_node(
        &self,
    ) -> Result<Result<Option<ExitNodeSuggestion>, SuggestExitNodeError>, Error> {
        self.suggest_exit_node_allowed(None).await
    }

    /// Suggest an exit node using the stable IDs permitted by `AllowedSuggestedExitNodes`.
    ///
    /// `None` allows every eligible peer, as in [`suggest_exit_node`](Self::suggest_exit_node).
    /// An empty set permits none. The picker filters candidates before ranking them and
    /// considering the previous suggestion (Go v1.106.0 `ipn/ipnlocal/local.go:9353-9359`).
    ///
    /// Both methods share the previous suggestion. The policy applies only to this call.
    pub async fn suggest_exit_node_allowed(
        &self,
        allowed: Option<&std::collections::HashSet<ts_control::StableNodeId>>,
    ) -> Result<Result<Option<ExitNodeSuggestion>, SuggestExitNodeError>, Error> {
        let report = self.control.ask(control_runner::Netcheck).await?;
        let region_latency = self
            .control
            .ask(control_runner::RecentRegionLatency)
            .await?;
        let self_node = self.current_self_node().await?;
        let derp_map = self.derp_map().await?;
        let route_check = self.route_check();

        let peers = self
            .peer_tracker
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(peer_tracker::AllPeers)
            .await?;

        let prev = self.prev_suggestion.lock().unwrap().clone();
        let force_rc = std::env::var(routecheck::FORCE_ENV).ok();
        let outcome = suggest_exit_node_from_runtime_state(
            report.preferred_derp,
            &region_latency,
            self_node.as_ref(),
            &peers,
            derp_map.as_deref(),
            route_check.as_deref(),
            force_rc.as_deref(),
            prev.as_ref(),
            allowed,
        );
        *self.prev_suggestion.lock().unwrap() = exit_node_suggest::next_sticky(prev, &outcome);
        Ok(outcome)
    }

    /// List the tailnet peers this node can Taildrop a file *to* (Go LocalAPI `FileTargets`).
    ///
    /// Mirrors the upstream send-path filter (`feature/taildrop` `Extension::FileTargets`): a peer
    /// qualifies when it advertises a reachable peerAPI **and** is either owned by the same user as
    /// this node **or** granted the `https://tailscale.com/cap/file-sharing-target` peer capability
    /// by the packet filter, from any of its addresses (Go `nodeBackend.PeerHasCap`). The whole list is
    /// gated on this node holding the file-sharing capability (control sets it when the admin enables
    /// Taildrop) — absent that, an empty list (fail-closed, not an error, matching how the receive
    /// store returns empty when disabled). Results are sorted by the peer's MagicDNS name.
    ///
    /// Targets are listed regardless of current online state (upstream's `FileTargets` does not gate
    /// on online either; an offline target's send will simply time out). The self node is never
    /// included, and neither is a `tvOS` peer, as in Go. Returns empty before the first netmap.
    pub async fn file_targets(&self) -> Result<Vec<FileTarget>, Error> {
        // Node-level gate: this node must hold the file-sharing capability (Taildrop enabled by the
        // admin). Read it off the self node's cap map, like Go's `hasCapFileSharing()`.
        let Some(self_node) = self.current_self_node().await? else {
            return Ok(Vec::new()); // no netmap yet
        };
        if !self_node.can_share_files() {
            return Ok(Vec::new()); // Taildrop not enabled for the tailnet — fail-closed
        }
        let self_user_id = self_node.user_id;

        let peers = self
            .peer_tracker
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(peer_tracker::AllPeers)
            .await?;

        // Eligibility + ordering live in `build_file_targets` (pure, unit-tested in `status`). The
        // target capability comes from the packet filter's grants, which count for nothing while
        // shields are up or the filter was rejected, as for WhoIs.
        let grants = self.cap_grants_rx.borrow().clone();
        let grants_apply = !self.env.block_incoming && self.invalid_filter_rx.borrow().is_none();
        let self_has_v4 = status::node_ips(&self_node).any(|ip| ip.is_ipv4());
        let self_has_v6 =
            self.env.tailnet_ipv6 && status::node_ips(&self_node).any(|ip| ip.is_ipv6());
        Ok(status::build_file_targets(
            peers,
            self_user_id,
            self_has_v4,
            self_has_v6,
            |peer| {
                grants_apply
                    && status::peer_has_cap(
                        &grants,
                        peer,
                        &self_node,
                        status::PEER_CAPABILITY_FILE_SHARING_TARGET,
                    )
            },
        ))
    }

    /// The stable id of the selected exit node, or `None` if none is selected or the selector matches
    /// no peer in the netmap. It is the route updater's answer (see
    /// [`Status::active_exit_node`](crate::status::Status::active_exit_node)) and says nothing about
    /// reachability: it stays while the peer is expired or advertises no default route, and traffic
    /// for the internet is then dropped.
    pub fn active_exit_node(&self) -> Option<ts_control::StableNodeId> {
        self.active_exit_rx.borrow().clone()
    }

    /// Long-poll one SSH check action on control's Noise channel. Dropping
    /// this future cancels the request (Go ssh/tailssh/tailssh.go:537-547).
    pub async fn fetch_ssh_action(&self, target: &str) -> std::io::Result<(u16, Vec<u8>)> {
        let (reply, result) = tokio::sync::oneshot::channel();
        self.control
            .tell(control_runner::FetchSshAction {
                target: target.to_owned(),
                reply,
            })
            .await
            .map_err(|_| std::io::Error::other("control runner unavailable"))?;
        result.await.map_err(std::io::Error::other)?
    }

    /// Create a client for one SSH check hold. Its requests share one Noise connection
    /// (Go ssh/tailssh/tailssh.go:1339-1374).
    pub async fn ssh_action_client(&self) -> std::io::Result<ts_control::SshActionClient> {
        self.control
            .ask(control_runner::SshActionClient)
            .await
            .map_err(|_| std::io::Error::other("control runner unavailable"))
    }

    /// Request an OIDC ID token from control scoped to `audience` (workload-identity federation).
    ///
    /// Returns the signed JWT, or the token RPC's own [`ts_control::IdTokenError`]. The kameo
    /// delegated-reply send error is flattened: a handler error carries the real `IdTokenError`,
    /// any other send failure (actor shutdown / mailbox closed) is surfaced as
    /// [`ts_control::IdTokenError::NetworkError`].
    pub async fn fetch_id_token(
        &self,
        audience: String,
    ) -> Result<String, ts_control::IdTokenError> {
        self.control
            .ask(control_runner::FetchIdToken { audience })
            .await
            .map_err(flatten_send_err)
    }

    /// Ask control to create a web-client browser-session auth URL for `src` managing this node
    /// (`POST /machine/webclient/init/{src}/to/{dst}`, Go `ipn/ipnlocal/web_client.go:155-207`).
    ///
    /// Fails at once with [`NoSelfNode`](ts_control::WebClientError::NoSelfNode) while the node is
    /// still registering, as Go does without a netmap. Bounds the call by
    /// [`ts_control::WEB_CLIENT_INIT_TIMEOUT`] and cancels the in-flight request if the caller
    /// drops the future.
    pub async fn web_client_init(
        &self,
        src: ts_control::NodeId,
    ) -> Result<ts_control::WebClientAuthResponse, ts_control::WebClientError> {
        let (_cancel_tx, cancel) = tokio::sync::oneshot::channel();
        tokio::time::timeout(
            ts_control::WEB_CLIENT_INIT_TIMEOUT,
            self.control
                .ask(control_runner::WebClientInit { src, cancel }),
        )
        .await
        .map_err(|_| ts_control::WebClientError::Timeout)?
        .map_err(flatten_web_client_send_err)
    }

    /// Submit a client audit log record over Noise (`POST /machine/audit-log`, Go
    /// `controlclient.Direct.sendAuditLog`, `control/controlclient/direct.go:1930-1962`).
    /// Dropping the returned future cancels the in-flight RPC task.
    pub async fn send_audit_log(
        &self,
        action: ts_control::ClientAuditAction,
        details: String,
        timestamp: Option<std::time::SystemTime>,
    ) -> Result<(), ts_control::AuditLogError> {
        let (_cancel_tx, cancel) = tokio::sync::oneshot::channel();
        self.control
            .ask(control_runner::SendAuditLog {
                action,
                details,
                timestamp: timestamp.map(chrono::DateTime::<chrono::Utc>::from),
                cancel,
            })
            .await
            .map_err(|err| match err {
                kameo::error::SendError::HandlerError(e) => e,
                _ => ts_control::AuditLogError::NoNoiseClient,
            })
    }

    /// As [`send_audit_log`](Self::send_audit_log), but nothing is sent if `node_key` is not the key of
    /// this node when the request starts. The result is then the retryable
    /// [`NoNodeKey`](ts_control::AuditLogError::NoNodeKey).
    pub async fn send_audit_log_as(
        &self,
        node_key: ts_keys::NodePublicKey,
        action: ts_control::ClientAuditAction,
        details: String,
        timestamp: Option<std::time::SystemTime>,
    ) -> Result<(), ts_control::AuditLogError> {
        let (_cancel_tx, cancel) = tokio::sync::oneshot::channel();
        self.control
            .ask(control_runner::SendAuditLogAs {
                node_key,
                action,
                details,
                timestamp: timestamp.map(chrono::DateTime::<chrono::Utc>::from),
                cancel,
            })
            .await
            .map_err(|err| match err {
                kameo::error::SendError::HandlerError(e) => e,
                _ => ts_control::AuditLogError::NoNoiseClient,
            })
    }

    /// Wait on control for an existing web-client browser-session auth request `id` to complete
    /// (`POST /machine/webclient/wait/{src}/to/{dst}/{id}`, Go
    /// `ipn/ipnlocal/web_client.go:169-207`).
    ///
    /// Fails at once with [`NoSelfNode`](ts_control::WebClientError::NoSelfNode) while the node is
    /// still registering. Bounds the call by `timeout` (zero
    /// uses [`ts_control::DEFAULT_WEB_CLIENT_WAIT_TIMEOUT`]; values above
    /// [`ts_control::MAX_WEB_CLIENT_WAIT_TIMEOUT`] are clamped) and cancels the in-flight poll if
    /// the caller drops the future.
    pub async fn web_client_wait(
        &self,
        src: ts_control::NodeId,
        id: String,
        timeout: core::time::Duration,
    ) -> Result<ts_control::WebClientAuthResponse, ts_control::WebClientError> {
        let bound = ts_control::clamp_web_client_wait_timeout(timeout);
        let (_cancel_tx, cancel) = tokio::sync::oneshot::channel();
        tokio::time::timeout(
            bound,
            self.control.ask(control_runner::WebClientWait {
                src,
                id,
                timeout: bound,
                cancel,
            }),
        )
        .await
        .map_err(|_| ts_control::WebClientError::Timeout)?
        .map_err(flatten_web_client_send_err)
    }

    /// Submit a login for a registered device. An interactive start may
    /// reuse a recent URL. A plain login always replaces the previous goal. During the first
    /// registration this fails with [`Starting`](control_runner::LoginError::Starting), until control
    /// or Tailnet Lock refused it.
    pub async fn login(
        &self,
        flags: ts_control::LoginFlags,
        resume: bool,
    ) -> Result<control_runner::LoginProgress, control_runner::LoginError> {
        use control_runner::LoginError;

        self.control
            .ask(control_runner::Login { flags, resume })
            .await
            .map_err(|error| match error {
                kameo::error::SendError::HandlerError(error) => error,
                _ => LoginError::Closed,
            })
    }

    /// Log this node out of the tailnet: deregister it by expiring its current node key.
    ///
    /// Forwards to the control runner, which moves to a new epoch and has the control client log
    /// out: the client stops its map poll, drops what it held from before, and re-POSTs
    /// `/machine/register` with a past expiry for the node key control last accepted. Once the
    /// client accepts the logout, the map poll stays stopped whether or not the expiry request
    /// succeeds. If the client's command queue is full, the runner returns
    /// [`ts_control::LogoutError::NetworkError`] at once: the logout was not submitted, the map
    /// poll keeps running, and no expiry request was sent. So an error does not confirm
    /// deregistration, except [`ts_control::LogoutError::CacheClearFailed`]: control expired the
    /// key, but the saved network map is still on disk, and another logout before the shutdown
    /// retries its removal. The caller shuts the runtime down after a logout either way (with
    /// [`graceful_shutdown`](Self::graceful_shutdown)); the logout does not do it, and does not
    /// touch the on-disk node key. The kameo delegated-reply send error is flattened the same way
    /// as `fetch_id_token`: a handler error carries the real [`ts_control::LogoutError`]; any other
    /// send failure (actor shutdown / mailbox closed) is surfaced as
    /// [`ts_control::LogoutError::NetworkError`].
    ///
    /// A logout during the first registration ends it, and expires the start-up node key, which
    /// control may already hold (Go `control/controlclient/auto.go:856-880`).
    pub async fn logout(&self) -> Result<(), ts_control::LogoutError> {
        self.control
            .ask(control_runner::Logout)
            .await
            .map_err(flatten_logout_send_err)
    }

    /// Publish a `TXT` DNS record for this node via control's `/machine/set-dns` (Go
    /// `LocalClient.SetDNS`).
    ///
    /// Forwards to the control runner, which POSTs the record over a fresh Noise channel. The kameo
    /// delegated-reply send error is flattened the same way as `fetch_id_token`:
    /// a handler error carries the real [`ts_control::SetDnsError`]; any other send failure (actor
    /// shutdown / mailbox closed) is surfaced as [`ts_control::SetDnsError::NetworkError`].
    pub async fn set_dns(
        &self,
        name: String,
        value: String,
    ) -> Result<(), ts_control::SetDnsError> {
        self.control
            .ask(control_runner::SetDns { name, value })
            .await
            .map_err(flatten_set_dns_send_err)
    }

    /// Sign `node_key` with this node's network-lock key and submit the signature to control
    /// (Go `tka.sign` Direct case → `/machine/tka/sign`).
    ///
    /// Submits only — the local [`Authority`](ts_tka::Authority) is **not** mutated here; it advances
    /// via the existing verified-sync path. A handler error carries the real [`ts_control::TkaSyncError`];
    /// any other send failure (actor shutdown / mailbox closed) is surfaced as
    /// [`ts_control::TkaSyncError::NetworkError`].
    pub async fn tka_sign(&self, node_key: [u8; 32]) -> Result<(), ts_control::TkaSyncError> {
        self.control
            .ask(control_runner::TkaSign { node_key })
            .await
            .map_err(flatten_tka_send_err)
    }

    /// Disable Tailnet Lock by presenting the `disablement_secret` to control (Go `tka.disable` →
    /// `/machine/tka/disable`), targeting the current authority head.
    ///
    /// Submits only — the local [`Authority`](ts_tka::Authority) is **not** mutated here. A handler
    /// error carries the real [`ts_control::TkaSyncError`] (incl.
    /// [`Unsupported`](ts_control::TkaSyncError::Unsupported) when there is no known TKA head to
    /// disable); any other send failure collapses to
    /// [`NetworkError`](ts_control::TkaSyncError::NetworkError).
    pub async fn tka_disable(
        &self,
        disablement_secret: Vec<u8>,
    ) -> Result<(), ts_control::TkaSyncError> {
        self.control
            .ask(control_runner::TkaDisable { disablement_secret })
            .await
            .map_err(flatten_tka_send_err)
    }

    /// Forcibly disable Tailnet Lock locally and denylist the current authority's StateID so
    /// subsequent syncs refuse to re-bootstrap the same lock (Go `TailnetLockForceLocalDisable`,
    /// `ipn/ipnlocal/tailnet-lock.go:811-835`).
    ///
    /// Publishes the updated `PersistState` on [`watch_key_state`](Self::watch_key_state), removes
    /// the stored chain, and clears enforcement. Returns an `io::ErrorKind::NotFound` error when
    /// no verified lock is active.
    pub async fn tka_force_local_disable(&self) -> Result<(), std::io::Error> {
        self.control
            .ask(control_runner::TkaForceLocalDisable)
            .await
            .map_err(|e| match e {
                kameo::error::SendError::HandlerError(io) => io,
                other => std::io::Error::other(other.to_string()),
            })
    }

    /// Initialize Tailnet Lock with this node as the sole initial trusted key, gated by
    /// `disablement_secret` (Go `tka` init → `/machine/tka/init/{begin,finish}`).
    ///
    /// Submits only — does not seed the local [`Authority`](ts_tka::Authority); the node picks up the
    /// new lock via the existing verified netmap-sync. A handler error carries the real
    /// [`ts_control::TkaSyncError`] ([`Unsupported`](ts_control::TkaSyncError::Unsupported) if
    /// control needs other nodes re-signed — the single-node "lock yourself in" subset only); any
    /// other send failure collapses to [`NetworkError`](ts_control::TkaSyncError::NetworkError).
    pub async fn tka_init(
        &self,
        disablement_secret: Vec<u8>,
    ) -> Result<(), ts_control::TkaSyncError> {
        self.control
            .ask(control_runner::TkaInit { disablement_secret })
            .await
            .map_err(flatten_tka_send_err)
    }

    /// Initialize Tailnet Lock with custom `trusted_keys`, `disablement_values`, and optional
    /// `support_disablement`, signing all nodes control returns in `NeedSignatures` (Go
    /// `LocalBackend.TailnetLockInit`).
    pub async fn tka_init_with_keys(
        &self,
        trusted_keys: Vec<ts_tka::AumKey>,
        disablement_values: Vec<Vec<u8>>,
        support_disablement: Vec<u8>,
    ) -> Result<(), TkaWriteError> {
        self.control
            .ask(control_runner::TkaInitWithKeys {
                trusted_keys,
                disablement_values,
                support_disablement,
            })
            .await
            .map_err(flatten_tka_write_err)
    }

    /// Sign `node_key` with optional `rotation_pubkey` and submit to control (Go
    /// `LocalBackend.TailnetLockSign`).
    pub async fn tka_sign_with_rotation(
        &self,
        node_key: [u8; 32],
        rotation_pubkey: Vec<u8>,
    ) -> Result<(), TkaWriteError> {
        self.control
            .ask(control_runner::TkaSignWithRotation {
                node_key,
                rotation_pubkey,
            })
            .await
            .map_err(flatten_tka_write_err)
    }

    /// Add and/or remove trusted keys in Tailnet Lock (Go `LocalBackend.TailnetLockModify`).
    pub async fn tka_modify(
        &self,
        add_keys: Vec<ts_tka::AumKey>,
        remove_key_ids: Vec<Vec<u8>>,
    ) -> Result<(), TkaWriteError> {
        self.control
            .ask(control_runner::TkaModify {
                add_keys,
                remove_key_ids,
            })
            .await
            .map_err(flatten_tka_write_err)
    }

    /// Query control for signatures affected by removing `key_id` and verify them against the
    /// local authority (Go `LocalBackend.TailnetLockAffectedSigs`).
    pub async fn tka_affected_sigs(&self, key_id: Vec<u8>) -> Result<Vec<Vec<u8>>, TkaWriteError> {
        self.control
            .ask(control_runner::TkaAffectedSigs { key_id })
            .await
            .map_err(flatten_tka_write_err)
    }

    /// Wrap `preauth_key` with a Tailnet Lock credential signature signed by `tka_key` (Go
    /// `LocalBackend.TailnetLockWrapPreauthKey`).
    pub async fn tka_wrap_preauth_key(
        &self,
        preauth_key: String,
        tka_key: ts_keys::NetworkLockPrivateKey,
    ) -> Result<String, TkaWriteError> {
        self.control
            .ask(control_runner::TkaWrapPreauthKey {
                preauth_key,
                tka_key,
            })
            .await
            .map_err(flatten_tka_write_err)
    }

    /// Wrap `preauth_key` with a fresh ephemeral TKA key and add that key to the authority (Go
    /// `tailscale lock sign <auth-key>`).
    pub async fn tka_sign_auth_key(&self, preauth_key: String) -> Result<String, TkaWriteError> {
        self.control
            .ask(control_runner::TkaSignAuthKey { preauth_key })
            .await
            .map_err(flatten_tka_write_err)
    }

    /// Generate and sign a retroactive-revocation recovery AUM (Go
    /// `LocalBackend.TailnetLockGenerateRecoveryAUM`).
    pub async fn tka_generate_recovery_aum(
        &self,
        remove_key_ids: Vec<Vec<u8>>,
        fork_from: Option<ts_tka::AumHash>,
    ) -> Result<Vec<u8>, TkaWriteError> {
        self.control
            .ask(control_runner::TkaGenerateRecoveryAum {
                remove_key_ids,
                fork_from,
            })
            .await
            .map_err(flatten_tka_write_err)
    }

    /// Co-sign an existing recovery AUM with this node's network-lock key (Go
    /// `LocalBackend.TailnetLockCosignRecoveryAUM`).
    pub async fn tka_cosign_recovery_aum(
        &self,
        recovery_aum: Vec<u8>,
    ) -> Result<Vec<u8>, TkaWriteError> {
        self.control
            .ask(control_runner::TkaCosignRecoveryAum { recovery_aum })
            .await
            .map_err(flatten_tka_write_err)
    }

    /// Submit a co-signed recovery AUM to control (Go `LocalBackend.TailnetLockSubmitRecoveryAUM`).
    pub async fn tka_submit_recovery_aum(
        &self,
        recovery_aum: Vec<u8>,
    ) -> Result<(), TkaWriteError> {
        self.control
            .ask(control_runner::TkaSubmitRecoveryAum { recovery_aum })
            .await
            .map_err(flatten_tka_write_err)
    }

    /// Read up to `limit` entries of the Tailnet-Lock update-chain log, head-first (Go
    /// `NetworkLockLog`). A **pure local read** of the synced AUM chain — no control round-trip — so
    /// the only failure is a kameo send error (actor gone / mailbox), surfaced as a coarse [`Error`]
    /// like the other local-read paths (`status`/`tka_status`), not a [`ts_control::TkaSyncError`].
    /// Returns an empty `Vec` when no lock is synced.
    pub async fn tka_log(&self, limit: usize) -> Result<Vec<TkaLogEntry>, Error> {
        self.control
            .ask(control_runner::TkaLog { limit })
            .await
            .map_err(Error::from)
    }

    /// Issue a real Let's Encrypt certificate for this node's MagicDNS `name` (`acme` feature).
    ///
    /// Mirrors `fetch_id_token`: forwards to the control runner, which runs
    /// the client-side ACME DNS-01 flow on a spawned task and publishes the challenge TXT via the
    /// node's set-dns RPC. The kameo delegated-reply send error is flattened — a handler error
    /// carries the real [`ts_control::CertError`]; any other send failure (actor shutdown / mailbox
    /// closed) is surfaced as a [`ts_control::CertError::Io`]. SaaS-only: a self-hosted control
    /// plane 501s on set-dns.
    #[cfg(feature = "acme")]
    pub async fn get_certificate(
        &self,
        name: String,
    ) -> Result<ts_control::tls::CertifiedKey, ts_control::CertError> {
        self.control
            .ask(control_runner::GetCertificate { name })
            .await
            .map_err(flatten_cert_send_err)
    }

    /// Issue (or reuse from cache) a real Let's Encrypt certificate for this node's MagicDNS
    /// `name` and return a dynamic [`ts_control::DomainCertResolver`] backed by the shared
    /// [`ts_control::CertCache`]. Every TLS handshake resolves the latest cached certificate, so
    /// background renewals take effect on new connections without restarting the listener. `acme`
    /// feature.
    #[cfg(feature = "acme")]
    pub async fn listen_tls_resolver(
        &self,
        name: String,
    ) -> Result<std::sync::Arc<ts_control::DomainCertResolver>, ts_control::CertError> {
        self.control
            .ask(control_runner::ListenTlsResolver { name })
            .await
            .map_err(flatten_cert_send_err)
    }

    /// Issue (or reuse from cache) a real Let's Encrypt certificate for this node's MagicDNS
    /// `name` and return the **PEM pair** `(cert_chain_pem, key_pem)` — the analog of Go's
    /// `LocalClient.CertPairWithValidity`, for writing the daemon's on-disk `.crt` + `.key`
    /// (`tnet cert`). `acme` feature.
    ///
    /// Honors `min_validity` matching Go `feature/acme/cert.go:175-181`: returns the cached PEM
    /// pair when it has at least `min_validity` remaining, or renews synchronously when remaining
    /// validity is shorter. The second element is the **leaf private key** PEM; it is never logged
    /// anywhere on this path.
    ///
    /// Mirrors [`get_certificate`](Self::get_certificate)'s error handling: the kameo
    /// delegated-reply send error is flattened — a handler error carries the real
    /// [`ts_control::CertError`]; any other send failure (actor shutdown / mailbox closed) collapses
    /// to a [`ts_control::CertError::Io`]. SaaS-only: a self-hosted control plane 501s on set-dns.
    #[cfg(feature = "acme")]
    pub async fn cert_pair(
        &self,
        name: String,
        min_validity: Option<Duration>,
    ) -> Result<(String, String), ts_control::CertError> {
        self.control
            .ask(control_runner::GetCertPair { name, min_validity })
            .await
            .map_err(flatten_cert_send_err)
    }

    /// Resolve which node owns a tailnet source address.
    ///
    /// Maps the IP of `addr` to its owning node, a peer or this node itself. Mirrors tsnet's
    /// `LocalClient::WhoIs`. Returns `None` if no node holds that tailnet IP.
    ///
    /// When no node holds the IP and the port is not 0, `addr` is looked up as the local end of a
    /// connection that Serve is forwarding to a local backend, and the answer is the peer it is
    /// forwarded for (Go `ProxyMapper().WhoIsIPPort`, `ipn/ipnlocal/local.go:1816-1843`). TCP is
    /// tried first, then UDP. An address that matches nothing takes up to 360 ms to answer, as in
    /// Go, because a backend can ask before the forward is registered.
    ///
    /// If the backend is not on a loopback address, for example at a LAN address of this host, the
    /// `ip:port` it sees is one that a peer can also send from: the exit node in use, or a subnet
    /// router whose accepted routes cover it. A connection of that peer then gets the name of the one
    /// that the forward is for. Give no rights by this lookup there, or use a loopback address.
    ///
    /// The other way round, that peer gets the same name in an app that accepts tailnet connections
    /// itself and looks up their source here. So pass port 0 for a connection that your own tailnet
    /// listener accepted: then the forwards are not looked at.
    ///
    /// The returned [`WhoIs`] additionally carries the **flow-scoped** peer-capability grants
    /// ([`WhoIs::cap_map`], Go `apitype.WhoIsResponse.CapMap`): the caps control's packet-filter
    /// application rules authorize for traffic from the looked-up node (the flow source) to THIS
    /// node (the destination), as Go's `PeerCaps` computes them. The first address of the
    /// looked-up node determines the source IP, even for a query using its other address.
    /// Empty when no grant matches, this node lacks that address family, shields are up, or
    /// the packet filter was rejected. Node attributes are in [`WhoIs::capabilities`].
    pub async fn whois(&self, addr: core::net::SocketAddr) -> Result<Option<WhoIs>, Error> {
        self.whois_any(None, addr).await
    }

    /// Like [`whois`](Self::whois), for a connection of the protocol `proto`: a TCP connection never
    /// answers for a UDP socket on the same port (Go `LocalClient.WhoIsProto`). An address that
    /// matches nothing takes up to 180 ms.
    pub async fn whois_proto(
        &self,
        proto: WhoIsProto,
        addr: core::net::SocketAddr,
    ) -> Result<Option<WhoIs>, Error> {
        self.whois_any(Some(proto), addr).await
    }

    /// Ask the peer tracker for a node by name, address, route or key. A lookup that comes before
    /// the first netmap waits for it. It fails with [`ErrorKind::RegistrationRefused`] while control
    /// refuses this node's credentials, because no netmap can come then.
    pub async fn lookup<M>(
        &self,
        lookup: M,
    ) -> Result<<<PeerTracker as kameo::message::Message<M>>::Reply as kameo::Reply>::Ok, Error>
    where
        M: Send + 'static,
        PeerTracker: kameo::message::Message<M>,
    {
        let tracker = self.peer_tracker.upgrade().ok_or(Error {
            kind: ErrorKind::ActorGone,
            target_actor: None,
            message_ty: None,
        })?;
        peer_tracker::lookup(&tracker, self.state_rx.clone(), lookup).await
    }

    async fn whois_any(
        &self,
        proto: Option<WhoIsProto>,
        addr: core::net::SocketAddr,
    ) -> Result<Option<WhoIs>, Error> {
        let whois = self
            .proxy_map
            .whois(|whois| self.lookup(whois), proto, addr)
            .await?;
        self.with_cap_map(whois).await
    }

    /// Resolve which node, a peer or this node itself, holds node key `key` (Go
    /// `LocalClient.WhoIsNodeKey`, `client/local/local.go:384`; LocalAPI `whois?addr=nodekey:…`,
    /// `ipn/localapi/localapi.go:568-575`). The answer has the same shape as
    /// [`whois`](Self::whois), flow-scoped [`WhoIs::cap_map`] included. `None` if no node in the
    /// current map holds the key.
    pub async fn whois_node_key(
        &self,
        key: ts_keys::NodePublicKey,
    ) -> Result<Option<WhoIs>, Error> {
        let whois = self.lookup(peer_tracker::WhoisNodeKey { key }).await?;
        self.with_cap_map(whois).await
    }

    /// Fill a WhoIs answer's flow-scoped grants, as Go's LocalAPI whois does for every lookup
    /// (`ipn/localapi/localapi.go:601-620`).
    async fn with_cap_map(&self, whois: Option<WhoIs>) -> Result<Option<WhoIs>, Error> {
        let Some(mut whois) = whois else {
            return Ok(None);
        };

        // With shields up or a refused filter nobody has a grant: Go installs a filter with no
        // grants in both cases (ipn/ipnlocal/local.go:3636-3639,3719-3726). So does the
        // updater (`PacketfilterUpdater::effective_cap_grants`).
        if !self.env.block_incoming
            && let Some(self_node) = self.current_self_node().await?
            && self.invalid_filter_rx.borrow().is_none()
        {
            let grants = self.cap_grants_rx.borrow();
            whois.cap_map = status::whois_cap_map(&grants, &whois.node, &self_node);
        }

        Ok(Some(whois))
    }

    /// The current direct-path status to the peer holding tailnet IP `dst`: its confirmed direct UDP
    /// endpoint and that path's last-measured RTT, or `None` when there is no trusted direct address
    /// right now (the peer sends over a confirmed peer relay or DERP, is unknown, or has no disco
    /// key).
    ///
    /// The latency is the RTT of the most recent disco ping/pong that confirmed the path — a live
    /// snapshot up to one probe interval stale, NOT a fresh on-demand round-trip (that is a separate,
    /// heavier capability). Mirrors the direct-path latency Go surfaces for `ipnstate.PeerStatus`.
    pub async fn direct_path(
        &self,
        dst: core::net::IpAddr,
    ) -> Result<Option<(core::net::SocketAddr, Duration)>, Error> {
        // Resolve the tailnet IP to its node, then to its disco key. No node / no disco key ⇒ no
        // direct path is possible (a peer with no disco key can only be reached via DERP).
        let Some(node) = self
            .lookup(peer_tracker::PeerByTailnetIp { ip: dst })
            .await?
        else {
            return Ok(None);
        };
        let Some(disco) = node.disco_key else {
            return Ok(None);
        };

        self.direct
            .ask(direct::DirectPathLatency { disco })
            .await
            .map_err(Into::into)
    }

    /// Whether this node uses its tailnet IPv6 address: always in TUN mode, and with
    /// `Config::enable_ipv6` in netstack mode.
    pub fn tailnet_ipv6(&self) -> bool {
        self.env.tailnet_ipv6
    }

    /// Ping `dst` using any Tailscale ping type (`Disco`, `Tsmp`, `Icmp`, `PeerApi`), matching Go's
    /// `LocalBackend.Ping` (`ipn/ipnlocal/local.go:5046-5081`).
    ///
    /// Returns `Ok(PingResult)` (with [`PingResult::err`](ts_control::PingResult::err) set for
    /// target-level answers like local IP, unknown peer, expired key, or PeerAPI HTTP failures),
    /// or a [`PingError`] when the ping fails before a result can be produced. `timeout` bounds the
    /// whole call.
    pub async fn ping(
        &self,
        dst: core::net::IpAddr,
        ping_type: ts_control::PingType,
        timeout: Duration,
    ) -> Result<ts_control::PingResult, PingError> {
        let mut shutdown = self.env.shutdown.clone();
        // A year is as good as no limit here, and `now` plus a year fits the clock.
        let timeout = timeout.min(Duration::from_secs(365 * 24 * 3600));
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopping| *stopping) => Err(PingError::Cancelled),
            res = self.ping_until(dst, ping_type, tokio::time::Instant::now() + timeout) => res,
        }
    }

    async fn ping_until(
        &self,
        dst: core::net::IpAddr,
        ping_type: ts_control::PingType,
        deadline: tokio::time::Instant,
    ) -> Result<ts_control::PingResult, PingError> {
        // Tells a node without a netmap from a control runner that is too busy to answer.
        let no_map = std::sync::atomic::AtomicBool::new(false);
        let up = async {
            let mut self_node = self.control.ask(control_runner::WatchSelfNode).await.ok()?;
            no_map.store(true, std::sync::atomic::Ordering::Relaxed);
            self_node.wait_for(Option::is_some).await.ok()?;
            Some(self_node)
        };
        let mut self_node = match tokio::time::timeout_at(deadline, up).await {
            Ok(Some(self_node)) => self_node,
            Ok(None) => return Err(PingError::Cancelled),
            Err(_) if no_map.load(std::sync::atomic::Ordering::Relaxed) => {
                return Err(PingError::NotRunning);
            }
            Err(_) => return Err(PingError::Timeout),
        };
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        // The cell closes when the control runner stops, and the rest of the node with it.
        let stopped = async { while self_node.changed().await.is_ok() {} };
        let pinger = self.pinger();
        tokio::select! {
            biased;
            () = stopped => Err(PingError::Cancelled),
            // An actor that stops under the ping gives a reason of its own.
            res = pinger.ping_with_timeout(dst, ping_type, left) => match res {
                Err(_) if *self.shutdown.borrow() => Err(PingError::Cancelled),
                res => res,
            },
        }
    }

    /// A pinger over this runtime's actors.
    fn pinger(&self) -> control_pinger::ControlPinger {
        let control = Arc::new(std::sync::OnceLock::new());
        drop(control.set(self.control.downgrade()));
        control_pinger::ControlPinger {
            peer_tracker: self.peer_tracker.clone(),
            dataplane: self.dataplane.downgrade(),
            direct: self.direct.downgrade(),
            multiderp: self.multiderp.downgrade(),
            netstack: self.netstack.clone(),
            control,
            enable_ipv6: self.env.tailnet_ipv6,
            tun_iface: self.env.tun_iface.subscribe(),
            #[cfg(test)]
            test_self_node: None,
        }
    }

    /// [`ping`](Self::ping) `dst` with an ICMP echo and return the round-trip time. Every answer
    /// that is not a reply is an error with its reason.
    pub async fn ping_icmp(
        &self,
        dst: core::net::IpAddr,
        timeout: Duration,
    ) -> Result<Duration, PingError> {
        if dst.is_ipv6() && !self.env.tailnet_ipv6 {
            return Err(PingError::Ipv6Unsupported);
        }
        let res = self.ping(dst, ts_control::PingType::Icmp, timeout).await?;
        control_pinger::echo_latency(dst, res)
    }

    /// Send a disco ping to the peer holding tailnet IP `dst` **now** and await the pong, returning
    /// the fresh round-trip latency and the endpoint that answered, or `None` if no pong arrives
    /// within `timeout` (or the peer is unknown / has no disco key / no candidate path). This is the
    /// true on-demand `PingType::Disco` (Go `tailscale ping`), as opposed to
    /// [`direct_path`](Self::direct_path) which reports the last periodic probe's RTT.
    ///
    /// The ping round-trip is awaited OFF the direct manager's mailbox (we take a `MagicSock` handle
    /// and await on it directly), so a slow/timing-out ping never blocks the actor.
    pub async fn ping_disco(
        &self,
        dst: core::net::IpAddr,
        timeout: Duration,
    ) -> Result<Option<(core::net::SocketAddr, Duration)>, Error> {
        // Caller timeout covers the whole call including self/peer/route lookups.
        let (control, dataplane) = (self.control.downgrade(), self.dataplane.downgrade());
        let ping = ping_disco(
            &control,
            &self.peer_tracker,
            &dataplane,
            &self.direct,
            dst,
            timeout,
        );
        match self.until_stop(tokio::time::timeout(timeout, ping)).await {
            Some(Ok(res)) => res,
            Some(Err(_)) => Ok(None),
            None => Err(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            }),
        }
    }

    /// The cached route-reachability report for routers that share a prefix (Go
    /// `routecheck.Client.Report`, LocalAPI `routecheck`, `feature/routecheck/localapi.go`).
    /// `None` until a report exists: the background refresh makes one only while control enables
    /// routecheck, and [`route_check_probe`](Self::route_check_probe) makes one on demand.
    pub fn route_check(&self) -> Option<Arc<routecheck::RouteCheckReport>> {
        self.route_check.report()
    }

    /// Probe every router of every prefix that more than one peer routes, cache the report and
    /// return it (Go `routecheck.Client.Refresh`, LocalAPI `routecheck?probe=true`). `timeout`
    /// bounds each disco ping (default 5 s, clamped to 60 s as Go does). A newer cached report
    /// wins over this one, as in Go. `Ok(None)` before a netmap, or when this node has no tailnet
    /// address.
    pub async fn route_check_probe(
        &self,
        timeout: Option<Duration>,
    ) -> Result<Option<Arc<routecheck::RouteCheckReport>>, Error> {
        let timeout = routecheck::clamp_timeout(timeout);
        // The current value: `SelfNode` would wait for the first netmap.
        let self_node = self.control.ask(control_runner::WatchSelfNode).await?;
        let Some(self_node) = self_node.borrow().clone() else {
            return Ok(None);
        };
        let peers = self
            .peer_tracker
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(peer_tracker::AllPeers)
            .await?;
        let pinger = self.pinger();
        let report =
            routecheck::probe(&self_node, &peers, |ip| pinger.clone().answers(ip, timeout)).await;
        Ok(report.map(|r| self.route_check.store(r)))
    }

    /// Change the selected exit node at runtime (the equivalent of Go `tsnet`'s
    /// `LocalClient.EditPrefs(ExitNodeID/ExitNodeIP)`), without recreating the device.
    ///
    /// Updates the live exit-node selector, then asks the peer tracker to re-broadcast the current
    /// peer set so the route updater and source filter re-resolve the new selector immediately.
    /// `None` clears the exit node (internet-bound traffic is then dropped, fail-closed, unless this
    /// node egresses directly). The selection is re-resolved against the live peer set, so passing a
    /// selector for a peer not yet in the netmap simply takes effect once that peer appears.
    pub async fn set_exit_node(
        &self,
        selector: Option<ts_control::ExitNodeSelector>,
    ) -> Result<(), Error> {
        let _lock = self.exit_node_lock.lock().await;
        let previous = self.exit_node_tx.borrow().clone();
        #[cfg(feature = "tun")]
        let tun = self.tun.as_ref().and_then(WeakActorRef::upgrade);
        // In TUN mode the actor selects a new exit node, once the host has its routes.
        #[cfg(feature = "tun")]
        let candidate = selector.clone().filter(|_| tun.is_some()).map(|selector| {
            let exit_node = self.exit_node_tx.clone();
            let resolved = self.env.resolved_exit_node.clone();
            Arc::new(env::ExitNodeCandidate::new(selector, exit_node, resolved))
        });
        #[cfg(feature = "tun")]
        let select_now = candidate.is_none();
        #[cfg(not(feature = "tun"))]
        let select_now = true;

        // Restore `previous` synchronously if this future returns an error or is dropped while
        // awaiting (e.g. a caller timeout). Declared after `_lock` so Rust drops it before
        // releasing `exit_node_lock`. A task then brings the peers and the host in line. It waits
        // for a full mailbox, and both actors read the selection only when they get to it. The peers
        // come first: until then the overlay router can send to the exit node that was given up.
        struct RollbackOnDrop<'a> {
            runtime: &'a Runtime,
            previous: Option<ts_control::ExitNodeSelector>,
            #[cfg(feature = "tun")]
            candidate: Option<Arc<env::ExitNodeCandidate>>,
            committed: bool,
        }
        impl Drop for RollbackOnDrop<'_> {
            fn drop(&mut self) {
                if self.committed {
                    return;
                }
                let runtime = self.runtime;
                let previous = self.previous.take();
                #[cfg(feature = "tun")]
                match &self.candidate {
                    Some(candidate) => candidate.give_up(previous),
                    None => runtime.select_exit_node(previous),
                }
                #[cfg(not(feature = "tun"))]
                runtime.select_exit_node(previous);
                let peer_tracker = runtime.peer_tracker.clone();
                #[cfg(feature = "tun")]
                let tun = runtime.tun.clone();
                runtime.tokio.spawn(async move {
                    if let Some(tracker) = peer_tracker.upgrade()
                        && let Err(err) = tracker.ask(peer_tracker::RepublishState).await
                    {
                        tracing::warn!(
                            %err,
                            "failed to republish peer state after exit-node rollback"
                        );
                    }
                    #[cfg(feature = "tun")]
                    if let Some(tun) = tun.as_ref().and_then(WeakActorRef::upgrade) {
                        // The actor logs a failure and tries again.
                        drop(tun.ask(tun_actor::ApplyHostRoutesNow::default()).await);
                    }
                });
            }
        }
        let mut rollback = RollbackOnDrop {
            runtime: self,
            previous,
            #[cfg(feature = "tun")]
            candidate: candidate.clone(),
            committed: false,
        };
        if select_now {
            self.select_exit_node(selector.clone());
        }

        // In TUN mode, when selecting an exit node, verify the host actually has exit routes in
        // place before returning Ok; if not, `rollback` restores the previous selector and we
        // return `HostRoutesFailed`. When clearing an exit node, still apply synchronously so
        // `exit_routes_installed` is cleared before a subsequent selection, without failing clear.
        #[cfg(feature = "tun")]
        if let Some(tun) = tun {
            let applied = tun.ask(tun_actor::ApplyHostRoutesNow { candidate }).await;
            if selector.is_some()
                && let Err(e) = applied
            {
                drop(rollback);
                return Err(match e {
                    kameo::error::SendError::HandlerError(inner) => inner,
                    other => other.into(),
                });
            }
        }

        // Trigger an immediate re-resolution: the route updater (outbound routes + DoH delegation)
        // and the source filter (inbound validation) both recompute on an `Arc<PeerState>`, so a
        // re-broadcast applies the new exit without waiting for the next netmap update.
        self.peer_tracker
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(peer_tracker::RepublishState)
            .await
            .map_err(Into::<Error>::into)?;

        rollback.committed = true;
        Ok(())
    }

    /// Update the live cell that every reader borrows from.
    fn select_exit_node(&self, to: Option<ts_control::ExitNodeSelector>) {
        self.exit_node_tx.send_if_modified(|selected| {
            env::change_exit_node(selected, &self.env.resolved_exit_node, to)
        });
    }

    /// The currently-selected exit node, or `None` if none is selected.
    pub fn exit_node(&self) -> Option<ts_control::ExitNodeSelector> {
        self.env.exit_node()
    }

    /// Toggle whether this node accepts peer-advertised subnet routes at runtime (the equivalent of
    /// Go `tsnet`'s `LocalClient.EditPrefs(RouteAll)` / `tailscale set --accept-routes`), without
    /// recreating the device.
    ///
    /// `accept-routes` is a purely **local** preference — unlike advertised routes it is never
    /// reported to control (no `Hostinfo` / MapRequest side), so this only re-runs the local
    /// route/source-filter recompute, mirroring [`set_exit_node`](Self::set_exit_node) rather than
    /// [`set_advertise_routes`](Self::set_advertise_routes). Updates the live cell, then asks the peer
    /// tracker to re-broadcast the current peer set so the route updater (outbound routes) and the
    /// source filter (inbound validation) re-filter against the new value immediately: turning it on
    /// installs newly-accepted subnet routes (and widens the source filter to match); turning it off
    /// removes them from BOTH in lock-step (never accepting a source for a route no longer installed).
    /// Self routes and the exit-node default `/0` are unaffected (the latter is gated by the exit-node
    /// selection, not this flag).
    ///
    /// In TUN transport mode the host routing table is also re-steered live: the `RepublishState`
    /// kicked below re-broadcasts the peer set to the `TunActor`, whose `PeerState` handler re-reads
    /// `accept_routes` (and the exit selection) from `Env` and re-applies the host routes — so the
    /// toggle takes effect without rebuilding the device (the apply is an idempotent add-new/
    /// remove-gone diff). The exit-node default `/0` is still keyed on the exit selection, not this flag.
    pub async fn set_accept_routes(&self, accept: bool) -> Result<(), Error> {
        // Update the live cell every reader borrows from (same primitive/rationale as set_exit_node).
        self.accept_routes_tx.send_replace(accept);

        // Trigger an immediate re-filter: the route updater and source filter both recompute on an
        // `Arc<PeerState>`, so a re-broadcast applies the new preference without waiting for the next
        // netmap update. Both re-read the same live cell, so the outbound route set and the inbound
        // source filter stay coupled (the anti-leak invariant).
        self.peer_tracker
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(peer_tracker::RepublishState)
            .await
            .map_err(Into::into)
    }

    /// Whether this node currently accepts peer-advertised subnet routes (`--accept-routes`).
    pub fn accept_routes(&self) -> bool {
        self.env.accept_routes()
    }

    /// Set the host resolver for new exit-node DNS flows and peerAPI DoH requests.
    pub fn set_exit_node_dns(&self, resolver: Option<core::net::SocketAddr>) {
        self.exit_node_dns_tx.send_replace(resolver);
    }

    /// Publish the Linux firewall settings as a single route change. As with
    /// LAN access, host programming follows asynchronously on the TUN actor. Dropping the call does
    /// not take the settings back: they apply with the next route change.
    pub async fn set_linux_netfilter(
        &self,
        prefs: ts_control::LinuxNetfilter,
    ) -> Result<(), Error> {
        let tracker = self.peer_tracker.upgrade().ok_or(Error {
            kind: ErrorKind::ActorGone,
            target_actor: None,
            message_ty: None,
        })?;
        let previous = self.linux_netfilter_tx.send_replace(prefs);
        let result = tracker
            .ask(peer_tracker::RepublishState)
            .await
            .map_err(Into::into);
        if result.is_err() {
            self.linux_netfilter_tx.send_if_modified(|current| {
                if *current != prefs {
                    return false;
                }
                *current = previous;
                true
            });
        }
        result
    }

    /// The requested firewall settings, independent of host apply success.
    pub fn linux_netfilter(&self) -> ts_control::LinuxNetfilter {
        *self.env.linux_netfilter_rx.borrow()
    }

    /// Toggle whether local LAN subnets stay reachable directly while an exit node is configured
    /// (`--exit-node-allow-lan-access` / Go `Prefs.ExitNodeAllowLANAccess`,
    /// `ipn/ipnlocal/local.go:6978-6997`), without recreating the device.
    ///
    /// `Ok` means the preference is stored and the peer state was republished to the actors
    /// that apply it; an error means the republish failed and the previous preference is kept. It
    /// does not confirm the host routes: in TUN mode the TUN actor applies them afterwards. If the
    /// host refuses a required route, it logs the error, keeps the previous host routes, and tries
    /// again on the next update, as on every other route change. Individual LAN routes
    /// (`allow = false`) and Linux throw routes (`allow = true`) are best effort: if the host
    /// refuses one, it is logged and skipped without failing the rest of the apply, so a refused
    /// LAN route leaves that subnet local.
    pub async fn set_exit_node_allow_lan_access(&self, allow: bool) -> Result<(), Error> {
        let peer_tracker = self.peer_tracker.upgrade().ok_or(Error {
            kind: ErrorKind::ActorGone,
            target_actor: None,
            message_ty: None,
        })?;
        let previous = self.exit_node_allow_lan_access_tx.send_replace(allow);
        let result = peer_tracker
            .ask(peer_tracker::RepublishState)
            .await
            .map_err(Into::into);
        if result.is_err() {
            self.exit_node_allow_lan_access_tx.send_replace(previous);
        }
        result
    }

    /// The LAN-access preference last set (see [`Self::set_exit_node_allow_lan_access`]). It
    /// reports the preference, not whether the host routes currently match it.
    pub fn exit_node_allow_lan_access(&self) -> bool {
        self.env.exit_node_allow_lan_access()
    }

    /// Toggle whether this node accepts the tailnet's DNS configuration at runtime (the equivalent of
    /// Go `tsnet`'s `LocalClient.EditPrefs(CorpDNS)` / `tailscale set --accept-dns`), without
    /// recreating the device.
    ///
    /// Like [`set_accept_routes`](Self::set_accept_routes), `accept-dns` is a purely **local**
    /// preference — it is never reported to control (no `Hostinfo` / MapRequest side), so this only
    /// re-runs the local MagicDNS view rebuild. Updates the live cell, then asks the peer tracker to
    /// re-broadcast the current peer set; the resulting `PeerState` rebuild re-applies the gate on the
    /// MagicDNS responder (and the peerAPI DoH server that shares its view). When `false`, the
    /// responder ignores the control-pushed DNS config and answers every query `REFUSED`, mirroring Go
    /// applying an empty `dns.Config` when `CorpDNS` is off; flipping it back to `true` restores
    /// serving from the still-current config (the real config is never destroyed — only gated at the
    /// read site), so the OFF→ON restore is automatic.
    pub async fn set_accept_dns(&self, accept: bool) -> Result<(), Error> {
        // Update the live cell every reader borrows from (same primitive/rationale as set_accept_routes).
        self.accept_dns_tx.send_replace(accept);

        // Trigger an immediate view rebuild: the MagicDNS responder re-reads `Env::accept_dns()` when
        // it handles a `PeerState`, so a re-broadcast re-applies the gate on both the netstack
        // responder and the peerAPI DoH server (which share the view) without waiting for the next
        // control/peer update. Mirrors `set_accept_routes`'s republish.
        self.peer_tracker
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(peer_tracker::RepublishState)
            .await
            .map_err(Into::into)
    }

    /// Whether this node currently accepts the tailnet's DNS configuration (`--accept-dns` / `CorpDNS`).
    pub fn accept_dns(&self) -> bool {
        self.env.accept_dns()
    }

    /// Change the set of subnet routes this node advertises at runtime (Go `tailscale set
    /// --advertise-routes`). Applies BOTH halves together so the wire and the data path agree:
    ///
    /// 1. **Wire** — re-advertise `Hostinfo.RoutableIPs` to control on the live map-poll connection
    ///    (so control grants the node the subnet-router role for exactly these prefixes).
    /// 2. **Local** — swap the forwarder's accept/dial route table (so the node actually forwards the
    ///    prefixes it advertises). Open flows that no route covers any more end.
    ///
    /// `routes` goes through [`ts_control::filter_advertise_routes`], which removes duplicates and the
    /// prefixes that the forwarder always refuses, so the wire
    /// and forwarder are fed the identical final set. This sets the explicit subnet prefixes only; it
    /// does NOT touch the exit-node `0.0.0.0/0` advertisement (a separate concern).
    ///
    /// On an App Connector this also forgets the addresses learned from DNS answers, as in Go; the
    /// routes from control stay. Peers' next lookups bring the addresses back.
    pub async fn set_advertise_routes(&self, routes: Vec<ipnet::IpNet>) -> Result<(), Error> {
        let _ordered = self.advertise_apply.lock().await;
        // Go `ipn/ipnlocal/local.go:5521-5534` (`MaybeClearAppConnector`).
        if let Some(connector) = &self.app_connector {
            connector.forget_learned();
        }
        // Update the explicit-subnet part of the live preference, keep the exit-node flag, and
        // re-send the composed set. Composes with `set_advertise_exit_node` (neither clobbers the
        // other's contribution to `Hostinfo.RoutableIPs`).
        self.advertise
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .routes = routes;
        self.apply_advertised_routes().await
    }

    /// Advertise (or stop advertising) this node as an **exit node** — the `0.0.0.0/0` + `::/0`
    /// default-route pair (Go `tailscale set --advertise-exit-node`). Composes with
    /// [`set_advertise_routes`](Self::set_advertise_routes): toggling the exit node re-sends the
    /// explicit subnet routes plus (when `enable`) the default-route pair, so the two preferences are
    /// independent. Like `set_advertise_routes`, this both re-advertises `Hostinfo.RoutableIPs` to
    /// control AND updates the forwarder's accept/dial set, applied together. Control still gates
    /// whether the advertised exit node is actually *usable* by peers (this only advertises it).
    pub async fn set_advertise_exit_node(&self, enable: bool) -> Result<(), Error> {
        let _ordered = self.advertise_apply.lock().await;
        self.advertise
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .exit_node = enable;
        self.apply_advertised_routes().await
    }

    /// [`apply_advertised_routes`] for a caller that holds `advertise_apply`.
    async fn apply_advertised_routes(&self) -> Result<(), Error> {
        let connector_routes = self.app_connector.as_ref().map_or_else(Vec::new, |c| {
            let adv = self.advertise.lock().unwrap_or_else(|p| p.into_inner());
            c.routes(&adv.routes)
        });
        apply_advertised_routes(
            &self.advertise,
            connector_routes,
            &self.forwarder,
            &self.control,
        )
        .await
    }

    /// Change this node's hostname at runtime (Go `tailscale set --hostname`), re-reporting
    /// `Hostinfo.Hostname` to control on the live map-poll connection. Hostname is display-only
    /// (control reflects it in the netmap), so there is no dataplane half. The new value is also
    /// what a subsequent re-registration reports, so it persists across a reconnect.
    pub async fn set_hostname(&self, hostname: String) -> Result<(), Error> {
        let _ordered = self.hostname_update.lock().await;
        self.control
            .ask(control_runner::SetHostname {
                hostname: hostname.clone(),
            })
            .await?;
        self.advertise
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .hostname = hostname;
        Ok(())
    }

    /// Set or clear the peer-relay server's UDP port at runtime (Go
    /// `tailscale set --relay-server-port`, `ipn.Prefs.RelayServerPort`).
    ///
    /// Starts, restarts, or stops the local UDP relay server as needed and pushes the updated
    /// `Hostinfo.PeerRelay` flag to control (`ipn/ipnlocal/local.go:7102-7103`).
    pub async fn set_relay_server_port(&self, port: Option<u16>) -> Result<(), Error> {
        let _ordered = self.relay_port_update.lock().await;
        apply_relay_server_port(&self.direct, &self.control, port).await
    }

    /// Update the static `ip:port` candidate endpoints advertised by the peer-relay server at
    /// runtime (Go `tailscale set --relay-server-static-endpoints`,
    /// `ipn.Prefs.RelayServerStaticEndpoints`). Takes effect in place without restarting a running
    /// server.
    pub async fn set_relay_server_static_endpoints(
        &self,
        endpoints: Vec<core::net::SocketAddr>,
    ) -> Result<(), Error> {
        self.direct
            .ask(direct::SetRelayServerStaticEndpoints(endpoints))
            .await
            .map_err(Into::into)
    }

    /// Return the current peer-relay server status and active sessions, backing the daemon's
    /// `debug peer-relay-sessions` endpoint (Go `feature/relayserver/relayserver.go:44-63`).
    pub async fn peer_relay_server_status(&self) -> Result<RelayServerStatus, Error> {
        self.direct
            .ask(direct::PeerRelayServerStatus)
            .await
            .map_err(Into::into)
    }

    /// Return the live App Connector route state (`Control`, `Domains`, `Wildcards`) when running
    /// with `advertise_app_connector = true`, or `None` otherwise.
    pub fn app_connector_route_info(&self) -> Option<ts_control::AppConnectorRouteInfo> {
        self.app_connector.as_ref().map(|c| c.route_info())
    }

    /// Watch updates to the App Connector's route state and `store-appc-routes` knob.
    pub fn watch_app_connector_routes(
        &self,
    ) -> Option<watch::Receiver<app_connector::AppConnectorRouteSnapshot>> {
        self.app_connector.as_ref().map(|c| c.watch())
    }

    /// Return all currently advertised routes (user subnet routes, exit-node defaults, and live
    /// App Connector routes).
    pub fn advertised_routes(&self) -> Vec<ipnet::IpNet> {
        self.advertise
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .advertised()
    }

    /// Subscribe to netmap peer-change events: the **narrow** peer-set view.
    ///
    /// Returns a [`watch::Receiver`] whose value is the current set of peer [`StatusNode`]s,
    /// updated on every netmap state update from control. Await
    /// [`watch::Receiver::changed`](tokio::sync::watch::Receiver::changed) to react to peers
    /// joining, leaving, or changing. For the unified Go-`WatchIPNBus` feed that merges this with
    /// device-state and the interactive-login URL, see [`watch_ipn_bus`](Self::watch_ipn_bus); this
    /// method is the peer-only projection of the same underlying cell.
    pub async fn watch_netmap(&self) -> Result<watch::Receiver<Vec<StatusNode>>, Error> {
        self.peer_tracker
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(peer_tracker::WatchNetmap)
            .await
            .map_err(Into::into)
    }

    /// The current device connection-[`DeviceState`].
    pub fn device_state(&self) -> DeviceState {
        self.state_rx.borrow().clone()
    }

    /// Visible health warning texts (Go `health.Tracker.Strings`, `health/health.go:999-1046`).
    ///
    /// Non-blocking: reads the shared [`HealthTracker`] directly without awaiting any actor
    /// mailbox, so it can be called in every [`DeviceState`] including during startup registration.
    pub fn health(&self) -> Vec<String> {
        self.health.strings()
    }

    /// Structured snapshot of all visible, non-dependency-suppressed health warnings
    /// (Go `health.Tracker.CurrentState`, `health/state.go:123-170`).
    ///
    /// Non-blocking: reads the shared [`HealthTracker`] directly without awaiting any actor
    /// mailbox.
    pub fn health_state(&self) -> health::HealthState {
        self.health.current_state()
    }

    /// Watch the health state (Go `health.Tracker.RegisterWatcher`, which feeds `Notify.Health`,
    /// `ipn/backend.go:512-515`). The receiver changes on every change of
    /// [`health_state`](Self::health_state), including a warning that turns visible only because
    /// its grace delay ended. See [`HealthTracker::watch`](health::HealthTracker::watch).
    pub fn watch_health(&self) -> watch::Receiver<health::HealthState> {
        self.health.watch()
    }

    /// Watch the client version control offers (Go `b.lastClientVersion`, `Notify.ClientVersion`,
    /// `ipn/ipnlocal/local.go:4738-4749`). The receiver holds the last one, `None` until control
    /// sends the first, and changes every time control sends one, also when it is the same.
    /// It is not a queue: of two versions that arrive before a reader looks, it sees the second.
    pub fn watch_client_version(&self) -> watch::Receiver<Option<ts_control::ClientVersion>> {
        let mut rx = self.client_version_rx.clone();
        rx.mark_unchanged();
        rx
    }

    /// The client version for a [`Status`], which Go fills only while update checks are on
    /// (`ipn/ipnlocal/local.go:1566-1568`).
    fn status_client_version(&self) -> Option<ts_control::ClientVersion> {
        self.auto_update_check()
            .then(|| self.client_version_rx.borrow().clone())
            .flatten()
    }

    /// The profile of user `id` from the current netmap (Go `LocalBackend.UserProfile`,
    /// `ipn/ipnlocal/local.go:1894-1896`, served by LocalAPI `user-profile`,
    /// `ipn/localapi/localapi.go:1217-1241`). `Ok(None)` before a netmap, for id 0, or for a user
    /// control sent no profile for.
    pub async fn user_profile(
        &self,
        id: ts_control::UserId,
    ) -> Result<Option<ts_control::UserProfile>, Error> {
        let tracker = self.peer_tracker.upgrade().ok_or(Error {
            kind: ErrorKind::ActorGone,
            target_actor: None,
            message_ty: None,
        })?;
        Ok(tracker.ask(peer_tracker::ProfileOfUser { id }).await?)
    }

    /// The DERP map of the current netmap (Go `LocalBackend.DERPMap`,
    /// `ipn/ipnlocal/local.go:8256-8258`, served by LocalAPI `derpmap`,
    /// `ipn/localapi/localapi.go:1117-1126`), with every field control sent. `Ok(None)` before the
    /// first netmap and after a logout. A netmap replayed from the cache counts, so a node that
    /// starts with no answer from control has its map at once.
    pub async fn derp_map(&self) -> Result<Option<Arc<ts_control::FoldedDerpMap>>, Error> {
        Ok(self.env.derp_map.borrow().clone())
    }

    /// What the certificate cache holds for `domain` (Go `LocalBackend.CertStatus`, served by
    /// LocalAPI `cert-status`, `ipn/localapi/cert.go:29-46`). Never fetches or issues a
    /// certificate. `acme` feature.
    #[cfg(feature = "acme")]
    pub fn cert_status(&self, domain: &str) -> ts_control::TlsCertInfo {
        self.cert_cache.cert_info(domain)
    }

    /// Whether control has reported this node as removed and no subsequent netmap has cleared it
    /// (Go `ipn/ipnlocal/local.go:1912-1934,1954-1958,2002`).
    ///
    /// Non-blocking. Remains `true` even while [`device_state`](Self::device_state) transitions to
    /// [`DeviceState::NeedsLogin`] with a fresh interactive login URL.
    pub fn is_node_removed(&self) -> bool {
        self.health.is_unhealthy(health::codes::NODE_REMOVED)
    }

    /// Watch the device connection-[`DeviceState`] (`Connecting` → `Running` / `NeedsLogin` /
    /// `Expired` / `Failed`).
    ///
    /// Returns a [`watch::Receiver`]; await
    /// [`changed`](tokio::sync::watch::Receiver::changed) to react push-style to control connection
    /// transitions instead of polling [`status`](Self::status). The initial value is the current
    /// state. Note: a transient per-reconnect dip back to `Connecting` is **not** currently
    /// emitted (control transparently reconnects below this layer); the state reflects registration
    /// outcome and node-key expiry.
    pub fn watch_state(&self) -> watch::Receiver<DeviceState> {
        self.state_rx.clone()
    }

    /// Watch the node's identity as control last accepted it.
    ///
    /// The initial value is the start-up keys. Each time a map's `Persist` names another node key,
    /// or only clears the rotation anchor, the new [`PersistState`](ts_keys::PersistState) is
    /// published here, before that map's tailnet-lock sync. The machine, network-lock and ACME keys
    /// are the start-up ones. Persist each value to restart on the key control holds; the runtime
    /// does not wait for the write. The receiver starts with the start-up value already seen, so
    /// a rotation published before the first [`changed`](watch::Receiver::changed) is not lost, and
    /// after the runtime stops, the last value is still delivered.
    pub fn watch_key_state(&self) -> watch::Receiver<ts_keys::PersistState> {
        self.key_rx.clone()
    }

    /// Watch whether this node has a node key as Go counts one: a netmap stores it, and a logout
    /// that control acknowledged deletes it. `None` until this run has seen either, so whoever
    /// loaded the identity knows. A key that a login only proposed does not count.
    pub fn watch_node_key_held(&self) -> watch::Receiver<Option<control_runner::NodeKeyHeld>> {
        self.key_held_rx.clone()
    }

    /// Wait until the device finishes registering, returning a typed outcome.
    ///
    /// Resolves `Ok(())` once the device reaches [`DeviceState::Running`]. Returns a typed
    /// [`RegistrationError`] otherwise — the actionable distinction between "retry", "re-pair", and
    /// "drive interactive login" that replaces polling the device's `ipv4_addr` in a loop:
    /// - `AuthRejected` — bad/expired/unknown auth key. **Permanent** (re-pair).
    /// - `NeedsLogin(url)` — interactive authorization required (no usable auth key). **Not
    ///   permanent**: the runtime keeps retrying and will reach `Running` once the user authorizes
    ///   the URL. An **auth-key** caller should treat this as a failure; an **interactive** caller
    ///   should ignore this return and instead drive the flow via [`watch_state`](Self::watch_state)
    ///   (this method returns the URL eagerly rather than blocking for the whole login).
    /// - `NodeRemoved` — control removed the node. The runner keeps retrying.
    /// - `NetworkUnreachable` — control unreachable. **Transient**: the runner keeps registering
    ///   with backoff and reaches `Running` once control can be reached.
    /// - `Control`: control answered with an error, for example an HTTP 500. **Transient** like the
    ///   one above.
    /// - `KeyExpired`: control refused the start-up key as expired, and the new one too.
    ///   **Permanent**. A key that expires later shows in [`watch_state`](Self::watch_state).
    /// - `TailnetLocked`: the login needs a new node key that Tailnet Lock would not accept.
    ///   **Permanent**.
    /// - `LoggedOut`: a [`logout`](Self::logout) ended the registration. **Permanent** for this
    ///   runtime.
    /// - `Timeout`: no settled state within `timeout`.
    ///
    /// `timeout` of `None` waits indefinitely for a settled state.
    pub async fn wait_until_running(
        &self,
        timeout: Option<Duration>,
    ) -> Result<(), RegistrationError> {
        device_state::wait_for_running(self.state_rx.clone(), timeout).await
    }

    /// Subscribe to the unified IPN notification bus (Go `ipn` `WatchIPNBus` /
    /// `LocalBackend.WatchNotifications`).
    ///
    /// Returns an [`IpnBusWatcher`]; await [`next`](IpnBusWatcher::next) to receive [`Notify`]
    /// events that coalesce device-[`DeviceState`] changes (including the interactive-login URL as
    /// `browse_to_url`) and netmap changes (the peer set, or this node alone) into one feed. `mask`
    /// ([`NotifyWatchOpt`]) selects which current-state fields are front-loaded as an initial
    /// snapshot on subscribe (`INITIAL_STATE` / `INITIAL_NETMAP`), exactly like Go's
    /// `NotifyInitialState` / `NotifyInitialNetMap`. `PEER_WIREGUARD_STATE` adds the WireGuard
    /// session state of peers, as Go's `NotifyPeerWireGuardState` does.
    ///
    /// This composes the same `watch` cells as [`watch_state`](Self::watch_state),
    /// [`watch_netmap`](Self::watch_netmap), and `pop_browser_url` — one source of truth, so the
    /// merged feed cannot diverge from those narrow views. Besides the registration-time login URL
    /// (carried by `NeedsLogin`), `browse_to_url` also streams the mid-session
    /// `MapResponse.PopBrowserURL` (re-auth / consent on an already-running node). If the queue fills,
    /// the watcher discards pending notifications and closes. [`recv`](IpnBusWatcher::recv)
    /// reports lag once before closure. [`next`](IpnBusWatcher::next) returns `None` for
    /// both overflow and shutdown.
    ///
    /// This does not wait for control. A watcher that subscribes during the first registration
    /// gets the state and the login URL, as in Go (`ipn/ipnlocal/local.go:3989-4013`).
    pub async fn watch_ipn_bus(&self, mask: NotifyWatchOpt) -> Result<IpnBusWatcher, Error> {
        // The peer-set cell lives on the peer-tracker actor; obtain a receiver the same way
        // `watch_netmap` does. State + shutdown cells are held here.
        let peer_rx = self
            .peer_tracker
            .upgrade()
            .ok_or(Error {
                kind: ErrorKind::ActorGone,
                target_actor: None,
                message_ty: None,
            })?
            .ask(peer_tracker::WatchNetmap)
            .await?;
        // The running-node consent-URL cell lives on the control runner; obtain its receiver the
        // same way (the control actor ref is strong, so no upgrade needed).
        let browser_rx = self.control.ask(control_runner::WatchBrowserUrl).await?;
        // The self-node cell also lives on the control runner. A change to it alone (no peer
        // change) still ticks `net_map`, as Go's `Notify.SelfChange` does.
        let self_rx = self.control.ask(control_runner::WatchSelfNode).await?;
        Ok(ipn_bus::spawn_watcher(
            mask,
            self.state_rx.clone(),
            peer_rx,
            browser_rx,
            self_rx,
            self.shutdown.subscribe(),
            &self.env.peer_states,
        ))
    }

    /// Stop this runtime without waiting, and without owning it: Go's `tsnet.Server.Close` also
    /// works while other callers still use the server (`tsnet/tsnet.go:667-721`).
    ///
    /// The control client ends at once, so a registration in progress is dropped, and so do the
    /// requests to control that callers wait for. The rest follows in the background, as in
    /// [`graceful_shutdown`](Self::graceful_shutdown), also while other callers hold the runtime:
    /// every call that waits gets an error, and the profile directory is free for a new runtime
    /// once a chain write in progress has finished. [`stopped`](Self::stopped) waits for that.
    /// Dropping the runtime earlier ends what is left at once. A second stop does nothing.
    pub fn stop(&self) {
        self.begin_teardown(None);
    }

    /// Wait until the runtime has ended after a [`stop`](Self::stop), for at most `timeout`. `true`
    /// means what it means for [`graceful_shutdown`](Self::graceful_shutdown). This stops nothing
    /// itself, and `false` leaves the teardown running.
    pub async fn stopped(&self, timeout: Option<Duration>) -> bool {
        let mut ended = self.ended.clone();
        let ended = async { ended.wait_for(|ended| *ended).await.is_ok() };
        match timeout {
            Some(timeout) => tokio::time::timeout(timeout, ended).await.unwrap_or(false),
            None => ended.await,
        }
    }

    /// `call`, or `None` when the runtime stops first or has stopped. For a call that waits for
    /// something other than an actor, whose end would answer it.
    ///
    /// `call` goes on the heap before the returned future exists. An `async fn` would store it once
    /// as an argument and once more while it waits, and every caller's future would grow by both.
    pub fn until_stop<F: Future>(&self, call: F) -> impl Future<Output = Option<F::Output>> {
        let mut stopping = self.shutdown.subscribe();
        let call = Box::pin(call);
        async move {
            tokio::select! {
                biased;
                _ = stopping.wait_for(|stopping| *stopping) => None,
                answer = call => Some(answer),
            }
        }
    }

    /// Set the shutdown and start the [`Teardown`], once. Its parts tell whether it has started: the
    /// shutdown can also be set by the security guard, which ends the actors only.
    fn begin_teardown(&self, timeout: Option<Duration>) {
        self.shutdown.send_replace(true);
        let teardown = self
            .teardown
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(teardown) = teardown {
            let task = self.tokio.spawn(teardown.run(timeout));
            let _ignore = self.teardown_task.set(task.abort_handle());
        }
    }

    /// Attempt to shut down the runtime gracefully.
    ///
    /// Returns false if the shutdown timed out. It is still shut down if it timed out, just
    /// more violently and with possible resource leaks. `true` also means the control runner has
    /// stopped and joined its Tailnet-Lock task, and, with a profile directory, that its lease has
    /// been released, any chain write that task was admitted to finished, so a new runtime can take
    /// the directory at once, and that the actors have closed their sockets, so it can also bind the
    /// same ports. In TUN mode it also means that the removal of the host's routes, firewall rules
    /// and DNS settings has ended; what could not be removed is logged. On macOS that can wait 30
    /// seconds for another process, and on Linux it can take about 41 seconds if every host program
    /// hangs. After a timeout it goes on in the background, but the end of the process cuts it off.
    /// The lease does not wait for it: it is released when the control runner, the chain writes and
    /// a write of the netmap cache that has begun have ended.
    pub async fn graceful_shutdown(self, timeout: Option<Duration>) -> bool {
        self.begin_teardown(timeout);
        self.stopped(timeout).await
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        // Best-effort release of the port mapper's router rules first: one unacknowledged delete
        // per rule, no runtime and no reply wait. A no-op after `graceful_shutdown` closed it.
        // (The guard does the same when it is dropped, so no path out of here skips it.)
        #[cfg(feature = "portmapper")]
        self.portmap.release_now();

        // Stop the taildrop reaper so it cannot outlive the runtime (the `reauth_bridge` pattern). It
        // also self-exits when `shutdown` flips below, but aborting is immediate and covers the
        // already-shutdown early-return path too.
        if let Some(reaper) = self.taildrop_reaper.take() {
            reaper.abort();
        }
        if let Some(task) = self.routecheck_task.take() {
            task.abort();
        }
        if let Some(task) = self.app_connector_routes.take() {
            task.abort();
        }

        // A teardown that has not finished ends here, with the holds on the profile it still has.
        if let Some(task) = self.teardown_task.get() {
            task.abort();
        }

        // We must have already run `stop` or `graceful_shutdown`: on the happy path, this does
        // nothing, but if it has not finished, we need to make sure the actors are dead so we don't leak them and their
        // dependents.
        if *self.shutdown.borrow() {
            self.control.kill();
            self.dataplane.kill();
            self.env.bus.kill();
            return;
        }

        self.shutdown.send_replace(true);

        // The security guard retains supervised actors until it can kill them independently of
        // full mailboxes. Its Drop also aborts the packet pump and all remaining supervised actors.
        // Stop the control/dataplane/bus here for the graceful-shutdown path.

        // First shut down the actors we have an ActorRef to:
        try_shutdown(&self.control);
        try_shutdown(&self.dataplane);

        // Then shut down the message bus; the guard cancels its subscribers on Drop.
        try_shutdown(&self.env.bus);
    }
}

fn try_shutdown(a: &ActorRef<impl kameo::Actor>) {
    if let Err(e) = a.mailbox_sender().try_send(Signal::Stop) {
        tracing::error!(error = %e, "graceful shutdown failed, killing actor");
        a.kill();
    }
}

/// Send one disco ping to the peer responsible for `dst` (tailnet IP or outbound subnet/exit
/// route) and await the pong; see [`Runtime::ping_disco`].
async fn ping_disco(
    control: &WeakActorRef<ControlRunner>,
    peer_tracker: &WeakActorRef<PeerTracker>,
    dataplane: &WeakActorRef<dataplane::DataplaneActor>,
    direct: &ActorRef<DirectManager>,
    dst: core::net::IpAddr,
    timeout: Duration,
) -> Result<Option<(core::net::SocketAddr, Duration)>, Error> {
    let peer_tracker = peer_tracker.upgrade().ok_or(Error {
        kind: ErrorKind::ActorGone,
        target_actor: None,
        message_ty: None,
    })?;
    let own = match control.upgrade() {
        Some(c) => {
            // Use `WatchSelfNode` (synchronous subscribe, no spawned waiter) so caller timeout
            // cancels the wait immediately without leaving a background task behind.
            let mut rx = c.ask(control_runner::WatchSelfNode).await?;
            rx.wait_for(|n| n.is_some())
                .await
                .ok()
                .and_then(|n| n.clone())
        }
        None => None,
    };

    let node =
        match control_pinger::resolve_ping_target(own.as_ref(), &peer_tracker, dataplane, dst)
            .await
            .map_err(|_| Error {
                kind: ErrorKind::ReplyErr,
                target_actor: None,
                message_ty: None,
            })? {
            control_pinger::Target::Peer(node) => node,
            control_pinger::Target::SelfNode | control_pinger::Target::None => return Ok(None),
        };
    let Some(disco) = node.disco_key else {
        return Ok(None);
    };

    // Cheap synchronous handle fetch, then await the ping OFF the actor mailbox.
    let Some(sock) = direct.ask(direct::SockHandle).await? else {
        return Ok(None);
    };
    // A `ping_now` error is an underlay UDP send failure (not an actor problem); surface it as a
    // reply-level error. A timed-out / unanswered ping is `Ok(None)`, not an error.
    sock.ping_now(&disco, timeout).await.map_err(|_| Error {
        kind: ErrorKind::ReplyErr,
        target_actor: None,
        message_ty: None,
    })
}

/// The background routecheck refresh (Go `routecheck.Client.Start` with the `RouterTracker`
/// triggers, `net/routecheck/routecheck.go`, `feature/routecheck/routertracker.go`). On every
/// netmap peer change, while routecheck is enabled: seed a report from control's online flags if
/// there is none (Go `bootstrap`), then probe again when the overlapping routers changed. Ends when the netmap watch closes or the actors are gone.
async fn routecheck_loop(
    control: WeakActorRef<ControlRunner>,
    peer_tracker: WeakActorRef<PeerTracker>,
    pinger: control_pinger::ControlPinger,
    cache: Arc<routecheck::RouteCheck>,
    mut netmap_rx: watch::Receiver<Vec<status::StatusNode>>,
    force: Option<String>,
) {
    let mut refresher = routecheck::Refresher::default();
    // The first netmap may have arrived before this watch began.
    netmap_rx.mark_changed();
    while netmap_rx.changed().await.is_ok() {
        let (Some(control), Some(tracker)) = (control.upgrade(), peer_tracker.upgrade()) else {
            return;
        };
        let self_node = match control.ask(control_runner::SelfNode).await {
            Ok(Some(self_node)) => self_node,
            Ok(None) => {
                refresher.lost_netmap(&cache);
                continue;
            }
            Err(_) => continue,
        };
        if !routecheck::is_enabled(Some(&self_node), force.as_deref()) {
            refresher.disabled();
            continue;
        }
        let Ok(peers) = tracker.ask(peer_tracker::AllPeers).await else {
            continue;
        };
        if !refresher.needs_probe(&cache, &self_node, &peers) {
            continue;
        }
        let report = routecheck::probe(&self_node, &peers, |ip| {
            pinger
                .clone()
                .answers(ip, routecheck::DEFAULT_PROBE_TIMEOUT)
        })
        .await;
        if let Some(report) = report {
            cache.store(report);
        }
    }
}

/// Tailscale's overlay MTU. The userspace netstacks MUST advertise an MSS that fits this so they
/// never hand the WireGuard encrypt path an IP packet larger than the tunnel can carry (the netstack
/// has no PMTU discovery and nothing re-segments between it and the 1280-MTU TUN). This is the same
/// default the TUN device uses (`tun_config_from_control`); both are derived from this value so the
/// netstack and the TUN always agree.
///
/// This is the **inner** IP-packet budget. The WireGuard transport header (a 16-byte
/// `TransportDataHeader` + the 16-byte AEAD tag = 32 bytes) is added by `TransmitSession::encrypt`
/// *after* the netstack produces the inner packet, and the outer UDP/IP headers ride on top of that.
/// So do NOT subtract the WireGuard overhead here — that would be a double-subtraction that
/// under-fills the tunnel and diverges from the TUN's MTU. The assert below documents that the outer
/// datagram still fits a conventional 1500-byte physical path with margin (1280 + 32 WG + 8 UDP +
/// 20 outer-IP = 1340).
const DEFAULT_OVERLAY_MTU: u16 = 1280;

const _: () = assert!(
    DEFAULT_OVERLAY_MTU as usize + 32 + 8 + 20 <= 1500,
    "inner overlay MTU + WireGuard(32) + UDP(8) + outer-IP(20) must fit a 1500-byte physical path"
);

/// Whether the runtime should spawn `NetmonSupervisor`.
///
/// Always starts when `config_network_monitor` is enabled. On Windows in TUN mode, also starts
/// automatically even when `config_network_monitor` is `false`, because underlay sockets bind to
/// the default interface (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`) and must rebind when the host
/// comes online or switches adapters.
fn should_start_netmon(
    mode: &ts_control::TransportMode,
    config_network_monitor: bool,
    is_windows: bool,
) -> bool {
    config_network_monitor || (is_windows && matches!(mode, ts_control::TransportMode::Tun(_)))
}

/// Whether `mode` starts a TUN that this build can run, so underlay sockets need the bypass.
/// A start that asks for the network monitor in a build without it fails before it is up.
fn wants_underlay_bypass(mode: &ts_control::TransportMode, network_monitor: bool) -> bool {
    cfg!(feature = "tun")
        && (cfg!(feature = "network-monitor") || !network_monitor)
        && matches!(mode, ts_control::TransportMode::Tun(_))
}

/// Set once a TUN-mode runtime has started in this process; see [`configure_underlay_bypass`].
/// The mutex also serializes the decision with the [`ts_netns::set_enabled`] call it makes.
static NETNS_TUN_SEEN: std::sync::Mutex<bool> = std::sync::Mutex::new(false);

/// Turn the process-wide underlay socket bypass ([`ts_netns::set_enabled`]) on for a TUN-mode
/// runtime and off for a netstack-mode one, as Go v1.106.0 `cmd/tailscaled/tailscaled.go:880-882`
/// does (`netns.SetEnabled(!onlyNetstack)`, `net/netns/netns.go:29-35`).
///
/// Go has one engine per process, so the setting is one process-wide decision. Here an embedder can
/// start several runtimes, so TUN mode is absorbing: once any TUN runtime has started in the
/// process, the bypass stays on for the life of the process, even after that runtime stops. A
/// later netstack runtime must not turn it off, or the TUN runtime's next magicsock rebind or DERP
/// dial would route into its own tunnel. The bypass is not per runtime: netstack runtimes that
/// share the process with a TUN runtime also mark or bind their underlay sockets, and sockets
/// created before the first TUN start are not changed.
///
/// The decision and the setter run under one lock, so concurrent starts cannot interleave a
/// netstack "off" after a TUN "on".
fn configure_underlay_bypass(
    tun: bool,
    tun_seen: &std::sync::Mutex<bool>,
    set_enabled: impl FnOnce(bool),
) {
    let mut seen = tun_seen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if tun {
        *seen = true;
        set_enabled(true);
    } else if !*seen {
        set_enabled(false);
    }
}

/// Build the netstack config shared by both userspace netstacks (application + forwarder) from the
/// per-deployment TCP buffer and MTU settings. A receive-only override leaves the send size alone.
///
/// `tcp_buffer_size`: `None` keeps the netstack default (256 KiB/direction); `Some(n)` overrides it
/// (e.g. a smaller window on a memory-constrained exit node forwarding many concurrent flows — see
/// [`netstack::netcore::Config::tcp_buffer_size`]).
///
/// `mtu`: the overlay/tunnel MTU. `None` (and a stray `0`) falls back to [`DEFAULT_OVERLAY_MTU`]
/// (1280), exactly as the TUN device does, so the netstack's advertised MSS fits the tunnel. Leaving
/// this at the netstack's generic 1500 default (the prior behavior) made smoltcp advertise MSS ~1460
/// and segment to ~1500 B, which then overflowed the 1280 TUN — a PMTU black-hole / throughput cliff.
///
/// Factored out of [`Runtime::spawn`] so the mapping is unit-testable without standing up the actors.
fn netstack_config_from(
    tcp_buffer_size: Option<usize>,
    tcp_receive_buffer_size: Option<usize>,
    mtu: Option<u16>,
) -> netstack::netcore::Config {
    let mut c = netstack::netcore::Config {
        tcp_receive_buffer_size,
        ..Default::default()
    };
    if let Some(tcp_buffer_size) = tcp_buffer_size {
        c.tcp_buffer_size = tcp_buffer_size;
    }
    // `0` is not a usable MTU; treat it like `None` and fall back to the overlay default, mirroring
    // the TUN's `and_then(NonZeroU16::new).unwrap_or(1280)`.
    let mtu = mtu.filter(|&m| m != 0).unwrap_or(DEFAULT_OVERLAY_MTU);
    c.mtu = usize::from(mtu);
    c
}

/// Compose the final advertised-route set from the explicit subnet `routes` and the exit-node flag,
/// mirroring [`ts_control::Config::advertised_routes`]: the filtered, deduplicated subnet prefixes,
/// plus the exit-node pair `0.0.0.0/0` + `::/0` appended when `exit_node` is set. This is the
/// single source of truth both runtime advertise mutators (`set_advertise_routes`,
/// `set_advertise_exit_node`) feed, so the two compose instead of clobbering. Factored out so the composition is unit-testable without an actor.
fn compose_advertised_routes(routes: Vec<ipnet::IpNet>, exit_node: bool) -> Vec<ipnet::IpNet> {
    let mut filtered = ts_control::filter_advertise_routes(routes);
    if exit_node {
        for net in ts_control::exit_node_routes() {
            if !filtered.contains(&net) {
                filtered.push(net);
            }
        }
    }
    filtered
}

/// The runtime's live advertised-route preference: the explicit subnet routes plus whether this node
/// advertises itself as an exit node. Held behind a `Mutex` on the [`Runtime`] so
/// [`Runtime::set_advertise_routes`] and [`Runtime::set_advertise_exit_node`] each mutate their own
/// part and re-send the composed set — they compose rather than clobber (Go `EditPrefs` keeps
/// `AdvertiseRoutes` and the exit-node advertisement as independent prefs that both feed
/// `Hostinfo.RoutableIPs`).
#[derive(Debug, Default, Clone)]
struct AdvertiseState {
    /// The explicit subnet prefixes (pre-filter; the last value passed to `set_advertise_routes`).
    routes: Vec<ipnet::IpNet>,
    /// The App Connector's routes, as last applied. Apart from `routes`, so that neither the
    /// connector nor a logout changes what the user asked for.
    connector_routes: Vec<ipnet::IpNet>,
    /// Whether this node advertises the exit-node default routes (`0.0.0.0/0` + `::/0`).
    exit_node: bool,
    /// The configured hostname (the last value passed to `set_hostname`), which c2n
    /// `/debug/prefs` reports.
    hostname: String,
}

impl AdvertiseState {
    /// Everything this node advertises. The connector leaves out what `routes` covers.
    fn advertised(&self) -> Vec<ipnet::IpNet> {
        let mut advertised = compose_advertised_routes(self.routes.clone(), self.exit_node);
        advertised.extend(&self.connector_routes);
        advertised
    }
}

/// Push the advertised routes, with `connector_routes` as the App Connector's part, to BOTH halves:
/// the forwarder's accept/dial table (local) FIRST, so the node forwards a prefix before control
/// grants it, never the reverse; then `Hostinfo.RoutableIPs` at control on the live map-poll
/// connection (wire).
async fn apply_advertised_routes(
    advertise: &std::sync::Mutex<AdvertiseState>,
    connector_routes: Vec<ipnet::IpNet>,
    forwarder: &ActorRef<ForwarderActor>,
    control: &ActorRef<ControlRunner>,
) -> Result<(), Error> {
    let mut next = advertise.lock().unwrap_or_else(|p| p.into_inner()).clone();
    next.connector_routes = connector_routes;
    let routes = next.advertised();
    forwarder
        .ask(forwarder_actor::UpdateRoutes {
            routes: routes.clone(),
            exit_node: next.exit_node,
        })
        .await?;
    control
        .ask(control_runner::SetAdvertiseRoutes { routes })
        .await?;
    // Only now: after a failure, the next change must find a difference and try again.
    advertise
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .connector_routes = next.connector_routes;
    Ok(())
}

/// Minimum interval between consecutive App Connector route pushes to the forwarder and control.
///
/// Bounds control update traffic to at most 4 updates/second under hostile DNS churn while keeping
/// the first change immediate and coalescing trailing updates into one push.
const APPC_ROUTE_PUSH_MIN_INTERVAL: Duration = Duration::from_millis(250);

/// Advertise the App Connector's routes each time they change, coalescing rapid bursts.
async fn app_connector_routes_loop(
    connector: Arc<app_connector::AppConnector>,
    advertise: Arc<std::sync::Mutex<AdvertiseState>>,
    advertise_apply: Arc<tokio::sync::Mutex<()>>,
    forwarder: WeakActorRef<ForwarderActor>,
    control: WeakActorRef<ControlRunner>,
) {
    app_connector_routes_loop_with(
        connector,
        advertise,
        advertise_apply,
        APPC_ROUTE_PUSH_MIN_INTERVAL,
        |advertise, routes| {
            let forwarder = forwarder.clone();
            let control = control.clone();
            async move {
                let (Some(forwarder), Some(control)) = (forwarder.upgrade(), control.upgrade())
                else {
                    return std::ops::ControlFlow::Break(());
                };
                if let Err(e) =
                    apply_advertised_routes(&advertise, routes, &forwarder, &control).await
                {
                    tracing::warn!(error = %e, "could not advertise the app connector's routes");
                }
                std::ops::ControlFlow::Continue(())
            }
        },
    )
    .await;
}

/// Core coalescing loop for App Connector route pushes.
///
/// Applies the first change immediately, then waits until `min_interval` has elapsed since the
/// last push before applying any further updates. Because `connector.changed().await` consumes its
/// permit before reading `connector.routes`, no update that lands after the read can be missed.
async fn app_connector_routes_loop_with<F, Fut>(
    connector: Arc<app_connector::AppConnector>,
    advertise: Arc<std::sync::Mutex<AdvertiseState>>,
    advertise_apply: Arc<tokio::sync::Mutex<()>>,
    min_interval: Duration,
    mut apply: F,
) where
    F: FnMut(Arc<std::sync::Mutex<AdvertiseState>>, Vec<ipnet::IpNet>) -> Fut,
    Fut: std::future::Future<Output = std::ops::ControlFlow<()>>,
{
    let mut last_push: Option<tokio::time::Instant> = None;
    loop {
        connector.changed().await;
        if let Some(prev) = last_push {
            let elapsed = prev.elapsed();
            if elapsed < min_interval {
                tokio::time::sleep(min_interval - elapsed).await;
            }
        }
        let _ordered = advertise_apply.lock().await;
        let routes = {
            let adv = advertise.lock().unwrap_or_else(|p| p.into_inner());
            let routes = connector.routes(&adv.routes);
            if routes == adv.connector_routes {
                continue;
            }
            routes
        };
        let flow = apply(Arc::clone(&advertise), routes).await;
        last_push = Some(tokio::time::Instant::now());
        if flow.is_break() {
            return;
        }
    }
}

/// Runtime installer for [`ts_control::C2nState`], backing the four stateful c2n debug routes
/// (`/debug/prefs`, `/debug/component-logging`, `/debug/netmap`, `/debug/health`; Go
/// `ipn/ipnlocal/c2n.go:59,61,63-64`).
///
/// Every read is synchronous and non-blocking (mutex/watch borrows only — never awaits an actor
/// mailbox) so answering a c2n ping on the map-poll reader task can never deadlock.
/// Private keys are never held by [`RuntimeC2nState`], structurally upholding Go's
/// `stripKeysFromPrefs` (`ipn/ipnlocal/local.go:1486-1497`) and `redactAndMarshal`
/// (`ipn/ipnlocal/c2n.go:198-210`).
mod c2n_state {
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex},
    };

    use kameo::message::{Context, Message};
    use tokio::sync::watch;

    use crate::{
        AdvertiseState, DeviceState, Env, Error,
        app_connector::AppConnector,
        health::HealthTracker,
        peer_tracker::{PeerState, Reset},
    };

    /// Latest non-blocking netmap snapshot updated by [`C2nNetmapObserver`] from `env.bus`.
    #[derive(Default)]
    pub(super) struct C2nNetmapSnapshot {
        pub(super) has_netmap: bool,
        pub(super) self_node: Option<ts_control::Node>,
        pub(super) peers: Vec<ts_control::Node>,
        pub(super) dns_config: Option<ts_control::DnsConfig>,
        pub(super) derp_map: Option<ts_control::DerpMap>,
        pub(super) tka: Option<ts_control::TkaStatus>,
        pub(super) user_profiles: BTreeMap<ts_control::UserId, ts_control::UserProfile>,
    }

    /// Tiny bus observer that keeps [`C2nNetmapSnapshot`] fresh from `StateUpdate` and `PeerState`
    /// without coupling `ControlRunner` or blocking the map poll.
    pub(super) struct C2nNetmapObserver {
        snapshot: Arc<Mutex<C2nNetmapSnapshot>>,
    }

    impl kameo::Actor for C2nNetmapObserver {
        type Args = (Env, Arc<Mutex<C2nNetmapSnapshot>>);
        type Error = Error;

        async fn on_start(
            (env, snapshot): Self::Args,
            slf: kameo::actor::ActorRef<Self>,
        ) -> Result<Self, Self::Error> {
            env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
            env.subscribe::<Arc<PeerState>>(&slf).await?;
            env.subscribe::<Reset>(&slf).await?;
            Ok(Self { snapshot })
        }
    }

    /// A logout drops the netmap (Go `setNetMapLocked(nil)`), so the old account's map is no
    /// longer reported.
    impl Message<Reset> for C2nNetmapObserver {
        type Reply = ();

        async fn handle(&mut self, _reset: Reset, _ctx: &mut Context<Self, Self::Reply>) {
            *self.snapshot.lock().unwrap_or_else(|p| p.into_inner()) = Default::default();
        }
    }

    impl Message<Arc<ts_control::StateUpdate>> for C2nNetmapObserver {
        type Reply = ();

        async fn handle(
            &mut self,
            update: Arc<ts_control::StateUpdate>,
            _ctx: &mut Context<Self, Self::Reply>,
        ) {
            let mut snap = self.snapshot.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(node) = &update.node {
                snap.self_node = Some(node.clone());
                snap.has_netmap = true;
            }
            if let Some(dns) = &update.dns_config {
                snap.dns_config = Some(dns.clone());
                snap.has_netmap = true;
            }
            if let Some(derp) = &update.derp {
                snap.derp_map = Some(derp.clone());
                snap.has_netmap = true;
            }
            if let Some(tka) = &update.tka {
                snap.tka = Some(tka.clone());
                snap.has_netmap = true;
            }
            for profile in &update.user_profiles {
                snap.user_profiles.insert(profile.id, profile.clone());
                snap.has_netmap = true;
            }
        }
    }

    impl Message<Arc<PeerState>> for C2nNetmapObserver {
        type Reply = ();

        async fn handle(
            &mut self,
            peer_state: Arc<PeerState>,
            _ctx: &mut Context<Self, Self::Reply>,
        ) {
            let mut peers: Vec<ts_control::Node> =
                peer_state.peers.peers().values().cloned().collect();
            // Go keeps `NetworkMap.Peers` sorted by `Node.ID` (`types/netmap/netmap.go:39`).
            peers.sort_by_key(|p| p.id);
            let mut snap = self.snapshot.lock().unwrap_or_else(|p| p.into_inner());
            // The tracker also publishes the empty peer set of a logout, which is not a netmap.
            snap.has_netmap |= !peers.is_empty();
            snap.peers = peers;
        }
    }

    /// Feeds each self node, and the [`Reset`] of a logout, to the App Connector.
    pub(super) struct AppConnectorObserver {
        connector: Arc<AppConnector>,
    }

    impl kameo::Actor for AppConnectorObserver {
        type Args = (Env, Arc<AppConnector>);
        type Error = Error;

        async fn on_start(
            (env, connector): Self::Args,
            slf: kameo::actor::ActorRef<Self>,
        ) -> Result<Self, Self::Error> {
            env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
            env.subscribe::<Reset>(&slf).await?;
            Ok(Self { connector })
        }
    }

    impl Message<Reset> for AppConnectorObserver {
        type Reply = ();

        async fn handle(&mut self, _reset: Reset, _ctx: &mut Context<Self, Self::Reply>) {
            self.connector.reset();
        }
    }

    impl Message<Arc<ts_control::StateUpdate>> for AppConnectorObserver {
        type Reply = ();

        async fn handle(
            &mut self,
            update: Arc<ts_control::StateUpdate>,
            _ctx: &mut Context<Self, Self::Reply>,
        ) {
            if let Some(node) = &update.node {
                self.connector.reconfig_from_self_node(node);
            }
        }
    }

    /// Non-secret static prefs cloned from [`ts_control::Config`] at `Runtime::spawn`.
    struct StaticPrefs {
        control_url: String,
        tags: Vec<String>,
        shields_up: bool,
        advertise_services: Vec<String>,
        advertise_app_connector: bool,
        operator_user: Option<String>,
        profile_name: Option<String>,
        auto_update_apply: Option<bool>,
        posture_checking: bool,
        run_web_client: bool,
        remote_config: bool,
    }

    /// Runtime implementation of [`ts_control::C2nState`]. Holds public keys only — never private
    /// keys (`ipn/ipnlocal/local.go:1486-1497`, `ipn/ipnlocal/c2n.go:198-210`).
    pub(super) struct RuntimeC2nState {
        static_prefs: StaticPrefs,
        hosted_services: Arc<ts_control::HostedServices>,
        ssh_servers: Arc<ts_control::SshServers>,
        auto_update_check_rx: watch::Receiver<bool>,
        advertise: Arc<Mutex<AdvertiseState>>,
        accept_routes_rx: watch::Receiver<bool>,
        accept_dns_rx: watch::Receiver<bool>,
        exit_node_rx: watch::Receiver<Option<ts_control::ExitNodeSelector>>,
        active_exit_rx: watch::Receiver<Option<ts_control::StableNodeId>>,
        exit_node_allow_lan_access_rx: watch::Receiver<bool>,
        linux_netfilter_rx: watch::Receiver<ts_control::LinuxNetfilter>,
        state_rx: watch::Receiver<DeviceState>,
        health: HealthTracker,
        snapshot: Arc<Mutex<C2nNetmapSnapshot>>,
        initial_node_public_key: ts_keys::NodePublicKey,
        machine_public_key: ts_keys::MachinePublicKey,
        app_connector: Option<Arc<AppConnector>>,
    }

    impl RuntimeC2nState {
        #[allow(clippy::too_many_arguments)]
        pub(super) fn new(
            config: &ts_control::Config,
            env: &Env,
            hosted_services: Arc<ts_control::HostedServices>,
            advertise: Arc<Mutex<AdvertiseState>>,
            active_exit_rx: watch::Receiver<Option<ts_control::StableNodeId>>,
            state_rx: watch::Receiver<DeviceState>,
            health: HealthTracker,
            snapshot: Arc<Mutex<C2nNetmapSnapshot>>,
            auto_update_check_rx: watch::Receiver<bool>,
            app_connector: Option<Arc<AppConnector>>,
        ) -> Self {
            Self {
                static_prefs: StaticPrefs {
                    control_url: config.server_url.as_str().to_owned(),
                    tags: config.tags.clone(),
                    shields_up: config.block_incoming,
                    advertise_services: config.advertise_services.clone(),
                    advertise_app_connector: config.advertise_app_connector,
                    operator_user: config.operator_user.clone(),
                    profile_name: config.node_nickname.clone(),
                    auto_update_apply: config.auto_update_apply,
                    posture_checking: config.posture_checking,
                    run_web_client: config.run_web_client,
                    remote_config: config.remote_config,
                },
                hosted_services,
                ssh_servers: config.ssh_servers.clone(),
                auto_update_check_rx,
                advertise,
                accept_routes_rx: env.accept_routes_rx.clone(),
                accept_dns_rx: env.accept_dns_rx.clone(),
                exit_node_rx: env.exit_node_rx.clone(),
                active_exit_rx,
                exit_node_allow_lan_access_rx: env.exit_node_allow_lan_access_rx.clone(),
                linux_netfilter_rx: env.linux_netfilter_rx.clone(),
                state_rx,
                health,
                snapshot,
                initial_node_public_key: env.keys.node_keys.public,
                machine_public_key: env.keys.machine_keys.public,
                app_connector,
            }
        }
    }

    impl ts_control::C2nState for RuntimeC2nState {
        fn prefs_json(&self) -> serde_json::Value {
            let route_all = *self.accept_routes_rx.borrow();
            let corp_dns = *self.accept_dns_rx.borrow();
            let exit_node_allow_lan_access = *self.exit_node_allow_lan_access_rx.borrow();
            let active_exit = self.active_exit_rx.borrow().clone();
            let exit_selector = self.exit_node_rx.borrow().clone();

            // Mirror Go `ipn.Prefs`: `ExitNodeID` when resolved or configured by stable ID;
            // `ExitNodeIP` when configured by IP and not yet resolved to an ID (`ipn/prefs.go:83-99`).
            let (exit_node_id, exit_node_ip) = match (&active_exit, &exit_selector) {
                (Some(id), _) => (id.0.clone(), String::new()),
                (None, Some(ts_control::ExitNodeSelector::StableId(id))) => {
                    (id.0.clone(), String::new())
                }
                (None, Some(ts_control::ExitNodeSelector::Ip(ip))) => {
                    (String::new(), ip.to_string())
                }
                _ => (String::new(), String::new()),
            };

            let (adv_routes, hostname) = {
                let adv = self.advertise.lock().unwrap_or_else(|p| p.into_inner());
                (adv.advertised(), adv.hostname.clone())
            };
            let advertise_routes_val = if adv_routes.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::Value::Array(
                    adv_routes
                        .iter()
                        .map(|r| serde_json::Value::String(r.to_string()))
                        .collect(),
                )
            };

            // Combine static and live hosted VIP service names, matching `Config::advertised_vip_services`.
            let mut svc_names: Vec<String> = self
                .static_prefs
                .advertise_services
                .iter()
                .filter(|n| ts_control::validate_service_name(n).is_some())
                .cloned()
                .collect();
            for (name, _) in self.hosted_services.snapshot() {
                if !svc_names.contains(&name) {
                    svc_names.push(name);
                }
            }
            svc_names.sort();
            let advertise_services_val = if svc_names.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::Value::Array(
                    svc_names
                        .into_iter()
                        .map(serde_json::Value::String)
                        .collect(),
                )
            };

            let advertise_tags_val = if self.static_prefs.tags.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::Value::Array(
                    self.static_prefs
                        .tags
                        .iter()
                        .cloned()
                        .map(serde_json::Value::String)
                        .collect(),
                )
            };

            let auto_update_apply = match self.static_prefs.auto_update_apply {
                Some(true) => "true",
                Some(false) => "false",
                None => "",
            };

            let logged_out = matches!(
                *self.state_rx.borrow(),
                DeviceState::NeedsLogin(_) | DeviceState::NodeRemoved
            );

            let self_node_id = self
                .snapshot
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .self_node
                .as_ref()
                .map(|n| n.stable_id.0.clone())
                .unwrap_or_default();

            // Exact Go `ipn.Prefs` field names (`ipn/prefs.go:59-342`), with private keys
            // zeroed in `Config` (`ipn/ipnlocal/local.go:1486-1497` `stripKeysFromPrefs`).
            let mut map = serde_json::Map::new();
            map.insert(
                "ControlURL".into(),
                serde_json::Value::String(self.static_prefs.control_url.clone()),
            );
            map.insert("RouteAll".into(), serde_json::Value::Bool(route_all));
            map.insert("ExitNodeID".into(), serde_json::Value::String(exit_node_id));
            map.insert("ExitNodeIP".into(), serde_json::Value::String(exit_node_ip));
            map.insert(
                "InternalExitNodePrior".into(),
                serde_json::Value::String(String::new()),
            );
            map.insert(
                "ExitNodeAllowLANAccess".into(),
                serde_json::Value::Bool(exit_node_allow_lan_access),
            );
            map.insert("CorpDNS".into(), serde_json::Value::Bool(corp_dns));
            map.insert(
                "RunSSH".into(),
                serde_json::Value::Bool(self.ssh_servers.is_running()),
            );
            map.insert(
                "RunWebClient".into(),
                serde_json::Value::Bool(self.static_prefs.run_web_client),
            );
            map.insert("WantRunning".into(), serde_json::Value::Bool(true));
            map.insert("LoggedOut".into(), serde_json::Value::Bool(logged_out));
            map.insert(
                "ShieldsUp".into(),
                serde_json::Value::Bool(self.static_prefs.shields_up),
            );
            map.insert("AdvertiseTags".into(), advertise_tags_val);
            map.insert("Hostname".into(), serde_json::Value::String(hostname));
            map.insert("NotepadURLs".into(), serde_json::Value::Bool(false));
            map.insert("AdvertiseRoutes".into(), advertise_routes_val);
            map.insert("AdvertiseServices".into(), advertise_services_val);
            map.insert("Sync".into(), serde_json::Value::String(String::new()));
            let netfilter = *self.linux_netfilter_rx.borrow();
            map.insert(
                "NoSNAT".into(),
                serde_json::Value::Bool(!netfilter.snat_subnet_routes),
            );
            // Go `types/preftype/netfiltermode.go:16-20`.
            let mode = match netfilter.mode {
                ts_control::NetfilterMode::Off => 0,
                ts_control::NetfilterMode::NoDivert => 1,
                ts_control::NetfilterMode::On => 2,
            };
            map.insert("NetfilterMode".into(), serde_json::json!(mode));
            if let Some(op) = &self.static_prefs.operator_user
                && !op.is_empty()
            {
                map.insert("OperatorUser".into(), serde_json::Value::String(op.clone()));
            }
            if let Some(profile) = &self.static_prefs.profile_name
                && !profile.is_empty()
            {
                map.insert(
                    "ProfileName".into(),
                    serde_json::Value::String(profile.clone()),
                );
            }
            map.insert(
                "AutoUpdate".into(),
                serde_json::json!({
                    "Check": *self.auto_update_check_rx.borrow(),
                    "Apply": auto_update_apply,
                }),
            );
            map.insert(
                "AppConnector".into(),
                serde_json::json!({
                    "Advertise": self.static_prefs.advertise_app_connector,
                }),
            );
            map.insert(
                "PostureChecking".into(),
                serde_json::Value::Bool(self.static_prefs.posture_checking),
            );
            map.insert(
                "NetfilterKind".into(),
                serde_json::Value::String(String::new()),
            );
            map.insert(
                "RemoteConfig".into(),
                serde_json::Value::Bool(self.static_prefs.remote_config),
            );
            map.insert("DriveShares".into(), serde_json::Value::Null);
            map.insert(
                "Config".into(),
                serde_json::json!({
                    "PrivateNodeKey": "",
                    "OldPrivateNodeKey": "",
                    "UserProfile": {
                        "ID": 0,
                        "LoginName": "",
                        "DisplayName": "",
                        "ProfilePicURL": "",
                    },
                    "NetworkLockKey": "",
                    "NodeID": self_node_id,
                }),
            );
            serde_json::Value::Object(map)
        }

        fn netmap_json(&self) -> Option<serde_json::Value> {
            let snap = self.snapshot.lock().unwrap_or_else(|p| p.into_inner());
            if !snap.has_netmap {
                return None;
            }

            let node_key = snap
                .self_node
                .as_ref()
                .map(|n| n.node_key)
                .unwrap_or(self.initial_node_public_key);
            let machine_key = snap
                .self_node
                .as_ref()
                .and_then(|n| n.machine_key)
                .unwrap_or(self.machine_public_key);

            let self_node_val = snap
                .self_node
                .as_ref()
                .map(node_to_go_json)
                .unwrap_or(serde_json::Value::Null);

            let all_caps_val = snap
                .self_node
                .as_ref()
                .filter(|n| !n.cap_map.is_empty())
                .map(|n| {
                    let mut set = serde_json::Map::new();
                    for cap in n.cap_map.keys() {
                        if cap != ts_control::NODE_ATTR_LOG_UPLOAD_AUTH {
                            set.insert(cap.clone(), serde_json::json!({}));
                        }
                    }
                    if set.is_empty() {
                        serde_json::Value::Null
                    } else {
                        serde_json::Value::Object(set)
                    }
                })
                .unwrap_or(serde_json::Value::Null);

            let peers_val = if snap.peers.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::Value::Array(snap.peers.iter().map(node_to_go_json).collect())
            };

            let dns_val = snap
                .dns_config
                .as_ref()
                .map(dns_to_go_json)
                .unwrap_or_else(|| {
                    serde_json::json!({
                        "Resolvers": null,
                        "Routes": null,
                        "FallbackResolvers": null,
                        "Domains": null,
                        "Nameservers": null,
                        "Proxied": false,
                    })
                });

            let derp_val = snap
                .derp_map
                .as_ref()
                .map(derp_map_to_go_json)
                .unwrap_or(serde_json::Value::Null);

            let (tka_enabled, tka_head) = snap
                .tka
                .as_ref()
                .map(|t| (t.is_enabled(), t.head.clone()))
                .unwrap_or_else(|| (false, String::new()));

            let domain = snap
                .self_node
                .as_ref()
                .and_then(|n| n.tailnet.clone())
                .unwrap_or_default();

            let user_profiles_val = if snap.user_profiles.is_empty() {
                serde_json::Value::Null
            } else {
                let mut by_id = serde_json::Map::new();
                for (id, profile) in &snap.user_profiles {
                    by_id.insert(
                        id.to_string(),
                        serde_json::json!({
                            "ID": profile.id,
                            "LoginName": profile.login_name,
                            "DisplayName": profile.display_name.as_deref().unwrap_or(""),
                            "ProfilePicURL": profile.profile_pic_url.as_deref().unwrap_or(""),
                            "Groups": profile.groups,
                        }),
                    );
                }
                serde_json::Value::Object(by_id)
            };

            Some(serde_json::json!({
                "Cached": false,
                "SelfNode": self_node_val,
                "AllCaps": all_caps_val,
                "NodeKey": node_key.to_string(),
                "MachineKey": machine_key.to_string(),
                "Peers": peers_val,
                "DNS": dns_val,
                "PacketFilter": null,
                "PacketFilterRules": null,
                "SSHPolicy": null,
                "CollectServices": false,
                "DERPMap": derp_val,
                "DisplayMessages": null,
                "TKAEnabled": tka_enabled,
                "TKAHead": tka_head,
                "Domain": domain,
                "DomainAuditLogID": "",
                "UserProfiles": user_profiles_val,
            }))
        }

        fn health_json(&self) -> Option<serde_json::Value> {
            let state = self.health.current_state();
            serde_json::to_value(&state).ok()
        }

        fn set_component_debug_logging(&self, component: &str, _secs: i64) -> Result<(), String> {
            // Go answers this for a component it cannot switch (`ipn/ipnlocal/local.go:934-936`).
            // The embedder owns the log filter here, so no component has a switch, `magicsock`
            // included. An OK would tell control that logging changed.
            Err(format!("unknown component {component:?}"))
        }

        fn app_connector_domain_routes(
            &self,
        ) -> Option<std::collections::BTreeMap<String, Vec<std::net::IpAddr>>> {
            self.app_connector.as_ref().map(|ac| ac.domain_routes())
        }
    }

    /// Project a domain [`ts_control::Node`] to Go's `tailcfg.Node` JSON shape (public keys only;
    /// `log-upload-auth` is never emitted).
    fn node_to_go_json(node: &ts_control::Node) -> serde_json::Value {
        let name = node.fqdn_opt(true).unwrap_or_else(|| node.hostname.clone());
        let addresses: Vec<String> = node.addresses.iter().map(ToString::to_string).collect();
        let allowed_ips: Vec<String> = node
            .accepted_routes
            .iter()
            .map(ToString::to_string)
            .collect();
        let endpoints: Vec<String> = node
            .underlay_addresses
            .iter()
            .map(ToString::to_string)
            .collect();
        let cap_map: serde_json::Map<String, serde_json::Value> = node
            .cap_map
            .iter()
            .filter(|(k, _)| k.as_str() != ts_control::NODE_ATTR_LOG_UPLOAD_AUTH)
            .map(|(k, vals)| {
                let parsed: Vec<serde_json::Value> = vals
                    .iter()
                    .map(|raw| {
                        serde_json::from_str(raw)
                            .unwrap_or_else(|_| serde_json::Value::String(raw.clone()))
                    })
                    .collect();
                (k.clone(), serde_json::Value::Array(parsed))
            })
            .collect();

        let mut obj = serde_json::Map::new();
        obj.insert("ID".into(), serde_json::json!(node.id));
        obj.insert(
            "StableID".into(),
            serde_json::Value::String(node.stable_id.0.clone()),
        );
        obj.insert("Name".into(), serde_json::Value::String(name));
        obj.insert("User".into(), serde_json::json!(node.user_id));
        obj.insert(
            "Key".into(),
            serde_json::Value::String(node.node_key.to_string()),
        );
        if let Some(expiry) = node.node_key_expiry {
            obj.insert("KeyExpiry".into(), serde_json::json!(expiry));
        }
        obj.insert(
            "Machine".into(),
            serde_json::Value::String(node.machine_key.map(|k| k.to_string()).unwrap_or_default()),
        );
        obj.insert(
            "DiscoKey".into(),
            serde_json::Value::String(node.disco_key.map(|k| k.to_string()).unwrap_or_default()),
        );
        obj.insert("Addresses".into(), serde_json::json!(addresses));
        obj.insert("AllowedIPs".into(), serde_json::json!(allowed_ips));
        obj.insert("Endpoints".into(), serde_json::json!(endpoints));
        obj.insert(
            "HomeDERP".into(),
            serde_json::json!(node.derp_region.map(|r| r.0.get()).unwrap_or(0)),
        );
        obj.insert("Expired".into(), serde_json::Value::Bool(node.expired));
        if let Some(online) = node.online {
            obj.insert("Online".into(), serde_json::Value::Bool(online));
        }
        if let Some(last_seen) = node.last_seen {
            obj.insert("LastSeen".into(), serde_json::json!(last_seen));
        }
        if !node.tags.is_empty() {
            obj.insert("Tags".into(), serde_json::json!(node.tags));
        }
        if !cap_map.is_empty() {
            obj.insert("CapMap".into(), serde_json::Value::Object(cap_map));
        }
        obj.insert(
            "Hostinfo".into(),
            serde_json::json!({
                "Hostname": node.hostname,
            }),
        );
        serde_json::Value::Object(obj)
    }

    /// Project [`ts_control::DnsConfig`] to Go's `tailcfg.DNSConfig` JSON shape.
    fn dns_to_go_json(dns: &ts_control::DnsConfig) -> serde_json::Value {
        let resolver_json = |r: &ts_control::DnsResolver| {
            let (addr, bootstrap) = match &r.transport {
                ts_control::ResolverTransport::Udp(addr) => (addr.to_string(), &[][..]),
                ts_control::ResolverTransport::Http(url) => (url.clone(), &[][..]),
                ts_control::ResolverTransport::Doh {
                    url,
                    bootstrap_resolution,
                }
                | ts_control::ResolverTransport::Dot {
                    url,
                    bootstrap_resolution,
                } => (url.clone(), bootstrap_resolution.as_slice()),
            };
            let mut v = serde_json::json!({
                "Addr": addr,
                "UseWithExitNode": r.use_with_exit_node,
            });
            if !bootstrap.is_empty() {
                v["BootstrapResolution"] = serde_json::json!(bootstrap);
            }
            v
        };
        let resolvers = if dns.resolvers.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::Value::Array(dns.resolvers.iter().map(resolver_json).collect())
        };
        let fallback_resolvers = if dns.fallback_resolvers.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::Value::Array(dns.fallback_resolvers.iter().map(resolver_json).collect())
        };
        let routes = if dns.routes.is_empty() {
            serde_json::Value::Null
        } else {
            let mut m = serde_json::Map::new();
            for (k, v) in &dns.routes {
                m.insert(
                    k.clone(),
                    serde_json::Value::Array(v.iter().map(resolver_json).collect()),
                );
            }
            serde_json::Value::Object(m)
        };
        let domains = if dns.search_domains.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::json!(dns.search_domains)
        };
        let mut json = serde_json::json!({
            "Resolvers": resolvers,
            "Routes": routes,
            "FallbackResolvers": fallback_resolvers,
            "Domains": domains,
            "Nameservers": null,
            "Proxied": dns.magic_dns,
            "CertDomains": dns.cert_domains,
        });
        // Go leaves these out when empty, and a record's `Type` for A and AAAA
        // (`tailcfg/tailcfg.go:1858,1873,1882-1897`).
        if !dns.extra_records.is_empty() {
            json["ExtraRecords"] = dns
                .extra_records
                .iter()
                .map(|r| serde_json::json!({ "Name": r.name, "Value": r.addr.to_string() }))
                .collect();
        }
        if !dns.exit_node_filtered_set.is_empty() {
            json["ExitNodeFilteredSet"] = serde_json::json!(dns.exit_node_filtered_set);
        }
        json
    }

    /// Project [`ts_control::DerpMap`] to Go's `tailcfg.DERPMap` JSON shape.
    fn derp_map_to_go_json(derp: &ts_control::DerpMap) -> serde_json::Value {
        let mut regions = serde_json::Map::new();
        for (id, region) in derp {
            let nodes: Vec<serde_json::Value> = region
                .servers
                .iter()
                .map(|s| {
                    serde_json::json!({
                        "Name": s.hostname,
                        "RegionID": id.0,
                        "HostName": s.hostname,
                        "DERPPort": s.https_port,
                        "STUNPort": s.stun_port,
                        "STUNOnly": s.stun_only,
                        "CanPort80": s.supports_port_80,
                    })
                })
                .collect();
            regions.insert(
                id.0.to_string(),
                serde_json::json!({
                    "RegionID": id.0,
                    "RegionCode": region.info.code,
                    "RegionName": region.info.name,
                    "Nodes": nodes,
                }),
            );
        }
        serde_json::json!({
            "Regions": regions,
        })
    }
}

/// Flatten a kameo delegated-reply [`SendError`] for the id-token RPC into the RPC's own
/// [`ts_control::IdTokenError`].
///
/// A [`SendError::HandlerError`](kameo::error::SendError::HandlerError) carries the real
/// `IdTokenError` produced by the handler and is surfaced verbatim. Any other send failure (actor
/// not running / stopped, mailbox full, send timeout) is a delivery problem rather than an RPC
/// result, so it collapses to a transient [`ts_control::IdTokenError::NetworkError`]. Factored out
/// of [`Runtime::fetch_id_token`] so this mapping is unit-testable without standing up an actor.
fn flatten_send_err<M>(
    e: kameo::error::SendError<M, ts_control::IdTokenError>,
) -> ts_control::IdTokenError {
    match e {
        kameo::error::SendError::HandlerError(err) => err,
        _ => ts_control::IdTokenError::NetworkError,
    }
}

/// Flatten a kameo `SendError` from a web-client auth ask into a [`ts_control::WebClientError`].
fn flatten_web_client_send_err<M>(
    e: kameo::error::SendError<M, ts_control::WebClientError>,
) -> ts_control::WebClientError {
    match e {
        kameo::error::SendError::HandlerError(err) => err,
        _ => ts_control::WebClientError::NetworkError,
    }
}

/// Flatten a kameo `SendError` from the `Logout` ask into a [`ts_control::LogoutError`].
///
/// A `HandlerError` carries the real `LogoutError` from the control RPC and is surfaced verbatim;
/// any other send failure (actor not running / stopped, mailbox full, send timeout) — a delivery
/// problem, not a logout result — collapses to the transient [`ts_control::LogoutError::NetworkError`]
/// (logout is idempotent, so a retry after a delivery failure is safe). Factored out of
/// [`Runtime::logout`] so the mapping is unit-testable without standing up an actor.
fn flatten_logout_send_err<M>(
    e: kameo::error::SendError<M, ts_control::LogoutError>,
) -> ts_control::LogoutError {
    match e {
        kameo::error::SendError::HandlerError(err) => err,
        _ => ts_control::LogoutError::NetworkError,
    }
}

/// Flatten a kameo `SendError` from the `SetDns` ask into a [`ts_control::SetDnsError`].
///
/// A `HandlerError` carries the real `SetDnsError` from the set-dns RPC and is surfaced verbatim;
/// any other send failure (actor not running / stopped, mailbox full, send timeout) — a delivery
/// problem, not a publish result — collapses to the transient
/// [`ts_control::SetDnsError::NetworkError`]. Factored out of [`Runtime::set_dns`] so the mapping is
/// unit-testable without standing up an actor.
fn flatten_set_dns_send_err<M>(
    e: kameo::error::SendError<M, ts_control::SetDnsError>,
) -> ts_control::SetDnsError {
    match e {
        kameo::error::SendError::HandlerError(err) => err,
        _ => ts_control::SetDnsError::NetworkError,
    }
}

/// Flatten a kameo `SendError` from a TKA mutation ask (`TkaSign`/`TkaDisable`) into a
/// [`ts_control::TkaSyncError`]. A `HandlerError` carries the real RPC error; any other send failure
/// (actor shutdown / mailbox closed) is surfaced as the transient
/// [`ts_control::TkaSyncError::NetworkError`]. Generic over the message type so both share it.
fn flatten_tka_send_err<M>(
    e: kameo::error::SendError<M, ts_control::TkaSyncError>,
) -> ts_control::TkaSyncError {
    match e {
        kameo::error::SendError::HandlerError(err) => err,
        _ => ts_control::TkaSyncError::NetworkError,
    }
}

/// Flatten a kameo `SendError` from a TKA write ask into [`TkaWriteError`].
fn flatten_tka_write_err<M>(e: kameo::error::SendError<M, TkaWriteError>) -> TkaWriteError {
    match e {
        kameo::error::SendError::HandlerError(err) => err,
        _ => TkaWriteError::ActorUnavailable,
    }
}

/// Flatten a kameo `SendError` from the `GetCertificate` / `GetCertPair` ask into a
/// [`ts_control::CertError`].
///
/// A `HandlerError` carries the real `CertError` produced by the ACME issuance and is surfaced
/// verbatim. `CertError` has no transient-network variant, so any other send failure (actor not
/// running / stopped, mailbox full, send timeout) — a delivery problem rather than an issuance
/// result — collapses to a [`ts_control::CertError::Io`]. Generic over the message type, so it
/// serves both [`Runtime::get_certificate`] and [`Runtime::cert_pair`]; factored out so the mapping
/// is unit-testable without standing up an actor.
#[cfg(feature = "acme")]
fn flatten_cert_send_err<M>(
    e: kameo::error::SendError<M, ts_control::CertError>,
) -> ts_control::CertError {
    match e {
        kameo::error::SendError::HandlerError(err) => err,
        _ => ts_control::CertError::Io(std::io::Error::other(
            "control runner unavailable for certificate issuance",
        )),
    }
}

/// Fill each peer's path state for [`Runtime::status`] from the direct manager's and multiderp's
/// batched reads: `cur_addr`, then `peer_relay` and `relay` for the peers with no trusted direct
/// address. A failed ask reads as "no path" rather than failing the whole status.
async fn peer_path_state(
    direct_manager: &ActorRef<DirectManager>,
    derp: &ActorRef<Multiderp>,
    activity: &dataplane::PeerActivity,
    peers_with_ids: Vec<(ts_transport::PeerId, status::StatusNode)>,
) -> Vec<status::StatusNode> {
    // Join per-peer connectivity (Go `PeerStatus.CurAddr`): one batched query to the direct
    // manager for every peer's current trusted direct endpoint, then fill `cur_addr` on each
    // `StatusNode`. A peer absent from the map has no trusted direct address (`cur_addr =
    // None`); it may still send over a confirmed peer relay (`peer_relay`, below). This
    // is a snapshot of magicsock's path state, not of the route (the route updater may not have
    // caught up), and the path can expire/re-confirm between calls (matches Go's snapshot
    // semantics). The `watch_netmap` stream intentionally carries no connectivity (it is a
    // netmap watch, not a path-state watch, and does not re-fire on direct↔relay flips).
    let ids: Vec<ts_transport::PeerId> = peers_with_ids.iter().map(|(id, _)| *id).collect();
    let best_addrs = direct_manager
        .ask(direct::BestAddrs { ids: ids.clone() })
        .await
        .unwrap_or_default();

    // For the peers with NO trusted direct address, resolve the inferred DERP region CODE (Go
    // `PeerStatus.Relay`). One batched ask to multiderp. Go can report `Relay` alongside
    // `CurAddr`; filling it only when `cur_addr` is `None` is this crate's choice. The code is
    // an observed or home-fallback region and does not name the active transport: a peer may be
    // sending over a confirmed peer relay while it shows a code here.
    let relay_ids: Vec<ts_transport::PeerId> = ids
        .into_iter()
        .filter(|id| !best_addrs.contains_key(id))
        .collect();
    let (relay_codes, peer_relays) = if relay_ids.is_empty() {
        Default::default()
    } else {
        // Go `PeerStatus.PeerRelay`: the confirmed peer-relay path a send uses, which is the
        // case only without a trusted direct address (`endpoint.populatePeerStatus`,
        // `endpoint.go:2274-2279`). One batched ask for the same peers.
        let peer_relays = direct_manager
            .ask(direct::PeerRelayPaths {
                ids: relay_ids.clone(),
            })
            .await
            .unwrap_or_default();
        let relay_codes = derp
            .ask(multiderp::RelayCodesForPeers { ids: relay_ids })
            .await
            .unwrap_or_default();
        (relay_codes, peer_relays)
    };

    // Go `PeerStatus.Active`: a send within `sessionActiveTimeout`
    // (`wgengine/magicsock/endpoint.go:2272`).
    let active = activity.sent_within(ts_magicsock::SESSION_ACTIVE_TIMEOUT);
    status::join_path_state(
        peers_with_ids,
        &best_addrs,
        &peer_relays,
        &relay_codes,
        &active,
    )
}

pub(crate) async fn apply_relay_server_port(
    direct: &ActorRef<direct::DirectManager>,
    control: &ActorRef<control_runner::ControlRunner>,
    port: Option<u16>,
) -> Result<(), Error> {
    direct.ask(direct::SetRelayServerPort(port)).await?;
    control
        .ask(control_runner::SetPeerRelay(port.is_some()))
        .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn suggest_exit_node_from_runtime_state(
    preferred_derp: Option<u32>,
    region_latency: &exit_node_suggest::RegionLatencies,
    self_node: Option<&ts_control::Node>,
    peers: &[ts_control::Node],
    derp_map: Option<&ts_control::FoldedDerpMap>,
    route_check: Option<&routecheck::RouteCheckReport>,
    force_rc: Option<&str>,
    prev: Option<&ts_control::StableNodeId>,
    allowed: Option<&std::collections::HashSet<ts_control::StableNodeId>>,
) -> Result<Option<ExitNodeSuggestion>, SuggestExitNodeError> {
    use ts_control::{NODE_ATTR_SUGGEST_EXIT_NODE, NODE_ATTR_TRAFFIC_STEERING};

    let candidates: Vec<exit_node_suggest::ExitNodeCandidate> = peers
        .iter()
        // An expired peer keeps its routes and its attributes, but it has no tunnel.
        .filter(|peer| !peer.expired)
        .map(|peer| exit_node_suggest::ExitNodeCandidate {
            node_id: peer.id,
            stable_id: peer.stable_id.clone(),
            name: peer
                .fqdn_opt(false)
                .unwrap_or_else(|| peer.hostname.clone()),
            derp_region: peer.derp_region,
            online: peer.online,
            advertises_exit_route: peer
                .accepted_routes
                .iter()
                .any(|route| matches!(route, ipnet::IpNet::V4(v4) if v4.prefix_len() == 0))
                && peer
                    .accepted_routes
                    .iter()
                    .any(|route| matches!(route, ipnet::IpNet::V6(v6) if v6.prefix_len() == 0)),
            has_suggest_cap: peer.has_node_attr(NODE_ATTR_SUGGEST_EXIT_NODE),
            location: peer.extra.host.location.clone(),
        })
        .collect();

    let derp_regions: Option<exit_node_suggest::DerpRegionCoords> = derp_map
        .and_then(|dm| dm.go_regions.as_ref())
        .map(|regions| {
            regions
                .iter()
                .map(|(&id, region)| (id, (region.latitude, region.longitude)))
                .collect()
        });

    let use_routecheck = routecheck::is_enabled(self_node, force_rc);
    let ctx = exit_node_suggest::SuggestContext {
        has_netmap: self_node.is_some(),
        self_node_id: self_node.map(|n| n.id),
        has_traffic_steering: self_node
            .is_some_and(|n| n.has_node_attr(NODE_ATTR_TRAFFIC_STEERING)),
        has_client_side_reachability: self_node
            .is_some_and(|n| n.has_node_attr(routecheck::NODE_ATTR_CLIENT_SIDE_REACHABILITY)),
        has_client_side_reachability_routecheck: self_node.is_some_and(|n| {
            n.has_node_attr(routecheck::NODE_ATTR_CLIENT_SIDE_REACHABILITY_ROUTECHECK)
        }),
        use_routecheck,
        // A report from before it was turned off says nothing about now.
        route_check: route_check.filter(|_| use_routecheck),
        derp_regions: derp_regions.as_ref(),
    };

    exit_node_suggest::suggest_exit_node_full(
        preferred_derp,
        region_latency,
        &ctx,
        &candidates,
        prev,
        &exit_node_suggest::random_region,
        &exit_node_suggest::random_node,
        allowed,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go v1.106.0 cmd/tailscaled/tailscaled.go:880-882: netstack mode turns the bypass off, TUN
    /// mode turns it on, and (our multi-runtime rule) a netstack runtime started after a TUN one
    /// leaves it on.
    #[test]
    fn underlay_bypass_follows_transport_mode_and_never_drops_under_tun() {
        let seen = std::sync::Mutex::new(false);
        let mut calls = Vec::new();
        configure_underlay_bypass(false, &seen, |on| calls.push(on));
        configure_underlay_bypass(true, &seen, |on| calls.push(on));
        configure_underlay_bypass(false, &seen, |on| calls.push(on));
        assert_eq!(calls, [false, true]);
    }

    /// A TUN start in a build without the `tun` feature fails with `TunUnavailable`, so it must
    /// not latch the bypass on for netstack runtimes started after it.
    #[test]
    fn tun_start_without_tun_support_does_not_want_the_bypass() {
        let tun = ts_control::TransportMode::Tun(ts_control::TunConfig {
            name: None,
            mtu: None,
        });
        assert_eq!(wants_underlay_bypass(&tun, false), cfg!(feature = "tun"));
        assert!(!wants_underlay_bypass(
            &ts_control::TransportMode::Netstack,
            false
        ));
    }

    /// The tunnel pads no packet past the MTU of the overlay interface: the configured one in TUN mode,
    /// and else the default, as the netstack uses.
    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn the_tunnel_gets_the_mtu_of_the_overlay_interface() {
        let tun = ts_control::TransportMode::Tun(ts_control::TunConfig {
            name: None,
            mtu: Some(1420),
        });
        for (transport_mode, want) in [(tun, 1420), (ts_control::TransportMode::Netstack, 1280)] {
            let config = ts_control::Config {
                server_url: "http://127.0.0.1:0".parse().unwrap(),
                disable_port_mapper: true,
                transport_mode,
                ..Default::default()
            };
            let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
                .await
                .unwrap();
            let mtu = runtime.dataplane.ask(dataplane::test_support::TunnelMtu);
            assert_eq!(mtu.await.unwrap(), want);
            runtime
                .graceful_shutdown(Some(Duration::from_secs(5)))
                .await;
        }
    }

    /// Without that the kernel would get what a peer outside tailnet lock sends to the peerAPI.
    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn a_tun_node_tells_its_netstack_the_peerapi_address() {
        for tun in [false, true] {
            let mut config = ts_control::Config {
                server_url: "http://127.0.0.1:0".parse().unwrap(),
                disable_port_mapper: true,
                ..Default::default()
            };
            if tun {
                config.transport_mode = ts_control::TransportMode::Tun(ts_control::TunConfig {
                    name: None,
                    mtu: None,
                });
            }
            let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
                .await
                .unwrap();
            let shares = runtime
                .dataplane
                .ask(dataplane::test_support::SharesWithNetstack);
            assert_eq!(shares.await.unwrap(), tun);
            runtime
                .graceful_shutdown(Some(Duration::from_secs(5)))
                .await;
        }
    }

    #[test]
    fn windows_tun_always_starts_network_monitor() {
        let tun = ts_control::TransportMode::Tun(ts_control::TunConfig {
            name: None,
            mtu: None,
        });
        assert!(should_start_netmon(&tun, false, true));
        assert!(should_start_netmon(&tun, true, true));
        assert!(!should_start_netmon(&tun, false, false));
        assert!(should_start_netmon(&tun, true, false));
        assert!(!should_start_netmon(
            &ts_control::TransportMode::Netstack,
            false,
            true
        ));
    }

    /// A TUN start that asks for the network monitor in a build without `network-monitor` fails
    /// with `NetworkMonitorUnavailable`, so it must not latch the bypass on either.
    #[test]
    fn tun_start_without_network_monitor_support_does_not_want_the_bypass() {
        let tun = ts_control::TransportMode::Tun(ts_control::TunConfig {
            name: None,
            mtu: None,
        });
        assert_eq!(
            wants_underlay_bypass(&tun, true),
            cfg!(all(feature = "tun", feature = "network-monitor"))
        );
        assert!(!wants_underlay_bypass(
            &ts_control::TransportMode::Netstack,
            true
        ));
    }

    /// A netstack start that has decided "off" but not yet applied it must not land after a
    /// concurrent TUN start's "on". The netstack setter lets the TUN start run, then waits for it;
    /// unserialized, the TUN start finishes first and the netstack "off" wins.
    #[test]
    fn concurrent_netstack_start_cannot_turn_bypass_off_under_tun() {
        use std::sync::{
            Arc, Barrier, Mutex,
            atomic::{AtomicBool, Ordering},
            mpsc,
        };
        use std::time::Duration;

        let seen = Arc::new(Mutex::new(false));
        let enabled = Arc::new(AtomicBool::new(false));
        let go = Arc::new(Barrier::new(2));
        let (tun_done_tx, tun_done_rx) = mpsc::channel::<()>();

        let tun = {
            let (seen, enabled, go) = (seen.clone(), enabled.clone(), go.clone());
            std::thread::spawn(move || {
                go.wait(); // the netstack start is inside its setter
                configure_underlay_bypass(true, &seen, |on| enabled.store(on, Ordering::SeqCst));
                let _ = tun_done_tx.send(());
            })
        };

        configure_underlay_bypass(false, &seen, |on| {
            go.wait();
            // Serialized, the TUN start is blocked on the lock and this times out.
            let _ = tun_done_rx.recv_timeout(Duration::from_millis(500));
            enabled.store(on, Ordering::SeqCst);
        });
        tun.join().unwrap();

        assert!(*seen.lock().unwrap());
        assert!(
            enabled.load(Ordering::SeqCst),
            "a TUN start must leave the bypass on"
        );
    }

    /// Design F2a-3: a start whose profile directory another runtime holds fails with
    /// [`ErrorKind::ProfileBusy`] before any actor starts, so it replays nothing and never dials
    /// control.
    #[tokio::test]
    async fn a_profile_directory_it_cannot_own_stops_the_start_before_control() {
        let parent =
            std::env::temp_dir().join(format!("ts-rs-runtime-profile-{}", std::process::id()));
        std::fs::remove_dir_all(&parent).ok();
        let dir = parent.join("profile");
        let held = tka_chain::ProfileLease::acquire(&dir)
            .await
            .expect("the first owner's lease");
        let control = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let start = |dir: std::path::PathBuf| {
            let config = ts_control::Config {
                server_url: format!("http://{}", control.local_addr().unwrap())
                    .parse()
                    .unwrap(),
                netmap_cache_dir: Some(dir),
                disable_port_mapper: true,
                ..Default::default()
            };
            Runtime::spawn(config, None, ts_keys::NodeState::generate())
        };

        let busy = start(dir.clone()).await;
        let dialled = tokio::time::timeout(Duration::from_millis(200), control.accept())
            .await
            .is_ok();
        drop(held);
        std::fs::remove_dir_all(&parent).ok();
        assert!(
            matches!(&busy, Err(e) if e.kind == ErrorKind::ProfileBusy),
            "a held directory is busy"
        );
        assert!(!dialled, "control was never dialled");
    }

    /// A runtime that is an App Connector, before any netmap.
    ///
    /// A control that never answers keeps the runtime's own control runner in its registration. The
    /// routes loop starts again with a registered runner of `stack`.
    async fn app_connector_runtime(stack: &key_handoff::tests::Stack) -> Runtime {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = ts_control::Config {
            server_url: format!("http://{}", silent.local_addr().unwrap())
                .parse()
                .unwrap(),
            disable_port_mapper: true,
            advertise_app_connector: true,
            peerapi_port: Some(41234),
            advertise_routes: vec!["10.0.0.0/24".parse().unwrap()],
            // Without a port the forwarder has nothing to run.
            forward_tcp_ports: vec![443],
            ..Default::default()
        };
        let mut runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
            .await
            .unwrap();
        let started = runtime.app_connector_routes.take();
        started.expect("the routes loop runs").abort();
        runtime.control = control_runner::status_handoff_tests::runner(stack).await.0;
        runtime.app_connector_routes = Some(tokio::spawn(app_connector_routes_loop(
            runtime.app_connector.clone().unwrap(),
            Arc::clone(&runtime.advertise),
            Arc::clone(&runtime.advertise_apply),
            runtime.forwarder.downgrade(),
            runtime.control.downgrade(),
        )));
        runtime
    }

    /// Wait until the running forwarder accepts exactly `expected`, and this node's Hostinfo
    /// advertises it.
    async fn delivered_routes_become(runtime: &Runtime, expected: &[&str]) {
        let sorted = |mut routes: Vec<ipnet::IpNet>| {
            routes.sort();
            routes
        };
        let expected = sorted(expected.iter().map(|r| r.parse().unwrap()).collect());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let installed = runtime.forwarder.ask(forwarder_actor::InstalledRoutes);
            let installed = sorted(installed.await.unwrap());
            let sent = runtime.control.ask(control_runner::RoutableIpsForTest);
            let sent = sent.await.unwrap().map(sorted);
            if installed == expected && sent.as_ref() == Some(&expected) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "expected {expected:?}, the forwarder has {installed:?}, Hostinfo has {sent:?}"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// The connector's routes come and go beside the user's, at the forwarder and in the Hostinfo:
    /// with a netmap, a DNS answer, an edit of the user's routes and a logout.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_connector_routes_are_advertised_beside_the_users_routes() {
        let stack = key_handoff::tests::Stack::start().await;
        let runtime = app_connector_runtime(&stack).await;
        let connector = runtime.app_connector.clone().unwrap();
        let answer = |last| app_connector::tests::answer("app.example", &[last]);

        let mut self_node = peer_tracker::tka_tests::peer_node("self", [7; 32], vec![]);
        self_node.cap_map.insert(
            app_connector::APP_CONNECTORS_CAP.into(),
            vec![
                r#"{"domains":["app.example"],"routes":["10.0.0.0/24","198.51.100.0/24"],"connectors":["*"]}"#
                    .into(),
            ],
        );
        let map = ts_control::FoldedMap {
            self_node: Some(Arc::new(self_node)),
            ..Default::default()
        };
        let update = Arc::new(
            crate::compat::LegacyProjection::default()
                .project(ts_control::SessionOpen::Fresh, &map),
        );
        runtime.env.publish(update).await.unwrap();
        delivered_routes_become(&runtime, &["10.0.0.0/24", "198.51.100.0/24"]).await;

        connector.learn(&answer(5));
        let learned = ["10.0.0.0/24", "198.51.100.0/24", "192.0.2.5/32"];
        delivered_routes_become(&runtime, &learned).await;

        // An exit-node toggle keeps the connector's routes.
        runtime.set_advertise_exit_node(true).await.unwrap();
        let mut with_exit = learned.to_vec();
        with_exit.extend(["0.0.0.0/0", "::/0"]);
        delivered_routes_become(&runtime, &with_exit).await;
        runtime.set_advertise_exit_node(false).await.unwrap();
        delivered_routes_become(&runtime, &learned).await;

        // The user drops 10.0.0.0/24, so control's route for it now counts. The learned address goes.
        let set = |route: &str| runtime.set_advertise_routes(vec![route.parse().unwrap()]);
        set("10.9.0.0/24").await.unwrap();
        let edited = ["10.9.0.0/24", "10.0.0.0/24", "198.51.100.0/24"];
        delivered_routes_become(&runtime, &edited).await;
        connector.learn(&answer(6));
        let mut learned = edited.to_vec();
        learned.push("192.0.2.6/32");
        delivered_routes_become(&runtime, &learned).await;

        // Unset: only control's routes stay.
        runtime.set_advertise_routes(vec![]).await.unwrap();
        delivered_routes_become(&runtime, &edited[1..]).await;
        set("10.9.0.0/24").await.unwrap();
        connector.learn(&answer(7));

        let epoch = ts_control::Epoch::initial();
        runtime
            .env
            .publish(peer_tracker::Reset { epoch })
            .await
            .unwrap();
        delivered_routes_become(&runtime, &["10.9.0.0/24"]).await;
        runtime
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    /// Hostile DNS churn (many distinct answers arriving in a tight burst) must coalesce into a
    /// bounded number of control/forwarder pushes instead of pushing once per query.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_connector_routes_loop_coalesces_rapid_dns_bursts() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let connector = Arc::new(app_connector::tests::connector(&["app.example"], &[]));
        // Drain the initial notify from configure so we measure only the DNS burst.
        let _ = futures::FutureExt::now_or_never(connector.changed());

        let advertise = Arc::new(std::sync::Mutex::new(AdvertiseState::default()));
        let advertise_apply = Arc::new(tokio::sync::Mutex::new(()));
        let pushes = Arc::new(AtomicUsize::new(0));
        let last_pushed = Arc::new(std::sync::Mutex::new(Vec::<ipnet::IpNet>::new()));

        let pushes_task = Arc::clone(&pushes);
        let last_task = Arc::clone(&last_pushed);
        let task = tokio::spawn(app_connector_routes_loop_with(
            Arc::clone(&connector),
            Arc::clone(&advertise),
            Arc::clone(&advertise_apply),
            Duration::from_millis(400),
            move |adv, routes| {
                let pushes = Arc::clone(&pushes_task);
                let last = Arc::clone(&last_task);
                async move {
                    pushes.fetch_add(1, Ordering::SeqCst);
                    adv.lock().unwrap().connector_routes = routes.clone();
                    *last.lock().unwrap() = routes;
                    std::ops::ControlFlow::Continue(())
                }
            },
        ));

        // Feed 20 distinct DNS answers spaced 5 ms apart (~100 ms total, well inside one 400 ms
        // throttle window). Without throttling each answer wakes the loop and pushes separately.
        for last_octet in 1u8..=20 {
            connector.learn(&app_connector::tests::answer("app.example", &[last_octet]));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Wait until all 20 routes are delivered in the trailing coalesced push.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if last_pushed.lock().unwrap().len() == 20 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for 20 coalesced routes, got {}",
                last_pushed.lock().unwrap().len()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Give one extra window to make sure no spurious extra push happens after convergence.
        tokio::time::sleep(Duration::from_millis(450)).await;
        task.abort();

        let count = pushes.load(Ordering::SeqCst);
        assert!(
            (1..=3).contains(&count),
            "20 rapid DNS answers within one 400 ms window must coalesce into <=3 control pushes, got {count}"
        );
        assert_eq!(last_pushed.lock().unwrap().len(), 20);
    }

    /// CodeRabbit on #740: a profile path that cannot be made absolute (here an empty one) stays
    /// in the config, so the start-up warning names the directory it gave up on.
    #[test]
    fn a_path_that_cannot_be_frozen_stays_configured() {
        let mut config = ts_control::Config {
            netmap_cache_dir: Some(std::path::PathBuf::new()),
            ..Default::default()
        };
        assert!(super::freeze_profile_dir(&mut config).is_err());
        assert_eq!(config.netmap_cache_dir, Some(std::path::PathBuf::new()));
    }

    /// A profile directory the runtime cannot use (here a file, or a directory other users can
    /// read) does not stop the start, as an unusable cache directory did not before the chain
    /// store: the runtime runs without a netmap cache, with the chain in memory, and writes
    /// nothing there.
    #[tokio::test]
    async fn an_unusable_profile_directory_runs_without_a_cache() {
        let parent =
            std::env::temp_dir().join(format!("ts-rs-runtime-unusable-{}", std::process::id()));
        std::fs::remove_dir_all(&parent).ok();
        std::fs::create_dir_all(&parent).unwrap();
        let file = parent.join("file");
        std::fs::write(&file, b"").unwrap();
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut unusable = vec![file];
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let shared = parent.join("shared");
            std::fs::create_dir(&shared).unwrap();
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
            unusable.push(shared);
        }
        let refused = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        for dir in unusable {
            let runtime = runtime_at(refused, &dir).await;
            assert!(holds(&runtime).0.is_none(), "no lease on {dir:?}");
            assert!(
                runtime
                    .graceful_shutdown(Some(Duration::from_secs(10)))
                    .await,
                "the runtime shuts down"
            );
            if dir.is_dir() {
                assert_eq!(
                    std::fs::read_dir(&dir).unwrap().count(),
                    0,
                    "nothing is written in {dir:?}"
                );
            }
        }
        std::fs::remove_dir_all(&parent).ok();
    }

    /// Review 93 R1-B4: the configuration the runtime hands to its control runner (the chain
    /// store, the cache replay, the cache writer) carries the profile path fixed at start-up, so a
    /// later change of working directory cannot point the cache at another profile.
    #[test]
    fn the_configured_profile_directory_is_fixed_at_start_up() {
        let mut config = ts_control::Config {
            netmap_cache_dir: Some("profile/./".into()),
            ..Default::default()
        };
        freeze_profile_dir(&mut config).unwrap();
        assert_eq!(
            config.netmap_cache_dir,
            Some(std::env::current_dir().unwrap().join("profile"))
        );
        let mut memory = ts_control::Config::default();
        freeze_profile_dir(&mut memory).unwrap();
        assert_eq!(memory.netmap_cache_dir, None);
    }

    /// A runtime for these tests: control at `control` (a loopback port), the profile in `dir`.
    async fn runtime_at(control: std::net::SocketAddr, dir: &std::path::Path) -> Runtime {
        let config = ts_control::Config {
            server_url: format!("http://{control}").parse().unwrap(),
            netmap_cache_dir: Some(dir.to_path_buf()),
            disable_port_mapper: true,
            ..Default::default()
        };
        Runtime::spawn(config, None, ts_keys::NodeState::generate())
            .await
            .expect("the runtime starts")
    }

    fn profile_dir(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ts-rs-runtime-lease-{}-{label}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        dir
    }

    /// The runtime's own holds on its profile: the lease and the chain store's owner token.
    fn holds(
        runtime: &Runtime,
    ) -> (
        Option<Arc<tka_chain::ProfileLease>>,
        Arc<tka_chain::StoreOwner>,
    ) {
        let teardown = runtime.teardown.lock().unwrap();
        let teardown = teardown.as_ref().expect("not stopped yet");
        (teardown.profile_lease.clone(), teardown.store_owner.clone())
    }

    /// Keeps the control runner in a handler until the sender goes.
    struct Busy(tokio::sync::oneshot::Receiver<()>);
    impl kameo::message::Message<Busy> for control_runner::ControlRunner {
        type Reply = ();
        async fn handle(&mut self, busy: Busy, _: &mut kameo::message::Context<Self, ()>) {
            busy.0.await.ok();
        }
    }

    /// A stop ends the whole runtime while other callers still hold it: a lookup that waits for the
    /// first netmap gets its error at once, also when another actor is slow to stop. Then no actor
    /// stays, and a new runtime can take the profile.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_ends_a_runtime_that_a_waiting_caller_holds() {
        // Control accepts the connection and never answers, so no netmap comes.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("stop-shared");
        let runtime = Arc::new(runtime_at(silent.local_addr().unwrap(), &dir).await);
        let mut whois = Box::pin(runtime.whois("100.64.0.7:80".parse().unwrap()));
        assert!(futures::poll!(&mut whois).is_pending());
        // The tracker has handled the lookup when it answers this.
        let tracker = runtime.peer_tracker.upgrade().unwrap();
        tracker.ask(peer_tracker::GetStatus).await.unwrap();
        assert!(futures::poll!(&mut whois).is_pending());

        assert!(
            !runtime.stopped(Some(Duration::ZERO)).await,
            "it still runs"
        );
        let (free, busy) = tokio::sync::oneshot::channel();
        runtime.control.tell(Busy(busy)).await.unwrap();
        runtime.stop();
        runtime.stop();
        let answer = tokio::time::timeout(Duration::from_secs(5), &mut whois).await;
        drop(free);
        let ended = runtime.stopped(Some(Duration::from_secs(10))).await;
        let next = tka_chain::ProfileLease::try_acquire(&dir).await.map(drop);
        tokio::time::timeout(Duration::from_secs(5), async {
            tracker.wait_for_shutdown().await;
            runtime.direct.wait_for_shutdown().await;
            runtime.multiderp.wait_for_shutdown().await;
        })
        .await
        .expect("no actor stays");
        drop(whois);
        drop(runtime);
        std::fs::remove_dir_all(&dir).ok();

        assert!(answer.expect("the lookup ends").is_err());
        assert!(ended, "the teardown ends");
        assert!(next.is_ok(), "the profile is free: {next:?}");
    }

    /// The sockets of a stopped runtime are closed, so the next one can take its pinned ports. A
    /// socket that closes a moment later does so in some of the rounds only.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stopped_runtime_has_closed_its_sockets() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        // Held together, so that they differ.
        let free = [(); 2].map(|()| std::net::UdpSocket::bind("0.0.0.0:0").unwrap());
        let [underlay, relay] = free.map(|socket| socket.local_addr().unwrap());
        let config = ts_control::Config {
            server_url: format!("http://{}", silent.local_addr().unwrap())
                .parse()
                .unwrap(),
            wireguard_listen_port: Some(underlay.port()),
            relay_server_port: Some(relay.port()),
            disable_port_mapper: true,
            ..Default::default()
        };
        for round in 0..100 {
            let keys = ts_keys::NodeState::generate();
            let runtime = Runtime::spawn(config.clone(), None, keys).await.unwrap();
            for port in [underlay, relay] {
                let bound = std::net::UdpSocket::bind(port);
                assert!(bound.is_err(), "round {round}: the runtime has {port}");
            }
            runtime.stop();
            assert!(runtime.stopped(Some(Duration::from_secs(10))).await);
            for port in [underlay, relay] {
                let bound = std::net::UdpSocket::bind(port);
                assert!(bound.is_ok(), "round {round}: {port}: {bound:?}");
            }
        }
    }

    /// The profile of a stopped runtime is free only once a chain write it admitted has finished.
    /// Until then a bounded wait for the end says so, and the teardown goes on after it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_frees_the_profile_after_the_last_admitted_write() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("stop-write");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let write = holds(&runtime).0.expect("a lease");
        runtime.stop();
        let early = runtime.stopped(Some(Duration::from_millis(200))).await;
        let while_writing = tka_chain::ProfileLease::try_acquire(&dir).await.map(drop);
        drop(write);
        let ended = runtime.stopped(Some(Duration::from_secs(10))).await;
        let after = tka_chain::ProfileLease::try_acquire(&dir).await.map(drop);
        drop(runtime);
        std::fs::remove_dir_all(&dir).ok();

        assert!(!early, "a write holds the profile");
        assert!(while_writing.is_err(), "nobody else takes it");
        assert!(ended, "the write has finished");
        assert!(after.is_ok(), "the profile is free: {after:?}");
    }

    /// A request to control does not outlive its caller, nor the runtime: it could otherwise write
    /// for the old node after a new one has started.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_control_request_ends_with_its_caller_and_with_a_stop() {
        use tokio::io::AsyncReadExt as _;

        // Not the IPv4 loopback: tests that use a refused port there keep dialing it, and it could
        // now be this one.
        let silent = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let dir = profile_dir("stop-request");
        let config = ts_control::Config {
            server_url: format!("http://{}", silent.local_addr().unwrap())
                .parse()
                .unwrap(),
            netmap_cache_dir: Some(dir.clone()),
            disable_port_mapper: true,
            // The accepted connections stay silent, so the key can come without TLS.
            allow_http_key_fetch: true,
            ..Default::default()
        };
        let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
            .await
            .expect("the runtime starts");
        // A request fetches control's key before it dials for itself, so it has one connection here.
        let accept = async || {
            tokio::time::timeout(Duration::from_secs(5), silent.accept())
                .await
                .expect("a connection")
                .unwrap()
                .0
        };
        let closed = async |mut conn: tokio::net::TcpStream| {
            let mut sent = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut sent))
                .await
                .is_ok()
        };
        let _registration = accept().await;

        let mut abandoned = Box::pin(runtime.set_dns("a.example".into(), "1".into()));
        assert!(futures::poll!(&mut abandoned).is_pending());
        let conns = accept().await;
        assert!(futures::poll!(&mut abandoned).is_pending());
        drop(abandoned);
        let ended_with_caller = closed(conns).await;

        let mut request = Box::pin(runtime.set_dns("a.example".into(), "2".into()));
        assert!(futures::poll!(&mut request).is_pending());
        let conns = accept().await;
        assert!(futures::poll!(&mut request).is_pending());
        runtime.stop();
        let answer = tokio::time::timeout(Duration::from_secs(5), &mut request).await;
        let ended_with_stop = closed(conns).await;
        drop(request);
        runtime
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
        std::fs::remove_dir_all(&dir).ok();

        assert!(ended_with_caller, "the caller has gone");
        assert!(answer.expect("the caller gets an answer").is_err());
        assert!(ended_with_stop, "the runtime has stopped");
    }

    /// Review 93 R1-B1/B2: the runtime holds its profile's lease for its whole lifetime, even
    /// after its control runner stopped on a failed registration, and a graceful shutdown reports
    /// success only once the lease is released, a chain write still holding it included; one that
    /// times out leaves the lease to its last holder.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_runtime_holds_its_lease_until_shutdown_releases_it() {
        let refused = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let dir = profile_dir("held");

        let runtime = runtime_at(refused, &dir).await;
        let mut state = runtime.watch_state();
        tokio::time::timeout(
            Duration::from_secs(20),
            state.wait_for(|state| matches!(state, DeviceState::Failed(_))),
        )
        .await
        .expect("registration fails")
        .unwrap();
        let while_failed = tka_chain::ProfileLease::acquire(&dir).await.err();
        // A chain write the control runner admitted holds the lease past the runner.
        let write = holds(&runtime).0.expect("a lease");
        let finishing = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(write);
        });
        let started = tokio::time::Instant::now();
        let shut_down = runtime
            .graceful_shutdown(Some(Duration::from_secs(10)))
            .await;
        let shutdown_took = started.elapsed();
        finishing.await.unwrap();
        // One attempt: a lease released late would be missed by the retrying acquire.
        let after_shutdown = tka_chain::ProfileLease::try_acquire(&dir).await.map(drop);

        let runtime = runtime_at(refused, &dir).await;
        let write = holds(&runtime).0.expect("a lease");
        let timed_out = !runtime
            .graceful_shutdown(Some(Duration::from_millis(200)))
            .await;
        let while_writing = tka_chain::ProfileLease::acquire(&dir).await.err();
        drop(write);
        let after_write = tka_chain::ProfileLease::acquire(&dir).await.map(drop);
        std::fs::remove_dir_all(&dir).ok();

        assert!(
            matches!(while_failed, Some(tka_chain::LeaseError::Busy(_))),
            "a failed registration keeps the lease: {while_failed:?}"
        );
        assert!(shut_down, "the shutdown completes");
        assert!(
            shutdown_took >= Duration::from_millis(250),
            "once the write released the lease: {shutdown_took:?}"
        );
        assert!(
            after_shutdown.is_ok(),
            "the next owner takes the lease at once: {after_shutdown:?}"
        );
        assert!(timed_out, "a held write times the shutdown out");
        assert!(
            matches!(while_writing, Some(tka_chain::LeaseError::Busy(_))),
            "and keeps the lease: {while_writing:?}"
        );
        assert!(
            after_write.is_ok(),
            "and hands it on once the write ends: {after_write:?}"
        );
    }

    /// Go answers "no self node" at once without a netmap (`ipn/ipnlocal/web_client.go:176-179`).
    /// While control does not answer the registration, a web client request must not queue behind
    /// it until its own timeout.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn web_client_requests_fail_at_once_while_the_node_registers() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("web-client");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let answers = tokio::time::timeout(Duration::from_secs(5), async {
            (
                runtime.web_client_init(1).await,
                runtime
                    .web_client_wait(1, "id".into(), Duration::ZERO)
                    .await,
            )
        })
        .await;
        runtime
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
        std::fs::remove_dir_all(&dir).ok();
        let (init, wait) = answers.expect("neither request waits for the registration");
        assert_eq!(init.unwrap_err(), ts_control::WebClientError::NoSelfNode);
        assert_eq!(wait.unwrap_err(), ts_control::WebClientError::NoSelfNode);
    }

    /// The limit of a web client request also holds while the control runner has no time to start it.
    #[tokio::test]
    async fn web_client_requests_keep_their_limit_while_the_runner_is_busy() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("web-client-busy");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let (release, busy) = tokio::sync::oneshot::channel();
        runtime.control.tell(Busy(busy)).await.unwrap();

        tokio::time::pause();
        let start = tokio::time::Instant::now();
        let init = runtime.web_client_init(1).await;
        assert_eq!(init.unwrap_err(), ts_control::WebClientError::Timeout);
        assert_eq!(start.elapsed().as_secs(), 30);
        let start = tokio::time::Instant::now();
        let id = "id".to_owned();
        let wait = runtime.web_client_wait(1, id, Duration::ZERO).await;
        assert_eq!(wait.unwrap_err(), ts_control::WebClientError::Timeout);
        assert_eq!(start.elapsed().as_secs(), 5 * 60);
        tokio::time::resume();

        drop(release);
        runtime
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
        std::fs::remove_dir_all(&dir).ok();
    }

    /// GeiserX #715 with the profile lease: the netmap cache lives in the profile directory, so a
    /// graceful shutdown waits for the cache writes the peer tracker queued before it releases the
    /// lease. A new runtime that takes the directory at once then finds the netmap installed last,
    /// and no write of this runtime can land after it has taken the directory over.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_shutdown_writes_the_queued_netmap_before_it_releases_the_lease() {
        // Control accepts the connection and never answers, so the registration neither succeeds
        // nor fails: a failed one stops the runtime's actors, the peer tracker among them.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("flush");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let tracker = runtime
            .peer_tracker
            .upgrade()
            .expect("the peer tracker runs");

        // An installed update whose cache write is queued behind held cache I/O, as on a slow disk.
        let cache = ts_control::NetmapCache::new(&dir);
        let writer = ts_control::NetmapCacheWriter::new(cache.clone());
        let held = writer.hold_io().await;
        let frame =
            br#"{"Node": {"ID": 9, "StableID": "self", "CapMap": {"cache-network-maps": null}},
            "Peers": [{"ID": 2, "StableID": "peer-2"}]}"#;
        let mut update = ts_control::NetmapFrameDecoder::default()
            .state_update(frame)
            .expect("an update");
        update.netmap_cache = writer.fold(frame, chrono::DateTime::UNIX_EPOCH);
        tracker
            .ask(Arc::new(update))
            .await
            .expect("the peer tracker is alive");
        drop(tracker);

        let shutdown = tokio::spawn(runtime.graceful_shutdown(Some(Duration::from_secs(20))));
        let mut taken_early = None;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Ok(lease) = tka_chain::ProfileLease::try_acquire(&dir).await {
                drop(lease);
                taken_early = Some(cache.path().exists());
                break;
            }
        }
        let pending = !shutdown.is_finished();
        drop(held);
        let shut_down = shutdown.await.unwrap();
        let written = cache.path().exists();
        let after = tka_chain::ProfileLease::try_acquire(&dir).await.map(drop);
        drop(silent);
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(
            taken_early, None,
            "the lease was released with the netmap write still queued (written: {taken_early:?})"
        );
        assert!(pending, "the shutdown waits for the queued write");
        assert!(shut_down, "the shutdown completes once the write can run");
        assert!(written, "the queued netmap is on disk");
        assert!(after.is_ok(), "and the lease is handed on: {after:?}");
    }

    /// Review 93 R2-B3: without a profile directory too, a graceful shutdown reports success only
    /// once the control runner has dropped its chain store (its stop joined the authority task),
    /// and one that times out leaves the store to its holder.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_in_memory_shutdown_waits_for_the_runner_to_drop_its_store() {
        let refused = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let start = async || {
            let config = ts_control::Config {
                server_url: format!("http://{refused}").parse().unwrap(),
                disable_port_mapper: true,
                ..Default::default()
            };
            Runtime::spawn(config, None, ts_keys::NodeState::generate())
                .await
                .expect("the runtime starts")
        };

        let runtime = start().await;
        // The runner still stopping, holding its store.
        let stopping = holds(&runtime).1;
        let finishing = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(stopping);
        });
        let started = tokio::time::Instant::now();
        let shut_down = runtime
            .graceful_shutdown(Some(Duration::from_secs(10)))
            .await;
        let took = started.elapsed();
        finishing.await.unwrap();

        let runtime = start().await;
        let stuck = holds(&runtime).1;
        let timed_out = !runtime
            .graceful_shutdown(Some(Duration::from_millis(200)))
            .await;
        drop(stuck);

        assert!(shut_down, "the shutdown completes");
        assert!(
            took >= Duration::from_millis(250),
            "once the store is dropped: {took:?}"
        );
        assert!(
            timed_out,
            "a runner that does not stop times the shutdown out"
        );
    }

    /// Review 93 R2-B2: FIFOs planted at the chain's and the cached netmap's paths are refused at
    /// once; a start-up that reads them neither hangs nor keeps the lease from a shutdown.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_shutdown_releases_a_start_up_that_met_fifos() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control = silent.local_addr().unwrap();
        let accepting = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = silent.accept().await {
                held.push(stream);
            }
        });
        let dir = profile_dir("fifos");
        drop(tka_chain::ProfileLease::acquire(&dir).await.unwrap());
        for name in [
            ts_control::TKA_CHAIN_CACHE_FILE,
            ts_control::NETMAP_CACHE_FILE,
        ] {
            let path = std::ffi::CString::new(dir.join(name).to_str().unwrap()).unwrap();
            // SAFETY: `path` is a valid NUL-terminated string that outlives the call.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        }
        let runtime = runtime_at(control, &dir).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let shut_down = runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        let after = tka_chain::ProfileLease::acquire(&dir).await;
        accepting.abort();
        std::fs::remove_dir_all(&dir).ok();
        assert!(shut_down, "the shutdown completes");
        assert!(after.is_ok(), "and releases the lease: {after:?}");
    }

    /// While the first registration waits for a person, `status` gives the URL to visit instead of
    /// waiting for a netmap that only comes after the visit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn status_answers_while_the_first_registration_needs_a_person() {
        // Control never answers, so the registration stays in progress.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("status-login");
        let mut runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let url: url::Url = "https://login.example.com/a/1".parse().unwrap();
        let (_state, state_rx) = watch::channel(DeviceState::NeedsLogin(url.clone()));
        runtime.state_rx = state_rx;
        let status = tokio::time::timeout(Duration::from_secs(5), runtime.status()).await;
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();

        let status = status.expect("an answer at once").expect("a status");
        assert_eq!(status.state.auth_url(), Some(&url));
        assert_eq!(status.backend_state, BackendState::NeedsLogin);
        assert_eq!(status.self_node, None);
    }

    /// Go registers a bus watcher under its own lock, never behind the login
    /// (`ipn/ipnlocal/local.go:3989-4013`). A watcher that subscribes while the first registration
    /// waits gets the state and the login URL at once, then the changes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bus_watcher_sees_the_login_url_during_the_first_registration() {
        // Control never answers, so the registration stays in progress.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("bus-login");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let url: url::Url = "https://login.example.com/a/1".parse().unwrap();
        let reported = async |kind| {
            let report = control_runner::FirstAuthForTest(kind);
            runtime.control.ask(report).await.unwrap();
        };
        let watcher = async || {
            let mut watcher = runtime
                .watch_ipn_bus(NotifyWatchOpt::INITIAL_STATE)
                .await
                .expect("a watcher");
            let first = watcher.next().await.expect("the initial state");
            (watcher, first)
        };
        let seen = tokio::time::timeout(Duration::from_secs(5), async {
            let (mut early, connecting) = watcher().await;
            assert_eq!(connecting.state, Some(DeviceState::Connecting));
            reported(ts_control::AuthKind::Url(url.clone())).await;
            let change = early.next().await.expect("the login");
            assert_eq!(change.browse_to_url, Some(url.clone()));
            // A follow-up that fails leaves the URL up, for new watchers too.
            let offline = ts_control::Error::NetworkError(ts_control::Operation::Registration);
            reported(ts_control::AuthKind::Failed(ts_control::AuthFailure {
                error: Arc::new(offline),
            }))
            .await;
            let (_watcher, first) = watcher().await;
            // Control has used the URL up: a new watcher is not sent there.
            reported(ts_control::AuthKind::UrlGone).await;
            let (_watcher, gone) = watcher().await;
            assert_eq!(gone.state, Some(DeviceState::Connecting));
            assert_eq!(gone.browse_to_url, None);
            let gone = early.next().await.expect("the withdrawal");
            assert_eq!(gone.state, Some(DeviceState::Connecting));
            reported(ts_control::AuthKind::NeedsMachineApproval).await;
            (first, early.next().await.expect("the next state"))
        })
        .await;
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();

        let (first, next) = seen.expect("the watcher does not wait for the registration");
        assert_eq!(first.state, Some(DeviceState::NeedsLogin(url.clone())));
        assert_eq!(first.browse_to_url, Some(url));
        assert_eq!(next.state, Some(DeviceState::NeedsMachineAuth));
    }

    /// Control offers a login URL and then refuses the key: the device says so, instead of sending a
    /// person to a URL that no longer helps. A lost connection on the next try does not hide it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_key_replaces_the_login_url_and_outlasts_a_lost_connection() {
        use ts_control::{AuthFailure, AuthKind, Error, InternalErrorKind, Operation};

        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("refused-key");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let expired = Error::Internal(InternalErrorKind::NodeKeyExpired, Operation::Registration);
        let failed = |error| {
            AuthKind::Failed(AuthFailure {
                error: Arc::new(error),
            })
        };
        let mut states = Vec::new();
        for kind in [
            AuthKind::Url("https://login.example/x".parse().unwrap()),
            failed(expired),
            failed(Error::NetworkError(Operation::Registration)),
        ] {
            let report = control_runner::FirstAuthForTest(kind);
            runtime.control.ask(report).await.unwrap();
            states.push(runtime.device_state());
        }
        let waited = runtime.wait_until_running(None).await;
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();

        assert!(matches!(states[0], DeviceState::NeedsLogin(_)));
        let expired = DeviceState::Failed(RegistrationError::KeyExpired);
        assert_eq!(states[1..], [expired.clone(), expired]);
        assert_eq!(waited, Err(RegistrationError::KeyExpired));
    }

    /// No netmap comes while control refuses the key, so every lookup that needs one ends: by
    /// address, node key, name and route, both the waiting ones and the later ones.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_key_ends_every_lookup() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("refused-lookups");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let ip = core::net::IpAddr::from([100, 64, 0, 7]);
        let key = ts_keys::NodeState::generate().node_keys.public;
        let name = || peer_tracker::PeerByName {
            name: "peer".into(),
        };
        let route = || peer_tracker::PeerByAcceptedRoute { ip };
        let lookups = async || {
            let (address, key, path, name, route) = tokio::join!(
                runtime.whois((ip, 80).into()),
                runtime.whois_node_key(key),
                runtime.direct_path(ip),
                runtime.lookup(name()),
                runtime.lookup(route()),
            );
            [
                address.map(drop),
                key.map(drop),
                path.map(drop),
                name.map(drop),
                route.map(drop),
            ]
            .map(|answer| answer.map_err(|error| error.kind))
        };
        let mut waiting = Box::pin(lookups());
        assert!(futures::poll!(&mut waiting).is_pending());
        let kind = ts_control::AuthKind::Rejected("invalid key".into());
        let report = control_runner::FirstAuthForTest(kind);
        runtime.control.ask(report).await.unwrap();
        let answers = tokio::time::timeout(Duration::from_secs(5), async {
            (waiting.await, lookups().await)
        })
        .await;
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();

        let refused = [Err(ErrorKind::RegistrationRefused); 5];
        let (waited, later) = answers.expect("no lookup waits");
        assert_eq!(waited, refused);
        assert_eq!(later, refused);
    }

    /// The calls that read the self node do not wait for the first registration. A route check has
    /// nothing to probe, and a ping ends with its own timeout.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_route_check_answers_during_the_first_registration() {
        // Control never answers, so the registration stays in progress.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("route-check");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let peer = "100.64.0.7".parse().unwrap();
        let answers = tokio::time::timeout(Duration::from_secs(5), async {
            (
                runtime.route_check_probe(Some(Duration::ZERO)).await,
                runtime.file_targets().await.map(|targets| targets.len()),
                runtime.ping_disco(peer, Duration::from_millis(20)).await,
                runtime
                    .watch_ipn_bus(NotifyWatchOpt::empty())
                    .await
                    .map(drop),
            )
        })
        .await;
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();

        let (route_check, targets, ping, watcher) = answers.expect("no call waits");
        assert!(matches!(route_check, Ok(None)), "{route_check:?}");
        assert_eq!(targets, Ok(0));
        assert_eq!(ping, Ok(None));
        assert!(watcher.is_ok());
    }

    /// A control URL that no retry can reach fails the start, instead of a runtime whose control
    /// runner is gone while it reports an error that may clear.
    #[tokio::test]
    async fn an_unsupported_control_url_fails_the_start() {
        let config = ts_control::Config {
            server_url: "ftp://control.invalid".parse().unwrap(),
            disable_port_mapper: true,
            ..Default::default()
        };
        let started = Runtime::spawn(config, None, ts_keys::NodeState::generate()).await;
        let refused = started.err().expect("the runtime does not start");
        assert_eq!(
            refused.kind,
            ErrorKind::InvalidConfig(ts_control::ConfigError::ControlUrlUnsupported)
        );
    }

    /// A logout between the registration and the first netmap ends the calls that wait for that
    /// netmap: the ones that wait already and the later ones.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_logout_answers_whoever_waits_for_the_first_netmap() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("logout-no-map");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let registered = control_runner::FirstAuthForTest(ts_control::AuthKind::Succeeded);
        runtime.control.ask(registered).await.unwrap();
        let mut node = Box::pin(async { runtime.control.ask(control_runner::SelfNode).await });
        assert!(futures::poll!(&mut node).is_pending());
        let state = runtime.control.ask(control_runner::CurrentTkaStatus);
        state.await.unwrap();
        assert!(futures::poll!(&mut node).is_pending());

        // The logout itself waits on control; it takes effect at once.
        let mut logout = Box::pin(runtime.logout());
        assert!(futures::poll!(&mut logout).is_pending());
        let answers = tokio::time::timeout(Duration::from_secs(5), async {
            let later = runtime.control.ask(control_runner::Ipv4);
            (node.await.unwrap(), later.await.unwrap())
        })
        .await;
        drop(logout);
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(answers.expect("nobody waits"), (None, None));
    }

    /// A logout while the node registers answers everybody who waits for that registration: the
    /// callers that wait already, those that come later, and a `wait_until_running` with no limit.
    /// Nothing registers this runtime again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_logout_answers_whoever_waits_for_the_first_registration() {
        // Control never answers, so the registration stays in progress.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("logout-waiters");
        let runtime = Arc::new(runtime_at(silent.local_addr().unwrap(), &dir).await);
        let mut node = Box::pin(async { runtime.control.ask(control_runner::SelfNode).await });
        let mut running = Box::pin(runtime.wait_until_running(None));
        assert!(futures::poll!(&mut node).is_pending());
        assert!(futures::poll!(&mut running).is_pending());
        // The actor has taken the first question once it answers this one.
        runtime
            .control
            .ask(control_runner::CurrentTkaStatus)
            .await
            .unwrap();
        assert!(futures::poll!(&mut node).is_pending());
        // The expiry request waits on control. The logout itself takes effect at once.
        let logout = tokio::spawn({
            let runtime = runtime.clone();
            async move { runtime.logout().await }
        });
        let answers = tokio::time::timeout(Duration::from_secs(5), async {
            let parked = (node.await.unwrap(), running.await);
            let later = runtime.control.ask(control_runner::Ipv4).await.unwrap();
            (parked, later, runtime.wait_until_running(None).await)
        })
        .await;
        logout.abort();
        drop(logout.await);
        let control = runtime.control.clone();
        drop(runtime);
        control.wait_for_shutdown().await;
        std::fs::remove_dir_all(&dir).ok();

        let ((node, running), later, again) = answers.expect("nobody waits after the logout");
        assert_eq!((node, later), (None, None));
        let logged_out = Err(RegistrationError::LoggedOut);
        assert_eq!((running, again), (logged_out.clone(), logged_out));
    }

    /// A ping on a node without a netmap says that the node is not running, and one on a node that
    /// stops says so, instead of a timeout.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ping_names_a_node_that_is_not_up() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("ping");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let dst = "192.0.2.1".parse().unwrap();
        let registering = runtime.ping_icmp(dst, Duration::from_millis(100)).await;
        let typed = runtime
            .ping(
                dst,
                ts_control::PingType::PeerApi,
                Duration::from_millis(100),
            )
            .await;
        // A node that is up, and stops during the ping. The control runner is busy until then, so
        // nothing else can end the ping first.
        let node = peer_tracker::tka_tests::peer_node("own", [7; 32], Vec::new());
        let up = runtime.control.ask(control_runner::SetSelfNode(node));
        up.await.unwrap();
        let (free, busy) = tokio::sync::oneshot::channel();
        runtime.control.tell(Busy(busy)).await.unwrap();
        let (stopped, ()) = tokio::join!(biased; runtime.ping_icmp(dst, Duration::MAX), async {
            runtime.stop();
        });
        drop(free);
        let after = runtime.ping_icmp(dst, Duration::from_secs(5)).await;
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(registering, Err(PingError::NotRunning));
        assert_eq!(typed, Err(PingError::NotRunning));
        assert_eq!(stopped, Err(PingError::Cancelled));
        assert_eq!(after, Err(PingError::Cancelled));
    }

    /// The timeout of a ping bounds the whole call, also while the control runner is too busy to
    /// answer the first question, and a stop ends the wait. A busy runner is no missing netmap.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ping_ends_on_time_while_the_control_runner_is_busy() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("ping-busy");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let (free, busy) = tokio::sync::oneshot::channel();
        runtime.control.tell(Busy(busy)).await.unwrap();
        let dst = "192.0.2.1".parse().unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), async {
            let late = runtime.ping_icmp(dst, Duration::from_millis(20)).await;
            let mut stopped = Box::pin(runtime.ping_icmp(dst, Duration::from_secs(3600)));
            assert!(futures::poll!(&mut stopped).is_pending());
            runtime.stop();
            (late, stopped.await)
        })
        .await;
        drop(free);
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();
        let ended = ended.expect("neither ping waits for the runner");
        assert_eq!(ended, (Err(PingError::Timeout), Err(PingError::Cancelled)));
    }

    /// Go's `Auto` stores what a program sets and its `LocalBackend` answers from what it knows,
    /// while `authRoutine` registers (`control/controlclient/auto.go:314`, `:681-705`). None of
    /// these waits for a control that never answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn requests_are_answered_during_the_first_registration() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("answers");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let answers = tokio::time::timeout(Duration::from_secs(5), async {
            runtime.set_hostname("renamed".into()).await.unwrap();
            runtime
                .set_advertise_routes(vec!["192.0.2.0/24".parse().unwrap()])
                .await
                .unwrap();
            runtime.set_relay_server_port(Some(0)).await.unwrap();
            let status = runtime.status().await.unwrap();
            assert_eq!(status.state, DeviceState::Connecting);
            assert_eq!(status.self_node, None);
            assert!(runtime.file_targets().await.unwrap().is_empty());
            assert!(runtime.derp_map().await.unwrap().is_none());
            assert!(runtime.tka_log(1).await.unwrap().is_empty());
            let control = &runtime.control;
            let report = control.ask(control_runner::Netcheck).await.unwrap();
            assert_eq!(report.preferred_derp, None);
            assert!(
                control
                    .ask(control_runner::DnsConfig)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                control
                    .ask(control_runner::CertDomains)
                    .await
                    .unwrap()
                    .is_empty()
            );
            let login = runtime.login(Default::default(), false).await;
            assert_eq!(login.unwrap_err(), control_runner::LoginError::Starting);
        })
        .await;
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();
        answers.expect("no request waits for the registration");
    }

    /// The self node and its addresses wait for the first netmap only while one is on its way: a
    /// registration that fails, or waits for a person or an admin, answers `None` at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_self_node_is_not_awaited_behind_a_failing_registration() {
        let refused = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let dir = profile_dir("self-node");
        let runtime = runtime_at(refused, &dir).await;
        let answers = tokio::time::timeout(Duration::from_secs(10), async {
            (
                runtime.control.ask(control_runner::SelfNode).await.unwrap(),
                runtime.control.ask(control_runner::Ipv4).await.unwrap(),
                runtime.control.ask(control_runner::Ipv6).await.unwrap(),
            )
        })
        .await;
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(answers.expect("no wait"), (None, None, None));
    }

    /// Review 93 R1-B2: a runtime shut down while its registration waits on control (here a
    /// control that never answers) ends the registration and releases its lease, instead of
    /// keeping the profile for as long as control waits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_shutdown_ends_a_registration_that_waits_on_control() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control = silent.local_addr().unwrap();
        let accepting = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = silent.accept().await {
                held.push(stream);
            }
        });
        let dir = profile_dir("silent");
        let runtime = runtime_at(control, &dir).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let shut_down = runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        let after = tka_chain::ProfileLease::acquire(&dir).await;
        accepting.abort();
        std::fs::remove_dir_all(&dir).ok();
        assert!(shut_down, "the shutdown completes");
        assert!(after.is_ok(), "and releases the lease: {after:?}");
    }

    /// The shutdown signal alone ends a registration in progress. The control runner still has its
    /// queue to work through at that time, and the registration must not finish meanwhile.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_shutdown_signal_ends_the_registration_before_the_runner_stops() {
        use tokio::io::AsyncReadExt as _;

        let control = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("signal");
        let runtime = runtime_at(control.local_addr().unwrap(), &dir).await;
        let mut registering = control.accept().await.unwrap().0;
        runtime.shutdown.send_replace(true);
        let mut sent = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(5), async {
            // A reset ends it as well as a close does.
            registering.read_to_end(&mut sent).await.ok();
        })
        .await;
        let runs = runtime.control.is_alive();
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();
        assert!(ended.is_ok(), "the registration ends");
        assert!(runs, "the runner has not stopped");
    }

    /// A stop needs no ownership: with another caller waiting on the runtime, it drops the
    /// registration that control has not answered yet, and it answers the caller.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_ends_the_registration_while_another_caller_holds_the_runtime() {
        use futures::FutureExt as _;
        use tokio::io::AsyncReadExt as _;

        let control = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("stop");
        let runtime = Arc::new(runtime_at(control.local_addr().unwrap(), &dir).await);
        let first = control.accept().await.unwrap().0;
        let caller = tokio::spawn({
            let runtime = runtime.clone();
            async move {
                let node = runtime.control.ask(control_runner::SelfNode).await;
                node.ok().flatten()
            }
        });

        runtime.stop();
        let ended = tokio::time::timeout(Duration::from_secs(5), async {
            runtime.control.wait_for_shutdown().await;
            // Every connection to control ends, whether it was made before the stop or beside it.
            let mut next = Some(first);
            while let Some(mut connection) = next {
                let mut sent = Vec::new();
                // A reset ends it as well as a close does.
                connection.read_to_end(&mut sent).await.ok();
                next = control.accept().now_or_never().map(|c| c.unwrap().0);
            }
            caller.await.unwrap()
        })
        .await;
        std::fs::remove_dir_all(&dir).ok();
        assert!(ended.expect("the registration ends").is_none());
    }

    /// A report reaches health, the control client and the state the DERP regions read, also while
    /// the first registration still waits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reported_network_loss_reaches_health_control_and_derp() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("network-up");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        // Wait until health, control and DERP all hold `up`.
        let settled = async |up: bool| {
            let all = async {
                loop {
                    let held = (
                        !runtime.health.is_unhealthy(health::codes::NETWORK_STATUS),
                        !runtime
                            .control
                            .ask(control_runner::LinkPaused)
                            .await
                            .unwrap(),
                        runtime.multiderp.ask(multiderp::NetworkUp).await.unwrap(),
                    );
                    if held == (up, up, up) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            let in_time = tokio::time::timeout(Duration::from_secs(5), all).await;
            in_time.unwrap_or_else(|_| panic!("health, control and DERP do not hold up={up}"));
        };
        settled(true).await;
        for up in [false, true] {
            runtime.set_network_up(up).await.expect("the bus runs");
            settled(up).await;
        }
        // Reports in quick succession: the last one counts for all three.
        for _ in 0..20 {
            for up in [false, true, false, true] {
                runtime.set_network_up(up).await.unwrap();
            }
            settled(true).await;
        }
        // From several callers at once, the bus carries them in the order they took effect.
        for _ in 0..20 {
            tokio::join!(
                async { runtime.set_network_up(true).await.unwrap() },
                async { runtime.set_network_up(false).await.unwrap() },
                async { runtime.set_network_up(true).await.unwrap() },
            );
            settled(runtime.env.network_up().await).await;
        }
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();
    }

    /// While the built-in monitor runs, a program's report is refused and changes nothing, also
    /// when the monitor runs without `Config::network_monitor` (TUN mode on Windows).
    #[cfg(feature = "network-monitor")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_built_in_monitor_is_the_only_reporter_while_it_is_on() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("network-monitor");
        let mut runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        assert!(!runtime.built_in_monitor && !runtime.env.network_monitor);
        runtime.built_in_monitor = true;
        let refused = runtime.set_network_up(false).await;
        let up = runtime.env.network_up().await;
        let warned = runtime.health.is_unhealthy(health::codes::NETWORK_STATUS);
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(refused.unwrap_err().kind, ErrorKind::NetworkMonitorActive);
        assert!(up && !warned);
    }

    /// `None` must leave the netstack's own default TCP window in place (the 256 KiB throughput
    /// default), and must not silently coerce to some other value.
    #[test]
    fn netstack_config_none_uses_netstack_default() {
        let default = netstack::netcore::Config::default();
        let built = netstack_config_from(None, None, None);
        assert_eq!(
            built.tcp_buffer_size, default.tcp_buffer_size,
            "None must inherit the netstack default TCP buffer size"
        );
    }

    #[test]
    fn netstack_config_mtu_defaults_to_overlay_not_generic_1500() {
        // The crux of the fix: with no explicit MTU, the netstack must use the 1280 overlay MTU, NOT
        // smoltcp's generic 1500 default — otherwise it advertises an MSS that overflows the tunnel.
        let built = netstack_config_from(None, None, None);
        assert_eq!(
            built.mtu,
            usize::from(DEFAULT_OVERLAY_MTU),
            "netstack MTU must default to the 1280 overlay MTU, not the 1500 netstack default"
        );
        assert_ne!(built.mtu, 1500, "must not leave the generic 1500 default");
    }

    #[test]
    fn netstack_config_honors_explicit_mtu_and_rejects_zero() {
        // An explicit (control-supplied) MTU is honored verbatim.
        assert_eq!(netstack_config_from(None, None, Some(1400)).mtu, 1400);
        // A stray 0 is not a usable MTU; fall back to the overlay default (mirrors the TUN).
        assert_eq!(
            netstack_config_from(None, None, Some(0)).mtu,
            usize::from(DEFAULT_OVERLAY_MTU)
        );
    }

    #[test]
    fn netstack_config_overlay_mtu_matches_tun_default() {
        // The netstack MTU default and the TUN MTU default must be the same value, or the two
        // netstacks and the TUN would disagree on the segment size budget.
        assert_eq!(
            DEFAULT_OVERLAY_MTU, 1280,
            "overlay MTU must match the TUN device default (tun_config_from_control)"
        );
    }

    /// `Some(n)` must override the TCP window (the memory-vs-throughput knob exit-node operators
    /// reach for), reaching the config that both netstacks are built from.
    #[test]
    fn netstack_config_some_overrides_buffer() {
        let built = netstack_config_from(Some(64 * 1024), Some(1 << 20), None);
        assert_eq!(built.tcp_receive_buffer_size, Some(1 << 20));
        assert_eq!(
            built.tcp_buffer_size,
            64 * 1024,
            "Some(n) must override the TCP buffer size that both netstacks use"
        );
    }

    /// `set_advertise_routes` keeps IPv6 prefixes, drops what the forwarder always refuses, and
    /// collapses duplicates in order.
    #[test]
    fn runtime_advertised_routes_keep_ipv6() {
        let nets = |routes: &[&str]| -> Vec<ipnet::IpNet> {
            routes.iter().map(|r| r.parse().unwrap()).collect()
        };
        let asked = nets(&["10.0.0.0/24", "2001:db8::/32", "fe80::/64", "10.0.0.0/24"]);
        assert_eq!(
            compose_advertised_routes(asked, false),
            nets(&["10.0.0.0/24", "2001:db8::/32"])
        );
    }

    /// `compose_advertised_routes` folds the exit-node default-route pair onto the filtered subnet routes
    /// when (and only when) the exit-node flag is set — so `set_advertise_routes` and
    /// `set_advertise_exit_node` compose. The two preferences are independent.
    #[test]
    fn compose_advertised_routes_folds_exit_node() {
        let subnet: ipnet::IpNet = "10.0.0.0/24".parse().unwrap();
        let default_v4: ipnet::IpNet = "0.0.0.0/0".parse().unwrap();
        let default_v6: ipnet::IpNet = "::/0".parse().unwrap();

        // Exit node off: just the (filtered) subnet routes.
        assert_eq!(
            compose_advertised_routes(vec![subnet], false),
            vec![subnet],
            "exit-node off ⇒ no default route"
        );
        // Exit node on: subnet routes PLUS the default-route pair.
        assert_eq!(
            compose_advertised_routes(vec![subnet], true),
            vec![subnet, default_v4, default_v6],
            "exit-node on ⇒ 0.0.0.0/0 + ::/0 appended"
        );
        // Exit node on with NO subnet routes: just the default route.
        assert_eq!(
            compose_advertised_routes(vec![], true),
            vec![default_v4, default_v6],
            "exit-node alone advertises only the default-route pair"
        );
        // Only the flag advertises the default routes.
        assert_eq!(
            compose_advertised_routes(vec![default_v4, subnet], false),
            vec![subnet]
        );
    }

    /// A `HandlerError` carries the real `IdTokenError` from the RPC handler and must pass through
    /// verbatim, not be flattened to a generic network error. Using an `Internal(_)` payload (not
    /// `NetworkError`) makes the passthrough observable: a buggy flatten that always returned
    /// `NetworkError` would fail this assertion.
    #[test]
    fn flatten_send_err_handler_error_passes_through() {
        // Build an `Internal(_)` payload via the public `From<Utf8Error>` conversion (no extra
        // deps): it is distinct from the `_ => NetworkError` fallback, so a buggy flatten that
        // always returned `NetworkError` would fail this assertion.
        // Route the invalid bytes through a runtime Vec so the `invalid_from_utf8` lint (which only
        // fires on compile-time-known literals) doesn't flag this intentional bad input.
        let bytes = vec![0xffu8, 0xfe];
        let utf8_err = core::str::from_utf8(&bytes).unwrap_err();
        let inner = ts_control::IdTokenError::from(utf8_err);
        assert!(matches!(inner, ts_control::IdTokenError::Internal(_)));
        let e: kameo::error::SendError<control_runner::FetchIdToken, ts_control::IdTokenError> =
            kameo::error::SendError::HandlerError(inner.clone());
        assert_eq!(flatten_send_err(e), inner);
    }

    /// A non-handler send failure (actor stopped) is a delivery problem, not an RPC result, so it
    /// must collapse to a transient `NetworkError`.
    #[test]
    fn flatten_send_err_actor_stopped_is_network_error() {
        let e: kameo::error::SendError<control_runner::FetchIdToken, ts_control::IdTokenError> =
            kameo::error::SendError::ActorStopped;
        assert_eq!(flatten_send_err(e), ts_control::IdTokenError::NetworkError);
    }

    /// `ActorNotRunning` (the message bounces back undelivered) is likewise a delivery failure and
    /// must map to a transient `NetworkError`.
    #[test]
    fn flatten_send_err_actor_not_running_is_network_error() {
        let e: kameo::error::SendError<control_runner::FetchIdToken, ts_control::IdTokenError> =
            kameo::error::SendError::ActorNotRunning(control_runner::FetchIdToken {
                audience: "sts.amazonaws.com".to_string(),
            });
        assert_eq!(flatten_send_err(e), ts_control::IdTokenError::NetworkError);
    }

    /// A `HandlerError` from the logout RPC carries the real `LogoutError` and must pass through
    /// verbatim. An `Internal(_)` payload (distinct from the `_ => NetworkError` fallback) makes the
    /// passthrough observable.
    #[test]
    fn flatten_logout_send_err_handler_error_passes_through() {
        let inner = ts_control::LogoutError::Internal(ts_control::LogoutInternalErrorKind::Http);
        assert!(matches!(inner, ts_control::LogoutError::Internal(_)));
        let e: kameo::error::SendError<control_runner::Logout, ts_control::LogoutError> =
            kameo::error::SendError::HandlerError(inner.clone());
        assert_eq!(flatten_logout_send_err(e), inner);
    }

    /// A non-handler send failure (actor stopped) is a delivery problem, not a logout result, and
    /// collapses to a transient `NetworkError` (logout is idempotent, so a retry is safe).
    #[test]
    fn flatten_logout_send_err_actor_stopped_is_network_error() {
        let e: kameo::error::SendError<control_runner::Logout, ts_control::LogoutError> =
            kameo::error::SendError::ActorStopped;
        assert_eq!(
            flatten_logout_send_err(e),
            ts_control::LogoutError::NetworkError
        );
    }

    /// A `HandlerError` from the set-dns RPC carries the real `SetDnsError` and must pass through
    /// verbatim. An `Internal(_)` payload (distinct from the `_ => NetworkError` fallback) makes the
    /// passthrough observable.
    #[test]
    fn flatten_set_dns_send_err_handler_error_passes_through() {
        let inner = ts_control::SetDnsError::Internal(ts_control::SetDnsInternalErrorKind::Http);
        assert!(matches!(inner, ts_control::SetDnsError::Internal(_)));
        let e: kameo::error::SendError<control_runner::SetDns, ts_control::SetDnsError> =
            kameo::error::SendError::HandlerError(inner.clone());
        assert_eq!(flatten_set_dns_send_err(e), inner);
    }

    /// A non-handler send failure (actor stopped) is a delivery problem, not a publish result, and
    /// collapses to a transient `NetworkError`.
    #[test]
    fn flatten_set_dns_send_err_actor_stopped_is_network_error() {
        let e: kameo::error::SendError<control_runner::SetDns, ts_control::SetDnsError> =
            kameo::error::SendError::ActorStopped;
        assert_eq!(
            flatten_set_dns_send_err(e),
            ts_control::SetDnsError::NetworkError
        );
    }

    /// A `HandlerError` from a TKA mutation RPC carries the real `TkaSyncError` and must pass through
    /// verbatim (an `Unsupported` payload makes the passthrough observable, distinct from the
    /// `_ => NetworkError` fallback).
    #[test]
    fn flatten_tka_send_err_handler_error_passes_through() {
        let e: kameo::error::SendError<control_runner::TkaSign, ts_control::TkaSyncError> =
            kameo::error::SendError::HandlerError(ts_control::TkaSyncError::Unsupported);
        assert_eq!(
            flatten_tka_send_err(e),
            ts_control::TkaSyncError::Unsupported
        );
    }

    /// A non-handler send failure (actor stopped) collapses to a transient `NetworkError`.
    #[test]
    fn flatten_tka_send_err_actor_stopped_is_network_error() {
        let e: kameo::error::SendError<control_runner::TkaSign, ts_control::TkaSyncError> =
            kameo::error::SendError::ActorStopped;
        assert_eq!(
            flatten_tka_send_err(e),
            ts_control::TkaSyncError::NetworkError
        );
    }

    /// The same flatten works for the `TkaDisable` message type (the helper is generic over `M`).
    #[test]
    fn flatten_tka_send_err_works_for_disable() {
        let e: kameo::error::SendError<control_runner::TkaDisable, ts_control::TkaSyncError> =
            kameo::error::SendError::HandlerError(ts_control::TkaSyncError::Unsupported);
        assert_eq!(
            flatten_tka_send_err(e),
            ts_control::TkaSyncError::Unsupported
        );
    }

    /// A logout while registration keeps failing ends the retries instead of queueing behind them
    /// forever (Go `Logout` cancels the auth routine, `control/controlclient/auto.go:856-880`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn logout_ends_a_registration_that_keeps_failing() {
        let refused = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let config = ts_control::Config {
            server_url: format!("http://{refused}").parse().unwrap(),
            disable_port_mapper: true,
            ..Default::default()
        };
        let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
            .await
            .expect("the runtime starts");
        assert_eq!(
            runtime
                .wait_until_running(Some(Duration::from_secs(10)))
                .await,
            Err(RegistrationError::NetworkUnreachable),
            "registration fails and keeps retrying"
        );

        let logout = tokio::time::timeout(Duration::from_secs(5), runtime.logout()).await;
        assert_eq!(
            logout.expect("the logout must not wait for registration"),
            Err(ts_control::LogoutError::NetworkError)
        );
        runtime
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn linux_netfilter_seeds_updates_and_keeps_last_published_preferences() {
        // Accepts and never answers: a refused connection would end the runtime under the test.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = silent.local_addr().unwrap();
        let initial = ts_control::LinuxNetfilter {
            mode: ts_control::NetfilterMode::NoDivert,
            ..Default::default()
        };
        let config = ts_control::Config {
            server_url: format!("http://{addr}").parse().unwrap(),
            disable_port_mapper: true,
            linux_netfilter: initial,
            ..Default::default()
        };
        let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
            .await
            .unwrap();
        assert_eq!(runtime.linux_netfilter(), initial);
        let changed = ts_control::LinuxNetfilter {
            mode: ts_control::NetfilterMode::On,
            snat_subnet_routes: false,
            stateful_filtering: true,
        };
        runtime.set_linux_netfilter(changed).await.unwrap();
        assert_eq!(runtime.linux_netfilter(), changed);

        let tracker = runtime.peer_tracker.upgrade().unwrap();
        tracker.kill();
        tracker.wait_for_shutdown().await;
        assert!(runtime.set_linux_netfilter(initial).await.is_err());
        assert_eq!(runtime.linux_netfilter(), changed);
        runtime
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_exit_node_allow_lan_access_keeps_previous_preference_on_error() {
        let refused = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let config = ts_control::Config {
            server_url: format!("http://{refused}").parse().unwrap(),
            disable_port_mapper: true,
            ..Default::default()
        };
        let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
            .await
            .expect("the runtime starts");
        assert!(!runtime.exit_node_allow_lan_access());

        let pt = runtime.peer_tracker.upgrade().expect("peer_tracker alive");
        pt.kill();
        pt.wait_for_shutdown().await;

        let err = runtime.set_exit_node_allow_lan_access(true).await;
        assert!(
            err.is_err(),
            "republish must fail when peer_tracker is gone"
        );
        assert!(
            !runtime.exit_node_allow_lan_access(),
            "a failed setter must not leave the new preference stored"
        );
        runtime
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    /// In TUN mode the PeerAPI listens on the netstack of this process, and is there when the runtime
    /// is: control must not hear of a port without a listener.
    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn tun_mode_serves_the_peerapi() {
        use netstack::CreateSocket as _;

        for peerapi_port in [None, Some(41641)] {
            let config = ts_control::Config {
                server_url: "http://127.0.0.1:0".parse().unwrap(),
                disable_port_mapper: true,
                transport_mode: ts_control::TransportMode::Tun(ts_control::TunConfig {
                    name: None,
                    mtu: None,
                }),
                peerapi_port,
                ..Default::default()
            };
            let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
                .await
                .unwrap();
            let channel = runtime.channel().await.unwrap();
            let again = channel.tcp_listen(([0, 0, 0, 0], 41641).into()).await;
            assert_eq!(again.is_err(), peerapi_port.is_some(), "the port is taken");
            runtime
                .graceful_shutdown(Some(Duration::from_secs(3)))
                .await;
        }
    }

    #[tokio::test]
    async fn set_exit_node_and_accept_routes_update_live_prefs() {
        let config = ts_control::Config {
            server_url: "http://127.0.0.1:0".parse().unwrap(),
            disable_port_mapper: true,
            ..Default::default()
        };
        let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
            .await
            .unwrap();
        let exit = || Some("100.64.0.9".parse().unwrap());
        runtime.set_exit_node(exit()).await.unwrap();
        assert_eq!(runtime.exit_node(), exit());
        runtime.set_exit_node(None).await.unwrap();
        assert_eq!(runtime.exit_node(), None);
        runtime.set_accept_routes(true).await.unwrap();
        assert!(runtime.accept_routes());
        runtime.set_accept_routes(false).await.unwrap();
        assert!(!runtime.accept_routes());
        runtime
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    /// Local Taildrop inbox access (`taildrop_dir` without `peerapi_port`) does not depend on a
    /// PeerAPI listener and must continue to start in TUN mode.
    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn tun_mode_allows_taildrop_dir_without_peerapi_port() {
        let dir =
            std::env::temp_dir().join(format!("ts-rs-tun-taildrop-inbox-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let config = ts_control::Config {
            server_url: "http://127.0.0.1:0".parse().unwrap(),
            disable_port_mapper: true,
            transport_mode: ts_control::TransportMode::Tun(ts_control::TunConfig {
                name: None,
                mtu: None,
            }),
            peerapi_port: None,
            taildrop_dir: Some(dir.clone()),
            ..Default::default()
        };
        let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
            .await
            .expect("TUN transport with taildrop_dir and no peerapi_port must succeed");
        assert!(
            runtime.taildrop_store().is_some(),
            "local Taildrop store must be initialized in TUN mode"
        );
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        drop(std::fs::remove_dir_all(&dir));
    }

    /// In TUN mode the node uses its tailnet IPv6 address without `enable_ipv6`, which keeps its
    /// meaning for the underlay. In netstack mode the flag decides.
    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn tun_mode_uses_tailnet_ipv6_without_the_underlay_flag() {
        let tun = ts_control::TransportMode::Tun(ts_control::TunConfig {
            name: None,
            mtu: None,
        });
        for (transport_mode, tailnet_ipv6) in
            [(tun, true), (ts_control::TransportMode::Netstack, false)]
        {
            let config = ts_control::Config {
                server_url: "http://127.0.0.1:0".parse().unwrap(),
                disable_port_mapper: true,
                transport_mode,
                ..Default::default()
            };
            let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
                .await
                .unwrap();
            assert_eq!(runtime.tailnet_ipv6(), tailnet_ipv6);
            assert!(!runtime.env.enable_ipv6, "the underlay stays IPv4");
            assert_eq!(runtime.pinger().enable_ipv6, tailnet_ipv6);
            // Before the first netmap a ping can only be refused or end without a result.
            let ping = runtime.ping_icmp("2001:db8::1".parse().unwrap(), Duration::from_millis(50));
            let refused = ping.await == Err(PingError::Ipv6Unsupported);
            assert_eq!(refused, !tailnet_ipv6, "an IPv6 ping");
            runtime
                .graceful_shutdown(Some(Duration::from_secs(3)))
                .await;
        }
    }

    /// The program gets the same answers from MagicDNS in both modes: records, routes, misses and
    /// refusals. The resolver of the host is no part of them.
    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn a_dns_question_of_the_program_has_the_same_answer_in_tun_mode() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp(server.local_addr().unwrap()),
            use_with_exit_node: false,
        };
        tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (_, from) = server.recv_from(&mut buf).await.unwrap();
                let name = buf[12..].iter().position(|&b| b == 0).unwrap();
                let mut answer = buf[..12 + name + 5].to_vec();
                answer[2] |= 0x80; // a response
                answer[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]); // with one answer record
                answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]);
                server.send_to(&answer, from).await.unwrap();
            }
        });
        // The answer for this name is larger than the 512 bytes a UDP client would get.
        let long = [["a"; 60].concat().as_str(); 4].join(".");
        let map = ts_control::FoldedMap {
            dns: Some(Arc::new(ts_control::DnsConfig {
                magic_dns: true,
                extra_records: ["svc.corp.test", &long]
                    .map(|name| ts_control::ExtraRecord {
                        name: name.into(),
                        addr: "100.64.0.7".parse().unwrap(),
                    })
                    .into(),
                routes: [
                    ("split.test".to_owned(), vec![upstream]),
                    ("kept.test".to_owned(), vec![]),
                ]
                .into(),
                ..Default::default()
            })),
            ..Default::default()
        };
        let update = Arc::new(
            crate::compat::LegacyProjection::default()
                .project(ts_control::SessionOpen::Fresh, &map),
        );

        let mut by_mode = Vec::new();
        for transport_mode in [
            ts_control::TransportMode::Netstack,
            ts_control::TransportMode::Tun(ts_control::TunConfig {
                name: None,
                mtu: None,
            }),
        ] {
            let config = ts_control::Config {
                server_url: "http://127.0.0.1:0".parse().unwrap(),
                disable_port_mapper: true,
                transport_mode,
                // A plain DNS server of the host is asked only as one of the LAN of a node that
                // uses an exit node. All others are asked through the tailnet.
                exit_node: Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("gone".into()),
                )),
                exit_node_allow_lan_access: true,
                ..Default::default()
            };
            let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
                .await
                .unwrap();
            let ask = async |name: &str| {
                let mut udp = runtime.query_dns(name, 1).await.unwrap();
                let mut tcp = runtime.query_dns_tcp(name, 1).await.unwrap();
                for answer in [&mut udp, &mut tcp] {
                    // A name error ends with a SOA record: five numbers, and the first one, the
                    // serial, is the time in seconds.
                    if answer.rcode == 3 {
                        let serial = answer.response.len() - 20;
                        answer.response[serial..serial + 4].fill(0);
                    }
                }
                assert_eq!(udp.response, tcp.response, "{name}");
                tcp
            };
            // The settings and the preference reach the responder a moment later, so one question
            // at a time: two could get an answer from before and one from after.
            let until_rcode = async |rcode| {
                tokio::time::timeout(Duration::from_secs(10), async {
                    while runtime.query_dns("svc.corp.test", 1).await.unwrap().rcode != rcode {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap_or_else(|_| panic!("no answer with RCODE {rcode}"));
            };
            let map = peer_tracker::MapInstalled(update.clone());
            runtime.env.publish(map).await.unwrap();
            until_rcode(0).await;

            let mut answers = Vec::new();
            for (name, address, rcode, kept_local) in [
                ("svc.corp.test", Some("100.64.0.7"), 0, true),
                (&long, Some("100.64.0.7"), 0, true),
                ("a.split.test", Some("203.0.113.7"), 0, false),
                ("a.kept.test", None, 3, true),
                // Nobody to ask, so no answer, and not the one of the host.
                ("localhost", None, 2, false),
            ] {
                let answer = ask(name).await;
                let address = address.map(|ip| ip.parse().unwrap());
                assert_eq!(answer.first_address(name, 1), address, "{name}");
                assert_eq!(answer.rcode, rcode, "{name}");
                assert_eq!(answer.kept_local(), kept_local, "{name}");
                answers.push((answer.response, answer.resolvers_consulted));
            }
            runtime.set_accept_dns(false).await.unwrap();
            until_rcode(5).await;
            answers.push((ask("a.split.test").await.response, Vec::new()));
            by_mode.push(answers);
            runtime
                .graceful_shutdown(Some(Duration::from_secs(3)))
                .await;
        }
        assert_eq!(by_mode[0], by_mode[1]);
    }

    /// Builds without the `tun` feature must keep reporting `TunUnavailable` first, even when
    /// `peerapi_port` is also set.
    #[cfg(not(feature = "tun"))]
    #[tokio::test]
    async fn tun_without_feature_returns_tun_unavailable_with_peerapi_port() {
        let config = ts_control::Config {
            server_url: "http://127.0.0.1:0".parse().unwrap(),
            disable_port_mapper: true,
            transport_mode: ts_control::TransportMode::Tun(ts_control::TunConfig {
                name: None,
                mtu: None,
            }),
            peerapi_port: Some(41641),
            ..Default::default()
        };
        let err = Runtime::spawn(config, None, ts_keys::NodeState::generate())
            .await
            .err()
            .expect("TUN transport without the tun feature must fail startup");
        assert_eq!(err.kind, ErrorKind::TunUnavailable);
    }

    /// A logout clears the map that c2n `/debug/netmap` reports, and the empty peer set the tracker
    /// publishes with it does not bring one back.
    #[tokio::test]
    async fn a_reset_clears_the_c2n_netmap() {
        let env = peer_tracker::tka_tests::test_env();
        let snapshot = Arc::new(std::sync::Mutex::new(
            c2n_state::C2nNetmapSnapshot::default(),
        ));
        let observer = c2n_state::C2nNetmapObserver::spawn((env.clone(), snapshot.clone()));
        let map = ts_control::FoldedMap {
            self_node: Some(Arc::new(peer_tracker::tka_tests::peer_node(
                "self",
                [7; 32],
                vec![],
            ))),
            ..Default::default()
        };
        let update = Arc::new(
            crate::compat::LegacyProjection::default()
                .project(ts_control::SessionOpen::Fresh, &map),
        );
        observer.ask(update).await.unwrap();
        assert!(snapshot.lock().unwrap().has_netmap);

        env.publish(peer_tracker::Reset {
            epoch: ts_control::Epoch::initial(),
        })
        .await
        .unwrap();
        // The publish only queues the reset at the broker.
        tokio::time::timeout(Duration::from_secs(10), async {
            while snapshot.lock().unwrap().has_netmap {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the observer receives the reset");
        let empty = peer_tracker::PeerState {
            deletions: Default::default(),
            upserts: Default::default(),
            peers: Default::default(),
            silent_disco: false,
            withdrawn: false,
            self_key: None,
            map: None,
        };
        observer.ask(Arc::new(empty)).await.unwrap();
        let snap = snapshot.lock().unwrap();
        assert!(!snap.has_netmap);
        assert!(snap.self_node.is_none());
    }

    /// `RuntimeC2nState` serves live prefs, health, netmap and component-logging without ever
    /// exposing private keys (Go `ipn/ipnlocal/c2n.go:59,61,63-64`, `local.go:1486-1497`).
    #[tokio::test]
    async fn runtime_c2n_state_redacts_keys_and_tracks_live_state() {
        use ts_control::C2nState as _;

        let keys = ts_keys::NodeState::generate();
        let priv_node = keys.node_keys.private.to_string();
        let priv_machine = keys.machine_keys.private.to_string();
        let priv_lock = keys.network_lock_keys.private.to_string();

        let config = ts_control::Config {
            server_url: "https://control.example/".parse().unwrap(),
            hostname: Some("test-box".into()),
            accept_routes: false,
            accept_dns: true,
            tags: vec!["tag:debug".into()],
            advertise_app_connector: true,
            ..Default::default()
        };
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let forwarding = env::ForwarderConfig::from_control_config(&config);
        let (mut env, pref_cells) = Env::new_with_runtime_txs(keys, shutdown_rx, forwarding);
        env.relay_server_port = config.relay_server_port;
        env.relay_server_static_endpoints = config.relay_server_static_endpoints.clone();
        let advertise = Arc::new(std::sync::Mutex::new(AdvertiseState {
            hostname: "test-box".into(),
            ..Default::default()
        }));
        let (_active_exit_tx, active_exit_rx) = watch::channel(None);
        let (_state_tx, state_rx) = watch::channel(DeviceState::Running);
        let health = health::HealthTracker::new();
        let snapshot = Arc::new(std::sync::Mutex::new(
            c2n_state::C2nNetmapSnapshot::default(),
        ));

        let auto_update_check = watch::Sender::new(config.auto_update_check);
        let c2n = c2n_state::RuntimeC2nState::new(
            &config,
            &env,
            Arc::clone(&config.hosted_services),
            Arc::clone(&advertise),
            active_exit_rx,
            state_rx,
            health.clone(),
            Arc::clone(&snapshot),
            auto_update_check.subscribe(),
            Some(Arc::new(app_connector::tests::connector(
                &["app.example"],
                &[],
            ))),
        );
        let domains = c2n.app_connector_domain_routes().unwrap();
        assert_eq!(domains, [("app.example".to_owned(), vec![])].into());

        // Prefs reflect live watch cells and never contain private keys.
        let prefs_before = c2n.prefs_json();
        let prefs_str = serde_json::to_string(&prefs_before).unwrap();
        assert!(!prefs_str.contains(&priv_node));
        assert!(!prefs_str.contains(&priv_machine));
        assert!(!prefs_str.contains(&priv_lock));
        assert_eq!(prefs_before["ControlURL"], "https://control.example/");
        assert_eq!(prefs_before["Hostname"], "test-box");
        assert_eq!(prefs_before["RouteAll"], false);
        assert_eq!(prefs_before["CorpDNS"], true);
        assert_eq!(prefs_before["NoSNAT"], false);
        assert_eq!(prefs_before["NetfilterMode"], 0);
        assert_eq!(prefs_before["AppConnector"]["Advertise"], true);
        assert!(prefs_before["AdvertiseRoutes"].is_null());
        assert_eq!(prefs_before["Config"]["PrivateNodeKey"], "");
        assert_eq!(prefs_before["Config"]["OldPrivateNodeKey"], "");
        assert_eq!(prefs_before["Config"]["NetworkLockKey"], "");

        // Live pref update is reflected immediately without rebuilding C2nState.
        let _ = pref_cells.accept_routes.send(true);
        let _ = pref_cells.accept_dns.send(false);
        let _ = pref_cells.linux_netfilter.send(ts_control::LinuxNetfilter {
            mode: ts_control::NetfilterMode::On,
            snat_subnet_routes: false,
            ..Default::default()
        });
        advertise.lock().unwrap().hostname = "renamed".into();
        {
            let mut advertise = advertise.lock().unwrap();
            advertise.hostname = "renamed".into();
            advertise.connector_routes = vec!["192.0.2.5/32".parse().unwrap()];
        }
        let prefs_after = c2n.prefs_json();
        assert_eq!(prefs_after["NoSNAT"], true);
        assert_eq!(prefs_after["NetfilterMode"], 2);
        assert_eq!(prefs_after["Hostname"], "renamed");
        assert_eq!(
            prefs_after["AdvertiseRoutes"],
            serde_json::json!(["192.0.2.5/32"])
        );
        assert_eq!(prefs_after["RouteAll"], true);
        assert_eq!(prefs_after["CorpDNS"], false);

        assert_eq!(prefs_after["AutoUpdate"]["Check"], false);
        auto_update_check.send_replace(true);
        assert_eq!(c2n.prefs_json()["AutoUpdate"]["Check"], true);

        // `RunSSH` follows the running SSH servers.
        assert_eq!(prefs_after["RunSSH"], false);
        let server = config.ssh_servers.register(vec![]);
        assert_eq!(c2n.prefs_json()["RunSSH"], true);
        drop(server);
        assert_eq!(c2n.prefs_json()["RunSSH"], false);

        // Health reflects HealthTracker live.
        let health_ok = c2n.health_json().expect("health json");
        assert_eq!(health_ok, serde_json::json!({ "Warnings": null }));

        // Netmap is None before first netmap, then populated and free of private keys.
        assert!(c2n.netmap_json().is_none());
        {
            let mut snap = snapshot.lock().unwrap();
            snap.has_netmap = true;
            snap.dns_config = Some(ts_control::DnsConfig {
                extra_records: vec![ts_control::ExtraRecord {
                    name: "extra.example".into(),
                    addr: "192.0.2.7".parse().unwrap(),
                }],
                exit_node_filtered_set: vec![".corp.example".into()],
                resolvers: vec![
                    ts_control::DnsResolver {
                        transport: ts_control::ResolverTransport::Doh {
                            url: "https://dns.corp.example/dns-query".into(),
                            bootstrap_resolution: vec!["192.0.2.53".parse().unwrap()],
                        },
                        use_with_exit_node: true,
                    },
                    ts_control::DnsResolver {
                        transport: ts_control::ResolverTransport::Udp(
                            "192.0.2.54:53".parse().unwrap(),
                        ),
                        use_with_exit_node: false,
                    },
                ],
                ..Default::default()
            });
        }
        let nm = c2n.netmap_json().expect("netmap json");
        let nm_str = serde_json::to_string(&nm).unwrap();
        assert!(!nm_str.contains(&priv_node));
        assert!(!nm_str.contains(&priv_machine));
        assert!(!nm_str.contains(&priv_lock));
        assert_eq!(nm["NodeKey"], env.keys.node_keys.public.to_string());
        assert_eq!(nm["MachineKey"], env.keys.machine_keys.public.to_string());

        // An encrypted resolver is listed by its URL, with its bootstrap addresses.
        assert_eq!(
            nm["DNS"]["Resolvers"],
            serde_json::json!([
                {
                    "Addr": "https://dns.corp.example/dns-query",
                    "BootstrapResolution": ["192.0.2.53"],
                    "UseWithExitNode": true,
                },
                { "Addr": "192.0.2.54:53", "UseWithExitNode": false },
            ])
        );

        assert_eq!(
            nm["DNS"]["ExtraRecords"],
            serde_json::json!([{ "Name": "extra.example", "Value": "192.0.2.7" }])
        );
        assert_eq!(
            nm["DNS"]["ExitNodeFilteredSet"],
            serde_json::json!([".corp.example"])
        );

        // No component has a log switch here, so none is confirmed, whatever the duration.
        assert_eq!(
            c2n.set_component_debug_logging("magicsock", i64::MAX),
            Err("unknown component \"magicsock\"".into())
        );
        assert_eq!(
            c2n.set_component_debug_logging("sockstats", 60),
            Err("unknown component \"sockstats\"".into())
        );
        assert_eq!(
            c2n.set_component_debug_logging("bogus", 60),
            Err("unknown component \"bogus\"".into())
        );
    }

    #[tokio::test]
    async fn concurrent_relay_port_changes_leave_control_and_server_in_agreement() {
        let config = ts_control::Config {
            server_url: "http://127.0.0.1:0".parse().unwrap(),
            disable_port_mapper: true,
            ..Default::default()
        };
        let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
            .await
            .unwrap();

        // Poll each setter up to its first wait. The status requests drain
        // the direct mailbox without resuming either setter at control.
        for (first, last) in [(Some(0), None), (None, Some(0))] {
            let mut earlier = Box::pin(runtime.set_relay_server_port(first));
            assert!(futures::poll!(&mut earlier).is_pending());
            assert_eq!(
                runtime.peer_relay_server_status().await.unwrap().udp_port,
                first
            );
            let mut later = Box::pin(runtime.set_relay_server_port(last));
            assert!(futures::poll!(&mut later).is_pending());
            runtime.peer_relay_server_status().await.unwrap();

            // Give the later caller the first chance to update control.
            let (b, a) = tokio::join!(biased; later, earlier);
            a.unwrap();
            b.unwrap();
            assert_eq!(
                runtime.peer_relay_server_status().await.unwrap().udp_port,
                last
            );
            assert_eq!(
                runtime
                    .control
                    .ask(control_runner::PeerRelayForTest)
                    .await
                    .unwrap(),
                last.is_some()
            );
        }
        runtime
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_server_config_live_setters_and_control_wiring() {
        let ep1: core::net::SocketAddr = "127.0.0.1:41641".parse().unwrap();
        let ep2: core::net::SocketAddr = "127.0.0.1:41642".parse().unwrap();
        let config = ts_control::Config {
            server_url: "http://127.0.0.1:0".parse().unwrap(),
            disable_port_mapper: true,
            relay_server_port: Some(0),
            relay_server_static_endpoints: vec![ep1],
            ..Default::default()
        };
        let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
            .await
            .unwrap();

        // Startup copies both relay server config fields into Env and starts the server.
        assert_eq!(runtime.env.relay_server_port, Some(0));
        assert_eq!(runtime.env.relay_server_static_endpoints, vec![ep1]);
        assert_eq!(
            runtime.peer_relay_server_status().await.unwrap().udp_port,
            Some(0)
        );

        // Live static endpoint update succeeds.
        runtime
            .set_relay_server_static_endpoints(vec![ep2])
            .await
            .unwrap();

        runtime
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    /// Controlled `HostNet` for testing `Runtime::set_exit_node` end-to-end in TUN mode.
    #[cfg(feature = "tun")]
    type ScriptedResults =
        Arc<std::sync::Mutex<std::collections::VecDeque<Result<(), ts_host_net::HostNetError>>>>;
    #[cfg(feature = "tun")]
    type ScriptedGate = Arc<
        std::sync::Mutex<
            Option<(
                std::sync::mpsc::SyncSender<()>,
                std::sync::mpsc::Receiver<()>,
            )>,
        >,
    >;

    #[cfg(feature = "tun")]
    struct ScriptedHostState {
        results: ScriptedResults,
        gate: ScriptedGate,
        /// Refuse any apply whose `routed` list contains this subnet (deterministic across
        /// background `PeerState` republishes).
        refuse_subnet: Arc<std::sync::Mutex<Option<ipnet::Ipv4Net>>>,
        /// Refuse any apply with exit routes, with this text.
        refuse_exit: std::sync::Mutex<Option<&'static str>>,
        /// Put in every exit node for one IP family only: the other one is IPv4 (`true`) or IPv6.
        partial: std::sync::Mutex<Option<bool>>,
        /// Whether the fake host currently has exit routes installed in its route table.
        exit_routes_present: Arc<std::sync::atomic::AtomicBool>,
        /// As `gate`, for the next apply without exit routes.
        clear_gate: ScriptedGate,
        /// How often the host was asked to put back lost exit routes.
        restores: std::sync::atomic::AtomicUsize,
        /// Whether each apply with exit routes was for a new exit node.
        new_exit: std::sync::Mutex<Vec<bool>>,
    }

    #[cfg(feature = "tun")]
    struct ScriptedHostNet {
        state: Arc<ScriptedHostState>,
    }

    #[cfg(feature = "tun")]
    impl ts_host_net::HostNet for ScriptedHostNet {
        fn apply_routes(
            &mut self,
            routes: &ts_host_net::HostRoutes,
        ) -> Result<(), ts_host_net::HostNetError> {
            let is_exit = routes.routed.iter().any(|n| n.prefix_len() == 0);
            if is_exit {
                let mut new_exit = self.state.new_exit.lock().unwrap();
                new_exit.push(routes.new_exit_node);
            }
            if let Some(bad) = *self.state.refuse_subnet.lock().unwrap()
                && routes.routed.contains(&bad)
            {
                return Err(ts_host_net::HostNetError::Route(format!(
                    "add {bad}: File exists"
                )));
            }
            if is_exit {
                let gate = self.state.gate.lock().unwrap().take();
                if let Some((entered, release)) = gate {
                    let _ = entered.send(());
                    let _ = release.recv();
                }
            }
            if is_exit && let Some(text) = *self.state.refuse_exit.lock().unwrap() {
                return Err(ts_host_net::HostNetError::Route(text.into()));
            }
            if is_exit && let Some(ipv4) = *self.state.partial.lock().unwrap() {
                return Err(ts_host_net::HostNetError::PartialFamily {
                    reason: "one family".into(),
                    retry: false,
                    ipv4,
                });
            }
            if is_exit {
                let res = self
                    .state
                    .results
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(Ok(()));
                if res.is_ok() {
                    self.state
                        .exit_routes_present
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                }
                return res;
            }
            self.state
                .exit_routes_present
                .store(false, std::sync::atomic::Ordering::Relaxed);
            let gate = self.state.clear_gate.lock().unwrap().take();
            if let Some((entered, release)) = gate {
                let _ = entered.send(());
                let _ = release.recv();
            }
            Ok(())
        }

        fn restore_exit_routes(&mut self) {
            self.state
                .restores
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        fn apply_dns(
            &mut self,
            _dns: &ts_host_net::HostDns,
        ) -> Result<(), ts_host_net::HostNetError> {
            Ok(())
        }

        fn teardown(&mut self) {
            self.state
                .exit_routes_present
                .store(false, std::sync::atomic::Ordering::Relaxed);
        }

        fn has_exit_routes(&self) -> bool {
            self.state
                .exit_routes_present
                .load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    #[cfg(feature = "tun")]
    async fn spawn_tun_runtime_with_scripted_host() -> (Arc<Runtime>, Arc<ScriptedHostState>) {
        let config = ts_control::Config {
            server_url: "http://127.0.0.1:0".parse().unwrap(),
            disable_port_mapper: true,
            transport_mode: ts_control::TransportMode::Tun(ts_control::TunConfig {
                name: None,
                mtu: None,
            }),
            ..Default::default()
        };
        let runtime = Arc::new(
            Runtime::spawn(config, None, ts_keys::NodeState::generate())
                .await
                .unwrap(),
        );
        let state = Arc::new(ScriptedHostState {
            results: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
            gate: Arc::new(std::sync::Mutex::new(None)),
            refuse_subnet: Arc::new(std::sync::Mutex::new(None)),
            refuse_exit: Default::default(),
            partial: Default::default(),
            exit_routes_present: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            clear_gate: Arc::new(std::sync::Mutex::new(None)),
            restores: Default::default(),
            new_exit: Default::default(),
        });
        let tun = runtime
            .tun
            .as_ref()
            .and_then(WeakActorRef::upgrade)
            .expect("TUN actor must be running");
        tun.ask(tun_actor::AttachHostForTest {
            host: Box::new(ScriptedHostNet {
                state: state.clone(),
            }),
            if_name: "tun0".into(),
            self_node: tun_actor::tests::fixture_node(),
        })
        .await
        .unwrap();
        (runtime, state)
    }

    /// A node without a TUN that has selected the exit node `peer1`. Its peer is not in the network map, and
    /// its ID is `n1` from before.
    async fn runtime_with_an_absent_exit_node() -> (Runtime, ts_control::ExitNodeSelector) {
        let config = ts_control::Config {
            server_url: "http://127.0.0.1:0".parse().unwrap(),
            disable_port_mapper: true,
            ..Default::default()
        };
        let runtime = Runtime::spawn(config, None, ts_keys::NodeState::generate())
            .await
            .unwrap();
        let selector = ts_control::ExitNodeSelector::Name("peer1".into());
        runtime.set_exit_node(Some(selector.clone())).await.unwrap();
        let id = ts_control::StableNodeId("n1".into());
        runtime
            .env
            .resolved_exit_node
            .send_replace(Some((selector.clone(), id)));
        (runtime, selector)
    }

    /// The same exit node again changes nothing that control hears, also while its peer is not in the network
    /// map. The route updater keeps the ID as long as nothing marks the selection as changed.
    #[tokio::test]
    async fn the_same_exit_node_again_keeps_its_id() {
        let (runtime, selector) = runtime_with_an_absent_exit_node().await;
        let reported = || crate::control_runner::reported_exit_node_id(&runtime.env).map(|i| i.0);
        let watcher = runtime.exit_node_tx.subscribe();
        {
            // One poll changes the selection. No other task runs before the checks, as there is one thread.
            let mut again = std::pin::pin!(runtime.set_exit_node(Some(selector)));
            assert!(futures::poll!(again.as_mut()).is_pending());
            assert!(!watcher.has_changed().unwrap(), "marked as changed");
            assert_eq!(reported().as_deref(), Some("n1"));
            again.await.unwrap();
        }

        let other = ts_control::ExitNodeSelector::Name("peer2".into());
        runtime.set_exit_node(Some(other)).await.unwrap();
        assert!(watcher.has_changed().unwrap());
        assert_eq!(reported(), None, "another one");
        runtime
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    /// A clear drops the ID at once, not when the route updater gets to it. The same name can be selected again
    /// before that, and control must not hear the ID from before.
    #[tokio::test]
    async fn an_exit_node_selected_again_after_a_clear_has_no_id() {
        let (runtime, selector) = runtime_with_an_absent_exit_node().await;
        {
            // One poll, as above.
            let mut clear = std::pin::pin!(runtime.set_exit_node(None));
            assert!(futures::poll!(clear.as_mut()).is_pending());
            assert_eq!(runtime.exit_node(), None);
            let resolved = runtime.env.resolved_exit_node.borrow().clone();
            assert_eq!(resolved, None, "the ID from before");
            clear.await.unwrap();
        }
        runtime.set_exit_node(Some(selector)).await.unwrap();
        assert_eq!(
            crate::control_runner::reported_exit_node_id(&runtime.env),
            None
        );
        runtime
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    /// When the host refuses a new exit-node selection in TUN mode, the existing selection never
    /// changed and control must keep seeing its previously resolved `ExitNodeID` even while that
    /// peer is temporarily absent from the netmap (Go `ipn/ipnlocal/local.go:5891-5917`).
    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refused_exit_selection_keeps_reported_exit_node_id() {
        let (runtime, state) = spawn_tun_runtime_with_scripted_host().await;
        let current: ts_control::ExitNodeSelector = "100.64.0.1".parse().unwrap();
        let candidate: ts_control::ExitNodeSelector = "100.64.0.2".parse().unwrap();
        let reported = || crate::control_runner::reported_exit_node_id(&runtime.env).map(|i| i.0);
        let settle = async || {
            let tracker = runtime.peer_tracker.upgrade().unwrap();
            tracker.ask(peer_tracker::RepublishState).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        };

        runtime.exit_node_tx.send_replace(Some(current.clone()));
        settle().await;
        runtime.env.resolved_exit_node.send_replace(Some((
            current.clone(),
            ts_control::StableNodeId("n1".into()),
        )));
        settle().await;
        assert_eq!(
            reported().as_deref(),
            Some("n1"),
            "control: republishing while the peer is absent keeps the cached ID"
        );

        *state.partial.lock().unwrap() = Some(true);
        let err = runtime.set_exit_node(Some(candidate)).await.unwrap_err();
        *state.partial.lock().unwrap() = None;
        assert_eq!(err.kind, ErrorKind::HostRoutesFailed);

        settle().await;
        assert_eq!(runtime.exit_node(), Some(current));
        let got = reported();
        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
        assert_eq!(got.as_deref(), Some("n1"), "refused selection lost the ID");
    }

    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_exit_node_rolls_back_on_host_route_failure() {
        let (runtime, state) = spawn_tun_runtime_with_scripted_host().await;
        let x: ts_control::ExitNodeSelector = "100.64.0.2".parse().unwrap();

        state
            .results
            .lock()
            .unwrap()
            .push_back(Err(ts_host_net::HostNetError::Route(
                "IPv4 disabled on adapter".into(),
            )));
        let err = runtime.set_exit_node(Some(x)).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::HostRoutesFailed);
        assert_eq!(
            runtime.exit_node(),
            None,
            "failed selection must roll back exit_node to None"
        );

        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    /// The relay server is really started and stopped, and the exit node really selected. The host
    /// only takes the packets of the relay server on Windows and macOS.
    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_warns_about_a_relay_server_next_to_an_exit_node() {
        let (runtime, _state) = spawn_tun_runtime_with_scripted_host().await;
        let warns = || {
            let code = health::codes::RELAY_SERVER_WITH_EXIT_NODE;
            runtime.health_state().warnings.contains_key(code)
        };
        let here = cfg!(any(windows, target_os = "macos"));
        let exit: ts_control::ExitNodeSelector = "100.64.0.2".parse().unwrap();

        runtime.set_exit_node(Some(exit)).await.unwrap();
        assert!(!warns(), "there is no relay server");
        runtime.set_relay_server_port(Some(0)).await.unwrap();
        assert_eq!(warns(), here);
        runtime.set_relay_server_port(None).await.unwrap();
        assert!(!warns(), "the relay server is off again");
        runtime.set_relay_server_port(Some(0)).await.unwrap();
        assert_eq!(warns(), here);
        runtime.set_exit_node(None).await.unwrap();
        assert!(!warns(), "the exit node is off again");

        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    /// The error of the host is the text in health, with every bypass that it names, until an apply
    /// works.
    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_has_the_whole_error_of_the_host_routes() {
        let (runtime, state) = spawn_tun_runtime_with_scripted_host().await;
        let first: ts_control::ExitNodeSelector = "100.64.0.2".parse().unwrap();
        runtime.set_exit_node(Some(first)).await.unwrap();

        let text = "no such device; also, traffic goes around the exit node; also, IPv6 is off";
        for refused in [true, false] {
            *state.refuse_exit.lock().unwrap() = refused.then_some(text);
            // Has the routes applied again.
            runtime.set_accept_routes(refused).await.unwrap();
            let shown = || runtime.health().iter().any(|t| t.contains(text));
            tokio::time::timeout(Duration::from_secs(30), async {
                while shown() != refused {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("refused {refused}: {:?}", runtime.health()));
        }

        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_exit_node_concurrent_clear_wins_over_failed_rollback() {
        let (runtime, state) = spawn_tun_runtime_with_scripted_host().await;
        let w: ts_control::ExitNodeSelector = "100.64.0.1".parse().unwrap();
        let x: ts_control::ExitNodeSelector = "100.64.0.2".parse().unwrap();

        // While W is selected (without exit routes installed), a refused selection of X racing
        // with a clear (None) must end at None and never roll W back over the clear.
        runtime.exit_node_tx.send_replace(Some(w));
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        *state.gate.lock().unwrap() = Some((entered_tx, release_rx));
        state
            .results
            .lock()
            .unwrap()
            .push_back(Err(ts_host_net::HostNetError::Route("refused X".into())));

        let rt1 = runtime.clone();
        let h1 = tokio::spawn(async move { rt1.set_exit_node(Some(x)).await });
        entered_rx.recv().unwrap();

        let rt2 = runtime.clone();
        let h2 = tokio::spawn(async move { rt2.set_exit_node(None).await });
        tokio::task::yield_now().await;
        release_tx.send(()).unwrap();

        assert_eq!(
            h1.await.unwrap().unwrap_err().kind,
            ErrorKind::HostRoutesFailed
        );
        h2.await.unwrap().unwrap();
        assert_eq!(runtime.exit_node(), None);

        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_exit_node_concurrent_switch_wins_over_failed_rollback() {
        let (runtime, state) = spawn_tun_runtime_with_scripted_host().await;
        let x: ts_control::ExitNodeSelector = "100.64.0.2".parse().unwrap();
        let y: ts_control::ExitNodeSelector = "100.64.0.3".parse().unwrap();

        // A refused selection of X racing with a succeeding selection of Y must end at Some(Y)
        // and never roll None back over Y.
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        *state.gate.lock().unwrap() = Some((entered_tx, release_rx));
        {
            let mut q = state.results.lock().unwrap();
            q.push_back(Err(ts_host_net::HostNetError::Route("refused X".into())));
            q.push_back(Ok(()));
        }

        let rt1 = runtime.clone();
        let h1 = tokio::spawn(async move { rt1.set_exit_node(Some(x)).await });
        entered_rx.recv().unwrap();

        let rt2 = runtime.clone();
        let y2 = y.clone();
        let h2 = tokio::spawn(async move { rt2.set_exit_node(Some(y2)).await });
        tokio::task::yield_now().await;
        release_tx.send(()).unwrap();

        assert_eq!(
            h1.await.unwrap().unwrap_err().kind,
            ErrorKind::HostRoutesFailed
        );
        h2.await.unwrap().unwrap();
        assert_eq!(runtime.exit_node(), Some(y));

        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_exit_node_rolls_back_when_caller_drops_future() {
        let (runtime, state) = spawn_tun_runtime_with_scripted_host().await;
        let x: ts_control::ExitNodeSelector = "100.64.0.2".parse().unwrap();

        let tun = runtime.tun.as_ref().and_then(WeakActorRef::upgrade);
        let tun = tun.unwrap();
        // The host can also take the routes after the caller has gone.
        for result in [
            Err(ts_host_net::HostNetError::Route("refused X".into())),
            Ok(()),
        ] {
            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
            let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
            *state.gate.lock().unwrap() = Some((entered_tx, release_rx));
            state.results.lock().unwrap().push_back(result);

            let rt = runtime.clone();
            let selector = Some(x.clone());
            let handle = tokio::spawn(async move { rt.set_exit_node(selector).await });
            entered_rx.recv().unwrap();
            handle.abort();
            drop(handle.await);
            release_tx.send(()).unwrap();

            // The answer to this one comes after the request that was given up.
            tun.ask(tun_actor::ApplyHostRoutesNow::default())
                .await
                .unwrap();
            assert_eq!(
                runtime.exit_node(),
                None,
                "dropping set_exit_node while awaiting must roll back to previous selector"
            );
            assert!(
                !state
                    .exit_routes_present
                    .load(std::sync::atomic::Ordering::Relaxed)
            );
        }
        // The host had the routes of the last one, but it was never selected. So the next exit node
        // is still the first one, for which the host must have all routes.
        runtime.set_exit_node(Some(x)).await.unwrap();
        let applies = std::mem::take(&mut *state.new_exit.lock().unwrap());
        assert_eq!(applies[..3], [true; 3]);
        drop(tun);

        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    /// The host can have lost the routes already when the caller gives up on a clear. The selection
    /// comes back, so the routes must too.
    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_clear_brings_the_exit_routes_back() {
        let (runtime, state) = spawn_tun_runtime_with_scripted_host().await;
        let a: ts_control::ExitNodeSelector = "100.64.0.1".parse().unwrap();
        let present = || {
            state
                .exit_routes_present
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let restores = || state.restores.load(std::sync::atomic::Ordering::Relaxed);
        runtime.set_exit_node(Some(a.clone())).await.unwrap();
        assert!(present());
        assert_eq!(restores(), 1);
        let new_exit = || std::mem::take(&mut *state.new_exit.lock().unwrap());
        assert!(new_exit().contains(&true));

        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        *state.clear_gate.lock().unwrap() = Some((entered_tx, release_rx));
        let rt = runtime.clone();
        let clear = tokio::spawn(async move { rt.set_exit_node(None).await });
        entered_rx.recv().unwrap();
        clear.abort();
        drop(clear.await);
        assert!(!present());
        assert_eq!(runtime.exit_node(), Some(a.clone()));
        release_tx.send(()).unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while !present() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the routes of the selected exit node are back");
        // The host must take it for the exit node that was in use all the time.
        let applies = new_exit();
        assert!(
            !applies.is_empty() && !applies.contains(&true),
            "{applies:?}"
        );

        // Behind this one no request of the dropped clear is left.
        runtime.set_exit_node(Some(a)).await.unwrap();
        let before = restores();
        runtime.set_exit_node(None).await.unwrap();
        assert!(!present());
        assert_eq!(restores(), before, "a clear restores nothing");
        new_exit();
        let again = "100.64.0.1".parse().unwrap();
        runtime.set_exit_node(Some(again)).await.unwrap();
        assert_eq!(new_exit().first(), Some(&true), "none was in use");

        // The task of the rollback can still hold the runtime's actors for a moment.
        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_exit_node_allows_switching_when_exit_routes_remain_in_host() {
        let (runtime, state) = spawn_tun_runtime_with_scripted_host().await;
        let a: ts_control::ExitNodeSelector = "100.64.0.1".parse().unwrap();
        let b: ts_control::ExitNodeSelector = "100.64.0.2".parse().unwrap();

        // Exit node A installs exit routes in the host.
        runtime.set_exit_node(Some(a)).await.unwrap();
        assert!(
            state
                .exit_routes_present
                .load(std::sync::atomic::Ordering::Relaxed)
        );

        // Refuse by route content (every apply carrying 0.0.0.0/0 fails with an unrelated
        // subnet-route conflict) while the host keeps A's exit routes in place.
        *state.refuse_subnet.lock().unwrap() = Some("0.0.0.0/0".parse().unwrap());
        runtime.set_exit_node(Some(b.clone())).await.unwrap();
        assert_eq!(runtime.exit_node(), Some(b));

        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_exit_node_fails_after_clear_when_host_refuses() {
        let (runtime, state) = spawn_tun_runtime_with_scripted_host().await;
        let a: ts_control::ExitNodeSelector = "100.64.0.1".parse().unwrap();
        let x: ts_control::ExitNodeSelector = "100.64.0.2".parse().unwrap();

        runtime.set_exit_node(Some(a)).await.unwrap();
        runtime.set_exit_node(None).await.unwrap();
        assert!(
            !state
                .exit_routes_present
                .load(std::sync::atomic::Ordering::Relaxed)
        );

        *state.refuse_subnet.lock().unwrap() = Some("0.0.0.0/0".parse().unwrap());
        let err = runtime.set_exit_node(Some(x)).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::HostRoutesFailed);
        assert_eq!(runtime.exit_node(), None);

        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    /// An update that was queued before the selection must not install the routes of an exit node that
    /// the host can still refuse.
    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_queued_update_does_not_apply_an_exit_node_that_is_not_selected() {
        let (runtime, state) = spawn_tun_runtime_with_scripted_host().await;
        let tun = runtime.tun.as_ref().and_then(WeakActorRef::upgrade);
        let tun = tun.unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        *state.clear_gate.lock().unwrap() = Some((entered_tx, release_rx));
        tun.tell(tun_actor::ApplyHostRoutesNow::default())
            .await
            .unwrap();
        entered_rx.recv().unwrap();
        tun.tell(MajorLinkChange).await.unwrap();

        *state.refuse_subnet.lock().unwrap() = Some("0.0.0.0/0".parse().unwrap());
        let selector: ts_control::ExitNodeSelector = "100.64.0.1".parse().unwrap();
        let rt = runtime.clone();
        let select = tokio::spawn(async move { rt.set_exit_node(Some(selector)).await });
        // The call has begun. Its request waits behind the link change.
        tokio::time::timeout(Duration::from_secs(5), async {
            while runtime.exit_node_lock.try_lock().is_ok() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the call holds the lock");
        assert_eq!(runtime.exit_node(), None);
        release_tx.send(()).unwrap();
        let err = select.await.unwrap().unwrap_err();
        assert_eq!(err.kind, ErrorKind::HostRoutesFailed);
        let applies = std::mem::take(&mut *state.new_exit.lock().unwrap());
        assert_eq!(applies, [true], "only the selection asks for exit routes");
        drop(tun);

        // The task of the rollback can still hold the runtime's actors for a moment.
        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    /// Accepted subnets can cover all addresses, so routes in the host do not show that an exit node
    /// was in use before.
    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_first_exit_node_fails_whatever_routes_the_host_has() {
        let (runtime, state) = spawn_tun_runtime_with_scripted_host().await;
        state
            .exit_routes_present
            .store(true, std::sync::atomic::Ordering::Relaxed);
        *state.refuse_subnet.lock().unwrap() = Some("0.0.0.0/0".parse().unwrap());
        let selector = Some("100.64.0.1".parse().unwrap());
        let err = runtime.set_exit_node(selector).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::HostRoutesFailed);
        assert_eq!(runtime.exit_node(), None);

        // The task of the rollback can still hold the runtime's actors for a moment.
        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_exit_node_fails_on_switch_when_host_lost_exit_routes() {
        let (runtime, state) = spawn_tun_runtime_with_scripted_host().await;
        let a: ts_control::ExitNodeSelector = "100.64.0.1".parse().unwrap();
        let b: ts_control::ExitNodeSelector = "100.64.0.2".parse().unwrap();

        runtime.set_exit_node(Some(a.clone())).await.unwrap();
        // Simulate IPv4 being disabled on the Windows TUN adapter: the host drops the exit routes
        // and refuses the next apply. Switching A -> B must fail and roll back to A.
        state
            .exit_routes_present
            .store(false, std::sync::atomic::Ordering::Relaxed);
        *state.refuse_subnet.lock().unwrap() = Some("0.0.0.0/0".parse().unwrap());
        let err = runtime.set_exit_node(Some(b.clone())).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::HostRoutesFailed);
        assert_eq!(runtime.exit_node(), Some(a.clone()));

        // The host can also put in the IPv6 routes alone. Without IPv4 the switch fails too; without
        // IPv6 it does not.
        for ipv4 in [true, false] {
            // The refusal counts also when the host still finds the routes of A.
            state
                .exit_routes_present
                .store(ipv4, std::sync::atomic::Ordering::Relaxed);
            *state.partial.lock().unwrap() = Some(ipv4);
            *state.refuse_subnet.lock().unwrap() = None;
            let result = runtime.set_exit_node(Some(b.clone())).await;
            assert_eq!(result.is_err(), ipv4, "{result:?}");
            let selected = if ipv4 { &a } else { &b };
            assert_eq!(runtime.exit_node().as_ref(), Some(selected));
        }

        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    /// Until the host has the routes, and after it refused them, traffic goes to the exit node that
    /// was in use. A new network map in between must not change that.
    #[cfg(feature = "tun")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_switch_never_sends_traffic_to_the_new_exit_node() {
        let (runtime, state) = spawn_tun_runtime_with_scripted_host().await;
        let mut db = peer_tracker::PeerDb::default();
        for id in [1u8, 2] {
            let mut node = tun_actor::tests::fixture_node();
            node.id = id.into();
            node.stable_id = ts_control::StableNodeId(format!("exit{id}"));
            node.node_key = [id; 32].into();
            node.expired = false;
            node.is_wireguard_only = true;
            node.tailnet_address.ipv4 = format!("100.64.0.{id}/32").parse().unwrap();
            node.tailnet_address.ipv6 = format!("fd7a:115c:a1e0::{id}/128").parse().unwrap();
            node.accepted_routes = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
            db.upsert(&node);
        }
        let db = Arc::new(db);
        let id_of = |name: &str| {
            let mut peers = db.peers().iter();
            *peers.find(|(_, node)| node.stable_id.0 == name).unwrap().0
        };
        let (first, second) = (id_of("exit1"), id_of("exit2"));
        let publish = || {
            runtime.env.publish(Arc::new(peer_tracker::PeerState {
                deletions: Default::default(),
                upserts: Default::default(),
                peers: db.clone(),
                silent_disco: false,
                withdrawn: false,
                self_key: None,
                map: None,
            }))
        };
        let exit = async || {
            let ip = "192.0.2.1".parse().unwrap();
            let lookup = dataplane::OutboundPeerForIp { ip };
            runtime.dataplane.ask(lookup).await.unwrap()
        };
        let becomes = async |expected| {
            tokio::time::timeout(Duration::from_secs(5), async {
                while exit().await != Some(expected) {
                    publish().await.unwrap();
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the dataplane has the exit node");
        };
        let selector = |name: &str| {
            let id = ts_control::StableNodeId(name.to_owned());
            Some(ts_control::ExitNodeSelector::StableId(id))
        };
        runtime.set_exit_node(selector("exit1")).await.unwrap();
        becomes(first).await;

        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        // Every apply is refused, because one for a map can come before that of the switch.
        *state.partial.lock().unwrap() = Some(true);
        *state.gate.lock().unwrap() = Some((entered_tx, release_rx));
        let rt = runtime.clone();
        let wanted = selector("exit2");
        let switch = tokio::spawn(async move { rt.set_exit_node(wanted).await });
        tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
            .await
            .unwrap();
        // The host is at work on the switch. New maps arrive.
        for _ in 0..20 {
            publish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            assert_ne!(exit().await, Some(second));
        }
        assert_eq!(runtime.exit_node(), selector("exit1"));
        release_tx.send(()).unwrap();
        let err = switch.await.unwrap().unwrap_err();
        assert_eq!(err.kind, ErrorKind::HostRoutesFailed);
        for _ in 0..20 {
            publish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            assert_ne!(exit().await, Some(second));
        }

        becomes(first).await;

        // The control: a switch that the host takes reaches the dataplane.
        *state.partial.lock().unwrap() = None;
        runtime.set_exit_node(selector("exit2")).await.unwrap();
        becomes(second).await;

        Arc::try_unwrap(runtime)
            .ok()
            .unwrap()
            .graceful_shutdown(Some(Duration::from_secs(5)))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn runtime_suggest_exit_node_production_mapping_and_before_netmap() {
        use ts_control::{
            FoldedDerpMap, GoDerpRegion, Location, NODE_ATTR_SUGGEST_EXIT_NODE,
            NODE_ATTR_TRAFFIC_STEERING, Node, StableNodeId,
        };

        // 1. Live Runtime before any netmap returns NoPreferredDerp (never NoNetMap).
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = profile_dir("suggest-before-netmap");
        let runtime = runtime_at(silent.local_addr().unwrap(), &dir).await;
        let before = runtime.suggest_exit_node_allowed(None).await.unwrap();
        assert_eq!(before, Err(SuggestExitNodeError::NoPreferredDerp));
        runtime
            .graceful_shutdown(Some(Duration::from_secs(3)))
            .await;
        std::fs::remove_dir_all(&dir).ok();

        // 2. Production mapping (`suggest_exit_node_from_runtime_state`) maps Node.id,
        //    Node.extra.host.location, FoldedDerpMap.go_regions coordinates, traffic-steering cap,
        //    and RouteCheckReport faithfully.
        let blank_node = || {
            let wire: ts_control_serde::Node<'_> = serde_json::from_str(
                r#"{"ID":1,"StableID":"s","Name":"n.","Addresses":["100.64.0.1/32"],"Key":"nodekey:0000000000000000000000000000000000000000000000000000000000000000","Machine":"mkey:0000000000000000000000000000000000000000000000000000000000000000","DiscoKey":"discokey:0000000000000000000000000000000000000000000000000000000000000000"}"#,
            )
            .unwrap();
            Node::from_self(&wire)
        };

        let mut self_node = blank_node();
        self_node.id = 1;
        self_node
            .cap_map
            .insert(NODE_ATTR_TRAFFIC_STEERING.into(), Vec::new());
        self_node.cap_map.insert(
            routecheck::NODE_ATTR_CLIENT_SIDE_REACHABILITY.into(),
            Vec::new(),
        );
        self_node.cap_map.insert(
            routecheck::NODE_ATTR_CLIENT_SIDE_REACHABILITY_ROUTECHECK.into(),
            Vec::new(),
        );

        let make_exit = |id: i64, stable: &str, name: &str, online: bool, loc: Location| {
            let mut n = blank_node();
            n.id = id;
            n.stable_id = StableNodeId(stable.into());
            n.hostname = name.into();
            n.online = Some(online);
            n.accepted_routes = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
            n.cap_map
                .insert(NODE_ATTR_SUGGEST_EXIT_NODE.into(), Vec::new());
            n.extra.host.location = Some(loc);
            n
        };

        let loc_hi = Location {
            city: "Fort Worth".into(),
            latitude: Some(32.756389),
            longitude: Some(-97.3325),
            priority: 150,
            ..Default::default()
        };
        let loc_lo = Location {
            city: "Dallas".into(),
            latitude: Some(32.779167),
            longitude: Some(-96.808889),
            priority: 100,
            ..Default::default()
        };
        let peer_offline_rc = make_exit(7, "stable7", "fw", false, loc_hi.clone());
        let peer_online = make_exit(5, "stable5", "dal", true, loc_lo.clone());
        let peers = vec![peer_offline_rc, peer_online];

        let rc = routecheck::RouteCheckReport {
            done: chrono::Utc::now(),
            reachable: vec![routecheck::ReachableRouter {
                node_id: 7,
                stable_id: StableNodeId("stable7".into()),
                name: "fw.".into(),
                addr: "100.64.0.7".parse().unwrap(),
                routes: vec!["0.0.0.0/0".parse().unwrap()],
            }],
        };

        // Traffic steering + RouteCheckReport: peer 7 (offline in control, reachable in rc) wins.
        let picked = suggest_exit_node_from_runtime_state(
            None,
            &exit_node_suggest::RegionLatencies::new(),
            Some(&self_node),
            &peers,
            None,
            Some(&rc),
            None,
            None,
            None,
        )
        .unwrap()
        .expect("traffic steering picks peer 7 via RouteCheckReport");
        assert_eq!(picked.id.0, "stable7");
        assert_eq!(picked.location, Some(loc_hi));

        // DERP + Mullvad geo-distance via FoldedDerpMap.go_regions: strip traffic-steering,
        // bring peer 7 online, verify FoldedDerpMap coordinates are read and Location is returned.
        let mut self_derp = blank_node();
        self_derp.id = 1;
        let r1 = ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap());
        let mut go_regions = std::collections::BTreeMap::new();
        go_regions.insert(
            r1,
            GoDerpRegion {
                region_id: r1,
                region_code: "dfw".into(),
                region_name: "Dallas".into(),
                latitude: 32.0,
                longitude: -97.0,
                avoid: false,
                no_measure_no_home: false,
                nodes: Vec::new(),
            },
        );
        let derp_map = FoldedDerpMap {
            regions: None,
            go_regions: Some(Arc::new(go_regions)),
            omit_default_regions: false,
            home_params: None,
        };
        let mut online_peers = peers;
        online_peers[0].online = Some(true);
        let picked_geo = suggest_exit_node_from_runtime_state(
            Some(1),
            &exit_node_suggest::RegionLatencies::new(),
            Some(&self_derp),
            &online_peers,
            Some(&derp_map),
            None,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("Mullvad geo path picks Fort Worth");
        assert_eq!(picked_geo.id.0, "stable7");
        assert_eq!(
            picked_geo.location.as_ref().map(|l| l.city.as_str()),
            Some("Fort Worth")
        );

        // 3. Mapping-fidelity table: verify each field mapped in
        //    `suggest_exit_node_from_runtime_state` is required and wired in the right order.
        //    (a) Only 0.0.0.0/0 (missing ::/0) is excluded; (b) only ::/0 (missing 0.0.0.0/0) is
        //    excluded; (c) missing `suggest-exit-node` capability is excluded.
        let mut only_v4 = make_exit(20, "v4only", "v4only", true, loc_lo.clone());
        only_v4.accepted_routes = vec!["0.0.0.0/0".parse().unwrap()];
        let mut only_v6 = make_exit(21, "v6only", "v6only", true, loc_lo.clone());
        only_v6.accepted_routes = vec!["::/0".parse().unwrap()];
        let mut no_cap = make_exit(22, "nocap", "nocap", true, loc_lo.clone());
        no_cap.cap_map.remove(NODE_ATTR_SUGGEST_EXIT_NODE);
        for (label, peer) in [
            ("v4-only exit", only_v4),
            ("v6-only exit", only_v6),
            ("missing suggest-exit-node cap", no_cap),
        ] {
            let res = suggest_exit_node_from_runtime_state(
                Some(1),
                &exit_node_suggest::RegionLatencies::new(),
                Some(&self_derp),
                &[peer],
                Some(&derp_map),
                None,
                None,
                None,
                None,
            )
            .unwrap();
            assert!(res.is_none(), "{label} must not be suggested");
        }

        //    (d) `use_routecheck` via `force_rc`: on a self node without client-side-reachability
        //    caps, `force_rc = Some("true")` enables `RouteCheckReport` lookup so offline peer 7
        //    wins, while `force_rc = Some("false")` disables it so online peer 5 wins.
        let mut self_ts_only = blank_node();
        self_ts_only.id = 1;
        self_ts_only
            .cap_map
            .insert(NODE_ATTR_TRAFFIC_STEERING.into(), Vec::new());
        let mut rc_peers = online_peers.clone();
        rc_peers[0].online = Some(false);
        let picked_rc_forced_on = suggest_exit_node_from_runtime_state(
            None,
            &exit_node_suggest::RegionLatencies::new(),
            Some(&self_ts_only),
            &rc_peers,
            None,
            Some(&rc),
            Some("true"),
            None,
            None,
        )
        .unwrap()
        .expect("offline peer 7 wins when routecheck is forced on");
        assert_eq!(picked_rc_forced_on.id.0, "stable7");

        let picked_rc_forced_off = suggest_exit_node_from_runtime_state(
            None,
            &exit_node_suggest::RegionLatencies::new(),
            Some(&self_ts_only),
            &rc_peers,
            None,
            Some(&rc),
            Some("false"),
            None,
            None,
        )
        .unwrap()
        .expect("online peer 5 wins when routecheck is forced off");
        assert_eq!(picked_rc_forced_off.id.0, "stable5");

        // Turned off, a report from before does not count, also when control asks for routecheck.
        let forced = |force: Option<&str>, peers: &[Node]| {
            suggest_exit_node_from_runtime_state(
                None,
                &exit_node_suggest::RegionLatencies::new(),
                Some(&self_node),
                peers,
                None,
                Some(&rc),
                force,
                None,
                None,
            )
            .unwrap()
            .map(|picked| picked.id.0)
        };
        assert_eq!(forced(None, &rc_peers).as_deref(), Some("stable7"));
        assert_eq!(forced(Some("false"), &rc_peers).as_deref(), Some("stable5"));

        // An expired peer has no tunnel, whatever control or a report says about it.
        let mut expired_peers = online_peers.clone();
        expired_peers[0].expired = true;
        assert_eq!(forced(None, &online_peers).as_deref(), Some("stable7"));
        assert_eq!(forced(None, &expired_peers).as_deref(), Some("stable5"));
        expired_peers[1].expired = true;
        assert_eq!(forced(None, &expired_peers), None);

        //    (e) Latitude vs longitude order in FoldedDerpMap.go_regions: region 2 at (50, 10)
        //    must prefer a peer near (50, 10.2) over a peer near (10, 50.2) (which would be closer
        //    only if latitude and longitude were swapped).
        let r2 = ts_derp::RegionId(core::num::NonZeroU32::new(2).unwrap());
        let mut asym_regions = std::collections::BTreeMap::new();
        asym_regions.insert(
            r2,
            GoDerpRegion {
                region_id: r2,
                region_code: "fra".into(),
                region_name: "Frankfurt".into(),
                latitude: 50.0,
                longitude: 10.0,
                avoid: false,
                no_measure_no_home: false,
                nodes: Vec::new(),
            },
        );
        let asym_map = FoldedDerpMap {
            regions: None,
            go_regions: Some(Arc::new(asym_regions)),
            omit_default_regions: false,
            home_params: None,
        };
        let near_real = make_exit(
            30,
            "near-real",
            "near-real",
            true,
            Location {
                latitude: Some(50.0),
                longitude: Some(10.2),
                priority: 100,
                ..Default::default()
            },
        );
        let near_swapped = make_exit(
            31,
            "near-swapped",
            "near-swapped",
            true,
            Location {
                latitude: Some(10.0),
                longitude: Some(50.2),
                priority: 100,
                ..Default::default()
            },
        );
        let picked_asym = suggest_exit_node_from_runtime_state(
            Some(2),
            &exit_node_suggest::RegionLatencies::new(),
            Some(&self_derp),
            &[near_swapped, near_real],
            Some(&asym_map),
            None,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("unswapped latitude/longitude picks near-real");
        assert_eq!(picked_asym.id.0, "near-real");

        //    (f) Home DERP region is preserved on candidates: region 1 (10 ms) beats region 2
        //    (80 ms) when DERP latencies are provided.
        let mut derp_fast = make_exit(40, "derp-fast", "derp-fast", true, Location::default());
        derp_fast.derp_region = Some(r1);
        let mut derp_slow = make_exit(41, "derp-slow", "derp-slow", true, Location::default());
        derp_slow.derp_region = Some(r2);
        let mut latencies = exit_node_suggest::RegionLatencies::new();
        latencies.insert(r1, Duration::from_millis(10));
        latencies.insert(r2, Duration::from_millis(80));
        let picked_derp = suggest_exit_node_from_runtime_state(
            Some(1),
            &latencies,
            Some(&self_derp),
            &[derp_slow, derp_fast],
            Some(&derp_map),
            None,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("DERP-homed candidate in lower-latency region wins");
        assert_eq!(picked_derp.id.0, "derp-fast");
    }
}

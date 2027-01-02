use std::sync::Arc;

use kameo::{
    actor::{ActorRef, Spawn},
    message::Message,
};
use kameo_actors::{
    DeliveryStrategy,
    message_bus::{MessageBus, Publish, Register},
};
use tokio::sync::watch;

use crate::{
    Error, ErrorKind,
    error::ResultExt,
    peerapi_doh::{PeerDnsResolver, RESOLV_CONF},
};

/// See [`Env::installed_routes`].
pub(crate) type InstalledRoutes = Arc<crate::route_updater::PeerRoutesInner>;

/// The forwarding / routing preferences that flow from [`ts_control::Config`] into the runtime's
/// dataplane actors, grouped into one named-field struct.
///
/// These are pure client-side dataplane preferences: `ts_control` does not read them (control
/// always sends the full advertised route set; the runtime trims and forwards). Grouping them
/// here removes the positional-argument hazard of the old `Env::new` — in particular the two
/// adjacent `bool`s [`forward_all_ports`](ForwarderConfig::forward_all_ports) and
/// [`forward_exit_egress`](ForwarderConfig::forward_exit_egress), which a positional constructor
/// could silently swap. Named fields make a swap a compile error.
#[derive(Clone)]
pub struct ForwarderConfig {
    /// Whether to accept subnet routes advertised by peers (`--accept-routes` / `RouteAll`).
    ///
    /// Fixed for the life of the runtime. Consulted by the route updater (outbound routing) and
    /// the source filter (inbound source validation), which must agree so a peer can only source
    /// traffic from subnets we actually route to it.
    pub accept_routes: bool,

    /// Whether to accept the tailnet's DNS configuration (`--accept-dns` / `CorpDNS`).
    ///
    /// The initial value seeds a live `watch` cell (mirroring [`accept_routes`](ForwarderConfig::accept_routes)):
    /// `Device::set_accept_dns` toggles it at runtime and the MagicDNS responder re-reads it via
    /// [`Env::accept_dns`](Env::accept_dns) on every view rebuild. When `false`, the responder ignores
    /// the control-pushed DNS config and serves nothing (`REFUSED`), mirroring Go applying an empty
    /// `dns.Config` when `CorpDNS` is off. See [`ts_control::Config::accept_dns`].
    pub accept_dns: bool,

    /// Which peer (if any) is selected as this node's exit node (`ExitNodeID`).
    ///
    /// Fixed for the life of the runtime, but the selector is *unresolved*: the route updater and
    /// the source filter each call [`ExitNodeSelector::resolve`](ts_control::ExitNodeSelector::resolve)
    /// against the live peer set on every rebuild, so an IP/name selection follows the peer across
    /// netmap changes. Because `resolve` is deterministic, both actors resolve to the same stable
    /// id and stay coupled: only the selected exit peer gets a default route installed (outbound)
    /// and may legitimately source arbitrary internet IPs (inbound). `None` (or an unresolvable
    /// selector) means no exit node — internet-bound traffic is dropped (fail-closed).
    pub exit_node: Option<ts_control::ExitNodeSelector>,

    /// Whether local LAN subnets remain accessible directly when an exit node is configured
    /// (`--exit-node-allow-lan-access` / Go `Prefs.ExitNodeAllowLANAccess`,
    /// `ipn/ipnlocal/local.go:6978-6997`). Defaults to `false`.
    pub exit_node_allow_lan_access: bool,

    /// The set of prefixes the inbound forwarder accepts and dials to real OS sockets.
    ///
    /// This is exactly [`Config::advertised_routes`](ts_control::Config::advertised_routes): we
    /// forward precisely what we advertise (advertise == forward), so there is no prefix we
    /// advertise but won't forward (which would be a black hole) and none we forward but didn't
    /// advertise. IPv4 and IPv6. Empty means "subnet-router/exit-node forwarding
    /// disabled" — the forwarder netstack still exists but its route table is empty.
    pub forward_routes: Vec<ipnet::IpNet>,

    /// Whether this node offers to be an exit node. Without it, a default route in `forward_routes`
    /// counts for nothing. See [`Config::advertise_exit_node`](ts_control::Config::advertise_exit_node).
    pub advertise_exit_node: bool,

    /// TCP ports the inbound forwarder splices per advertised route. See
    /// [`Config::forward_tcp_ports`](ts_control::Config::forward_tcp_ports).
    pub forward_tcp_ports: Vec<u16>,

    /// UDP ports the inbound forwarder splices per advertised route. See
    /// [`Config::forward_udp_ports`](ts_control::Config::forward_udp_ports).
    pub forward_udp_ports: Vec<u16>,

    /// Whether the inbound forwarder forwards **all** TCP/UDP ports per advertised route.
    ///
    /// When `true`, the explicit [`forward_tcp_ports`](ForwarderConfig::forward_tcp_ports) /
    /// [`forward_udp_ports`](ForwarderConfig::forward_udp_ports) sets are ignored and the forwarder
    /// runs in all-port mode (driven by a raw-socket port observer). See
    /// [`Config::forward_all_ports`](ts_control::Config::forward_all_ports).
    pub forward_all_ports: bool,

    /// Whether exit-node (`0.0.0.0/0`, `::/0`) inbound flows are egressed via this host's real origin
    /// IP.
    ///
    /// Anti-leak opt-in. When `false` (the default, fail-closed), the forwarder is wired with a
    /// dialer that structurally refuses exit-node egress, so a `0.0.0.0/0` flow is dropped at dial
    /// time rather than leaking out our real IP. See
    /// [`Config::forward_exit_egress`](ts_control::Config::forward_exit_egress).
    pub forward_exit_egress: bool,

    /// Shields-up: when `true`, the packet-filter updater publishes a filter that refuses every new
    /// connection of a peer, to this node and through it.
    /// See [`Config::block_incoming`](ts_control::Config::block_incoming).
    pub block_incoming: bool,

    /// Optional upstream proxy that exit-node egress is routed through (product capability beyond
    /// strict tsnet parity — residential-proxy egress).
    ///
    /// Only consulted when [`forward_exit_egress`](ForwarderConfig::forward_exit_egress) is `true`.
    /// When `Some`, the forwarder is wired with a [`ProxyExitDialer`](ts_forwarder::ProxyExitDialer)
    /// that tunnels exit-node flows through the proxy and **fails closed** (never falls back to a
    /// direct host-IP dial). When `None`, exit egress (if enabled) uses this host's real IP. This is
    /// already the `ts_forwarder` type: the conversion from the transport-only
    /// [`ts_control::ExitProxyConfig`] happens in [`from_control_config`](ForwarderConfig::from_control_config),
    /// since `ts_control` must not depend on `ts_forwarder`.
    pub exit_proxy: Option<ts_forwarder::ProxyConfig>,

    /// Resolver for exit-node DNS aimed at unreachable resolvers. See
    /// [`Config::exit_node_dns`](ts_control::Config::exit_node_dns).
    pub exit_node_dns: Option<core::net::SocketAddr>,

    /// The IPv4 peerAPI port this node binds to serve exit-node DoH (`/dns-query`) to peers, if any.
    ///
    /// See [`Config::peerapi_port`](ts_control::Config::peerapi_port). `None` (the default) means
    /// this node advertises no peerAPI service and runs no DoH server — peers can't use it as a DNS
    /// proxy. The same value is advertised (`PeerApi4` service) and used to bind the server, so the
    /// advertised port always matches the actual bind.
    pub peerapi_port: Option<u16>,

    /// Filesystem directory received Taildrop files land in, or `None` to disable Taildrop.
    ///
    /// See [`Config::taildrop_dir`](ts_control::Config::taildrop_dir). When `Some`, the runtime
    /// constructs the [`TaildropStore`](crate::taildrop::TaildropStore) from it; the store is then
    /// served on the shared peerAPI listener (only if [`peerapi_port`](ForwarderConfig::peerapi_port)
    /// is also set) and exposed to the embedder's read APIs. `None` (the default) is fail-closed:
    /// no store, no Taildrop server.
    pub taildrop_dir: Option<std::path::PathBuf>,

    /// Whether IPv6 is used on the underlay, and by the userspace netstack for tailnet traffic.
    /// Defaults to `false`. In TUN mode tailnet IPv6 does not depend on it
    /// ([`Env::tailnet_ipv6`]).
    ///
    /// See [`Config::enable_ipv6`](ts_control::Config::enable_ipv6). Governs the underlay socket
    /// bind, disco candidate filtering, netstack overlay-address assignment, and MagicDNS upstream
    /// handling. It does not govern the forwarder: a subnet router or exit node carries IPv6 for its
    /// peers when the host has IPv6, whatever this says.
    pub enable_ipv6: bool,

    /// The fixed UDP port to bind the underlay socket on (WireGuard + disco), or `None` for an
    /// OS-chosen ephemeral port. Defaults to `None`.
    ///
    /// See [`Config::wireguard_listen_port`](ts_control::Config::wireguard_listen_port). Read once at
    /// `Runtime::spawn` to choose the *initial* underlay bind port: `Some(p)` pins port `p` (with an
    /// ephemeral fallback if taken), `None` binds `0`. Governs only the port — never the bind family
    /// (the IPv4-only-by-default posture is unchanged). Control's `randomize-client-port` replaces it
    /// with a random port while it is on.
    pub wireguard_listen_port: Option<u16>,

    /// Whether to run the internal OS network-link monitor (`NetmonSupervisor`). Defaults to
    /// `false`.
    ///
    /// See [`Config::network_monitor`](ts_control::Config::network_monitor). Read once at
    /// `Runtime::spawn`: when `true` (and the `network-monitor` feature is enabled) the runtime
    /// spawns a supervisor that re-binds + re-probes on a link change; when `false` no monitor is
    /// spawned (byte-for-byte today's behavior). Fixed for the life of the runtime.
    pub network_monitor: bool,

    /// The NAT port mapper's settings, or `None` when it is off (config `disable_port_mapper`,
    /// `TS_DISABLE_PORTMAPPER`, or a build without the `portmapper` feature): then no client,
    /// driver or socket exists and the NetInfo facets stay unset.
    ///
    /// Shared test configurations set this to `None`, so no test touches the real network.
    pub port_mapper: Option<PortMapperSettings>,

    /// The WireGuard persistent-keepalive interval applied to every peer, or `None` to disable.
    ///
    /// See [`Config::persistent_keepalive_interval`](ts_control::Config::persistent_keepalive_interval).
    /// The dataplane actor copies this optional interval to each [`ts_tunnel::PeerConfig`].
    /// DERP handles relay connection liveness independently.
    pub persistent_keepalive_interval: Option<std::time::Duration>,

    /// The shared "Funnel ingress listener active" flag, the same `Arc` as
    /// [`Config::ingress_active`](ts_control::Config::ingress_active).
    ///
    /// `Device::listen_funnel` flips this `true` when its listener starts (and the dropped manager
    /// flips it back `false`); the control session reads it on each map request to set
    /// `HostInfo.IngressEnabled`. Cloned from the control config at `from_control_config` so the
    /// runtime and `ts_control` share one flag.
    pub ingress_active: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl ForwarderConfig {
    /// Extract the runtime's forwarding preferences from a [`ts_control::Config`].
    ///
    /// `ts_control::Config` carries these dataplane fields for transport only (it never reads
    /// them); this is the boundary where they are grouped for the runtime.
    pub fn from_control_config(config: &ts_control::Config) -> Self {
        Self {
            accept_routes: config.accept_routes,
            accept_dns: config.accept_dns,
            exit_node: config.exit_node.clone(),
            exit_node_allow_lan_access: config.exit_node_allow_lan_access,
            forward_routes: config.advertised_routes(),
            advertise_exit_node: config.advertise_exit_node,
            forward_tcp_ports: config.forward_tcp_ports.clone(),
            forward_udp_ports: config.forward_udp_ports.clone(),
            forward_all_ports: config.forward_all_ports,
            forward_exit_egress: config.forward_exit_egress,
            block_incoming: config.block_incoming,
            exit_proxy: config.exit_proxy.as_ref().map(exit_proxy_to_forwarder),
            exit_node_dns: config.exit_node_dns,
            peerapi_port: config.peerapi_port,
            taildrop_dir: config.taildrop_dir.clone(),
            enable_ipv6: config.enable_ipv6,
            wireguard_listen_port: config.wireguard_listen_port,
            network_monitor: config.network_monitor,
            port_mapper: (!config.disable_port_mapper).then(|| PortMapperSettings {
                options: config.port_mapper.clone(),
                #[cfg(feature = "portmapper")]
                factory: None,
            }),
            persistent_keepalive_interval: config.persistent_keepalive_interval,
            ingress_active: config.ingress_active.clone(),
        }
    }

    /// Apply the environment knobs read once at runtime construction (Go caches its `envknob`
    /// values the same way): `TS_DISABLE_PORTMAPPER` turns the port mapper off like the config
    /// option. `getenv` is injected so tests do not touch the process environment.
    ///
    /// Values parse like Go's `strconv.ParseBool`. An unparsable value is taken as "disabled" (Go
    /// refuses to start on one; the zero-I/O reading is the safe one) and logged.
    pub fn apply_env_knobs(&mut self, getenv: impl Fn(&str) -> Option<String>) {
        let Some(v) = getenv("TS_DISABLE_PORTMAPPER") else {
            return;
        };
        let disable = match v.as_str() {
            "1" | "t" | "T" | "TRUE" | "true" | "True" => true,
            "0" | "f" | "F" | "FALSE" | "false" | "False" | "" => false,
            other => {
                tracing::warn!(
                    value = other,
                    "TS_DISABLE_PORTMAPPER is not a boolean; disabling the port mapper"
                );
                true
            }
        };
        if disable && self.port_mapper.is_some() {
            tracing::info!("port mapper disabled by TS_DISABLE_PORTMAPPER");
            self.port_mapper = None;
        }
    }
}

/// The port mapper's runtime settings (see [`ForwarderConfig::port_mapper`]).
#[derive(Clone)]
pub struct PortMapperSettings {
    /// The options from the config.
    pub options: ts_control::PortMapperOptions,
    /// Builds the client instead of the production one (tests inject a harness-backed client).
    #[cfg(feature = "portmapper")]
    pub factory: Option<crate::portmap::MapperFactory>,
}

impl core::fmt::Debug for PortMapperSettings {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PortMapperSettings")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

/// Convert the transport-only [`ts_control::ExitProxyConfig`] into the [`ts_forwarder::ProxyConfig`]
/// the dialer consumes. This boundary exists because `ts_control` must not depend on `ts_forwarder`
/// (they are independent crates joined only here in `ts_runtime`).
fn exit_proxy_to_forwarder(cfg: &ts_control::ExitProxyConfig) -> ts_forwarder::ProxyConfig {
    ts_forwarder::ProxyConfig {
        addr: cfg.addr,
        scheme: match cfg.scheme {
            ts_control::ExitProxyScheme::Socks5 => ts_forwarder::ProxyScheme::Socks5,
            ts_control::ExitProxyScheme::HttpConnect => ts_forwarder::ProxyScheme::HttpConnect,
        },
        auth: cfg.auth.clone(),
    }
}

/// The sender (mutation) halves of the runtime-mutable preference `watch` cells, returned by
/// [`Env::new_with_runtime_txs`] grouped in one named struct.
///
/// Each `Sender` is the *mutation capability* for a live preference the runtime can change without
/// recreating the device; it is retained privately on the `Runtime` while only the matching
/// `Receiver` is cloned into the `Env` the actors hold (the readers' contract). Grouping them as a
/// named-field struct (rather than a positional tuple) means adding a new preference cell is an
/// additive field, and the two same-typed `bool` senders ([`accept_routes`](RuntimePrefCells::accept_routes)
/// and [`accept_dns`](RuntimePrefCells::accept_dns)) cannot be silently transposed at the call site.
pub struct RuntimePrefCells {
    /// Sender for the exit-node selector cell; mutated by `Device::set_exit_node`.
    pub exit_node: watch::Sender<Option<ts_control::ExitNodeSelector>>,
    /// Host resolver used for new exit-node DNS requests.
    pub exit_node_dns: watch::Sender<Option<core::net::SocketAddr>>,
    /// Sender for the exit-node LAN access cell; toggled by `Device::set_exit_node_allow_lan_access`.
    pub exit_node_allow_lan_access: watch::Sender<bool>,
    /// Linux TUN preferences published together on a route update.
    pub linux_netfilter: watch::Sender<ts_control::LinuxNetfilter>,
    /// Sender for the accept-routes preference cell; toggled by `Device::set_accept_routes`.
    pub accept_routes: watch::Sender<bool>,
    /// Sender for the accept-dns preference cell; toggled by `Device::set_accept_dns`.
    pub accept_dns: watch::Sender<bool>,
}

/// An exit node selector and the peer it was resolved to.
pub(crate) type ResolvedExitNode = (ts_control::ExitNodeSelector, ts_control::StableNodeId);

/// Identity of the active OS TUN interface: both its name and its OS interface index captured when
/// the device is created, so a renamed TUN whose old name is reused by another interface cannot be
/// bound by mistake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TunInterface {
    pub(crate) name: String,
    pub(crate) index: core::num::NonZeroU32,
}

#[derive(Clone)]
pub struct Env {
    pub bus: ActorRef<MessageBus>,
    pub keys: Arc<ts_keys::NodeState>,

    /// Whether to accept subnet routes advertised by peers (`--accept-routes` / `RouteAll`).
    ///
    /// A live cell rather than a snapshot (mirroring [`exit_node_rx`](Env::exit_node_rx)):
    /// `Device::set_accept_routes` updates the backing [`watch::Sender`] (held privately on the
    /// runtime, not here) at runtime, and both readers (the route updater and the source filter)
    /// re-read it via [`Env::accept_routes`](Env::accept_routes) on their next recompute, so the
    /// preference can change without recreating the device. `accept-routes` is a purely *local*
    /// preference (unlike advertised routes it is never reported to control), so flipping it only
    /// re-runs the local route/source-filter recompute. See [`ForwarderConfig::accept_routes`].
    pub accept_routes_rx: watch::Receiver<bool>,

    /// Whether to accept the tailnet's DNS configuration (`--accept-dns` / `CorpDNS`).
    ///
    /// A live cell rather than a snapshot (mirroring [`accept_routes_rx`](Env::accept_routes_rx)):
    /// `Device::set_accept_dns` updates the backing [`watch::Sender`] (held privately on the runtime,
    /// not here) at runtime, and the MagicDNS responder re-reads it via [`Env::accept_dns`](Env::accept_dns)
    /// on every view rebuild, so the preference can change without recreating the device. Like
    /// `accept-routes` it is a purely *local* preference (never reported to control): flipping it only
    /// re-runs the local view rebuild that re-applies the gate. See [`ForwarderConfig::accept_dns`].
    pub accept_dns_rx: watch::Receiver<bool>,

    /// Which peer (if any) is selected as this node's exit node (`ExitNodeID`).
    ///
    /// A live cell rather than a snapshot: `Device::set_exit_node` updates the backing
    /// [`watch::Sender`] (held privately on the runtime, not here) at runtime, and both readers
    /// (the route updater and the source filter) re-read it via [`Env::exit_node`](Env::exit_node)
    /// on their next recompute, so the selected exit can change without recreating the device. This
    /// is the readers' contract: `Env` is cloned into many actors, so only the read side lives here
    /// while the mutation capability stays narrowed to the runtime. See [`ForwarderConfig::exit_node`].
    pub exit_node_rx: watch::Receiver<Option<ts_control::ExitNodeSelector>>,

    /// Whether local LAN subnets remain accessible directly when an exit node is configured
    /// (`ExitNodeAllowLANAccess`, Go `ipn/ipnlocal/local.go:6978-6997`). Re-read live by
    /// `TunActor` on every host-route apply.
    pub exit_node_allow_lan_access_rx: watch::Receiver<bool>,
    /// Current Linux TUN firewall preferences.
    pub linux_netfilter_rx: watch::Receiver<ts_control::LinuxNetfilter>,

    /// The routes that the forwarder accepts and dials to real OS sockets now, and whether this node
    /// offers to be an exit node. They start with [`ForwarderConfig::forward_routes`].
    pub(crate) forward_routes: ts_forwarder::RouteUpdater,

    /// TCP ports the inbound forwarder splices per advertised route. See
    /// [`ForwarderConfig::forward_tcp_ports`].
    pub forward_tcp_ports: Arc<Vec<u16>>,

    /// UDP ports the inbound forwarder splices per advertised route. See
    /// [`ForwarderConfig::forward_udp_ports`].
    pub forward_udp_ports: Arc<Vec<u16>>,

    /// Whether the inbound forwarder forwards **all** TCP/UDP ports per advertised route.
    ///
    /// See [`ForwarderConfig::forward_all_ports`].
    pub forward_all_ports: bool,

    /// Whether exit-node (`0.0.0.0/0`, `::/0`) inbound flows are egressed via this host's real origin
    /// IP.
    ///
    /// See [`ForwarderConfig::forward_exit_egress`].
    pub forward_exit_egress: bool,

    /// Shields-up: refuse every new connection of a peer, to this node and through it (read by the
    /// packet-filter updater). See [`ForwarderConfig::block_incoming`].
    pub block_incoming: bool,

    /// Optional upstream proxy that exit-node egress is routed through.
    ///
    /// See [`ForwarderConfig::exit_proxy`].
    pub exit_proxy: Option<ts_forwarder::ProxyConfig>,

    /// Read via [`Env::exit_host_resolver`] to enforce the egress policy on every update.
    exit_node_dns_rx: watch::Receiver<Option<core::net::SocketAddr>>,

    /// The IPv4 peerAPI port this node binds to serve exit-node DoH to peers, if any.
    ///
    /// See [`ForwarderConfig::peerapi_port`].
    pub peerapi_port: Option<u16>,

    /// The Taildrop file store, constructed once at startup when
    /// [`ForwarderConfig::taildrop_dir`] is `Some` (and the on-disk root could be created), else
    /// `None` (Taildrop disabled — fail-closed). Shared (`Arc`) between the peerAPI Taildrop server
    /// (which writes received files) and the embedder's read APIs on the device.
    pub taildrop_store: Option<Arc<crate::taildrop::TaildropStore>>,

    /// Whether IPv6 is used on the underlay, and by the userspace netstack (default `false`).
    ///
    /// See [`ForwarderConfig::enable_ipv6`]. Read by the underlay socket, disco candidate filter,
    /// netstack address assignment, and MagicDNS; never by the forwarder egress path.
    pub enable_ipv6: bool,

    /// Whether this node uses its own tailnet IPv6 address: always in TUN mode, where the host's
    /// kernel carries IPv6 as in Go, and with [`Self::enable_ipv6`] in netstack mode. It says
    /// nothing about IPv6 outside the tunnel.
    pub tailnet_ipv6: bool,

    /// The fixed UDP port to bind the underlay socket on, or `None` for an OS-chosen ephemeral port
    /// (default `None`).
    ///
    /// See [`ForwarderConfig::wireguard_listen_port`]. Read once by the direct manager at startup to
    /// choose the initial underlay bind port; never re-read at runtime.
    pub wireguard_listen_port: Option<u16>,

    /// Whether the internal OS network-link monitor (`NetmonSupervisor`) is enabled (default
    /// `false`).
    ///
    /// See [`ForwarderConfig::network_monitor`]. Read once at `Runtime::spawn` to decide whether to
    /// spawn the supervisor; not consulted again at runtime.
    pub network_monitor: bool,

    /// The NAT port mapper's settings, or `None` when it is off. See
    /// [`ForwarderConfig::port_mapper`]. Read once by the direct manager at startup.
    pub port_mapper: Option<PortMapperSettings>,

    /// Initial UDP port for the peer-relay server (`Config::relay_server_port`).
    pub relay_server_port: Option<u16>,
    /// Whether the peer-relay server runs. The direct manager writes it, and health reads it.
    pub(crate) relay_server_running: watch::Sender<bool>,

    /// Initial static candidate endpoints for the peer-relay server
    /// (`Config::relay_server_static_endpoints`).
    pub relay_server_static_endpoints: Vec<core::net::SocketAddr>,

    /// The WireGuard persistent-keepalive interval applied to every peer, or `None` to disable.
    ///
    /// See [`ForwarderConfig::persistent_keepalive_interval`]. Read by the dataplane actor when it
    /// upserts peers.
    pub persistent_keepalive_interval: Option<std::time::Duration>,

    /// The shared "Funnel ingress listener active" flag, the same `Arc` as
    /// [`Config::ingress_active`](ts_control::Config::ingress_active).
    ///
    /// `Device::listen_funnel` flips this `true` when its listener starts; the control session reads
    /// it on each map request to set `HostInfo.IngressEnabled`. See [`ForwarderConfig::ingress_active`].
    pub ingress_active: std::sync::Arc<std::sync::atomic::AtomicBool>,

    /// The Funnel ingress sinks by public `host:port`, shared (runtime-lifetime) between the peerAPI server and
    /// `Device::listen_funnel`.
    ///
    /// The peerAPI server (spawned at startup, before any `listen_funnel`) holds a clone of this
    /// `Arc` and reads it per connection: when a `FunnelManager` is registered (the embedder called
    /// `Device::listen_funnel`) the slot holds its [`FunnelIngressSink`](crate::funnel::FunnelIngressSink)
    /// and a `POST /v0/ingress` for its target is membership-gated, `101`-hijacked, and pushed to the sink; without
    /// an entry (the default, no funnel listener active) the route fails closed (`404`) without
    /// hijacking. Installing the sink here at `listen_funnel` time makes the route live without
    /// restarting the peerAPI server.
    pub funnel_ingress: crate::funnel::FunnelIngressSlot,

    /// When each DERP region last sent a frame. The DERP connections record it; the netcheck and
    /// the home region choice read it.
    pub derp_activity: crate::derp_latency::DerpActivity,

    /// The DERP map of the current netmap, cached or live: `None` before the first one and after a
    /// logout. The control runner writes it once the map is published. It is a cell, not a question
    /// to the runner, because the runner answers nothing until its registration ends.
    pub derp_map: Arc<watch::Sender<Option<Arc<ts_control::FoldedDerpMap>>>>,

    /// How long the application datapath has been idle — the fork's `tstun.Wrapper.IdleDuration`,
    /// which Go's `wgengine` hands magicsock as `Conn.idleFunc`.
    ///
    /// One shared clock: the dataplane actor stamps this handle into every
    /// [`OverlayToDataplane`](crate::dataplane::OverlayToDataplane) it hands out, so the application
    /// netstack, the TUN pump and the forwarder netstack all record into it, and the direct manager
    /// reads it to decide whether the periodic STUN sweep should still run. It lives on `Env` (not
    /// behind an actor message) because the reader is a plain background task on a ~23s cadence and
    /// the writers are the packet hot path: a lock-free atomic read is the whole interface.
    pub datapath_activity: crate::dataplane::DatapathActivity,

    /// Which peers have had WireGuard traffic lately (see
    /// [`PeerActivity`](crate::dataplane::PeerActivity)). The dataplane actor stamps it into every
    /// underlay channel it hands out; the direct manager reads it to run path discovery only for
    /// peers with traffic, as Go magicsock does.
    pub peer_activity: crate::dataplane::PeerActivity,

    /// The MTU of the overlay interface, which limits the padding of the tunnel's packets. It is fixed
    /// for the life of the runtime.
    pub(crate) overlay_mtu: usize,

    /// The WireGuard session state of each peer, held by one worker. The dataplane actor reports to
    /// it; the IPN bus has it send the states to the watchers that ask.
    pub(crate) peer_states: crate::peer_state::PeerStates,

    /// The addresses of peers outside tailnet lock that use the PeerAPI. The dataplane adds to it,
    /// and the PeerAPI server reads it and lets it forget.
    pub(crate) peerapi_only_sources: ts_dataplane::PeerApiOnlySources,

    /// Raised by the direct underlay when a send to a peer it carries finds no trusted path: the
    /// peer's direct or peer-relay trust lapsed since the last route rebuild. The route updater
    /// rebuilds at once instead of at its next periodic tick, so the peer moves back to DERP
    /// without waiting up to the full interval. `MagicSock` raises it too, when a peer gets a
    /// trusted path, so the peer leaves DERP at once. A [`Notify`](tokio::sync::Notify) holds one
    /// permit, so a burst asks for one rebuild.
    pub send_path_changed: Arc<tokio::sync::Notify>,

    /// The peer routes that the dataplane sends packets by, written after it has installed them. Empty
    /// until the first ones and while the tunnel is withdrawn.
    pub(crate) installed_routes: Arc<watch::Sender<InstalledRoutes>>,

    /// The [snapshot](crate::peer_tracker::PeerDb::snapshot) of the peers that the dataplane checks the
    /// sources of packets by, written after it has their source filter. Before, a packet from an address
    /// can still come from the peer that had it in an earlier snapshot.
    pub(crate) source_filter_of: Arc<watch::Sender<u64>>,

    /// Which node may send from an address, written by the dataplane together with its source filter
    /// and read by the forwarder.
    pub(crate) source_owners: crate::src_filter::SourceOwners,

    /// Orders the bus inputs the peer tracker takes against one another: a map's legacy
    /// `StateUpdate` and its `Install` are published under it as a pair, and the TSMP and observed
    /// disco keys one at a time, so no disco key lands between a map's two messages. The tracker
    /// then meets a disco key on the same side of a map as the map's `StateUpdate`, the one bus
    /// position the map had when the tracker installed from that update. See
    /// [`Env::tracker_input_order`].
    pub(crate) tracker_inputs: Arc<tokio::sync::Mutex<()>>,
    /// The last [`LinkState`](crate::control_runner::LinkState) reported, up before the first one.
    /// Held while one is published, so the bus carries the reports in the order they took effect,
    /// and read by a subscriber as it starts, because the bus has no replay.
    network_up: Arc<tokio::sync::Mutex<bool>>,

    /// Control's clock minus ours, as the peer tracker's expiry manager holds it: the tracker is
    /// the only writer, and the dataplane adds it to the local clock when it judges a new claim on
    /// a node key ([`dataplane::apply_peer_state`](crate::dataplane::apply_peer_state)).
    pub(crate) clock_offset: Arc<watch::Sender<chrono::TimeDelta>>,

    /// Active OS TUN interface identity (name + OS index, e.g. `utun4`, `tailscale0`) while
    /// `TunActor` holds a live TUN device, or `None` when no TUN interface is up (withdrawn when
    /// `TunActor` stops). Used by `ControlPinger` to bind TUN-mode PeerAPI ping sockets strictly
    /// to our TUN interface by index (fail-closed).
    pub(crate) tun_iface: Arc<watch::Sender<Option<TunInterface>>>,

    /// Latest full netcheck [`ts_netcheck::Report`] produced by
    /// [`DerpLatencyMeasurer`](crate::derp_latency::DerpLatencyMeasurer).
    ///
    /// Mirrors Go v1.106.0 `wgengine/magicsock/magicsock.go:260` (`lastNetCheckReport`). Also
    /// backs [`Env::prefer_ipv6`] (Go `wgengine/magicsock/derp.go:1070-1075`) so `multiderp.rs`
    /// can read a live prefer-IPv6 hint when dialing DERP servers.
    pub(crate) last_netcheck_report: Arc<watch::Sender<Option<Arc<ts_netcheck::Report>>>>,

    /// Which firewall the TUN's routes use and why ([`ts_host_net::HostNet::firewall_mode`]), empty
    /// while there is none.
    pub(crate) firewall_mode: Arc<watch::Sender<&'static str>>,
    /// Whether the traffic of the host goes around the selected exit node, because the tunnel has no
    /// valid login. The TUN transport writes it with the routes.
    pub(crate) exit_node_bypassed: Arc<watch::Sender<bool>>,
    /// The peer that an address or a name last selected as the exit node, with that selector. The
    /// route updater writes it, and keeps it while the peer is not in the network map, as Go keeps
    /// the ID in its preferences.
    pub(crate) resolved_exit_node: Arc<watch::Sender<Option<ResolvedExitNode>>>,

    /// The address that the underlay UDP socket is bound to, `None` while there is no socket.
    pub(crate) underlay_addr: Arc<watch::Sender<Option<core::net::SocketAddr>>>,

    /// Whether the runtime is shutdown.
    ///
    /// This is provided so that actors can check whether a message send has failed because
    /// the runtime is closing, or if it's because the peer has panicked.
    ///
    /// It's not a bus message because we need a value that is guaranteed to be delivered
    /// to anyone who's interested. The bus is by definition unreliable during shutdown, so
    /// we need this independent mechanism.
    pub shutdown: watch::Receiver<bool>,
}

/// Select the exit node `to`, for a `send_if_modified` on the cell of the selection. Returns whether that
/// changes it: the same one again is no change, so control keeps the ID that it has.
///
/// A change drops the ID at once, under the lock of the selection. The route updater would do it too, but
/// only later, and by then the same name can be selected again and get the ID from before.
///
/// Whoever holds both cells takes the selection first and the resolved ID second, as here. The other order
/// can lock up.
pub(crate) fn change_exit_node(
    selected: &mut Option<ts_control::ExitNodeSelector>,
    resolved: &watch::Sender<Option<ResolvedExitNode>>,
    to: Option<ts_control::ExitNodeSelector>,
) -> bool {
    if *selected == to {
        return false;
    }
    *selected = to;
    resolved.send_if_modified(|resolved| resolved.take().is_some());
    true
}

/// An exit node that a caller wants to select. The rest of the node does not see it until the host has
/// its routes: the overlay router would already send traffic to an exit node that the host then refuses.
#[cfg(feature = "tun")]
pub(crate) struct ExitNodeCandidate {
    selector: ts_control::ExitNodeSelector,
    exit_node: watch::Sender<Option<ts_control::ExitNodeSelector>>,
    /// [`Env::resolved_exit_node`].
    resolved: Arc<watch::Sender<Option<ResolvedExitNode>>>,
    /// Changes only under the lock of `exit_node`, so that a late [`select`](Self::select) cannot
    /// follow a [`give_up`](Self::give_up).
    given_up: core::sync::atomic::AtomicBool,
}

#[cfg(feature = "tun")]
impl ExitNodeCandidate {
    pub(crate) fn new(
        selector: ts_control::ExitNodeSelector,
        exit_node: watch::Sender<Option<ts_control::ExitNodeSelector>>,
        resolved: Arc<watch::Sender<Option<ResolvedExitNode>>>,
    ) -> Self {
        Self {
            selector,
            exit_node,
            resolved,
            given_up: Default::default(),
        }
    }

    /// Whether the caller no longer wants this exit node.
    pub(crate) fn is_given_up(&self) -> bool {
        self.given_up.load(core::sync::atomic::Ordering::SeqCst)
    }

    /// Make this the selected exit node, unless the caller has given it up.
    pub(crate) fn select(&self) {
        self.exit_node.send_if_modified(|selected| {
            !self.is_given_up()
                && change_exit_node(selected, &self.resolved, Some(self.selector.clone()))
        });
    }

    /// Go back to `previous`. After this, [`select`](Self::select) does nothing.
    pub(crate) fn give_up(&self, previous: Option<ts_control::ExitNodeSelector>) {
        self.exit_node.send_if_modified(|selected| {
            self.given_up
                .store(true, core::sync::atomic::Ordering::SeqCst);
            change_exit_node(selected, &self.resolved, previous)
        });
    }
}

impl Env {
    /// The currently-selected exit-node selector, re-read live (it can change at runtime via
    /// `Device::set_exit_node`). Callers resolve it against the live peer set each time.
    pub fn exit_node(&self) -> Option<ts_control::ExitNodeSelector> {
        self.exit_node_rx.borrow().clone()
    }

    /// Whether local LAN subnets remain directly reachable while an exit node is configured
    /// (`ExitNodeAllowLANAccess`, Go v1.106.0 `ipn/ipnlocal/local.go:6978-6997`).
    pub fn exit_node_allow_lan_access(&self) -> bool {
        *self.exit_node_allow_lan_access_rx.borrow()
    }

    /// Whether peer-advertised subnet routes are currently accepted (`--accept-routes` / `RouteAll`),
    /// re-read live (it can change at runtime via `Device::set_accept_routes`). Both the route
    /// updater and the source filter call this on each recompute so a runtime toggle takes effect on
    /// the next netmap update / republish.
    pub fn accept_routes(&self) -> bool {
        // `bool` is `Copy`, so deref the borrow guard rather than cloning.
        *self.accept_routes_rx.borrow()
    }

    /// Whether the tailnet's DNS configuration is currently accepted (`--accept-dns` / `CorpDNS`),
    /// re-read live (it can change at runtime via `Device::set_accept_dns`). The MagicDNS responder
    /// calls this when it rebuilds its [`DnsView`](crate::magic_dns) on each control/peer update, so a
    /// runtime toggle takes effect on the next view rebuild (driven by the `set_accept_dns` republish).
    pub fn accept_dns(&self) -> bool {
        // `bool` is `Copy`, so deref the borrow guard rather than cloning.
        *self.accept_dns_rx.borrow()
    }

    /// Snapshot of the latest full netcheck [`ts_netcheck::Report`], or `None` before the first
    /// measurement (Go v1.106.0 `wgengine/magicsock/magicsock.go:4627-4629`
    /// `GetLastNetcheckReport`).
    pub fn last_netcheck_report(&self) -> Option<Arc<ts_netcheck::Report>> {
        self.last_netcheck_report.borrow().clone()
    }

    /// Subscribe to updates of the latest full netcheck [`ts_netcheck::Report`].
    pub fn watch_last_netcheck_report(&self) -> watch::Receiver<Option<Arc<ts_netcheck::Report>>> {
        self.last_netcheck_report.subscribe()
    }

    /// Live prefer-IPv6 signal for DERP TCP dials (`Client::connect_prefer_ipv6`).
    ///
    /// Mirrors Go v1.106.0 `wgengine/magicsock/derp.go:1070-1075` (`derpAddrFamSelector.PreferIPv6`):
    /// returns `true` when the latest netcheck report observed working IPv6 (`report.ipv6`).
    pub fn prefer_ipv6(&self) -> bool {
        self.last_netcheck_report
            .borrow()
            .as_ref()
            .is_some_and(|r| r.prefer_ipv6())
    }

    /// Publish a fresh netcheck report into the live cell.
    pub(crate) fn set_last_netcheck_report(&self, report: Arc<ts_netcheck::Report>) {
        self.last_netcheck_report.send_replace(Some(report));
    }

    /// Live host resolver for exit-node DNS. A permanently disabled receiver is returned if
    /// this node's egress policy disallows host lookups, even for later resolver changes.
    ///
    /// A lookup on it leaves from this host's real IP, so it is offered only when exit traffic
    /// leaves from there too: exit egress on and no [`exit_proxy`](Env::exit_proxy). Behind a proxy
    /// it would show a resolver the very IP the proxy hides, so exit-node DNS stays off host sockets
    /// (fail-closed). The forwarder applies the same rule by wrapping only its host-exit dialer. See
    /// [`Config::exit_node_dns`](ts_control::Config::exit_node_dns).
    pub fn exit_host_resolver(&self) -> watch::Receiver<Option<core::net::SocketAddr>> {
        if self.forward_exit_egress && self.exit_proxy.is_none() {
            self.exit_node_dns_rx.clone()
        } else {
            watch::channel(None).1
        }
    }

    /// Whether this node lets the traffic of peers out to the internet now. The forwarder asks the same
    /// routes, and `forward_exit_egress` chose its dialer.
    pub(crate) fn exit_node_offer(&self) -> impl Fn() -> bool + Clone + Send + Sync + use<> {
        let (egress, routes) = (self.forward_exit_egress, self.forward_routes.clone());
        move || egress && routes.offers_exit_node()
    }

    /// Where peerAPI DoH sends the names of other peers. An exit node and an App Connector resolve them
    /// with the resolver of this host when no [`exit_node_dns`](ts_control::Config::exit_node_dns) is set
    /// (Go v1.106.0 `net/dns/resolver/tsdns.go:522-553`). Behind an
    /// [`exit_proxy`](Env::exit_proxy) there is no host resolver, for the reason that
    /// [`exit_host_resolver`](Env::exit_host_resolver) gives. The resolvers of the tailnet are then asked
    /// through the proxy or the tailnet.
    pub(crate) fn peer_dns_resolver(&self, app_connector: bool) -> PeerDnsResolver {
        let from_host = app_connector || self.forward_exit_egress;
        let resolver = if from_host && self.exit_proxy.is_none() {
            PeerDnsResolver::with_system(self.exit_node_dns_rx.clone(), RESOLV_CONF.into())
        } else {
            self.exit_host_resolver().into()
        };
        resolver.behind(self.exit_proxy.clone())
    }

    /// Build an [`Env`] and the runtime-mutable preference [`watch::Sender`]s separately, so each
    /// `Sender` (the mutation capability) can be retained privately by the runtime while only the
    /// read sides are cloned into the many actors that subscribe to `Env`. The senders are
    /// seeded from [`ForwarderConfig`] and returned grouped in a
    /// [`RuntimePrefCells`] (a named struct rather than a positional tuple, so adding a future
    /// preference cell is an additive field and the same-typed `bool` senders can't be transposed).
    /// The runtime uses this; callers that never mutate these (e.g. tests) use [`Env::new`], which
    /// discards the senders.
    pub fn new_with_runtime_txs(
        keys: ts_keys::NodeState,
        shutdown: watch::Receiver<bool>,
        forwarding: ForwarderConfig,
    ) -> (Self, RuntimePrefCells) {
        let (exit_node_tx, exit_node_rx) = watch::channel(forwarding.exit_node.clone());
        let (exit_node_dns_tx, exit_node_dns_rx) = watch::channel(forwarding.exit_node_dns);
        let (exit_node_allow_lan_access_tx, exit_node_allow_lan_access_rx) =
            watch::channel(forwarding.exit_node_allow_lan_access);
        // Runtime::spawn seeds this host-only preference before starting the TUN.
        let (linux_netfilter, linux_netfilter_rx) = watch::channel(Default::default());
        let (accept_routes_tx, accept_routes_rx) = watch::channel(forwarding.accept_routes);
        let (accept_dns_tx, accept_dns_rx) = watch::channel(forwarding.accept_dns);

        let ForwarderConfig {
            // Already consumed above to seed the `watch` channel; the `Sender` is returned so the
            // runtime can hold it privately, narrowing mutation away from the cloned `Env`.
            accept_routes: _,
            // Already consumed above to seed the `watch` channel; the `Sender` is returned so the
            // runtime can hold it privately, narrowing mutation away from the cloned `Env`.
            accept_dns: _,
            // Already consumed above to seed the `watch` channel; the `Sender` is returned so the
            // runtime can hold it privately, narrowing mutation away from the cloned `Env`.
            exit_node: _,
            // Already consumed above to seed the `watch` channel; the `Sender` is returned so the
            // runtime can hold it privately, narrowing mutation away from the cloned `Env`.
            exit_node_allow_lan_access: _,
            forward_routes,
            advertise_exit_node,
            forward_tcp_ports,
            forward_udp_ports,
            forward_all_ports,
            forward_exit_egress,
            block_incoming,
            exit_proxy,
            exit_node_dns: _,
            peerapi_port,
            taildrop_dir,
            enable_ipv6,
            wireguard_listen_port,
            network_monitor,
            port_mapper,
            persistent_keepalive_interval,
            ingress_active,
        } = forwarding;

        // Construct the Taildrop store once when a directory is configured. A construction failure
        // (e.g. the root can't be created) is non-fatal: the store stays `None` (Taildrop disabled,
        // fail-closed) so the runtime still starts, rather than taking it down for a feature the
        // node opted into but whose directory is unusable.
        let taildrop_store = taildrop_dir.and_then(|dir| {
            match crate::taildrop::TaildropStore::new(&dir) {
                Ok(store) => Some(Arc::new(store)),
                Err(e) => {
                    tracing::error!(error = %e, dir = %dir.display(), "taildrop: store init failed; disabled");
                    None
                }
            }
        });

        let env = Self {
            // Publishers must never wait for subscriber capacity: handlers themselves publish.
            // The broker serializes delivery and waits for bounded subscriber mailboxes.
            bus: MessageBus::spawn_with_mailbox(
                MessageBus::new(DeliveryStrategy::Guaranteed),
                kameo::mailbox::unbounded(),
            ),
            keys: Arc::new(keys),
            shutdown,
            accept_routes_rx,
            accept_dns_rx,
            exit_node_rx,
            exit_node_allow_lan_access_rx,
            linux_netfilter_rx,
            forward_routes: ts_forwarder::RouteUpdater::new(
                ts_forwarder::RouteTable::new(forward_routes).offer_exit_node(advertise_exit_node),
            ),
            forward_tcp_ports: Arc::new(forward_tcp_ports),
            forward_udp_ports: Arc::new(forward_udp_ports),
            forward_all_ports,
            forward_exit_egress,
            block_incoming,
            exit_proxy,
            exit_node_dns_rx,
            peerapi_port,
            taildrop_store,
            enable_ipv6,
            tailnet_ipv6: enable_ipv6,
            wireguard_listen_port,
            network_monitor,
            port_mapper,
            relay_server_port: None,
            relay_server_running: Default::default(),
            relay_server_static_endpoints: Vec::new(),
            persistent_keepalive_interval,
            ingress_active,
            funnel_ingress: Default::default(),
            derp_activity: Default::default(),
            derp_map: Arc::new(watch::Sender::new(None)),
            // The idleness clock starts at construction with no send recorded, so a runtime that
            // never carries a packet reads as idle from `Runtime::spawn` onwards — the same reading
            // Go gets from its zero-valued `lastActivityAtomic`.
            datapath_activity: crate::dataplane::DatapathActivity::new(),
            // No traffic with any peer yet.
            peer_activity: crate::dataplane::PeerActivity::default(),
            overlay_mtu: crate::DEFAULT_OVERLAY_MTU.into(),
            peer_states: crate::peer_state::PeerStates::spawn(),
            peerapi_only_sources: Default::default(),
            send_path_changed: Arc::default(),
            installed_routes: Arc::new(watch::Sender::default()),
            source_filter_of: Arc::default(),
            source_owners: Default::default(),
            tracker_inputs: Arc::default(),
            network_up: Arc::new(tokio::sync::Mutex::new(true)),
            clock_offset: Arc::new(watch::Sender::new(chrono::TimeDelta::zero())),
            tun_iface: Arc::new(watch::Sender::new(None)),
            last_netcheck_report: Arc::new(watch::Sender::new(None)),
            firewall_mode: Arc::default(),
            exit_node_bypassed: Arc::default(),
            resolved_exit_node: Arc::default(),
            underlay_addr: Arc::default(),
        };

        (
            env,
            RuntimePrefCells {
                exit_node: exit_node_tx,
                exit_node_dns: exit_node_dns_tx,
                exit_node_allow_lan_access: exit_node_allow_lan_access_tx,
                linux_netfilter,
                accept_routes: accept_routes_tx,
                accept_dns: accept_dns_tx,
            },
        )
    }

    /// Build an [`Env`] without retaining the runtime-mutable preference [`watch::Sender`]s — for
    /// callers that only read these and never mutate them (e.g. tests). The exit node / accept-routes
    /// are still seeded from [`ForwarderConfig`] but become immutable since the senders are dropped.
    pub fn new(
        keys: ts_keys::NodeState,
        shutdown: watch::Receiver<bool>,
        forwarding: ForwarderConfig,
    ) -> Self {
        Self::new_with_runtime_txs(keys, shutdown, forwarding).0
    }

    /// Acknowledges installation in the broker. Complete bounded actors' subscriptions
    /// before starting publishers for their registered types: on_start cannot drain a
    /// full mailbox while waiting for a second Register. Runtime's startup barrier enforces this.
    pub async fn subscribe<M>(&self, slf: &ActorRef<impl Message<M>>) -> Result<(), Error>
    where
        M: Clone + Send + 'static,
    {
        let register = self
            .bus
            .ask(Register(slf.clone().recipient::<M>()))
            .into_future();
        tokio::select! {
            biased;
            done = register => done.with_actor_info(&self.bus)?,
            // A message sent while the bus closes its mailbox can stay in there unanswered for as
            // long as anyone holds the bus. The actor that waits for it could never be stopped.
            () = self.bus.wait_for_shutdown() => {
                let ended = Error {
                    kind: ErrorKind::ActorGone,
                    message_ty: Some(core::any::type_name::<Register<M>>()),
                    target_actor: None,
                };
                return Err(ended.with_actor_info(&self.bus));
            }
        }

        Ok(())
    }

    /// Hold while publishing a peer-tracker bus input (a map's two messages, a TSMP or observed
    /// disco key), so the inputs reach the bus in an order no other such publisher splits; see
    /// [`Env::tracker_inputs`]. Held only across bus sends, which never wait for a subscriber.
    pub(crate) async fn tracker_input_order(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.tracker_inputs.lock().await
    }

    /// Tell health, control and DERP whether the host has any usable network (Go
    /// `userspaceEngine.linkChange`, `wgengine/userspace.go:1165-1216`, and
    /// `LocalBackend.pauseOrResumeControlClientLocked`, `ipn/ipnlocal/local.go:1159-1165`).
    pub(crate) async fn report_network(
        &self,
        health: &crate::health::HealthTracker,
        up: bool,
    ) -> Result<(), Error> {
        let mut held = self.network_up.lock().await;
        *held = up;
        health.set_any_interface_up(up);
        // The bus queue has no bound, so this never waits with the lock held.
        self.publish(crate::control_runner::LinkState { up }).await
    }

    /// The last reported state of the host's network.
    pub(crate) async fn network_up(&self) -> bool {
        *self.network_up.lock().await
    }

    pub async fn publish<M>(&self, msg: M) -> Result<(), Error>
    where
        M: Clone + Send + 'static,
    {
        self.bus
            .tell(Publish(msg))
            .await
            .with_actor_info(&self.bus)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal `ForwarderConfig` for exercising the live preference cells, seeding `accept_routes`.
    fn cfg(accept_routes: bool) -> ForwarderConfig {
        ForwarderConfig {
            accept_routes,
            accept_dns: true,
            exit_node: None,
            exit_node_allow_lan_access: false,
            forward_routes: vec![],
            advertise_exit_node: false,
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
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
            ingress_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    fn env_with(accept_routes: bool) -> (Env, watch::Sender<bool>) {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (env, cells) = Env::new_with_runtime_txs(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            cfg(accept_routes),
        );
        (env, cells.accept_routes)
    }

    /// Exit-node DNS gets the host resolver only when exit traffic itself leaves from this host. With
    /// an exit proxy, a host-socket lookup would leak the origin IP the proxy hides.
    #[tokio::test]
    async fn exit_host_resolver_only_without_an_exit_proxy() {
        let dns: core::net::SocketAddr = "192.0.2.53:53".parse().unwrap();
        let env_for = |forward_exit_egress: bool, proxied: bool| {
            let (_shutdown_tx, shutdown_rx) = watch::channel(false);
            let exit_proxy = proxied.then(|| ts_forwarder::ProxyConfig {
                addr: "192.0.2.1:1080".parse().unwrap(),
                scheme: ts_forwarder::ProxyScheme::Socks5,
                auth: None,
            });
            Env::new_with_runtime_txs(
                ts_keys::NodeState::generate(),
                shutdown_rx,
                ForwarderConfig {
                    forward_exit_egress,
                    exit_proxy,
                    exit_node_dns: Some(dns),
                    ..cfg(false)
                },
            )
        };

        for (egress, proxy, allowed) in [
            (true, false, true),
            (true, true, false),
            (false, false, false),
        ] {
            let (env, prefs) = env_for(egress, proxy);
            let resolver = env.exit_host_resolver();
            assert_eq!(*resolver.borrow(), allowed.then_some(dns));
            prefs.exit_node_dns.send_replace(None);
            assert_eq!(*resolver.borrow(), None);
            let next = "192.0.2.54:53".parse().unwrap();
            prefs.exit_node_dns.send_replace(Some(next));
            assert_eq!(*resolver.borrow(), allowed.then_some(next));
        }
    }

    /// Peers' DNS queries go to the system resolver only at an App Connector or an exit node, and never
    /// behind an exit proxy.
    #[tokio::test]
    async fn peer_dns_resolver_uses_the_system_resolver_unless_a_proxy_hides_the_host() {
        let dns: core::net::SocketAddr = "192.0.2.53:53".parse().unwrap();
        for (egress, connector, proxied, system, explicit) in [
            (false, true, false, true, true),
            (true, true, false, true, true),
            (true, false, false, true, true),
            (false, false, false, false, false),
            (false, true, true, false, false),
            (true, true, true, false, false),
        ] {
            let (_shutdown_tx, shutdown_rx) = watch::channel(false);
            let exit_proxy = proxied.then(|| ts_forwarder::ProxyConfig {
                addr: "192.0.2.1:1080".parse().unwrap(),
                scheme: ts_forwarder::ProxyScheme::Socks5,
                auth: None,
            });
            let (env, prefs) = Env::new_with_runtime_txs(
                ts_keys::NodeState::generate(),
                shutdown_rx,
                ForwarderConfig {
                    forward_exit_egress: egress,
                    exit_proxy,
                    ..cfg(false)
                },
            );
            let resolver = env.peer_dns_resolver(connector);
            let case = format!("egress {egress}, connector {connector}, proxied {proxied}");
            assert_eq!(
                resolver.system_file(),
                system.then(|| RESOLV_CONF.as_ref()),
                "{case}"
            );
            prefs.exit_node_dns.send_replace(Some(dns));
            assert_eq!(resolver.current(None), explicit.then_some(dns), "{case}");
        }
    }

    /// The WireGuard listen port threads from `ForwarderConfig` onto the `Env` the direct manager
    /// reads at its initial bind: `None` (the default) stays `None` (ephemeral bind), and a pinned
    /// `Some(p)` is carried verbatim. `Env::new_with_runtime_txs` spawns the `MessageBus` actor,
    /// which needs a Tokio reactor.
    #[tokio::test]
    async fn wireguard_listen_port_threads_to_env() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        // Default: None (ephemeral).
        let env_none = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx.clone(),
            cfg(false),
        );
        assert_eq!(env_none.wireguard_listen_port, None);

        // Pinned: Some(p) carried verbatim onto the Env.
        let pinned = ForwarderConfig {
            wireguard_listen_port: Some(41641),
            ..cfg(false)
        };
        let env_pinned = Env::new(ts_keys::NodeState::generate(), shutdown_rx, pinned);
        assert_eq!(env_pinned.wireguard_listen_port, Some(41641));
    }

    /// `Env::accept_routes()` reflects the `ForwarderConfig` seed.
    // `Env::new_with_runtime_txs` spawns the `MessageBus` actor, which needs a Tokio reactor.
    #[tokio::test]
    async fn accept_routes_seeded_from_config() {
        let (env_on, _t1) = env_with(true);
        assert!(env_on.accept_routes(), "seeded true");
        let (env_off, _t2) = env_with(false);
        assert!(!env_off.accept_routes(), "seeded false");
    }

    /// The accessor re-reads the LIVE cell: a `send_replace` on the runtime-held sender is observed
    /// by `Env::accept_routes()` (the mechanism `Device::set_accept_routes` relies on), and a clone
    /// of `Env` (as the actors hold) sees the same update.
    #[tokio::test]
    async fn accept_routes_accessor_tracks_live_toggle() {
        let (env, accept_tx) = env_with(false);
        let env_clone = env.clone();
        assert!(!env.accept_routes());

        accept_tx.send_replace(true);
        assert!(env.accept_routes(), "accessor reflects toggle ON");
        assert!(
            env_clone.accept_routes(),
            "a cloned Env (held by actors) sees the same live toggle"
        );

        accept_tx.send_replace(false);
        assert!(!env.accept_routes(), "accessor reflects toggle OFF");

        // OFF → ON again: toggling is repeatable / idempotent (not a one-way latch).
        accept_tx.send_replace(true);
        assert!(
            env.accept_routes(),
            "accessor reflects a repeated toggle ON"
        );
    }

    /// `Env::new` drops the accept-routes `Sender`, but the seeded value must survive (a `watch`
    /// `Receiver::borrow` still returns the last-sent value after the sole sender drops). The actor
    /// unit tests that build an `Env` via `Env::new` rely on this immutable-but-readable behavior.
    #[tokio::test]
    async fn accept_routes_survives_dropped_sender_via_new() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(ts_keys::NodeState::generate(), shutdown_rx, cfg(true));
        assert!(
            env.accept_routes(),
            "seed survives the dropped sender (Env::new path)"
        );
    }
}

use core::fmt::Debug;
use std::net::SocketAddr;

use url::Url;

lazy_static::lazy_static! {
    /// The default [`Url`] of the control plane server (aka "coordination server").
    pub static ref DEFAULT_CONTROL_SERVER: Url = Url::parse("https://controlplane.tailscale.com/").unwrap();
}

/// Placeholder stable ID used while automatic exit-node selection is pending resolution
/// (Go `ipn.UnresolvedExitNodeID`, `ipn/prefs.go:1194-1201`). Never sent in `Hostinfo.ExitNodeID`.
#[cfg(feature = "async_tokio")]
pub(crate) const UNRESOLVED_EXIT_NODE_ID: &str = "auto:any";

/// The port mapper's options (NAT-PMP/PCP; Go `net/portmapper`). Transport-only, like the other
/// dataplane fields: `ts_control` never reads it and does not depend on the port mapper.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct PortMapperOptions {
    /// Use this gateway (and optionally this host address on its subnet) instead of discovering
    /// it from the routing table. It replaces discovery only: it is validated (private, on-link,
    /// a usable interface) exactly like a discovered one.
    pub gateway_override: Option<(core::net::Ipv4Addr, Option<core::net::Ipv4Addr>)>,
    /// Advertise an external address that is private, shared (CGNAT) or otherwise not publicly
    /// reachable. `true` (the default) is Go's behaviour; with `false` such a mapping is still kept
    /// and renewed but never offered to peers, and `HavePortMap` stays false.
    pub advertise_nonpublic_external: bool,
    /// Renew the mapping when it is due even while the datapath is idle, as long as the node has
    /// peers. `false` (the default) is Go's behaviour: renewal rides on activity (the periodic
    /// ReSTUN and other kicks), so an idle node's mapping may expire. With no peers a mapping is
    /// never renewed either way.
    pub renew_while_idle: bool,
}

impl Default for PortMapperOptions {
    fn default() -> Self {
        Self {
            gateway_override: None,
            advertise_nonpublic_external: true,
            renew_while_idle: false,
        }
    }
}

/// Upstream-proxy wire protocol for [`ExitProxyConfig`]. Mirrors `ts_forwarder::ProxyScheme`;
/// kept as a separate type here because `ts_control` must not depend on `ts_forwarder` (the
/// runtime converts between them at the boundary).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ExitProxyScheme {
    /// SOCKS5 (RFC 1928), with optional username/password auth (RFC 1929).
    Socks5,
    /// HTTP `CONNECT` tunnelling, with optional `Proxy-Authorization: Basic` auth.
    HttpConnect,
}

/// Transport-only description of an upstream proxy that exit-node egress is routed through, so a
/// cloud exit node egresses via the proxy's (e.g. residential) IP rather than its own origin IP.
///
/// This is **not** read inside `ts_control`; like the other dataplane fields on [`Config`] it is
/// carried for transport only and converted to a `ts_forwarder::ProxyConfig` by the runtime. It is
/// only consulted when [`Config::forward_exit_egress`] is `true` (the anti-leak opt-in); on its own
/// it changes nothing. See the proxy-egress docs in the repo's `AGENTS.md`/`CLAUDE.md`.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ExitProxyConfig {
    /// Address of the upstream proxy to connect to.
    pub addr: SocketAddr,
    /// Wire protocol to speak to the proxy.
    pub scheme: ExitProxyScheme,
    /// Optional `(username, password)` credentials for proxy auth.
    pub auth: Option<(String, String)>,
}

// Manual Debug that NEVER prints the proxy credentials, mirroring `ts_forwarder::ProxyConfig`. A
// stray `tracing!(?cfg)` or `{:?}` must not leak the residential-proxy username/password.
impl Debug for ExitProxyConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExitProxyConfig")
            .field("addr", &self.addr)
            .field("scheme", &self.scheme)
            .field("auth", &self.auth.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// How the node's **application** overlay data path is realized.
///
/// Defaults to [`Netstack`](TransportMode::Netstack), the userspace smoltcp netstack that needs no
/// privileges and is the right choice for the fork's primary deployment (a privacy proxy / cloud
/// exit node running unprivileged in a container). [`Tun`](TransportMode::Tun) instead hands the
/// node's overlay packets to a real kernel TUN interface, for embedders that want the host OS
/// networking stack (routes, sockets, DNS) to see the tailnet directly — closer to `tailscaled`'s
/// model than to Go `tsnet`'s in-process netstack.
///
/// Like the other dataplane fields this is **not read inside `ts_control`**: it is carried for
/// transport only and converted to a `ts_transport_tun` config by the runtime at the `ts_runtime`
/// boundary (`ts_control` must not depend on `ts_transport_tun`). The mode governs only the
/// application data path; it never changes the exit-node / forwarder egress path, which keeps its
/// own userspace netstack regardless.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    /// Userspace smoltcp netstack (default). No privileges required.
    #[default]
    Netstack,
    /// Real kernel TUN interface. Requires privileges (root / `CAP_NET_ADMIN` on Linux) and a
    /// platform that supports TUN (Linux `/dev/net/tun`, macOS `utun`).
    Tun(TunConfig),
}

/// What the program that runs this node says about itself to control.
///
/// The default describes a program that embeds this library, as Go's `tsnet` does. A program that is
/// something else, such as a daemon with an updater of its own, says so here.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ProgramInfo {
    /// How the program is packaged (Go `hostinfo.SetPackage`, sent as `Hostinfo.Package`). Defaults
    /// to [`PACKAGE_TSNET`](crate::PACKAGE_TSNET). An empty string sends nothing, as Go's daemon does
    /// on Linux. In a package it sends the kind of the package, such as `container`.
    pub package: String,

    /// Whether the program can install an update of itself when control asks for one. Only then does
    /// [`Config::auto_update_apply`] reach control. Defaults to `false`: this library has no updater.
    ///
    /// Control asks with the c2n request `/update`. This library does not pass it on to the program
    /// yet, so a program that sets this must learn of updates in another way.
    pub can_update: bool,

    /// Whether the program keeps the state of the node encrypted on this host, with its keys (Go
    /// `Hostinfo.StateEncrypted`). `None`, the default, does not say: this library is given the keys
    /// and does not know how they are stored.
    pub state_encrypted: Option<bool>,
}

impl Default for ProgramInfo {
    fn default() -> Self {
        Self {
            package: crate::PACKAGE_TSNET.to_owned(),
            can_update: false,
            state_encrypted: None,
        }
    }
}

/// Firewall integration on a Linux TUN router. Go v1.106.0
/// `wgengine/router/osrouter/router_linux.go:748-888`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetfilterMode {
    /// Leave the firewall alone, withdrawing any rules previously installed.
    #[default]
    Off,
    /// Maintain the Tailscale chains without installing jumps to them.
    NoDivert,
    /// Maintain chains, jumps and connection marks.
    On,
}

/// Live preferences for the Linux TUN router. Firewall management requires
/// explicit opt-in for embedders. For Go CLI defaults select [`NetfilterMode::On`]
/// on supported Linux hosts (v1.106.0 `cmd/tailscale/cli/up.go:127-131,169-174`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct LinuxNetfilter {
    /// Firewall integration (`--netfilter-mode`).
    pub mode: NetfilterMode,
    /// Masquerade forwarded packets from the TUN (`--snat-subnet-routes`).
    pub snat_subnet_routes: bool,
    /// Restrict forwarded connections towards the TUN (`--stateful-filtering`).
    pub stateful_filtering: bool,
}

impl Default for LinuxNetfilter {
    fn default() -> Self {
        Self {
            mode: NetfilterMode::Off,
            snat_subnet_routes: true,
            stateful_filtering: false,
        }
    }
}

/// Transport-only parameters for [`TransportMode::Tun`].
///
/// The node's tailnet *prefix* is deliberately absent: it is assigned by control and only known at
/// runtime, so the runtime supplies it when it builds the real `ts_transport_tun::Config`. Only the
/// user-choosable knobs live here.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TunConfig {
    /// Desired interface name. `None` takes the platform default, as Go's `tailscaled` does:
    /// `tailscale0` on Linux, `Tailscale` on Windows, and the next free `utunN` on macOS (which a
    /// bare `utun` also asks for).
    #[serde(default)]
    pub name: Option<String>,

    /// Interface MTU. `None` uses the transport's default. Tailscale's overlay MTU is 1280.
    #[serde(default)]
    pub mtu: Option<u16>,
}

/// Default for [`Config::ephemeral`]: `true`, matching the historical behavior of this client.
fn default_ephemeral() -> bool {
    true
}

/// Default for [`Config::accept_dns`]: `true`, matching Go's `NewPrefs()` (`CorpDNS: true`).
fn default_true() -> bool {
    true
}

/// The former 25-second interval, retained for callers that opt in with
/// `Some(DEFAULT_PERSISTENT_KEEPALIVE)`. The default configuration now leaves it unset.
pub const DEFAULT_PERSISTENT_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(25);

/// Configuration for the control server.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Config {
    /// The URL of the control server to connect to.
    pub server_url: Url,

    /// The hostname of the current node.
    pub hostname: Option<String>,

    /// A name for this type of client.
    ///
    /// This will be reported to the control server in the `HostInfo.App` field.
    pub client_name: Option<String>,

    /// Tags to request from the control server (`--advertise-tags` / `AdvertiseTags` in the Go
    /// client).
    ///
    /// Sent as `HostInfo.RequestTags` on registration and on every map request, so a
    /// tag-keyed control ACL (e.g. a self-hosted control plane's route auto-approver) can match this node. Each
    /// entry is a full tag string including the `tag:` prefix (e.g. `tag:exit`). Defaults to
    /// empty (claim no tags); an empty set omits the wire field entirely.
    #[serde(default)]
    pub tags: Vec<String>,

    /// Whether this node registers as *ephemeral* (`--ephemeral` / `Ephemeral` in the Go client).
    ///
    /// An ephemeral node is garbage-collected by the control server shortly after it
    /// disconnects. That is the right default for short-lived clients, but a persistent exit node
    /// or subnet router must set this to `false` or it will be GC'd out of the tailnet while
    /// briefly offline. Defaults to `true` to match the historical behavior of this client.
    ///
    /// The runtime logs a removed ephemeral node in again, one time for each removal, if there is an
    /// auth key. While Tailnet Lock is on, that auth key must be signed for the lock. Go waits for a login
    /// here.
    #[serde(default = "default_ephemeral")]
    pub ephemeral: bool,

    /// Whether to accept subnet routes advertised by peers (`--accept-routes` / `RouteAll` in the
    /// Go client).
    ///
    /// When `false` (the default, matching the Go client on Linux/server platforms and our
    /// fail-closed posture), only each peer's own tailnet addresses are routed; larger advertised
    /// subnet routes are ignored. When `true`, traffic destined for an accepted subnet egresses
    /// via the advertising peer.
    ///
    /// This is a client-side preference and is not read inside `ts_control`: control always sends
    /// the full set of advertised routes, and the runtime trims them. It is carried here only to
    /// be threaded through to the runtime's route filter.
    #[serde(default)]
    pub accept_routes: bool,

    /// Whether to accept the tailnet's DNS configuration (MagicDNS + the pushed resolvers/search
    /// domains) — `--accept-dns` / the `CorpDNS` pref in the Go client. **Defaults to `true`**, matching
    /// Go's `NewPrefs()` (`CorpDNS: true`).
    ///
    /// When `true`, the MagicDNS responder serves the control-pushed [`DnsConfig`](crate::DnsConfig)
    /// (overlay-name answers + split-DNS routes + recursive forwarding). When `false`, the node
    /// **ignores the pushed DNS config** and the responder serves nothing (every query is `REFUSED`),
    /// mirroring Go applying an essentially-empty `dns.Config` when `CorpDNS` is off — so a node can
    /// join the tailnet for connectivity without taking over its DNS.
    ///
    /// Like [`accept_routes`](Config::accept_routes), this is a client-side preference not read inside
    /// `ts_control` (control always pushes the full `DNSConfig`; the runtime decides whether to honor
    /// it); it is carried here only to be threaded through to the runtime's MagicDNS responder, and is
    /// runtime-settable via `Device::set_accept_dns` (the analog of `tailscale set --accept-dns`).
    #[serde(default = "default_true")]
    pub accept_dns: bool,

    /// Which peer (if any) to use as an exit node (`--exit-node` / `ExitNodeID` in the Go client).
    ///
    /// The selector may name the peer by stable id, tailnet IP, or MagicDNS name (see
    /// [`ExitNodeSelector`](crate::ExitNodeSelector)); it is resolved against the live peer set on
    /// every route rebuild, so an IP/name selection follows the peer across netmap changes. When
    /// set and resolvable, the selected peer's advertised default route (`0.0.0.0/0` / `::/0`) is
    /// installed so internet-bound traffic egresses through it. When `None` (the default) or
    /// unresolvable, no peer receives a default route and internet-bound traffic is dropped
    /// (fail-closed).
    ///
    /// Like [`accept_routes`](Config::accept_routes), this is a client-side preference not read
    /// inside `ts_control`; it is carried here only to be threaded through to the runtime's route
    /// filter.
    ///
    /// **Full-tunnel exit vs. just reaching a peer's port — leave this `None` unless you mean
    /// full-tunnel.** Set `exit_node` *only* to route **all** internet-bound traffic through a peer
    /// that advertises a default route (`advertise_exit_node`). To merely **reach a specific peer's
    /// service over the tailnet** — e.g. `Device::tcp_connect` to its `100.x.y.z:1080` — you do
    /// **not** set `exit_node` at all; direct peer dials need no exit node. Setting `exit_node` to a
    /// peer that is only a selective CONNECT proxy (advertises no `0.0.0.0/0`) leaves egress
    /// fail-closed and logs a warning that internet-bound traffic is dropped — which looks like a
    /// failure but is just "that peer isn't a full-tunnel exit." If you saw that warning while only
    /// trying to dial a peer's port, the fix is to unset `exit_node`.
    #[serde(default)]
    pub exit_node: Option<crate::ExitNodeSelector>,

    /// Subnet routes to advertise to the control server (`--advertise-routes` / `RoutableIPs` in
    /// the Go client).
    ///
    /// Unlike [`accept_routes`](Config::accept_routes)/[`exit_node`](Config::exit_node), this field
    /// *is* read inside `ts_control`: it populates `HostInfo.RoutableIPs` on every map request so
    /// the control server can grant this node as a subnet router. Defaults to empty (advertise
    /// nothing — fail-closed). IPv4 and IPv6 prefixes are advertised, and 4via6 ones. A prefix that
    /// the forwarder would always refuse is dropped, see [`filter_advertise_routes`]. So is a default
    /// route: set [`advertise_exit_node`](Self::advertise_exit_node) for that.
    #[serde(default)]
    pub advertise_routes: Vec<ipnet::IpNet>,

    /// Whether to advertise this node as an exit node (`--advertise-exit-node` in the Go client).
    ///
    /// When `true`, the default routes `0.0.0.0/0` and `::/0` are added to the advertised
    /// [`routable_ips`](Config::advertise_routes) so the control server can grant this node as an
    /// exit node, after which other peers may egress internet-bound traffic through our real IP.
    /// Defaults to `false` (fail-closed): being an exit node means *other* peers' traffic leaves
    /// via our real origin IP, so it must be explicit opt-in.
    #[serde(default)]
    pub advertise_exit_node: bool,

    /// TCP ports the inbound forwarder accepts and splices to real OS sockets for every advertised
    /// route (`advertise_routes` / `advertise_exit_node`).
    ///
    /// smoltcp has no all-port accept mode (see the `ts_forwarder` crate docs), so the forwarder
    /// forwards a configured set of ports rather than the full 1–65535 range. Defaults to empty: a
    /// node that advertises routes but configures no forward ports accepts inbound flows into its
    /// dedicated forwarder netstack but forwards none of them (fail-closed — nothing is dialed).
    #[serde(default)]
    pub forward_tcp_ports: Vec<u16>,

    /// UDP ports the inbound forwarder accepts and splices to real OS sockets for every advertised
    /// route. See [`forward_tcp_ports`](Config::forward_tcp_ports); defaults to empty.
    #[serde(default)]
    pub forward_udp_ports: Vec<u16>,

    /// Forward **all** TCP/UDP ports (1–65535) on every advertised route, like a Go subnet router
    /// (`tailscale up --advertise-routes` forwards all ports), instead of the explicit
    /// [`forward_tcp_ports`](Config::forward_tcp_ports) /
    /// [`forward_udp_ports`](Config::forward_udp_ports) sets.
    ///
    /// smoltcp cannot wildcard-port-accept, so all-port mode is implemented with an on-demand
    /// per-port listener manager driven by a raw-socket port observer on the dedicated forwarder
    /// netstack (see the `ts_forwarder` crate docs). When `true`, the explicit port sets are
    /// ignored. Anti-leak is unchanged: every flow still routes through the same
    /// `RouteTable`→dialer chokepoint, so [`forward_exit_egress`](Config::forward_exit_egress) still
    /// governs exit-node egress. Defaults to `false`.
    #[serde(default)]
    pub forward_all_ports: bool,

    /// Whether exit-node (`0.0.0.0/0`) inbound flows are actually egressed via **this host's real
    /// origin IP**.
    ///
    /// This is the anti-leak opt-in, kept separate from
    /// [`advertise_exit_node`](Config::advertise_exit_node): advertising the default route only
    /// makes control *offer* this node as an exit; it does not by itself egress a peer's traffic.
    /// When `false` (the default, fail-closed), the forwarder uses a dialer that **structurally
    /// refuses** exit-node egress — a `0.0.0.0/0` flow is dropped at dial time, never leaked out our
    /// real IP. Set to `true` only on a node whose real IP *is* the intended egress (e.g. a
    /// residential exit), never on a node whose host IP must stay hidden (e.g. a cloud VPS). Subnet
    /// routes are dialed identically regardless of this flag.
    #[serde(default)]
    pub forward_exit_egress: bool,

    /// Shields-up (Go `ipn` prefs `ShieldsUp`): when `true`, refuse every new connection of a peer, to
    /// this node and through it: also to the subnets that it advertises, and to the internet if it is
    /// an exit node. Replies to what this node opened still arrive. The runtime's packet-filter updater
    /// does this (`ts_packetfilter::ShieldsUpFilter`). Control learns of it as `Hostinfo.ShieldsUp`.
    /// Defaults to `false`.
    #[serde(default)]
    pub block_incoming: bool,

    /// Optional upstream proxy that exit-node egress is routed through, so the node egresses via
    /// the proxy's IP rather than its own origin IP.
    ///
    /// Only consulted when [`forward_exit_egress`](Config::forward_exit_egress) is `true`. When
    /// set, the runtime wires the forwarder with a proxy dialer (SOCKS5 / HTTP `CONNECT`) that
    /// **fails closed** — any proxy connect or handshake failure drops the flow rather than falling
    /// back to a direct host-IP dial, so the real origin IP never leaks. When `None` (the default)
    /// and exit egress is enabled, egress uses this host's real IP (`HostExitDialer`).
    ///
    /// Like the other dataplane fields, this is a client-side preference not read inside
    /// `ts_control`; it is carried here only to be threaded through to the runtime's dialer
    /// selection. This is a product capability (residential-proxy egress) beyond strict tsnet
    /// parity — see the repo's `AGENTS.md`/`CLAUDE.md`.
    #[serde(default)]
    pub exit_proxy: Option<ExitProxyConfig>,

    /// Resolver that answers exit-node DNS aimed at resolvers this node can't reach (a client's
    /// LAN or hotspot resolver), e.g. this host's own resolver. `None` leaves such DNS refused like
    /// any other forbidden exit destination. Only used with
    /// [`forward_exit_egress`](Config::forward_exit_egress) and no exit proxy. See
    /// `ts_forwarder::ExitDnsDialer`.
    #[serde(default)]
    pub exit_node_dns: Option<core::net::SocketAddr>,

    /// The IPv4 peerAPI port this node binds to serve exit-node DoH (DNS-over-HTTPS) proxying for
    /// peers that select it as their exit node (`peerapi4` + `peerapi-dns-proxy` services).
    ///
    /// Works in both transport modes. In [`TransportMode::Tun`] the port belongs to the node for
    /// peers: they do not reach a program of the host that listens on the same port. Programs on
    /// this machine do not reach the peerAPI at the node's own address.
    ///
    /// When `Some(port)`, the runtime binds a peerAPI DoH server on this host's
    /// overlay IPv4 address at `port`, and registration / map requests advertise both the
    /// `peerapi4` service (at `port`) and the `peerapi-dns-proxy` service (Go quirk: its
    /// advertised port is always `1`) so peers know they can delegate DNS to us. When `None` (the
    /// default, fail-closed), no peerAPI is run and no services are advertised — this node never
    /// offers DNS proxying.
    ///
    /// The DoH server always answers authoritative/overlay records (MagicDNS peer names,
    /// `ExtraRecords`, PTR); *recursive* resolution to real upstream resolvers is gated separately
    /// behind [`forward_exit_egress`](Config::forward_exit_egress), so a cloud exit node can serve
    /// overlay DNS without ever exposing its real origin IP via a recursive lookup.
    #[serde(default)]
    pub peerapi_port: Option<u16>,

    /// Filesystem directory that received Taildrop files land in, or `None` to disable Taildrop
    /// (the default, fail-closed).
    ///
    /// When `Some(dir)` **and** [`peerapi_port`](Config::peerapi_port) is also set, the runtime
    /// serves the Taildrop peerAPI route `PUT /v0/put/<name>` on the shared peerAPI listener, and
    /// incoming files are written under `dir` (created if absent). When `None`, no Taildrop server
    /// is run — a peer's `PUT` is refused. This is a pure on-disk destination: like the other
    /// dataplane fields it is not read inside `ts_control`; it is carried here only to be threaded
    /// into the runtime, which constructs the file store from it.
    ///
    /// Independently of the network server, the embedder consumes received files via the
    /// `Device::taildrop_*` methods (Go exposes these over LocalAPI; this fork exposes them on the
    /// device). With no `peerapi_port`, the store still exists for those read APIs but no peer can
    /// deliver to it.
    #[serde(default)]
    pub taildrop_dir: Option<std::path::PathBuf>,

    /// Directory the installed network map is cached in, or `None` (the default) to never persist
    /// one.
    ///
    /// Unlike the other dataplane fields on this struct, `ts_control` **does** read this one: the
    /// control client builds a [`NetmapCacheWriter`](crate::NetmapCacheWriter) from it, which writes
    /// the netmap once the runtime has installed each update, and the control runner replays what it
    /// finds there on a cold start, before control has answered. Setting it only
    /// makes caching *possible* — nothing is written unless control also grants the node
    /// `cache-network-maps` and withholds `disable-cache-network-maps` (Go
    /// `nodecap.CacheNetworkMaps` / `DisableCacheNetworkMaps`), and a netmap that withdraws the
    /// grant deletes whatever was cached.
    ///
    /// The cached frame is sensitive — it is the tailnet's peer list with their public keys and
    /// endpoints, the DNS configuration and the packet filter — so the directory is created `0700`
    /// and the file `0600` on Unix. On Windows the permissions of the folder are not checked, so it must
    /// be one that only the user of the program can read and write. The `tsnet` facade sets it to
    /// `<Server::dir>/netmap-cache` when a state directory is configured.
    ///
    /// The runtime also keeps the profile's Tailnet-Lock chain here (`tka-chain`, whatever the
    /// grant says) and owns the directory for its lifetime through an exclusive OS lock on
    /// `tka-chain.lock`, taken before it starts. A second runtime given the same directory, under
    /// any spelling, waits a few seconds for the lock: it starts if the first one releases it in
    /// that time, and otherwise does not start (`ts_runtime::ErrorKind::ProfileBusy`). A
    /// `graceful_shutdown` that returns `true` has released the lock; one that timed out may not
    /// have, while a chain write it began finishes. A directory that cannot be used (not private
    /// to this user, a link, or on a filesystem without locks) is logged and the runtime runs
    /// without a netmap cache, with the chain in memory only. Give each node its own directory, and
    /// keep the directory, the links among its ancestors and the lock entry in place from the start
    /// of a runtime's start-up until its lease is released; the guarantee is for cooperating
    /// runtimes on a supported local filesystem, with the directory private to this user on Unix.
    #[serde(default)]
    pub netmap_cache_dir: Option<std::path::PathBuf>,

    /// Folder for the TLS certificates and the ACME account key of this node (`acme` feature), or `None`
    /// (the default) to keep them in memory only. Go uses `<state root>/certs`.
    ///
    /// Without it, each new start that needs a certificate orders a new one, and Let's Encrypt gives
    /// [5 per 7 days](https://letsencrypt.org/docs/rate-limits/) for the same names. The start that is over
    /// the limit gets none, for up to 34 hours.
    ///
    /// The first order makes the folder, also if it fails, with mode `0700` on Unix. Each name has one file
    /// `<name>.pem` with the private key and the chain. For a wildcard it is `wildcard_.<name>.pem`.
    ///
    /// `acme-account.key.pem` is the account key. One that Go wrote there is used. If the file has another
    /// kind of key, it stays as it is, and no certificate is ordered. If `NodeState::acme_account_key` has
    /// an account key, that one is used, and this file is neither read nor written.
    ///
    /// The files have mode `0600`. On Windows only the current user and Administrators can reach them. A file
    /// that others can reach is made private and used. A link, or a file of another user, is an error, and no
    /// certificate is ordered then.
    ///
    /// Nothing deletes these files. If the node gets another name, the private key of the old name stays on
    /// disk. Several nodes can share a folder. Two processes that need the same new certificate at the same
    /// time can both order one.
    ///
    /// A [`cert_cache`](Self::cert_cache) that is set already keeps its own folder.
    #[serde(default)]
    pub cert_dir: Option<std::path::PathBuf>,

    /// Optional receive-only TCP buffer size in bytes for the application and forwarding
    /// netstacks. A positive value overrides the receive half of [`Self::tcp_buffer_size`]
    /// up to 8 MiB. `None` and zero inherit the shared size.
    ///
    /// Each socket, including a pending connection, allocates the full buffer at creation.
    /// Larger windows help on high-bandwidth, high-latency paths but multiply memory use
    /// by the number of concurrent connections. smoltcp cannot resize a live socket.
    #[serde(default)]
    pub tcp_receive_buffer_size: Option<usize>,

    /// TCP buffer size in bytes per direction for both userspace netstacks. Defaults to
    /// 256 KiB per direction (~512 KiB per socket). Lower it to save memory when forwarding
    /// many flows. [`Self::tcp_receive_buffer_size`] can override the receive side.
    #[serde(default)]
    pub tcp_buffer_size: Option<usize>,

    /// How many bytes the forwarded flows of all peers may take together. A TCP connection takes
    /// its send and its receive buffer, 512 KiB by default and at least 64 KiB. A UDP flow takes 64
    /// KiB. Of the ports that [`Self::forward_all_ports`] opens, a TCP port takes as much as a
    /// connection and a UDP port 16 KiB. A flow for which there is no room is refused. One peer gets
    /// at most two thirds, and less while others use more, so it cannot shut them out. All addresses
    /// that it may send from count together: its own and those of the subnets it routes.
    ///
    /// `None` and zero mean room for 3072 TCP connections: 1.5 GiB with the default buffers, and at
    /// least 192 MiB. This grows in proportion to [`Self::tcp_buffer_size`] and
    /// [`Self::tcp_receive_buffer_size`]: a receive buffer of 8 MiB makes it about 24.75 GiB. Set a
    /// value on a host with less memory. With [`Self::forward_all_ports`], do not go below the size of
    /// three TCP connections: 1.5 MiB with the default buffers. There, the first connection to a port
    /// also opens its listener, and with less room the port refuses every connection. A higher value
    /// admits more connections, but each open one adds work to every packet.
    ///
    /// Two limits do not depend on it. Flows never use more than three quarters of the files that
    /// the process may open when it starts. At most 1024 ports are open on demand, TCP and UDP
    /// together.
    #[serde(default)]
    pub forward_memory: Option<usize>,

    /// Whether the node uses IPv6 on the underlay, and the userspace netstack a tailnet IPv6
    /// address. Defaults to `false`.
    ///
    /// Like the other dataplane fields, this is a client-side preference not read inside
    /// `ts_control`; it is carried here only to be threaded into the runtime's underlay socket,
    /// disco candidate filter and netstack. In TUN mode, IPv6 inside the tunnel does not depend on
    /// it. It never governs the exit-node / forwarder egress path, which uses IPv6 when the host
    /// has it.
    #[serde(default)]
    pub enable_ipv6: bool,

    /// Whether the runtime runs an internal OS network-link monitor that auto-re-binds + re-probes
    /// connectivity on a link change (Wi-Fi switch, sleep/wake, default-route change). Defaults to
    /// `false` (no monitor — the embedder drives `Device::rebind` itself).
    ///
    /// Like the other dataplane fields, this is a client-side preference not read inside
    /// `ts_control`; it is carried here only to be threaded into the runtime, which (when set, and
    /// when built with the `network-monitor` feature) spawns a `NetmonSupervisor`. It is off by
    /// default to preserve the fork's pure-engine posture (it is an engine, not a daemon): with it
    /// off, the runtime starts zero monitor threads/sockets and behaves byte-for-byte as before.
    #[serde(default)]
    pub network_monitor: bool,

    /// The fixed UDP port magicsock binds for WireGuard + disco, or `None` for an OS-chosen
    /// ephemeral port (Go `tailscaled --port` / `ListenPort`). Defaults to `None`.
    ///
    /// Like the other dataplane fields, this is a client-side preference not read inside
    /// `ts_control`; it is carried here only to be threaded into the runtime's underlay socket bind,
    /// at the start and when control's `randomize-client-port` attribute goes away. `None` binds `0.0.0.0:0` (ephemeral, today's behavior); `Some(p)` pins port `p`
    /// with an ephemeral fallback if it is already taken (a port collision never fails bring-up).
    /// Governs only the bound port, never the bind family — the IPv4-only-by-default, fail-closed
    /// underlay posture is unchanged.
    #[serde(default)]
    pub wireguard_listen_port: Option<u16>,

    /// Turn the NAT port mapper (NAT-PMP/PCP) off: no client, no driver, no socket, and no
    /// port-mapping NetInfo facets (Go `magicsock.Options.DisablePortMapper`). Defaults to `false`
    /// (on, as in Go). `TS_DISABLE_PORTMAPPER` in the environment has the same effect. Like the
    /// other dataplane fields it is not read inside `ts_control`.
    #[serde(default)]
    pub disable_port_mapper: bool,

    /// The port mapper's options. See [`PortMapperOptions`].
    #[serde(default)]
    pub port_mapper: PortMapperOptions,

    /// Optional WireGuard persistent keepalive. Defaults to `None`, matching Go Tailscale
    /// v1.106.0 (`wgengine/wgcfg/config.go:28-39`). Set a positive interval to opt in.
    ///
    /// After a full interval without authenticated traffic in either direction, send an empty
    /// packet to keep an idle path warm. Received keepalives, data and rekey messages postpone
    /// the next send. A busy inbound path can therefore defer outbound keepalives indefinitely.
    /// Only received data arms the separate reactive keepalive.
    ///
    /// The runtime passes this value to the dataplane. See [`DEFAULT_PERSISTENT_KEEPALIVE`].
    #[serde(default)]
    pub persistent_keepalive_interval: Option<std::time::Duration>,

    /// How the application overlay data path is realized: userspace netstack (default) or a real
    /// kernel TUN interface. See [`TransportMode`].
    ///
    /// Like the other dataplane fields, this is a client-side preference not read inside
    /// `ts_control`; it is carried here only to be threaded into the runtime, which builds either a
    /// netstack actor or a TUN transport from it. `ts_control` must not depend on `ts_transport_tun`.
    #[serde(default)]
    pub transport_mode: TransportMode,

    /// Local Linux TUN firewall preferences. Never sent to control.
    #[serde(default)]
    pub linux_netfilter: LinuxNetfilter,

    /// UDP port for the peer relay server to bind (`ipn.Prefs.RelayServerPort`, Go
    /// `ipn/prefs.go:329`). `None` (default) disables the relay server; `Some(0)` binds an
    /// OS-chosen ephemeral port; `Some(port)` binds that port. Also drives `HostInfo.PeerRelay`
    /// (`ipn/ipnlocal/local.go:7102-7103`).
    ///
    /// IPv6 relay listening is enabled only when [`enable_ipv6`](Self::enable_ipv6) is `true`, and
    /// dynamic STUN discovery is IPv4-only (there is no IPv6 STUN; IPv6 candidates come from local
    /// interface addresses and [`relay_server_static_endpoints`](Self::relay_server_static_endpoints)).
    #[serde(default)]
    pub relay_server_port: Option<u16>,

    /// Static `ip:port` candidate endpoints advertised by the peer relay server alongside
    /// dynamically discovered candidates (`ipn.Prefs.RelayServerStaticEndpoints`, Go
    /// `ipn/prefs.go:334`). Only relevant when [`relay_server_port`](Self::relay_server_port) is
    /// `Some`.
    #[serde(default)]
    pub relay_server_static_endpoints: Vec<core::net::SocketAddr>,

    /// Whether to ask control to wire this node up server-side for Tailscale Funnel
    /// (`HostInfo.WireIngress`, the capver-113 client→control Funnel signal), even when no Funnel
    /// endpoint is currently active.
    ///
    /// Unlike the dataplane fields above, this one *is* read inside `ts_control`: it sets
    /// `HostInfo.WireIngress` on registration and map requests while no Funnel listener is active,
    /// asking control to provision the DNS / ingress records a Funnel node needs so a later
    /// `listen_funnel` session works immediately. When a Funnel listener is active
    /// (`HostInfo.IngressEnabled` is `true`), `WireIngress` is omitted as in Go
    /// (`ipn/ipnlocal/serve.go:1893-1913`), because control already knows DNS records are needed.
    /// Defaults to `false` (fail-closed): a node requests Funnel wiring only when explicitly opted
    /// in.
    #[serde(default)]
    pub wire_ingress: bool,

    /// Live signal that this node currently has an active Funnel ingress listener
    /// (`Device::listen_funnel` was called and its listener is up), driving `HostInfo.IngressEnabled`
    /// on registration and map requests.
    ///
    /// Unlike [`wire_ingress`](Self::wire_ingress) (a static "please provision Funnel records" hint),
    /// this is a *dynamic* flag: the runtime flips it `true` when a funnel listener starts serving
    /// and back to `false` when it stops, and notifies the live control session via
    /// `ControlHandle::set_ingress_enabled` so control receives a non-streaming Hostinfo update
    /// right away (Go `ipn/ipnlocal/local.go:8052-8066`, `ipn/ipnlocal/serve.go:1893-1913`). Shared
    /// (`Arc`) with the runtime so the device can flip it without rebuilding the config. Defaults to
    /// a fresh `false` (fail-closed: no live endpoint). Not serialized — it is process-local runtime
    /// state, not persisted configuration.
    #[serde(skip, default)]
    pub ingress_active: std::sync::Arc<std::sync::atomic::AtomicBool>,

    /// VIP services this node advertises that it **hosts** (`svc:<dns-label>` names), the
    /// advertise side of Tailscale VIP services (Go `tsnet`'s `Hostinfo.ServicesHash` +
    /// c2n `GET /vip-services`).
    ///
    /// Each entry is a full `svc:`-prefixed service name. This field *is* read inside `ts_control`:
    /// the valid names ([`validate_service_name`](crate::validate_service_name) is applied
    /// fail-closed; malformed names are dropped and logged) are hashed into `HostInfo.ServicesHash`
    /// on every map request, and answered when control fetches the list via the c2n
    /// `/vip-services` endpoint. Defaults to empty: with no entries the hash is `""` and behavior is
    /// byte-for-byte the historical non-advertising path. Hosting a service additionally requires
    /// control to assign it a VIP and the node to be tagged (the *consume* side, unchanged here).
    #[serde(default)]
    pub advertise_services: Vec<String>,

    /// Live registry of VIP services hosted via `Device::listen_service`, shared (`Arc`) with the
    /// runtime (mirroring Go's `tsnet.Server.advertiseService` + `ServeConfig.Services`,
    /// `tsnet/tsnet.go:1870-1936`, `ipn/ipnlocal/serve.go:529-559`).
    ///
    /// Merged into [`Self::advertised_vip_services`] alongside [`Self::advertise_services`] so
    /// listening on a service advertises it with its real TCP ports and closing the last listener
    /// withdraws it. Not serialized — process-local runtime state, not persisted configuration.
    #[serde(skip, default)]
    pub hosted_services: std::sync::Arc<crate::HostedServices>,

    /// Live registry of the SSH servers this node runs, shared (`Arc`) with the runtime. While a
    /// server is registered, its host keys go out as `HostInfo.sshHostKeys` (Go
    /// `ipn/ipnlocal/local.go:7087-7100`). Not serialized: process-local runtime state, not
    /// persisted configuration.
    #[serde(skip, default)]
    pub ssh_servers: std::sync::Arc<crate::SshServers>,

    /// Whether to advertise this node as a subnet-mode **app connector** (Go
    /// `Prefs.AppConnector.Advertise` / `tailscale set --advertise-connector`). Defaults to
    /// `false`.
    ///
    /// When `true`, registration and map requests send `HostInfo.AppConnector = true` and the
    /// runtime runs the subnet-mode App Connector subsystem (`ts_runtime::app_connector`): it
    /// learns IPv4 and IPv6 addresses from PeerAPI DNS answers for configured domains, advertises
    /// control's routes and the learned ones, and serves c2n `GET /appconnector/routes`. It does not
    /// save what it learned. The program can do that: `Runtime::watch_app_connector_routes` in
    /// `ts_runtime` gives each change, with the `store-appc-routes` wish of control (Go
    /// `ipn/ipnlocal/local.go:9118-9160`), and
    /// [`app_connector_initial_routes`](Self::app_connector_initial_routes) takes it at the next start.
    /// Peers reach an advertised address only on the ports that the forwarder serves
    /// ([`forward_tcp_ports`](Self::forward_tcp_ports), [`forward_udp_ports`](Self::forward_udp_ports)
    /// or [`forward_all_ports`](Self::forward_all_ports)), and none is on by default.
    ///
    /// Note that conn25 (`"mode": "magicip"`) client routing is selected separately from this
    /// setting (Go `feature/conn25/conn25.go:787-809`); this engine implements subnet-mode app
    /// connectors only.
    #[serde(default)]
    pub advertise_app_connector: bool,

    /// Previously persisted App Connector routes to seed when starting up with
    /// [`advertise_app_connector`](Self::advertise_app_connector) `= true` (Go `appc.Config.RouteInfo`,
    /// `ipn/ipnlocal/local.go:6424-6431`). Ignored when `advertise_app_connector` is `false`.
    #[serde(default)]
    pub app_connector_initial_routes: Option<AppConnectorRouteInfo>,

    /// The tailnet this node should join (Go `ipn.Prefs.Tailnet`, sent as `RegisterRequest.Tailnet`
    /// with every registration). It is a tailnet name or ID, or several with commas between them.
    /// Control then recommends that tailnet at login. With `required:` in front, it must refuse a
    /// login to any other one. The value goes out as it is; `None` or an empty one sends nothing.
    #[serde(default)]
    pub tailnet: Option<String>,

    /// What the program says about itself to control. Defaults to a program that embeds this library.
    #[serde(default)]
    pub program: ProgramInfo,

    /// Whether this node opts in to control-console-triggered auto-updates (Go
    /// `Prefs.AutoUpdate.Apply` / `tailscale set --auto-update`). The node reports it to control as
    /// `Hostinfo.AllowsUpdate`, and only if the program has an updater
    /// ([`ProgramInfo::can_update`]). The preference keeps Go's three states; only `Some(true)`
    /// allows updates. Defaults to `None`.
    #[serde(default)]
    pub auto_update_apply: Option<bool>,

    /// Whether to tell the user about the version control offers (Go `Prefs.AutoUpdate.Check`). The
    /// runtime starts its live preference from it, for its status and its health warnings. The host
    /// info does not carry it; control can read the live value over c2n `/debug/prefs`. Defaults to `false`; Go's default is `true`.
    #[serde(default)]
    pub auto_update_check: bool,

    /// The OS username permitted to operate this node over the local API (Go `Prefs.OperatorUser` /
    /// `tailscale set --operator`). **Carried pref only — not read inside `ts_control` and never sent
    /// to control.** In Go this is purely a daemon-side LocalAPI authorization check (which Unix uid
    /// may drive the daemon without root); it never touches the control protocol. Storing it is the
    /// faithful mirror of tsnet state — a downstream daemon that exposes a local API consults it; the
    /// engine itself has no local API to gate. Defaults to `None` (no operator delegated).
    #[serde(default)]
    pub operator_user: Option<String>,

    /// A local display label for this node's profile (Go `Prefs.ProfileName`, set by
    /// `tailscale switch`/profile management). **Carried pref only — not read inside `ts_control` and
    /// never sent to control.** In Go this is a client-local cosmetic name for the login profile; it
    /// is never advertised in `Hostinfo` (distinct from the `Hostinfo.Hostname` the node requests).
    /// Storing it faithfully mirrors tsnet state for a downstream daemon's profile UI; the engine
    /// makes no use of it. Defaults to `None`.
    #[serde(default)]
    pub node_nickname: Option<String>,

    /// Whether device posture identity collection is enabled (Go `Prefs.PostureChecking` /
    /// `tailscale set --posture-checking`). **Carried pref only — not read inside `ts_control` and
    /// never sent to control.**
    ///
    /// There is deliberately **no `Hostinfo.PostureChecking` field to wire it to**: posture is a
    /// control-to-node (c2n) *pull* mechanism — control requests posture attributes (serial numbers,
    /// etc.) from the node on demand — which this fork does not implement. Storing the pref is
    /// therefore the faithful mirror: with no c2n posture responder, control simply never pulls
    /// posture identity, which is byte-for-byte identical to the posture-disabled case. A downstream
    /// daemon that implements the c2n posture endpoint consults this pref to decide whether to answer.
    /// Defaults to `false` (fail-closed: no posture identity collected).
    #[serde(default)]
    pub posture_checking: bool,

    /// Whether this node runs a local web client (Go `Prefs.RunWebClient` /
    /// `tailscale set --webclient`). **Carried pref only — not read inside `ts_control` and never
    /// sent to control.** In Go this gates a daemon-hosted local web-client HTTP server (the
    /// device-management web UI on `100.x:5252`); it is a separate subsystem, not advertised in
    /// `Hostinfo`. This fork has no web-client server, so storing the pref faithfully mirrors tsnet
    /// state for a downstream daemon that does; the engine never acts on it. Defaults to `false`.
    #[serde(default)]
    pub run_web_client: bool,

    /// Whether the local LAN stays directly reachable while this node uses an exit node
    /// (Go `Prefs.ExitNodeAllowLANAccess` / `tailscale set --exit-node-allow-lan-access`). Defaults
    /// to `false`.
    ///
    /// In TUN mode, `false` routes the LAN subnets into the tunnel with the rest of the traffic,
    /// and `true` keeps them on the local network. Both are best effort. With `false`, a subnet stays
    /// local when the host refuses its route. With `true`, a subnet that is also an accepted peer
    /// route goes into the tunnel on Linux with policy routing. In netstack mode there are no host routes to
    /// change. It is never sent to control. Not read inside `ts_control`; the runtime applies it.
    #[serde(default)]
    pub exit_node_allow_lan_access: bool,

    /// Whether the node logs in again by itself, with a new node key and the stored auth key, when
    /// its node key expires while it runs.
    ///
    /// Defaults to `false`, as in Go, also for a stored config without this field: an expired node
    /// is offline until the program logs in. With `true`, the node also comes back after an admin
    /// expired its key, because it cannot tell the two apart. The login needs an auth key that
    /// control still accepts. While Tailnet Lock is enforced, it needs an auth key that is signed for
    /// the lock, because the new key would be unsigned. There is one login for each expiry.
    ///
    /// Like the client-preference fields, this is **not read inside `ts_control`**: it is carried for
    /// transport only and consulted by the runtime's self-node expiry handler.
    #[serde(default)]
    pub reauth_on_expiry: bool,

    /// Allow fetching the control server's machine public key (`GET /key`) over plain **http** when
    /// the [`server_url`](Config::server_url) is itself `http://`.
    ///
    /// By default (`false`) the `/key` fetch is always upgraded to `https`, even when the control
    /// URL is `http://` — matching Tailscale's posture that the unauthenticated key bootstrap must
    /// be TLS-protected. That upgrade makes registration **fail** against a control plane that only
    /// serves plain http (e.g. a self-hosted Headscale exposed over a `http://host:port` LAN
    /// endpoint / NodePort with no TLS), even though the rest of the control connection already
    /// honors the `http` scheme. Set this to `true` for such a deployment to fetch `/key` over the
    /// same `http` scheme as the control URL.
    ///
    /// Security: only enable this when you control both ends and the control plane is reachable
    /// over a trusted network path — an on-path attacker could otherwise substitute the control
    /// key. It has no effect when `server_url` is `https://` (the fetch stays https regardless).
    /// Fail-closed default is `false`.
    #[serde(default)]
    pub allow_http_key_fetch: bool,

    /// Whether the control plane may invoke this node's LocalAPI through the c2n
    /// `/remoteapi/localapi/*` proxy (Go `ipn.Prefs.RemoteConfig`, consumed by
    /// `feature/remoteconfig`'s `handleC2NRemoteAPI`).
    ///
    /// Tailscale's default posture is per-feature *double* opt-in: the tailnet admin can ask for
    /// something server-side, but the local machine owner still consents to each individual
    /// setting. This pref is the one deliberate exception — a single client-side "I trust the
    /// tailnet admin" switch. While it is `true`, control can invoke any LocalAPI endpoint this
    /// node serves with no further local consent, which upstream grants as read **and** write.
    /// Appropriate when the tailnet admin owns the machine (a corporate fleet device); not
    /// appropriate on a personal or BYOD device. Defaults to `false` (fail-closed): the c2n
    /// proxy answers `403 remote config not enabled by local machine` until it is set.
    ///
    /// With a [`local_api`](Config::local_api) installed that declares
    /// [`supports_remote_config`](LocalApi::supports_remote_config), `true` is also advertised to
    /// control as `Hostinfo.RemoteConfig` (capability version 142); see
    /// [`advertises_remote_config`](Config::advertises_remote_config).
    #[serde(default)]
    pub remote_config: bool,

    /// This node's LocalAPI, for the c2n `/remoteapi/localapi/*` proxy to dispatch into
    /// (Go `localapi.NewHandler(...)` inside `handleC2NRemoteAPI`).
    ///
    /// `None` — the default — means this node was built with no LocalAPI at all, so the c2n prefix
    /// handler is not registered and `/remoteapi/localapi/*` takes the responder's
    /// `unknown c2n path` `400` like any other unregistered path. That is exactly what upstream
    /// does when the `remoteconfig` feature is omitted from the build: the `init` that calls
    /// `ipnlocal.RegisterC2NPrefix` never runs, so no prefix matches and `handleC2N` falls through.
    /// The `tsnet` facade installs its in-process LocalAPI here when it builds the device.
    ///
    /// Not serialized — it is a live in-process handler, not persisted configuration, so it is
    /// `None` after a serde round-trip.
    #[serde(skip, default)]
    pub local_api: Option<std::sync::Arc<dyn LocalApi>>,

    /// Runs the disco, TSMP, ICMP and PeerAPI pings control asks for in a `PingRequest` (Go
    /// `controlclient.Options.Pinger`, `control/controlclient/direct.go:213-216`).
    ///
    /// `None`, the default, means typed pings are logged and dropped, as Go does with a nil pinger
    /// (`direct.go:1820-1823`). The runtime installs its own pinger when this is `None`. A
    /// liveness ping (no types) and a c2n request do not use it.
    ///
    /// Not serialized: it is a live in-process handler, so it is `None` after a serde round-trip.
    #[serde(skip, default)]
    pub pinger: Option<std::sync::Arc<dyn crate::Pinger>>,

    /// Shared per-domain TLS certificate cache read by c2n `GET /tls-cert-status`
    /// (`feature/acme/c2n.go:28-83`), or `None` when no cache is attached.
    #[cfg(feature = "async_tokio")]
    #[serde(skip, default)]
    pub cert_cache: Option<std::sync::Arc<crate::cert_cache::CertCache>>,

    /// Live runtime state read by the c2n debug routes (`/debug/prefs`,
    /// `/debug/component-logging`, `/debug/netmap`, `/debug/health`; Go
    /// `ipn/ipnlocal/c2n.go:59-64`).
    ///
    /// Installed automatically by `ts_runtime::Runtime::spawn` when `None`. When `None` (the
    /// default on a bare [`Config`]), those four routes are not served and fall through to
    /// `400 unknown c2n path`, matching a Go `ts_omit_debug` build (`c2n.go:50-65`).
    ///
    /// Not serialized — it is live in-process runtime state, not persisted configuration, so it
    /// is `None` after a serde round-trip.
    #[serde(skip, default)]
    pub c2n_state: Option<std::sync::Arc<dyn C2nState>>,
}

/// Live runtime state consulted by the c2n debug routes (`/debug/prefs`,
/// `/debug/component-logging`, `/debug/netmap`, `/debug/health`; Go
/// `ipn/ipnlocal/c2n.go:59-64`).
///
/// Implemented outside this crate (installed on [`Config::c2n_state`] by `ts_runtime`).
/// Every method is **synchronous and non-blocking**: c2n requests are answered on the map-poll
/// reader task, so awaiting an actor mailbox or the map poll would stall the stream.
///
/// **Redaction invariant:** implementations must never include private keys
/// (`PrivateNodeKey`, `OldPrivateNodeKey`, `NetworkLockKey`, `AttestationKey`) or secret bearer
/// tokens (`log-upload-auth`) in [`prefs_json`](Self::prefs_json) or
/// [`netmap_json`](Self::netmap_json), matching Go's `stripKeysFromPrefs`
/// (`ipn/ipnlocal/local.go:1486-1497`) and `redactAndMarshal` (`ipn/ipnlocal/c2n.go:198-210`).
/// The c2n responder also strips those fields defensively before writing the response.
pub trait C2nState: Send + Sync {
    /// Current sanitized `ipn.Prefs` as a JSON object (Go `handleC2NDebugPrefs`,
    /// `ipn/ipnlocal/c2n.go:257-263`, `b.Prefs()` -> `stripKeysFromPrefs`,
    /// `ipn/ipnlocal/local.go:1486-1504`).
    fn prefs_json(&self) -> serde_json::Value;

    /// Current sanitized `netmap.NetworkMap` as a JSON object (Go `handleC2NDebugNetMap`,
    /// `ipn/ipnlocal/c2n.go:185-246`, `types/netmap/netmap.go:30-81`), or `None` if no netmap has
    /// been installed yet.
    ///
    /// The c2n handler applies `omitFields`, defensive redaction, and wraps the result in
    /// `tailcfg.C2NDebugNetmapResponse` (`{"current":...,"candidate":...}`).
    fn netmap_json(&self) -> Option<serde_json::Value>;

    /// Current `health.State` as a JSON object (`{"Warnings":null}` or `{"Warnings":{...}}`; Go
    /// `handleC2NDebugHealth`, `ipn/ipnlocal/c2n.go:177-183`, `health/state.go:22-31`), or `None`
    /// if no health tracker is attached (which encodes as `null`, matching Go).
    fn health_json(&self) -> Option<serde_json::Value>;

    /// Enable or disable debug logging for `component` for `secs` seconds (Go
    /// `handleC2NDebugComponentLogging`, `ipn/ipnlocal/c2n.go:274-293`, and
    /// `SetComponentDebugLogging`, `ipn/ipnlocal/local.go:909-969`).
    ///
    /// The caller has already applied Go's `if secs == 0 { secs -= 1 }` rule (`c2n.go:281-283`),
    /// so `secs > 0` enables logging for that many seconds and `secs < 0` disables it.
    /// Returns `Err(msg)` for an unknown or unavailable component (Go formats
    /// `unknown component "<name>"`).
    fn set_component_debug_logging(&self, component: &str, secs: i64) -> Result<(), String>;

    /// Learned App Connector domain -> IP routes for c2n `GET /appconnector/routes`
    /// (Go v1.106.0 `feature/appconnectors/appconnectors.go:20-43`,
    /// `tailcfg.C2NAppConnectorDomainRoutesResponse`). Returns `None` when this node is not
    /// running an App Connector.
    fn app_connector_domain_routes(
        &self,
    ) -> Option<
        alloc::collections::BTreeMap<alloc::string::String, alloc::vec::Vec<core::net::IpAddr>>,
    > {
        None
    }
}

/// This node's LocalAPI, as reachable by the control plane through the c2n
/// `/remoteapi/localapi/*` proxy (Go `ipn/localapi.Handler`, invoked by `feature/remoteconfig`'s
/// `handleC2NRemoteAPI`).
///
/// Implemented outside this crate — `ts_control` routes the c2n request and enforces upstream's
/// refusals, but the LocalAPI surface itself lives above the control client (in this tree, the
/// `tsnet` facade's one-route server). Install an implementation on
/// [`Config::local_api`](Config::local_api) to register the prefix route.
///
/// The request handed to [`serve`](LocalApi::serve) is already authorized: upstream builds the
/// proxied handler with `Actor: ipnauth.Self` and `PermitRead`/`PermitWrite` set, and leaves
/// `RequiredPassword` empty, so the loopback listener's Basic-auth and anti-DNS-rebinding gates do
/// not apply to it. The [`Config::remote_config`](Config::remote_config) pref is the whole of the
/// authorization decision, and `ts_control` has already checked it before calling.
pub trait LocalApi: Send + Sync {
    /// Serve one LocalAPI request, returning the complete HTTP/1.1 response to hand back to
    /// control.
    ///
    /// `method` is the c2n request's HTTP method. `target` is its request target *after* the
    /// `/remoteapi` prefix strip, so it always begins `/localapi/` and may still carry a query
    /// string. `body` is the c2n request body, verbatim.
    fn serve<'a>(
        &'a self,
        method: &'a str,
        target: &'a str,
        body: &'a str,
    ) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = String> + Send + 'a>>;

    /// Whether this LocalAPI can carry control's remote management, so that the node may advertise
    /// `Hostinfo.RemoteConfig` (capability version 142) while the
    /// [`remote_config`](Config::remote_config) pref is on. Defaults to `false`.
    ///
    /// Go documents `Hostinfo.RemoteConfig` as handing control the management of the node's prefs
    /// and LocalAPI (`tailcfg.go:951`, `ipn/prefs.go:303`), and control acts on it through the
    /// proxy. Return `true` only from a LocalAPI that does all of this:
    ///
    /// - serves Go's prefs routes, `GET` and `PATCH /localapi/v0/prefs`, including a hostname change
    ///   and turning `RemoteConfig` itself off (Go
    ///   `feature/remoteconfig/integration_test.go:TestRemoteConfigIntegration` cases 2-4);
    /// - makes that opt-out take effect at once *itself*. `ts_control` has no live opt-out path: the
    ///   proxy gates on the [`remote_config`](Config::remote_config) value copied into the client at
    ///   startup, not on this hook, so after a disable `PATCH` the LocalAPI must refuse every later
    ///   proxied call on its own (Go answers `403 remote config not enabled by local machine`). The
    ///   client samples this hook only when it builds a register, map or logout request, so on an
    ///   idle poll control keeps the old advertisement until an existing trigger (a Hostinfo
    ///   change, a reconnect) sends a fresh one. Before returning `true`, add a trigger that
    ///   refreshes Hostinfo after a live pref edit, and test the disable `PATCH`, the `403` that
    ///   follows and the updated advertisement together;
    /// - answers without waiting on the map poll: the c2n request is answered on the poll's reader,
    ///   so a handler that waits for the self node (which the poll publishes only after the answer)
    ///   stalls the poll.
    ///
    /// No LocalAPI in this tree does. The `tsnet` facade's one-route LocalAPI keeps the default, as
    /// Go's `tsnet` does not link `feature/remoteconfig` (`tsnet/tsnet_test.go:TestDeps`) and so
    /// never advertises the field.
    fn supports_remote_config(&self) -> bool {
        false
    }
}

impl Config {
    /// The certificate cache of this node, in [`cert_cache`](Self::cert_cache). The first call makes it if there
    /// is none, with the folder [`cert_dir`](Self::cert_dir) if that is set.
    #[cfg(feature = "acme")]
    pub fn shared_cert_cache(&mut self) -> std::sync::Arc<crate::CertCache> {
        let dir = self.cert_dir.as_deref();
        let new = || {
            let cache = crate::CertCache::new();
            std::sync::Arc::new(match dir {
                Some(dir) => cache.with_dir(dir),
                None => cache,
            })
        };
        self.cert_cache.get_or_insert_with(new).clone()
    }

    /// Validate this configuration before connecting to control.
    ///
    /// Rejects a [`server_url`](Self::server_url) that is not `http` or `https` with
    /// [`ConfigError::ControlUrlUnsupported`]: no retry could reach it.
    ///
    /// Rejects [`advertise_app_connector`](Self::advertise_app_connector) `= true` with
    /// [`ConfigError::AppConnectorUnsupported`] when [`peerapi_port`](Self::peerapi_port) is `None`:
    /// the App Connector learns from the DNS questions that peers send to the PeerAPI.
    pub fn validate(&self) -> Result<(), ConfigError> {
        // An `http` or `https` URL always has a host.
        if !matches!(self.server_url.scheme(), "http" | "https") {
            return Err(ConfigError::ControlUrlUnsupported);
        }
        if self.advertise_app_connector && self.peerapi_port.is_none() {
            return Err(ConfigError::AppConnectorUnsupported);
        }
        Ok(())
    }

    /// Whether this node advertises `Hostinfo.RemoteConfig` (capability version 142): the
    /// [`remote_config`](Config::remote_config) pref is on **and** the [`LocalApi`] installed on
    /// [`local_api`](Config::local_api) declares
    /// [`supports_remote_config`](LocalApi::supports_remote_config).
    ///
    /// Go sets `hi.RemoteConfig = buildfeatures.HasRemoteConfig && prefs.RemoteConfig() &&
    /// feature.IsRegistered("remoteconfig")` (`applyPrefsToHostinfoLocked`,
    /// `ipn/ipnlocal/local.go:7055-7062`): the pref alone is not enough, the feature that serves
    /// control's management must be linked too, so a `tsnet` build with the pref set reports
    /// `false`. Installing a LocalAPI registers the c2n proxy route here, but that alone does not
    /// make control's management work, so the LocalAPI has to declare it.
    pub fn advertises_remote_config(&self) -> bool {
        self.remote_config
            && self
                .local_api
                .as_ref()
                .is_some_and(|local_api| local_api.supports_remote_config())
    }

    /// Set the part of the Hostinfo that this configuration decides for as long as the client runs
    /// (Go `applyPrefsToHostinfoLocked`, `ipn/ipnlocal/local.go`). Registrations, logouts and map
    /// requests all use it, so they say the same.
    pub(crate) fn describe_in<'a>(&'a self, host_info: &mut ts_control_serde::HostInfo<'a>) {
        host_info.package = self.program.package.as_str().into();
        // Go tells its own container package from the others in `inContainer`.
        if cfg!(target_os = "linux") && self.program.package == "container" {
            host_info.container = Some(true);
        }
        host_info.userspace = Some(self.transport_mode == TransportMode::Netstack);
        // The forwarder runs in user space with a TUN device too.
        host_info.userspace_router = Some(true);
        host_info.shields_up = self.block_incoming;
        // Go always sets it, so `false` goes out too.
        host_info.app_connector = Some(self.advertise_app_connector);
        // Go asks for a linked updater too (`feature.CanAutoUpdate`).
        host_info.allows_update = self.program.can_update && self.auto_update_apply == Some(true);
        host_info.remote_config = self.advertises_remote_config();
        host_info.state_encrypted = self.program.state_encrypted;
    }

    /// The ID of the exit node at the start, empty for none. One chosen by address or name has an ID
    /// only once the network map is there, and Go's `"auto:any"` placeholder
    /// (`ipn.UnresolvedExitNodeID`) is never sent to control.
    #[cfg(feature = "async_tokio")]
    pub(crate) fn exit_node_id(&self) -> &str {
        match &self.exit_node {
            Some(crate::ExitNodeSelector::StableId(id)) if id.0 != UNRESOLVED_EXIT_NODE_ID => &id.0,
            _ => "",
        }
    }

    /// What goes out as `RegisterRequest.Tailnet`: [`tailnet`](Self::tailnet), and nothing for an
    /// empty one (Go's field is `omitempty`).
    #[cfg(feature = "async_tokio")]
    pub(crate) fn register_tailnet(&self) -> Option<&str> {
        self.tailnet
            .as_deref()
            .filter(|tailnet| !tailnet.is_empty())
    }

    /// Get the full client name as a string.
    ///
    /// This takes the form `tailscale-rs ({client_name})`, where the parenthetical is only
    /// provided if self.client_name is set.
    pub fn format_client_name(&self) -> String {
        let mut full_name = "tailscale-rs".to_owned();
        if let Some(client_name) = &self.client_name {
            full_name.push_str(&format!(" ({client_name})"));
        }

        full_name
    }

    /// Compute the set of IP prefixes to advertise in `HostInfo.RoutableIPs`, combining
    /// [`advertise_routes`](Config::advertise_routes) with the exit-node default route when
    /// [`advertise_exit_node`](Config::advertise_exit_node) is set.
    ///
    /// The subnet prefixes go through [`filter_advertise_routes`]. The exit-node default route is the
    /// pair `0.0.0.0/0` + `::/0`, as Go advertises it: official clients only offer a peer as an exit
    /// node when it advertises both (`tsaddr.ContainsExitRoutes`). On a host without IPv6 the
    /// forwarder answers IPv6 exit traffic with a TCP RST / ICMPv6 prohibited, so clients fall back
    /// to IPv4 at once. The result is deduplicated and order-preserving; an empty result means
    /// "advertise nothing", and callers omit the wire field entirely.
    pub fn advertised_routes(&self) -> Vec<ipnet::IpNet> {
        let mut routes = filter_advertise_routes(self.advertise_routes.iter().copied());
        if self.advertise_exit_node {
            for net in exit_node_routes() {
                if !routes.contains(&net) {
                    routes.push(net);
                }
            }
        }

        routes
    }

    /// The services to advertise in `HostInfo.Services`, derived from
    /// [`peerapi_port`](Config::peerapi_port).
    ///
    /// When a peerAPI port is configured, we advertise the `peerapi4` service at that port plus the
    /// `peerapi-dns-proxy` service (whose advertised port is always `1`, matching the Go client's
    /// quirk) so peers learn they can delegate exit-node DNS to us. When `None`, the result is empty
    /// and callers omit the `HostInfo.Services` wire field entirely (advertise no services). IPv6
    /// peerAPI (`peerapi6`) is never advertised, per the IPv6-off posture.
    pub fn advertised_services(&self) -> Vec<ts_control_serde::Service<'static>> {
        use ts_control_serde::{Service, ServiceProto};

        let Some(port) = self.peerapi_port else {
            return Vec::new();
        };

        vec![
            Service {
                proto: ServiceProto::PeerApi4,
                port,
                description: "tailscale-rs".into(),
            },
            Service {
                // Go quirk: the peerapi-dns-proxy service always advertises port 1.
                proto: ServiceProto::PeerApiDnsProxy,
                port: 1,
                description: "tailscale-rs".into(),
            },
        ]
    }

    /// The validated set of VIP services this node advertises that it hosts, combining static
    /// [`advertise_services`](Config::advertise_services) and live
    /// [`hosted_services`](Config::hosted_services) (`Device::listen_service`), mirroring Go's
    /// `vipServicesFromPrefsLocked` (`ipn/ipnlocal/serve.go:529-559`).
    ///
    /// Every entry in [`Self::advertise_services`] is validated through
    /// [`validate_service_name`](crate::validate_service_name) (fail-closed: a name that is not a
    /// well-formed `svc:<dns-label>` is dropped with a warning, never advertised). Live listeners
    /// in [`Self::hosted_services`] contribute their coalesced TCP port ranges
    /// (`ipn/serve.go:971-1003`); static-only entries keep empty `ports` (serializing as
    /// `"Ports":null` like Go's nil `[]ProtoPortRange` slice). Surviving entries are deduplicated,
    /// sorted by name, and marked active. The result is the canonical input to both
    /// [`services_hash`] and the c2n `/vip-services` response. An empty config with no live
    /// listeners yields an empty `Vec` (advertise nothing — the hash is `""`).
    pub fn advertised_vip_services(&self) -> Vec<ts_control_serde::VipServiceOwned> {
        use alloc::collections::BTreeMap;
        use ts_control_serde::{ProtoPortRange, VipServiceOwned};

        let mut services: BTreeMap<String, Vec<ProtoPortRange>> = BTreeMap::new();
        for name in &self.advertise_services {
            if crate::validate_service_name(name).is_none() {
                tracing::warn!(
                    service = %name,
                    "dropping invalid advertise_services name (expected svc:<dns-label>)"
                );
                continue;
            }
            services.entry(name.clone()).or_default();
        }

        for (name, ports) in self.hosted_services.snapshot() {
            services.insert(name, ports);
        }

        services
            .into_iter()
            .map(|(name, ports)| VipServiceOwned {
                name,
                ports,
                active: true,
            })
            .collect()
    }
}

/// Compute the `HostInfo.ServicesHash` for a node's advertised VIP services, byte-equal to Go's
/// `vipServiceHash` (`ipn/ipnlocal/serve.go:1917-1930`).
///
/// The services are sorted by name, serialized to compact JSON with a trailing `\n` (matching Go's
/// `json.NewEncoder(h).Encode(services)`), SHA-256'd, and lowercase hex-encoded. An empty list
/// hashes to the empty string `""` (the "no services advertised" sentinel, which omits/clears the
/// wire field).
///
/// Uses `ring`'s SHA-256 (the same crypto backend the rest of the stack links — no aws-lc-rs /
/// openssl is introduced).
pub fn services_hash(services: &[ts_control_serde::VipServiceOwned]) -> String {
    if services.is_empty() {
        return String::new();
    }

    let mut sorted = services.to_vec();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));

    // Match Go's `json.NewEncoder(h).Encode(services)`: compact JSON followed by `\n`.
    let mut json = serde_json::to_vec(&sorted).expect("VipServiceOwned list always serializes");
    json.push(b'\n');
    let digest = ring::digest::digest(&ring::digest::SHA256, &json);

    let mut hex = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

impl Debug for Config {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Config")
            .field("hostname", &self.hostname)
            .field("server_url", &crate::origin(&self.server_url))
            .field("client_name", &self.client_name)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_url: DEFAULT_CONTROL_SERVER.clone(),
            hostname: gethostname::gethostname().into_string().ok(),
            client_name: None,
            tags: Default::default(),
            ephemeral: default_ephemeral(),
            accept_routes: false,
            accept_dns: default_true(),
            exit_node: None,
            advertise_routes: Vec::new(),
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
            netmap_cache_dir: None,
            cert_dir: None,
            tcp_receive_buffer_size: None,
            tcp_buffer_size: None,
            forward_memory: None,
            enable_ipv6: false,
            network_monitor: false,
            wireguard_listen_port: None,
            disable_port_mapper: false,
            port_mapper: PortMapperOptions::default(),
            persistent_keepalive_interval: None,
            transport_mode: TransportMode::default(),
            linux_netfilter: LinuxNetfilter::default(),
            relay_server_port: None,
            relay_server_static_endpoints: Vec::new(),
            wire_ingress: false,
            ingress_active: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            advertise_services: Vec::new(),
            hosted_services: std::sync::Arc::new(crate::HostedServices::new()),
            ssh_servers: Default::default(),
            advertise_app_connector: false,
            app_connector_initial_routes: None,
            tailnet: None,
            program: ProgramInfo::default(),
            auto_update_apply: None,
            auto_update_check: false,
            operator_user: None,
            node_nickname: None,
            posture_checking: false,
            run_web_client: false,
            exit_node_allow_lan_access: false,
            remote_config: false,
            local_api: None,
            pinger: None,
            #[cfg(feature = "async_tokio")]
            cert_cache: None,
            c2n_state: None,
            reauth_on_expiry: false,
            allow_http_key_fetch: false,
        }
    }
}

/// Configuration validation error returned before connecting to control.
#[non_exhaustive]
#[derive(Debug, thiserror::Error, Clone, Copy, Eq, PartialEq)]
pub enum ConfigError {
    /// The control server's URL has another scheme than `http` or `https`. The message leaves the
    /// URL out, since it can hold a password.
    #[error("the control server URL must start with http:// or https://")]
    ControlUrlUnsupported,

    /// `advertise_app_connector = true` was configured with `peerapi_port = None`.
    #[error(
        "advertise_app_connector = true requires peerapi_port: the app connector learns from the DNS queries that peers send to the PeerAPI"
    )]
    AppConnectorUnsupported,

    /// Retained for API compatibility; Windows TUN mode now binds underlay sockets to the
    /// default interface and allows exit nodes.
    #[error("exit node is not supported in this configuration")]
    ExitNodeUnsupported,

    /// Retained for API compatibility; Windows TUN mode now binds underlay sockets to the
    /// default interface and allows `accept_routes = true`.
    #[error("accept_routes = true is not supported in this configuration")]
    AcceptRoutesUnsupported,
}

/// The subnet routes that a node can advertise: `routes` without duplicates, in their order, and
/// without the prefixes that the forwarder would always refuse. Such a route would take the traffic
/// of peers and lead nowhere. Each dropped prefix is logged.
///
/// Dropped are IPv6 prefixes inside link-local, multicast, the range of the tailnet or the forms
/// that hold an IPv4 address. Dropped are also the default routes, which only
/// [`Config::advertise_exit_node`] advertises. In the range of the tailnet, a 4via6 prefix stays when it
/// is valid (Go `netutil.ValidateViaPrefix`, `net/netutil/routes.go:20-39`): at least a /96, with a site
/// ID up to 65535. It is dropped if the forwarder refuses every IPv4 address behind it, as loopback ones.
pub fn filter_advertise_routes(
    routes: impl IntoIterator<Item = ipnet::IpNet>,
) -> Vec<ipnet::IpNet> {
    let mut out: Vec<ipnet::IpNet> = Vec::new();
    for net in routes {
        if net.prefix_len() == 0 {
            tracing::warn!(prefix = %net, "not advertised: an exit node is offered with its own setting");
        } else if is_never_forwarded(net) {
            tracing::warn!(prefix = %net, "not advertised: this node forwards nothing to this range");
        } else if !out.contains(&net) {
            out.push(net);
        }
    }
    out
}

/// Whether the forwarder refuses every address of `net`, so that [`filter_advertise_routes`] drops it.
pub fn is_never_forwarded(net: ipnet::IpNet) -> bool {
    let ipnet::IpNet::V6(net) = net else {
        return false;
    };
    let segments = net.addr().segments();
    if net.prefix_len() >= 64 && crate::is_4via6(net.addr().into()) {
        // After the /64 come 32 bits of site ID, of which the high half is zero, and the IPv4 address.
        return net.prefix_len() < 96 || segments[4] != 0 || is_forbidden_via_target(net);
    }
    let inside = |range: &str| {
        let range: ipnet::Ipv6Net = range.parse().expect("a valid prefix");
        range.contains(&net)
    };
    let is_loopback = net.addr().is_loopback() && net.prefix_len() == 128;
    [
        "fe80::/10",
        "ff00::/8",
        "fd7a:115c:a1e0::/48",
        "::ffff:0:0/96",
    ]
    .into_iter()
    .any(inside)
        || (inside("::/96") && !is_loopback)
}

/// Whether the forwarder refuses every IPv4 address behind `net`, a 4via6 prefix of at least a `/96`.
fn is_forbidden_via_target(net: ipnet::Ipv6Net) -> bool {
    let [.., high, low] = net.network().segments();
    let first = core::net::Ipv4Addr::from((u32::from(high) << 16) | u32::from(low));
    let target = ipnet::Ipv4Net::new(first, net.prefix_len() - 96).expect("at most 128 - 96");
    // ChromeOS has a range of its own inside the one of the tailnet, which is not refused.
    let chromeos: ipnet::Ipv4Net = "100.115.92.0/23".parse().expect("a valid prefix");
    [
        "127.0.0.0/8",
        "224.0.0.0/4",
        "0.0.0.0/32",
        "255.255.255.255/32",
        "169.254.0.0/16",
        "100.64.0.0/10",
    ]
    .into_iter()
    .any(|range| {
        let range: ipnet::Ipv4Net = range.parse().expect("a valid prefix");
        range.contains(&target)
    }) && !chromeos.contains(&target)
        && !target.contains(&chromeos)
}

/// Persisted or observed subnet-mode App Connector route state (Go
/// `types/appctype/appconnector.go:96-106`, `appctype.RouteInfo`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AppConnectorRouteInfo {
    /// Routes configured by control in the `"tailscale.com/app-connectors"` capability.
    #[serde(rename = "Control", default, skip_serializing_if = "Vec::is_empty")]
    pub control: Vec<ipnet::IpNet>,
    /// Addresses learned per configured domain from DNS answers.
    #[serde(
        rename = "Domains",
        default,
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub domains: std::collections::BTreeMap<String, Vec<core::net::IpAddr>>,
    /// Configured wildcard domain suffixes (without the leading `*.`).
    #[serde(rename = "Wildcards", default, skip_serializing_if = "Vec::is_empty")]
    pub wildcards: Vec<String>,
}

/// The default-route pair an exit node advertises: `0.0.0.0/0` and `::/0`.
pub fn exit_node_routes() -> [ipnet::IpNet; 2] {
    [
        ipnet::IpNet::V4(
            ipnet::Ipv4Net::new(core::net::Ipv4Addr::UNSPECIFIED, 0)
                .expect("0.0.0.0/0 is a valid prefix"),
        ),
        ipnet::IpNet::V6(
            ipnet::Ipv6Net::new(core::net::Ipv6Addr::UNSPECIFIED, 0)
                .expect("::/0 is a valid prefix"),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> ipnet::IpNet {
        ipnet::IpNet::V4(s.parse().unwrap())
    }

    fn v6(s: &str) -> ipnet::IpNet {
        ipnet::IpNet::V6(s.parse().unwrap())
    }

    /// A control URL can carry a user name and a password. Neither the configuration's debug text nor
    /// an error shows them.
    #[test]
    fn no_text_shows_the_credentials_of_a_control_url() {
        let url: url::Url = "https://user:hunter2@control.example:8443/a/visit-me?key=hunter3"
            .parse()
            .unwrap();
        let shown = "https://control.example:8443";
        let config = Config {
            server_url: url.clone(),
            ..Default::default()
        };
        for text in [
            format!("{config:?}"),
            crate::Error::InvalidUrl(url.clone()).to_string(),
        ] {
            assert!(text.contains(shown), "{text}");
            for secret in ["user", "hunter2", "visit-me", "hunter3"] {
                assert!(!text.contains(secret), "{text}");
            }
        }
        let login = crate::Error::MachineNotAuthorized(url).to_string();
        assert!(!login.contains("control.example"), "{login}");
    }

    /// Control chooses the text of a refusal and of a rate limit, so a log line leaves it out.
    #[test]
    fn a_log_line_leaves_out_the_text_control_sent() {
        let limit = crate::RateLimitError::new(core::time::Duration::from_secs(3), "text");
        assert_eq!(
            crate::Error::Registration("text".into()).for_log(),
            "control rejected registration"
        );
        assert_eq!(
            crate::Error::RateLimited(limit).for_log(),
            "rate limited (retry after 3s)"
        );
    }

    #[test]
    fn linux_netfilter_defaults_and_modes() {
        let old: Config = serde_json::from_str(r#"{"server_url":"https://example.com/"}"#).unwrap();
        assert_eq!(old.linux_netfilter, LinuxNetfilter::default());
        assert_eq!(old.linux_netfilter.mode, NetfilterMode::Off);
        for (name, mode) in [
            ("on", NetfilterMode::On),
            ("nodivert", NetfilterMode::NoDivert),
            ("off", NetfilterMode::Off),
        ] {
            let prefs: LinuxNetfilter =
                serde_json::from_value(serde_json::json!({"mode":name})).unwrap();
            assert_eq!(prefs.mode, mode);
            assert!(prefs.snat_subnet_routes);
            assert!(!prefs.stateful_filtering);
            assert_eq!(serde_json::to_value(prefs).unwrap()["mode"], name);
        }
        assert!(serde_json::from_str::<LinuxNetfilter>(r#"{"mode":"auto"}"#).is_err());
    }

    /// Only `http` and `https` reach control, and the message does not repeat the URL.
    #[test]
    fn validate_rejects_a_control_url_with_another_scheme() {
        for (url, valid) in [
            ("https://control.example/", true),
            ("http://127.0.0.1:8080/path", true),
            ("ftp://user:secret@control.example/", false),
            ("control:secret", false),
        ] {
            let cfg = Config {
                server_url: url.parse().unwrap(),
                ..Default::default()
            };
            let want = if valid {
                Ok(())
            } else {
                Err(ConfigError::ControlUrlUnsupported)
            };
            assert_eq!(cfg.validate(), want, "{url}");
        }
        assert!(
            !ConfigError::ControlUrlUnsupported
                .to_string()
                .contains("secret")
        );
    }

    #[test]
    fn default_advertises_nothing() {
        let cfg = Config::default();
        assert!(cfg.advertised_routes().is_empty());
    }

    #[test]
    fn advertises_v4_subnet_routes() {
        let cfg = Config {
            advertise_routes: vec![v4("10.0.0.0/24"), v4("192.168.1.0/24")],
            ..Default::default()
        };
        assert_eq!(
            cfg.advertised_routes(),
            vec![v4("10.0.0.0/24"), v4("192.168.1.0/24")]
        );
    }

    #[test]
    fn exit_node_adds_default_route_pair() {
        let cfg = Config {
            advertise_exit_node: true,
            ..Default::default()
        };
        assert_eq!(cfg.advertised_routes(), vec![v4("0.0.0.0/0"), v6("::/0")]);
    }

    #[test]
    fn advertises_v6_subnet_routes() {
        let routes = vec![
            v4("10.0.0.0/24"),
            v6("fd00::/64"),
            v6("2001:db8::/32"),
            v6("2001:db8::7/128"),
            v6("fd00::/8"),
            v6("::1/128"),
        ];
        let cfg = Config {
            advertise_routes: routes.clone(),
            ..Default::default()
        };
        assert_eq!(cfg.advertised_routes(), routes);
    }

    /// A 4via6 prefix must be a /96 or longer with a 16-bit site ID (Go
    /// `net/netutil/routes_test.go`).
    #[test]
    fn advertises_valid_4via6_routes_only() {
        for (route, valid) in [
            ("fd7a:115c:a1e0:b1a:0:7:a00:0/104", true),
            ("fd7a:115c:a1e0:b1a:0:ffff:a01:203/128", true),
            ("fd7a:115c:a1e0:b1a:0:7::/96", true),
            ("fd7a:115c:a1e0:b1a:0:7::/95", false),
            ("fd7a:115c:a1e0:b1a::/64", false),
            ("fd7a:115c:a1e0:b1a:1:7:a00:0/104", false),
            // Every IPv4 address behind these is refused.
            ("fd7a:115c:a1e0:b1a:0:7:127.0.0.0/104", false),
            ("fd7a:115c:a1e0:b1a:0:7:127.0.0.1/128", false),
            ("fd7a:115c:a1e0:b1a:0:7:224.0.0.0/100", false),
            ("fd7a:115c:a1e0:b1a:0:7:0.0.0.0/128", false),
            ("fd7a:115c:a1e0:b1a:0:7:255.255.255.255/128", false),
            ("fd7a:115c:a1e0:b1a:0:7:169.254.0.0/112", false),
            ("fd7a:115c:a1e0:b1a:0:7:100.64.0.0/112", false),
            // Not every one.
            ("fd7a:115c:a1e0:b1a:0:7:126.0.0.0/103", true),
            ("fd7a:115c:a1e0:b1a:0:7:100.64.0.0/106", true),
            ("fd7a:115c:a1e0:b1a:0:7:100.115.92.0/119", true),
            ("fd7a:115c:a1e0:b1a:0:7:100.115.93.7/128", true),
        ] {
            assert_eq!(
                !filter_advertise_routes([v6(route)]).is_empty(),
                valid,
                "{route}"
            );
        }
    }

    #[test]
    fn prefixes_that_are_never_forwarded_are_not_advertised() {
        for route in [
            "fe80::/10",
            "fe80:1::/64",
            "ff00::/8",
            "ff02::1/128",
            "fd7a:115c:a1e0::/48",
            "fd7a:115c:a1e0::7/128",
            "::ffff:10.0.0.0/104",
            "::/96",
            "::/128",
            "::/127",
        ] {
            assert!(filter_advertise_routes([v6(route)]).is_empty(), "{route}");
        }
    }

    #[test]
    fn exit_node_pair_is_not_duplicated() {
        let cfg = Config {
            advertise_routes: vec![v6("::/0")],
            advertise_exit_node: true,
            ..Default::default()
        };
        assert_eq!(cfg.advertised_routes(), vec![v4("0.0.0.0/0"), v6("::/0")]);
    }

    #[test]
    fn default_is_ephemeral() {
        // Preserves the historical hardcoded behavior; persistent nodes must opt out explicitly.
        assert!(Config::default().ephemeral);
    }

    #[test]
    fn ephemeral_deserializes_default_true_when_absent() {
        // A config that predates the field still registers ephemeral.
        let cfg: Config = serde_json::from_str(r#"{"server_url":"https://example.com/"}"#).unwrap();
        assert!(cfg.ephemeral);
    }

    /// No login without a user, also with a config that was stored without the field.
    #[test]
    fn no_automatic_login_at_expiry_by_default() {
        assert!(!Config::default().reauth_on_expiry);
        let cfg: Config = serde_json::from_str(r#"{"server_url":"https://example.com/"}"#).unwrap();
        assert!(!cfg.reauth_on_expiry);
    }

    #[test]
    fn ephemeral_can_be_disabled_for_persistent_nodes() {
        let cfg: Config =
            serde_json::from_str(r#"{"server_url":"https://example.com/","ephemeral":false}"#)
                .unwrap();
        assert!(!cfg.ephemeral);
    }

    #[test]
    fn tags_default_empty_and_deserialize() {
        let cfg: Config =
            serde_json::from_str(r#"{"server_url":"https://example.com/","tags":["tag:exit"]}"#)
                .unwrap();
        assert_eq!(cfg.tags, vec!["tag:exit".to_owned()]);
        assert!(Config::default().tags.is_empty());
    }

    #[test]
    fn advertises_no_services_without_peerapi_port() {
        // Fail-closed default: no peerAPI port means no services advertised.
        assert!(Config::default().advertised_services().is_empty());
    }

    #[test]
    fn advertises_peerapi4_and_dns_proxy_when_port_set() {
        use ts_control_serde::ServiceProto;

        let cfg = Config {
            peerapi_port: Some(8080),
            ..Default::default()
        };
        let services = cfg.advertised_services();
        assert_eq!(services.len(), 2);

        // peerapi4 carries the real bind port.
        assert_eq!(services[0].proto, ServiceProto::PeerApi4);
        assert_eq!(services[0].port, 8080);

        // peerapi-dns-proxy always advertises port 1 (Go quirk).
        assert_eq!(services[1].proto, ServiceProto::PeerApiDnsProxy);
        assert_eq!(services[1].port, 1);
    }

    #[test]
    fn peerapi_port_deserializes_default_none() {
        let cfg: Config = serde_json::from_str(r#"{"server_url":"https://example.com/"}"#).unwrap();
        assert_eq!(cfg.peerapi_port, None);
    }

    #[test]
    fn advertise_services_default_empty() {
        assert!(Config::default().advertise_services.is_empty());
        assert!(Config::default().advertised_vip_services().is_empty());
    }

    #[test]
    fn advertise_services_deserializes() {
        let cfg: Config = serde_json::from_str(
            r#"{"server_url":"https://example.com/","advertise_services":["svc:samba"]}"#,
        )
        .unwrap();
        assert_eq!(cfg.advertise_services, vec!["svc:samba".to_owned()]);
    }

    #[test]
    fn advertised_vip_services_validates_and_drops_bad_names() {
        let cfg = Config {
            advertise_services: vec![
                "svc:good".to_owned(),
                "bad-no-prefix".to_owned(),
                "svc:-bad-label".to_owned(),
            ],
            ..Default::default()
        };
        let svcs = cfg.advertised_vip_services();
        assert_eq!(svcs.len(), 1);
        assert_eq!(svcs[0].name, "svc:good");
        // Go `vipServicesFromPrefsLocked` (`ipn/ipnlocal/serve.go:541-549`) leaves `Ports` nil
        // (empty) for services advertised from `Prefs.AdvertiseServices` and marks them active.
        assert!(svcs[0].ports.is_empty());
        assert!(svcs[0].active);
    }

    #[test]
    fn advertised_vip_services_deduplicates_and_sorts_like_go() {
        let cfg = Config {
            advertise_services: vec!["svc:b".to_owned(), "svc:a".to_owned(), "svc:b".to_owned()],
            ..Default::default()
        };
        let svcs = cfg.advertised_vip_services();
        let names: Vec<&str> = svcs.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["svc:a", "svc:b"]);
    }

    #[test]
    fn services_hash_empty_is_empty_string() {
        assert_eq!(services_hash(&[]), "");
    }

    #[test]
    fn services_hash_is_order_independent() {
        let a = Config {
            advertise_services: vec!["svc:a".to_owned(), "svc:b".to_owned()],
            ..Default::default()
        };
        let b = Config {
            advertise_services: vec!["svc:b".to_owned(), "svc:a".to_owned()],
            ..Default::default()
        };
        let ha = services_hash(&a.advertised_vip_services());
        let hb = services_hash(&b.advertised_vip_services());
        assert_eq!(ha, hb);
        assert!(!ha.is_empty());
    }

    #[test]
    fn services_hash_changes_with_set() {
        let one = Config {
            advertise_services: vec!["svc:a".to_owned()],
            ..Default::default()
        };
        let two = Config {
            advertise_services: vec!["svc:a".to_owned(), "svc:b".to_owned()],
            ..Default::default()
        };
        assert_ne!(
            services_hash(&one.advertised_vip_services()),
            services_hash(&two.advertised_vip_services())
        );
    }

    #[test]
    fn services_hash_known_answer() {
        // Go v1.106.0 `vipServiceHash` (`ipn/ipnlocal/serve.go:1917-1930`) hashes
        // `json.NewEncoder(sha256).Encode(services)` (compact JSON + trailing `\n`), where
        // `vipServicesFromPrefsLocked` (`ipn/ipnlocal/serve.go:541-558`) leaves `Ports` nil
        // (`"Ports":null`) for `Prefs.AdvertiseServices` entries and sorts by `Name`.
        //
        // Every value below was computed with Go v1.106.0's own `tailcfg.VIPService` and
        // `json.NewEncoder(sha256.New()).Encode(services)`.
        //
        // KAT 1: `[{"Name":"svc:samba","Ports":null,"Active":true}]\n`
        let cfg = Config {
            advertise_services: vec!["svc:samba".to_owned()],
            ..Default::default()
        };
        let hash = services_hash(&cfg.advertised_vip_services());
        assert_eq!(hash.len(), 64);
        assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            hash,
            "e022ad6e10a34b07ddc56b124071ec8bb5673ff055b3da005353f929d97b7ac5"
        );

        // KAT 2: `[{"Name":"svc:a","Ports":null,"Active":true},{"Name":"svc:b","Ports":null,"Active":true}]\n`
        let pair = Config {
            advertise_services: vec!["svc:b".to_owned(), "svc:a".to_owned()],
            ..Default::default()
        };
        assert_eq!(
            services_hash(&pair.advertised_vip_services()),
            "a76b0316d1807eb36b8adf7fd522bbd17b095fc2a6656a158544749014a393fa"
        );

        // KAT 3: explicit port range `[{"Name":"svc:samba","Ports":["tcp:445"],"Active":true}]\n`
        let with_port = vec![ts_control_serde::VipServiceOwned {
            name: "svc:samba".to_owned(),
            ports: vec![ts_control_serde::ProtoPortRange {
                proto: 6,
                first: 445,
                last: 445,
            }],
            active: true,
        }];
        assert_eq!(
            services_hash(&with_port),
            "b3948d106a676095000b3b6ec50f488780ffa6285e3732ea194fb7d0206b2681"
        );

        // KAT 4: the all-ports range `[{"Name":"svc:web","Ports":["*"],"Active":true}]\n`, which
        // is what this node hashed before it matched Go's nil `Ports`.
        let all_ports = vec![ts_control_serde::VipServiceOwned {
            name: "svc:web".to_owned(),
            ports: vec![ts_control_serde::ProtoPortRange {
                proto: 0,
                first: 0,
                last: 65535,
            }],
            active: true,
        }];
        assert_eq!(
            services_hash(&all_ports),
            "a17c3dcb697d63312f9f345dfb6c0642014e5c3ac38eaf49b48e990fe12c5409"
        );

        // KAT 5: two ranges, inactive (a served but not advertised service in Go):
        // `[{"Name":"svc:web","Ports":["tcp:80","tcp:8000-8100"],"Active":false}]\n`
        let ranges = vec![ts_control_serde::VipServiceOwned {
            name: "svc:web".to_owned(),
            ports: vec![
                ts_control_serde::ProtoPortRange {
                    proto: 6,
                    first: 80,
                    last: 80,
                },
                ts_control_serde::ProtoPortRange {
                    proto: 6,
                    first: 8000,
                    last: 8100,
                },
            ],
            active: false,
        }];
        assert_eq!(
            services_hash(&ranges),
            "da148e3c34d8beec888343fb485afb2de8dbb78d54da854bfc81e13039e6e873"
        );
    }

    #[test]
    fn advertised_vip_services_tracks_live_hosted_services_and_ports() {
        let cfg = Config::default();
        assert!(cfg.advertised_vip_services().is_empty());
        assert_eq!(services_hash(&cfg.advertised_vip_services()), "");

        // Registering a live listener advertises the service with its real TCP port, matching Go's
        // known-answer ServicesHash for `[{"Name":"svc:samba","Ports":["tcp:445"],"Active":true}]\n`.
        let g_samba = cfg.hosted_services.register("svc:samba", 445).unwrap();
        let svcs = cfg.advertised_vip_services();
        assert_eq!(
            svcs,
            vec![ts_control_serde::VipServiceOwned {
                name: "svc:samba".to_owned(),
                ports: vec![ts_control_serde::ProtoPortRange {
                    proto: 6,
                    first: 445,
                    last: 445,
                }],
                active: true,
            }]
        );
        assert_eq!(
            services_hash(&svcs),
            "b3948d106a676095000b3b6ec50f488780ffa6285e3732ea194fb7d0206b2681"
        );

        // Contiguous ports coalesce into a single TCP range (`ipn/serve.go:989-1001`).
        let g_446 = cfg.hosted_services.register("svc:samba", 446).unwrap();
        assert_eq!(
            cfg.advertised_vip_services()[0].ports,
            vec![ts_control_serde::ProtoPortRange {
                proto: 6,
                first: 445,
                last: 446,
            }]
        );

        // Closing one listener keeps the remaining port advertised; closing the last withdraws it.
        drop(g_446);
        assert_eq!(
            cfg.advertised_vip_services()[0].ports,
            vec![ts_control_serde::ProtoPortRange {
                proto: 6,
                first: 445,
                last: 445,
            }]
        );
        drop(g_samba);
        assert!(cfg.advertised_vip_services().is_empty());
        assert_eq!(services_hash(&cfg.advertised_vip_services()), "");
    }

    #[test]
    fn advertised_vip_services_merges_static_and_dynamic() {
        let cfg = Config {
            advertise_services: vec!["svc:web".to_owned(), "svc:static".to_owned()],
            ..Default::default()
        };
        let g_web = cfg.hosted_services.register("svc:web", 443).unwrap();
        let g_dyn = cfg.hosted_services.register("svc:dyn", 8080).unwrap();

        let svcs = cfg.advertised_vip_services();
        assert_eq!(
            svcs,
            vec![
                ts_control_serde::VipServiceOwned {
                    name: "svc:dyn".to_owned(),
                    ports: vec![ts_control_serde::ProtoPortRange {
                        proto: 6,
                        first: 8080,
                        last: 8080,
                    }],
                    active: true,
                },
                ts_control_serde::VipServiceOwned {
                    name: "svc:static".to_owned(),
                    ports: vec![],
                    active: true,
                },
                ts_control_serde::VipServiceOwned {
                    name: "svc:web".to_owned(),
                    ports: vec![ts_control_serde::ProtoPortRange {
                        proto: 6,
                        first: 443,
                        last: 443,
                    }],
                    active: true,
                },
            ]
        );

        // Dropping the listener on a statically advertised service drops its ports back to empty
        // (`null`) while keeping the static advertisement; dropping a dynamic-only service
        // withdraws it completely.
        drop(g_web);
        drop(g_dyn);
        let after = cfg.advertised_vip_services();
        assert_eq!(
            after,
            vec![
                ts_control_serde::VipServiceOwned {
                    name: "svc:static".to_owned(),
                    ports: vec![],
                    active: true,
                },
                ts_control_serde::VipServiceOwned {
                    name: "svc:web".to_owned(),
                    ports: vec![],
                    active: true,
                },
            ]
        );
    }

    /// All eight up/set pref fields default off/None on a fresh `ts_control::Config`: the two
    /// advertise-side ones (`advertise_app_connector`, `auto_update_apply`) and the six store-only
    /// carried prefs. Fail-closed: a default node advertises no app-connector / auto-update and
    /// carries no operator/nickname/posture/webclient/LAN-access preference.
    #[test]
    fn up_set_pref_fields_default_off() {
        let cfg = Config::default();
        // Advertise-side.
        assert!(!cfg.advertise_app_connector);
        assert_eq!(cfg.auto_update_apply, None);
        // Store-only carried prefs.
        assert!(!cfg.auto_update_check);
        assert_eq!(cfg.operator_user, None);
        assert_eq!(cfg.node_nickname, None);
        assert!(!cfg.posture_checking);
        assert!(!cfg.run_web_client);
        assert!(!cfg.exit_node_allow_lan_access);
    }

    /// What the preferences put into the Hostinfo, key by key. As in Go, `AppConnector` always goes
    /// out, and the others only when they are true.
    #[test]
    fn preferences_go_into_the_hostinfo() {
        let sent = |config: &Config| {
            let mut host_info = ts_control_serde::HostInfo::default();
            config.describe_in(&mut host_info);
            serde_json::to_value(&host_info).unwrap()
        };
        let embedded = serde_json::json!({
            "Package": "tsnet",
            "Userspace": true,
            "UserspaceRouter": true,
            "AppConnector": false,
        });
        assert_eq!(sent(&Config::default()), embedded);
        // The library has no updater, so the preference alone promises nothing.
        for auto_update_apply in [None, Some(false), Some(true)] {
            let config = Config {
                auto_update_apply,
                ..Default::default()
            };
            assert_eq!(sent(&config), embedded);
        }
        let daemon = |auto_update_apply| Config {
            program: ProgramInfo {
                package: String::new(),
                can_update: true,
                state_encrypted: Some(true),
            },
            transport_mode: TransportMode::Tun(TunConfig {
                name: None,
                mtu: None,
            }),
            block_incoming: true,
            advertise_app_connector: true,
            auto_update_apply,
            ..Default::default()
        };
        assert_eq!(
            sent(&daemon(Some(true))),
            serde_json::json!({
                "Userspace": false,
                "UserspaceRouter": true,
                "ShieldsUp": true,
                "AppConnector": true,
                "AllowsUpdate": true,
                "StateEncrypted": true,
            })
        );
        for off in [None, Some(false)] {
            assert!(sent(&daemon(off)).get("AllowsUpdate").is_none());
        }
    }

    #[test]
    fn persistent_keepalive_is_opt_in() {
        assert_eq!(Config::default().persistent_keepalive_interval, None);
        let mut cfg: Config =
            serde_json::from_str(r#"{"server_url":"https://example.com/"}"#).unwrap();
        assert_eq!(cfg.persistent_keepalive_interval, None);
        cfg.persistent_keepalive_interval = Some(DEFAULT_PERSISTENT_KEEPALIVE);
        let restored: Config = serde_json::from_value(serde_json::to_value(cfg).unwrap()).unwrap();
        assert_eq!(
            restored.persistent_keepalive_interval,
            Some(std::time::Duration::from_secs(25))
        );
    }

    /// The pref fields deserialize from their snake_case keys (a daemon persists the config as JSON)
    /// and a config that predates the fields still loads with them defaulted off (the `#[serde(default)]`
    /// on each).
    #[test]
    fn up_set_pref_fields_deserialize_and_default_when_absent() {
        // Absent: defaults apply.
        let cfg: Config = serde_json::from_str(r#"{"server_url":"https://example.com/"}"#).unwrap();
        assert!(!cfg.advertise_app_connector);
        assert_eq!(cfg.auto_update_apply, None);
        assert!(!cfg.posture_checking);
        assert_eq!(cfg.operator_user, None);

        // Present: parsed.
        let cfg: Config = serde_json::from_str(
            r#"{"server_url":"https://example.com/","advertise_app_connector":true,"auto_update_apply":true,"auto_update_check":true,"operator_user":"alice","node_nickname":"laptop","posture_checking":true,"run_web_client":true,"exit_node_allow_lan_access":true}"#,
        )
        .unwrap();
        assert!(cfg.advertise_app_connector);
        assert_eq!(cfg.auto_update_apply, Some(true));
        assert!(cfg.auto_update_check);
        assert_eq!(cfg.operator_user.as_deref(), Some("alice"));
        assert_eq!(cfg.node_nickname.as_deref(), Some("laptop"));
        assert!(cfg.posture_checking);
        assert!(cfg.run_web_client);
        assert!(cfg.exit_node_allow_lan_access);
    }

    #[test]
    fn tcp_receive_buffer_size_is_optional_in_stored_config() {
        let cfg: Config = serde_json::from_str(r#"{"server_url":"https://example.com/"}"#).unwrap();
        assert_eq!(cfg.tcp_receive_buffer_size, None);
        let cfg: Config = serde_json::from_str(
            r#"{"server_url":"https://example.com/","tcp_receive_buffer_size":524288}"#,
        )
        .unwrap();
        assert_eq!(cfg.tcp_receive_buffer_size, Some(524288));
        assert_eq!(cfg.tcp_buffer_size, None);
        assert_eq!(cfg.forward_memory, None);
    }

    #[test]
    fn deduplicates_routes() {
        let cfg = Config {
            advertise_routes: vec![v4("0.0.0.0/0"), v4("10.0.0.0/24")],
            advertise_exit_node: true,
            ..Default::default()
        };
        // Only the exit-node setting advertises the default routes.
        assert_eq!(
            cfg.advertised_routes(),
            vec![v4("10.0.0.0/24"), v4("0.0.0.0/0"), v6("::/0")]
        );
        let cfg = Config {
            advertise_exit_node: false,
            ..cfg
        };
        assert_eq!(cfg.advertised_routes(), vec![v4("10.0.0.0/24")]);
    }

    #[test]
    fn validate_app_connector_requires_peerapi_port() {
        assert_eq!(Config::default().validate(), Ok(()));
        let explicit_false = Config {
            advertise_app_connector: false,
            app_connector_initial_routes: None,
            ..Default::default()
        };
        assert_eq!(explicit_false.validate(), Ok(()));

        // Without a PeerAPI there are no DNS questions of peers to learn from.
        let tun = TransportMode::Tun(TunConfig {
            name: None,
            mtu: None,
        });
        for transport_mode in [TransportMode::Netstack, tun] {
            for (peerapi_port, expected) in [
                (None, Err(ConfigError::AppConnectorUnsupported)),
                (Some(41234), Ok(())),
            ] {
                let connector = Config {
                    advertise_app_connector: true,
                    peerapi_port,
                    transport_mode: transport_mode.clone(),
                    ..Default::default()
                };
                assert_eq!(connector.validate(), expected);
            }
        }
    }

    // Underlay sockets bind to the default interface on Windows (`ts_netns`), so exit nodes and
    // subnet routes are allowed in TUN mode on all platforms.
    #[test]
    fn validate_allows_exit_node_and_subnet_routes_in_tun_mode() {
        let tun = Config {
            transport_mode: TransportMode::Tun(TunConfig {
                name: None,
                mtu: None,
            }),
            exit_node: Some("100.64.0.9".parse().unwrap()),
            accept_routes: true,
            ..Default::default()
        };
        assert_eq!(tun.validate(), Ok(()));
    }
}

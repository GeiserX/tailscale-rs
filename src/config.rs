//! Types and utilities for configuring a Tailscale [`Device`](crate::Device).

use std::path::Path;

use serde::Serializer;
use ts_control::ExitProxyConfig;
use ts_keys::PersistState;

use crate::keys::NodeState;

/// The port mapper's options (see [`Config::port_mapper`]).
pub use ts_control::PortMapperOptions;

pub(crate) const CONTROL_URL_VAR: &str = "TS_CONTROL_URL";
const HOSTNAME_VAR: &str = "TS_HOSTNAME";
pub(crate) const AUTHKEY_PRIMARY_VAR: &str = "TS_AUTHKEY";
pub(crate) const AUTHKEY_VAR: &str = "TS_AUTH_KEY";
pub(crate) const CLIENT_ID_VAR: &str = "TS_CLIENT_ID";
pub(crate) const CLIENT_SECRET_VAR: &str = "TS_CLIENT_SECRET";
pub(crate) const ID_TOKEN_VAR: &str = "TS_ID_TOKEN";
pub(crate) const AUDIENCE_VAR: &str = "TS_AUDIENCE";

/// Read a non-empty environment variable, treating empty strings as unset (Go `os.Getenv` parity).
pub(crate) fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Config for connecting to Tailscale.
pub struct Config {
    /// The cryptographic keys representing this node's identity.
    pub key_state: PersistState,

    // TODO(npry): let clients also define an app name once the sdk-level name moves
    //  to a dedicated field
    /// The name of this client.
    ///
    /// This is reported to control in the `Hostinfo.App` field.
    pub client_name: Option<String>,

    /// The URL of the control server to connect to.
    pub control_server_url: url::Url,

    /// Allow fetching the control server's machine public key (`GET /key`) over plain **http** when
    /// [`control_server_url`](Config::control_server_url) is `http://`.
    ///
    /// By default (`false`) the key bootstrap is always upgraded to `https`, even for an `http://`
    /// control URL — so registration **fails** against a control plane that only serves plain http
    /// (e.g. a self-hosted Headscale on a `http://host:port` LAN endpoint / NodePort with no TLS).
    /// Set `true` for such a deployment. Only safe when you control both ends over a trusted network
    /// path; no effect when the control URL is `https://`. Fail-closed default is `false`.
    pub allow_http_key_fetch: bool,

    /// The hostname this node will request.
    ///
    /// If left blank, uses the hostname reported by the OS.
    pub requested_hostname: Option<String>,

    /// Tags this node will request.
    pub requested_tags: Vec<String>,

    /// Whether this node registers as *ephemeral*.
    ///
    /// This is the equivalent of `tailscale up --ephemeral`. An ephemeral node is
    /// garbage-collected by the control server shortly after it disconnects, which is the right
    /// default for short-lived clients. A long-lived node that must survive brief disconnects —
    /// such as a persistent exit node or subnet router — should set this to `false`, or control
    /// will GC it out of the tailnet while it is momentarily offline. Defaults to `true`.
    ///
    /// When control removed an ephemeral node, the node logs in again by itself if the device has an
    /// auth key, one time for each removal. While Tailnet Lock is on, that auth key must be signed for
    /// the lock. Go waits for a login here, and so does a node with `false`. To keep an ephemeral node
    /// out of the tailnet, also revoke its auth key. Newer versions of Headscale say that the key of a
    /// removed node expired: see [`reauth_on_expiry`](Self::reauth_on_expiry).
    pub ephemeral: bool,

    /// Whether the node logs in again by itself, with a new node key and the stored auth key, when
    /// its node key expires while it runs.
    ///
    /// Defaults to `false`, as in Go: an expired node is offline and shows
    /// [`DeviceState::Expired`](crate::DeviceState::Expired) until the program logs in with
    /// [`Device::login`](crate::Device::login) or
    /// [`Device::start_login_interactive`](crate::Device::start_login_interactive). Both use the
    /// auth key of the device, if it has one.
    ///
    /// Set `true` for a node that runs unattended and must stay online past the expiry date of its
    /// key. The node then also comes back after an admin expired its key, because it cannot tell
    /// the two apart. To keep it out, revoke its auth key and delete the node. With newer versions
    /// of Headscale, a deleted node joins again with an auth key that is still valid. The login
    /// needs an auth key that control still accepts. While Tailnet Lock is enforced, it needs an
    /// auth key that is signed for the lock. There is one login for each expiry.
    ///
    /// The option has no effect at a start: a device that starts with an expired key always logs in
    /// with a new one, as Go does. With an auth key that is still valid, a restart brings the node
    /// back, also after an admin expired its key. Without one the device shows a login URL.
    pub reauth_on_expiry: bool,

    /// Whether to accept (and route traffic to) subnet routes advertised by peers.
    ///
    /// This is the equivalent of `tailscale up --accept-routes`. Defaults to `false`: only each
    /// peer's own tailnet address is reachable. Set to `true` to use peers that act as subnet
    /// routers, so traffic destined for an advertised subnet egresses via the advertising peer.
    pub accept_routes: bool,

    /// Whether to accept the tailnet's DNS configuration (MagicDNS + pushed resolvers/search
    /// domains).
    ///
    /// This is the equivalent of `tailscale up --accept-dns` (the `CorpDNS` pref). **Defaults to
    /// `true`**, matching Go's `NewPrefs()`. When `true`, the MagicDNS responder serves the
    /// control-pushed DNS config. When `false`, the node ignores the pushed DNS config and the
    /// responder answers every query `REFUSED` — so a node can join the tailnet for connectivity
    /// without taking over its DNS. Runtime-settable via
    /// [`Device::set_accept_dns`](crate::Device::set_accept_dns).
    pub accept_dns: bool,

    /// The peer to route internet-bound traffic through (exit node).
    ///
    /// This is the equivalent of `tailscale up --exit-node`. The peer may be named by stable node
    /// ID, tailnet IP, or MagicDNS name via [`ExitNodeSelector`](crate::ExitNodeSelector) (a bare
    /// IP or name can be parsed with `selector.parse()`). Defaults to `None`: internet-bound
    /// traffic has no overlay route and is dropped (fail-closed). When set to a peer that
    /// advertises a default route, all traffic not matching a more-specific route egresses through
    /// that peer. The selection is re-resolved as the netmap changes.
    pub exit_node: Option<ts_control::ExitNodeSelector>,

    /// Subnet routes to advertise as a subnet router.
    ///
    /// This is the equivalent of `tailscale up --advertise-routes`. Defaults to empty: this node
    /// advertises no routes. Each prefix is sent to the control server in `HostInfo.RoutableIPs`;
    /// once the route is approved, peers with `accept_routes` may send traffic for that subnet
    /// through this node.
    ///
    /// IPv4 and IPv6 prefixes work the same, whatever [`enable_ipv6`](Config::enable_ipv6) says. A
    /// 4via6 prefix (`fd7a:115c:a1e0:b1a:0:<site>::/96` or longer) stands for the IPv4 network inside
    /// it. IPv6 prefixes inside link-local, multicast, the rest of the tailnet's own range and the
    /// forms that hold an IPv4 address are dropped with a warning, because they are never forwarded.
    ///
    /// The default routes `0.0.0.0/0` and `::/0` are dropped with a warning too. Go takes them here to
    /// offer an exit node. This node does that only with
    /// [`advertise_exit_node`](Config::advertise_exit_node).
    pub advertise_routes: Vec<ipnet::IpNet>,

    /// Whether to advertise this node as an exit node.
    ///
    /// This is the equivalent of `tailscale up --advertise-exit-node`. Defaults to `false`. When
    /// `true`, the default routes `0.0.0.0/0` and `::/0` are advertised (official clients only offer
    /// an exit node that advertises both) so that, once approved, other peers may route their
    /// internet-bound traffic out through this node's real origin IP. Because that means *other*
    /// peers' traffic egresses via our IP, it is strictly opt-in. On a host without IPv6, the
    /// forwarder rejects IPv6 traffic (TCP RST / ICMPv6 prohibited) so clients fall back to IPv4
    /// immediately.
    ///
    /// With [`forward_exit_egress`](Config::forward_exit_egress) and
    /// [`peerapi_port`](Config::peerapi_port), this node also answers the DNS questions of those peers.
    /// They go to [`exit_node_dns`](Config::exit_node_dns), or else to the DNS server of this host, also
    /// for names that have a split-DNS server in the tailnet. With an
    /// [`exit_proxy`](Config::exit_proxy) they go to neither.
    /// `docs/caveats.md` names the other cases.
    pub advertise_exit_node: bool,

    /// TCP ports the inbound forwarder accepts and splices to real OS sockets, for every advertised
    /// route ([`advertise_routes`](Config::advertise_routes) / [`advertise_exit_node`](Config::advertise_exit_node)).
    ///
    /// Acting as a subnet router or exit node means inbound overlay flows to advertised
    /// destinations are dialed out as real OS connections (mirroring Go `tsnet`'s forwarders). The
    /// underlying netstack has no all-port accept mode, so the set of forwarded ports is explicit
    /// rather than the full 1–65535 range. Defaults to empty: a node may advertise routes but
    /// forward nothing until ports are configured (fail-closed — nothing is dialed).
    pub forward_tcp_ports: Vec<u16>,

    /// UDP ports the inbound forwarder accepts and splices to real OS sockets, for every advertised
    /// route. See [`forward_tcp_ports`](Config::forward_tcp_ports); defaults to empty.
    pub forward_udp_ports: Vec<u16>,

    /// Forward **all** TCP/UDP ports (1–65535) on every advertised route, like a Go subnet router.
    ///
    /// This is the equivalent of a `tailscale up --advertise-routes` node forwarding every port,
    /// instead of the explicit [`forward_tcp_ports`](Config::forward_tcp_ports) /
    /// [`forward_udp_ports`](Config::forward_udp_ports) sets. When `true`, those explicit sets are
    /// ignored and the forwarder runs an on-demand per-port listener manager. Anti-leak is
    /// unchanged: every flow still routes through the same dialer chokepoint, so
    /// [`forward_exit_egress`](Config::forward_exit_egress) still governs exit-node egress. Defaults
    /// to `false`.
    pub forward_all_ports: bool,

    /// Whether exit-node (`0.0.0.0/0`, `::/0`) inbound flows are actually egressed via **this host's
    /// real origin IP**, IPv4 or IPv6.
    ///
    /// Anti-leak opt-in, separate from [`advertise_exit_node`](Config::advertise_exit_node):
    /// advertising the default route only offers this node as an exit to control; it does not by
    /// itself egress a peer's internet-bound traffic. Defaults to `false` (fail-closed): the
    /// forwarder structurally refuses exit-node egress, dropping `0.0.0.0/0` flows at dial time
    /// rather than leaking them out our real IP. Set to `true` only on a node whose real IP *is* the
    /// intended egress (e.g. a residential exit), never on a host whose IP must stay hidden (e.g. a
    /// cloud VPS). Subnet routes are dialed identically regardless of this flag.
    pub forward_exit_egress: bool,

    /// Shields-up (Go `tailscale set --shields-up` / `ipn` `ShieldsUp`): when `true`, refuse every new
    /// connection of a peer, to this node and through it. Peers then reach no subnet of
    /// [`advertise_routes`](Config::advertise_routes) by way of this node, and cannot use it as an exit
    /// node or for its DNS. Replies to what this node opened still arrive. Defaults to `false`.
    pub block_incoming: bool,

    /// Optional upstream proxy that exit-node egress is routed through, so the node egresses via
    /// the proxy's IP rather than its own origin IP.
    ///
    /// This is a **product capability beyond strict Go `tsnet` parity**: it lets a cloud exit node
    /// route the traffic it egresses through a residential proxy provider configured by the
    /// deployer, so the cloud host's real IP never appears upstream. Only consulted when
    /// [`forward_exit_egress`](Config::forward_exit_egress) is `true`. When `Some`, the forwarder is
    /// wired with a SOCKS5 / HTTP `CONNECT` proxy dialer that **fails closed** — any proxy connect
    /// or handshake failure drops the flow rather than dialing direct, so the real IP never leaks.
    /// When `None` (the default) and exit egress is enabled, egress uses this host's real IP. See
    /// the proxy-egress section of the repo's `AGENTS.md`/`CLAUDE.md`.
    pub exit_proxy: Option<ExitProxyConfig>,

    /// Resolver that answers exit-node DNS a client aims at a resolver this node can't reach (its
    /// LAN or hotspot resolver), typically this host's own resolver. Go exit nodes resolve their
    /// users' DNS themselves (peerAPI DoH); this gives plain DNS the same result. `None` (default)
    /// leaves such queries refused. The peerAPI DoH questions then go to the DNS server of this host. Only
    /// used with [`forward_exit_egress`](Config::forward_exit_egress)
    /// and no [`exit_proxy`](Config::exit_proxy).
    pub exit_node_dns: Option<core::net::SocketAddr>,

    /// Port of this node's peerAPI on its tailnet IPv4 address, or `None` (default) for none.
    ///
    /// Works in both transport modes. In TUN mode the port belongs to the node for peers: they do
    /// not reach a program of the host that listens on the same port. Programs on this machine do
    /// not reach the peerAPI at the node's own address.
    ///
    /// The peerAPI also answers at the node's tailnet IPv6 address, if it has one, but is only
    /// advertised for IPv4. The packet filter and the checks of each request are the same there.
    ///
    /// With a port set, the node advertises the `peerapi4` and
    /// `peerapi-dns-proxy` services. Go clients using this node as their exit node then send all
    /// their DNS to its peerAPI DoH endpoint (`/dns-query`); they assume any node of this
    /// capability version can do that, so an exit node needs it for its users' DNS to work.
    /// The node answers these questions only with both [`advertise_exit_node`](Config::advertise_exit_node)
    /// and [`forward_exit_egress`](Config::forward_exit_egress), or as an App Connector. See
    /// `advertise_exit_node` for the DNS server that the answers come from.
    pub peerapi_port: Option<u16>,

    /// Optional receive-only TCP buffer size in bytes for the application and forwarding
    /// netstacks. A positive value overrides the receive half of [`Self::tcp_buffer_size`]
    /// up to 8 MiB. `None` and zero inherit the shared size.
    ///
    /// Each socket, including a pending connection, allocates the full buffer at creation.
    /// Larger windows help on high-bandwidth, high-latency paths but multiply memory use
    /// by the number of concurrent connections. smoltcp cannot resize a live socket.
    pub tcp_receive_buffer_size: Option<usize>,

    /// TCP buffer size in bytes per direction for both userspace netstacks. Defaults to
    /// 256 KiB per direction (~512 KiB per socket). Lower it to save memory when forwarding
    /// many flows. [`Self::tcp_receive_buffer_size`] can override the receive side.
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
    pub forward_memory: Option<usize>,

    /// Optional WireGuard persistent keepalive. Defaults to `None`, matching Go Tailscale
    /// v1.106.0 (`wgengine/wgcfg/config.go:28-39`). Set a positive interval to opt in.
    ///
    /// After a full interval without authenticated traffic in either direction, send an empty
    /// packet to keep an idle path warm. Received keepalives, data and rekey messages postpone
    /// the next send. A busy inbound path can therefore defer outbound keepalives indefinitely.
    /// Only received data arms the separate reactive keepalive.
    ///
    /// If the session has expired, a due keepalive starts a handshake. Intervals above
    /// 65535 seconds are capped at 65535 seconds.
    pub persistent_keepalive_interval: Option<std::time::Duration>,

    /// Whether the node uses IPv6 on the **underlay** (the host's network, outside the tunnel), and
    /// whether the userspace netstack uses the node's tailnet IPv6 address. Defaults to `false`.
    ///
    /// When `false`, the node binds `0.0.0.0` only and refuses IPv6 candidates and STUN. In netstack
    /// mode it then also has no tailnet IPv6 address, and MagicDNS answers AAAA queries with no
    /// data. This default is for exit nodes and proxies, where IPv6 is off everywhere so that no
    /// traffic can bypass the tunnel.
    ///
    /// **In TUN mode, IPv6 inside the tunnel does not depend on this flag.** The interface gets the
    /// node's tailnet IPv6 address and the IPv6 routes, as with Go's `tailscaled`, and that traffic
    /// is encrypted and carried over whichever underlay the node uses. To keep IPv6 off the
    /// interface, turn it off in the kernel, which Linux allows for one interface.
    ///
    /// The flag has no effect on what an exit node or a subnet router sends for its peers: that uses
    /// IPv6 when the host has it. On a host with IPv6 disabled in the kernel, the dual-stack bind fails and the
    /// node stays on IPv4.
    pub enable_ipv6: bool,

    /// Watch Linux, macOS or Windows network changes. Defaults to `false`. In TUN mode on Windows
    /// the monitor always runs, whatever this says. Minor changes
    /// refresh endpoints, while major changes with a usable route rebind the socket
    /// and recheck connectivity. Poll if the OS notification source fails.
    ///
    /// Enabling this without the `network-monitor` feature fails at startup.
    /// On unsupported platforms the monitor logs a warning and remains inactive.
    /// With no monitor running, no monitor tasks or sockets are created. Embedders
    /// can always call [`Device::rebind`](crate::Device::rebind) directly.
    pub network_monitor: bool,

    /// The fixed UDP port magicsock binds for WireGuard + disco, or `None` for an OS-chosen
    /// ephemeral port (Go `tailscaled --port`; Go's `ListenPort`). Defaults to `None`.
    ///
    /// `None` (the default) preserves the historical behavior: the underlay socket binds `0.0.0.0:0`
    /// and the OS picks an ephemeral port (Go's port `0`). `Some(p)` pins the bind to port `p` so the
    /// node's UDP endpoint is stable across restarts — what an operator behind a fixed-pinhole
    /// firewall needs (Go's daemon defaults this to `41641`, but the engine default stays `None` to
    /// keep today's behavior). If `p` is already taken at startup the bind **falls back to an
    /// ephemeral port** rather than failing bring-up (mirroring magicsock's rebind fallback): a port
    /// collision must not take the node down. A later [`Device::rebind`](crate::Device::rebind)
    /// tries `p` first and then the port that is currently bound, so a successful pin carries across
    /// rebinds, and a node that had to use another port gets `p` once it is free.
    /// While control's `randomize-client-port` attribute is on, the node uses a random port instead,
    /// as in Go.
    ///
    /// Governs **only** the bound port — never the bind family: the IPv4-only-by-default,
    /// fail-closed underlay posture (`enable_ipv6` alone widens the family) is unchanged.
    pub wireguard_listen_port: Option<u16>,

    /// Turn the NAT port mapper off (Go `magicsock.Options.DisablePortMapper`). Defaults to
    /// `false`: like Go, the node asks the LAN gateway for an inbound UDP mapping with NAT-PMP or
    /// PCP, so peers behind a hard NAT can reach it directly. With `true` (or
    /// `TS_DISABLE_PORTMAPPER` set in the environment) no client, driver or socket exists and no
    /// port-mapping NetInfo is sent. Builds without the `portmapper` feature never map.
    ///
    /// A port-mapped endpoint exposes the host's public address to tailnet peers, as STUN
    /// endpoints do; a proxy-egress (`exit_proxy`) deployment may want it off.
    pub disable_port_mapper: bool,

    /// The port mapper's options: a validated gateway override, whether to advertise a non-public
    /// external address (default yes, Go), and whether to renew while idle (default no, Go).
    pub port_mapper: PortMapperOptions,

    /// How this node's **application** overlay data path is realized.
    ///
    /// Defaults to [`TransportMode::Netstack`](ts_control::TransportMode::Netstack), the userspace
    /// smoltcp netstack used by the fork's primary unprivileged proxy / exit-node deployment.
    /// [`TransportMode::Tun`](ts_control::TransportMode::Tun) instead routes the node's overlay
    /// packets through a real kernel TUN interface (for embedders that want the host OS networking
    /// stack to see the tailnet directly); it requires privileges (root / `CAP_NET_ADMIN`) and a
    /// platform with TUN support. This governs only the application data path — never the
    /// exit-node / forwarder egress path, which keeps its own userspace netstack.
    pub transport_mode: ts_control::TransportMode,

    /// Linux TUN firewall preferences. Management defaults to off and is
    /// ignored on other platforms and on the userspace netstack. Change
    /// these live with [`Device::set_linux_netfilter`](crate::Device::set_linux_netfilter).
    pub linux_netfilter: ts_control::LinuxNetfilter,

    /// UDP port for the peer-relay server to bind (`ipn.Prefs.RelayServerPort`, Go
    /// `tailscale set --relay-server-port`). `None` (default) disables the relay server; `Some(0)`
    /// picks a random unused port; `Some(port)` binds that port. Setting `Some(_)` also sets
    /// `HostInfo.PeerRelay = true`. Runtime-settable via
    /// [`Device::set_relay_server_port`](crate::Device::set_relay_server_port).
    ///
    /// IPv6 relay listening is enabled only when [`enable_ipv6`](Config::enable_ipv6) is `true`,
    /// and dynamic STUN discovery is IPv4-only (there is no IPv6 STUN; IPv6 candidates come from
    /// local interface addresses and
    /// [`relay_server_static_endpoints`](Config::relay_server_static_endpoints)).
    pub relay_server_port: Option<u16>,

    /// Static `ip:port` candidate endpoints advertised by the peer-relay server alongside
    /// dynamically discovered candidates (`ipn.Prefs.RelayServerStaticEndpoints`, Go
    /// `tailscale set --relay-server-static-endpoints`). Only relevant when
    /// [`relay_server_port`](Config::relay_server_port) is `Some`. Runtime-settable via
    /// [`Device::set_relay_server_static_endpoints`](crate::Device::set_relay_server_static_endpoints).
    pub relay_server_static_endpoints: Vec<core::net::SocketAddr>,

    /// Whether to ask control to wire this node up server-side for Tailscale Funnel, even when no
    /// Funnel endpoint is currently active (Go `tsnet`'s "would like to be wired up for Funnel"
    /// signal, `HostInfo.WireIngress`, capver 113).
    ///
    /// When `true`, registration and map requests set `HostInfo.WireIngress` while no Funnel
    /// listener is active, so control provisions the DNS / ingress records a Funnel node needs and a
    /// later [`Device::listen_funnel`](crate::Device::listen_funnel) works immediately. While one is
    /// active, `HostInfo.IngressEnabled` is sent instead, as in Go
    /// (`ipn/ipnlocal/serve.go:1893-1913`). Defaults to `false` (fail-closed): a node requests
    /// Funnel wiring only when explicitly opted in. This flag alone does not make Funnel live.
    pub wire_ingress: bool,

    /// VIP services this node advertises that it **hosts** (`svc:<dns-label>` names), the advertise
    /// side of Tailscale VIP services (Go `tsnet`'s `Hostinfo.ServicesHash` + c2n
    /// `GET /vip-services`).
    ///
    /// Each entry is a full `svc:`-prefixed name. The valid names (each validated as a well-formed
    /// `svc:<dns-label>`; malformed names are dropped and logged) are hashed into
    /// `HostInfo.ServicesHash` on registration and every map request, and reported when control
    /// fetches the hosted-service list via the c2n `/vip-services` endpoint. Defaults to empty:
    /// advertise nothing (the hash is `""`, behavior unchanged). Actually *hosting* a service still
    /// requires control to assign it a VIP and the node to be tagged.
    pub advertise_services: Vec<String>,

    /// Whether to advertise this node as a subnet-mode **app connector**
    /// (`tailscale set --advertise-connector`, Go `Prefs.AppConnector.Advertise`). Defaults to
    /// `false`.
    ///
    /// Requires [`peerapi_port`](Self::peerapi_port), because the connector learns from the DNS
    /// queries that peers send to the PeerAPI. It advertises IPv4 only; IPv6 routes and answers are
    /// skipped. Setting this to `true` with `peerapi_port: None` is rejected by [`Config::validate`] and
    /// [`Device::new`](crate::Device::new) with
    /// [`Error::InvalidConfig`](crate::Error::InvalidConfig)`(`[`ConfigError::AppConnectorUnsupported`](crate::ConfigError::AppConnectorUnsupported)`)`.
    ///
    /// Only subnet-mode (`"mode": ""` or `"subnet"`) app connectors are supported; conn25
    /// (`"mode": "magicip"`) apps are skipped (Go `tsnet` omits `feature/conn25` too).
    ///
    /// The connector resolves the names that peers ask for with [`exit_node_dns`](Self::exit_node_dns),
    /// else with the first nameserver in this host's `/etc/resolv.conf`, else with the tailnet's
    /// resolvers. Windows has no `resolv.conf`, so set `exit_node_dns` there. Behind an exit proxy
    /// only the tailnet's resolvers are used.
    ///
    /// **Ports.** This setting opens no port. Peers reach an app only on the ports in
    /// [`forward_tcp_ports`](Self::forward_tcp_ports) and
    /// [`forward_udp_ports`](Self::forward_udp_ports), or on every port with
    /// [`forward_all_ports`](Self::forward_all_ports). All three are off by default, and the node
    /// then advertises routes that carry nothing. For web apps, set `forward_tcp_ports` to 80 and
    /// 443 and, for HTTP/3, `forward_udp_ports` to 443.
    ///
    /// Learned addresses can be seeded from disk on restart via
    /// [`app_connector_initial_routes`](Self::app_connector_initial_routes) and observed via
    /// [`Device::watch_app_connector_routes`](crate::Device::watch_app_connector_routes).
    pub advertise_app_connector: bool,

    /// Persisted App Connector routes loaded from disk to seed this node on restart (Go
    /// `appc.Config.RouteInfo`). Ignored when [`advertise_app_connector`](Self::advertise_app_connector)
    /// is `false`.
    pub app_connector_initial_routes: Option<ts_control::AppConnectorRouteInfo>,

    /// The tailnet this node should join (Go `ipn.Prefs.Tailnet`). It is a tailnet name or ID, or
    /// several with commas between them. Control then recommends that tailnet at login. With
    /// `required:` in front, it must refuse a login to any other one.
    ///
    /// The value goes to control as it is, with every registration, so set it before the node
    /// starts. The node itself does not compare it with the tailnet it is in;
    /// `tsnet::Server::tailnet` does. Defaults to `None`, which sends nothing.
    pub tailnet: Option<String>,

    /// What the program says about itself to control: how it is packaged and whether it can update
    /// itself. The default is a program that embeds this library, as with Go's `tsnet`. A daemon
    /// changes it.
    pub program: ts_control::ProgramInfo,

    /// Whether this node opts in to admin-console-triggered auto-updates
    /// (`tailscale set --auto-update`, Go `Prefs.AutoUpdate.Apply`). Defaults to `None`.
    ///
    /// The node tells control about it only if the program can update itself
    /// ([`ProgramInfo::can_update`](crate::ProgramInfo::can_update)): this library has no updater. The
    /// preference keeps Go's three states; only `Some(true)` allows updates.
    pub auto_update_apply: Option<bool>,

    /// Whether a background updater should *check* for available updates (Go `Prefs.AutoUpdate.Check`).
    /// Defaults to `false`.
    ///
    /// When `true`, [`Status::client_version`](crate::Status::client_version) has the version control
    /// offers, and [`Device::health`](crate::Device::health) warns when it is newer than this one,
    /// as in Go (`ipn/ipnlocal/local.go:1566-1568`, `health/health.go:1271-1289`). Nothing here
    /// installs an update. The host info does not carry it, but control can read it with the node's
    /// other preferences (c2n `/debug/prefs`).
    /// [`Device::set_auto_update_check`](crate::Device::set_auto_update_check) changes it on a
    /// running device; each start takes this value again. Go's default is `true`.
    ///
    /// Both compare versions of Tailscale: this one is the version that the node reports to control,
    /// not the version of your program, as for a Go `tsnet` program (`health/health.go:1079`). Leave
    /// this off in a program with its own releases.
    pub auto_update_check: bool,

    /// The OS username permitted to operate this node over a local management API
    /// (`tailscale set --operator`, Go `Prefs.OperatorUser`). Defaults to `None`.
    ///
    /// **Carried pref only — the engine never acts on it and it is never sent to control.** In Go this
    /// is purely a daemon-side LocalAPI authorization check (which Unix uid may drive the daemon
    /// without root); it never touches the control protocol. This fork is a pure engine with no local
    /// API to gate, so the value is stored and threaded through to [`ts_control::Config`] solely for a
    /// downstream daemon that exposes a local API to consult. Faithful mirror of tsnet pref state.
    pub operator_user: Option<String>,

    /// A local display label for this node's login profile (Go `Prefs.ProfileName`, set via
    /// `tailscale switch` / profile management). Defaults to `None`.
    ///
    /// **Carried pref only — the engine never acts on it and it is never sent to control.** In Go this
    /// is a client-local cosmetic name for the login profile; it is never advertised in `Hostinfo`
    /// (distinct from the [`requested_hostname`](Config::requested_hostname) the node requests). The
    /// value is stored and threaded through to [`ts_control::Config`] solely for a downstream daemon's
    /// profile UI. Faithful mirror of tsnet pref state.
    pub node_nickname: Option<String>,

    /// Whether device-posture identity collection is enabled (`tailscale set --posture-checking`,
    /// Go `Prefs.PostureChecking`). Defaults to `false`.
    ///
    /// **Carried pref only — the engine never acts on it and it is never sent to control.** There is
    /// deliberately **no `Hostinfo.PostureChecking` field** to wire it to: posture is a
    /// control-to-node (c2n) *pull* mechanism — control requests posture attributes (serial numbers,
    /// etc.) from the node on demand — which this fork does not implement. With no c2n posture
    /// responder, control simply never pulls posture identity, byte-for-byte identical to the
    /// posture-disabled case, so storing the pref is the faithful mirror. The value is threaded through
    /// to [`ts_control::Config`] for a downstream daemon that implements the c2n posture endpoint.
    pub posture_checking: bool,

    /// Whether this node runs a local web client (`tailscale set --webclient`,
    /// Go `Prefs.RunWebClient`). Defaults to `false`.
    ///
    /// **Carried pref only — the engine never acts on it and it is never sent to control.** In Go this
    /// gates a daemon-hosted local web-client HTTP server (the device-management web UI on
    /// `100.x:5252`); it is a separate subsystem, not advertised in `Hostinfo`. This fork has no
    /// web-client server, so the value is stored and threaded through to [`ts_control::Config`] solely
    /// for a downstream daemon that does. Faithful mirror of tsnet pref state.
    pub run_web_client: bool,

    /// Whether the local LAN stays directly reachable while this node uses an exit node
    /// (`tailscale set --exit-node-allow-lan-access`, Go `Prefs.ExitNodeAllowLANAccess`). Defaults to
    /// `false`.
    ///
    /// In TUN mode, `false` routes the LAN subnets into the tunnel with the rest of the traffic,
    /// and `true` keeps them on the local network. In netstack mode there are no host routes to
    /// change. It is never sent to control. Change it at runtime with
    /// [`Device::set_exit_node_allow_lan_access`](crate::Device::set_exit_node_allow_lan_access).
    pub exit_node_allow_lan_access: bool,

    /// Whether the control plane may invoke this node's LocalAPI through the c2n
    /// `/remoteapi/localapi/*` proxy (Go `Prefs.RemoteConfig`, `feature/remoteconfig`). Defaults to
    /// `false`.
    ///
    /// Tailscale's default posture is per-feature *double* opt-in: the tailnet admin can ask for
    /// something server-side, but the local machine owner still consents to each individual setting.
    /// This pref is upstream's one deliberate exception — a single client-side "I trust the tailnet
    /// admin" switch. While it is `true`, control may invoke any LocalAPI endpoint this node serves
    /// with no further local consent. Appropriate when the tailnet admin owns the machine (a
    /// corporate fleet device); **not** appropriate on a personal or BYOD device.
    ///
    /// Only meaningful when this node actually serves a LocalAPI — in this fork that is the
    /// `tsnet` facade, which installs its in-process LocalAPI as the proxy target
    /// when it builds the device. A bare [`Device`](crate::Device) has no LocalAPI, so the c2n prefix
    /// route does not exist for it and the path takes the responder's `unknown c2n path` `400`
    /// regardless of this pref (matching an upstream build with the `remoteconfig` feature omitted).
    ///
    /// The node advertises `Hostinfo.RemoteConfig` to control (capability version 142) only while
    /// this pref is on **and** the installed LocalAPI declares
    /// [`supports_remote_config`](ts_control::LocalApi::supports_remote_config). Neither a bare
    /// `Device` nor the `tsnet` facade (whose LocalAPI serves only `/localapi/v0/status`) claims
    /// it, as Go's `tsnet` does not.
    pub remote_config: bool,

    /// This node's LocalAPI, for control's c2n `/remoteapi/localapi/*` proxy to dispatch into
    /// (Go `localapi.NewHandler(...)` inside `handleC2NRemoteAPI`).
    ///
    /// `None` — the default — leaves the c2n prefix route unregistered, so `/remoteapi/localapi/*`
    /// takes the `unknown c2n path` `400`. The `tsnet` facade sets this to its
    /// in-process LocalAPI when it builds the device; set it directly only to expose a LocalAPI of
    /// your own. Requests reaching it are gated solely by
    /// [`remote_config`](Config::remote_config).
    pub c2n_local_api: Option<std::sync::Arc<dyn ts_control::LocalApi>>,

    /// Filesystem directory that received Taildrop files land in, or `None` to disable Taildrop
    /// (the default, fail-closed).
    ///
    /// When `Some(dir)` **and** a peerAPI port is configured (Taildrop is served on the shared
    /// peerAPI listener, so it needs the same bind), the runtime serves the Taildrop peerAPI route
    /// `PUT /v0/put/<name>` and writes incoming files under `dir` (created if absent). When `None`,
    /// no Taildrop server is run and a peer's `PUT` is refused (`403`). The embedder consumes
    /// received files via the [`Device::taildrop_waiting_files`](crate::Device::taildrop_waiting_files)
    /// / [`taildrop_open_file`](crate::Device::taildrop_open_file) /
    /// [`taildrop_delete_file`](crate::Device::taildrop_delete_file) methods.
    pub taildrop_dir: Option<std::path::PathBuf>,

    /// Directory the installed network map is cached in, or `None` (the default) to never persist
    /// one — the cold-start netmap cache (Go `nodecap.CacheNetworkMaps`, capability version 135).
    ///
    /// A configured directory only makes caching *possible*. Nothing is written unless control also
    /// grants this node the `cache-network-maps` node attribute and withholds
    /// `disable-cache-network-maps`, and a later netmap that withdraws the grant deletes what was
    /// cached. When a cache is present at start-up it is replayed onto the netmap bus before control
    /// answers the first map poll, so peer connectivity can start coming up sooner; control's own
    /// netmap replaces it moments later.
    ///
    /// The cached frame carries the tailnet's peer list (with public keys and endpoints), the DNS
    /// configuration and the packet filter, so the directory is created `0700` and the file `0600`
    /// on Unix. On Windows only the current user, SYSTEM and Administrators can reach them. A folder
    /// that others can reach is made private if it holds only files of the cache. Else, and on a drive
    /// without access lists, the node starts without the cache, and the log has a warning.
    /// `tsnet::Server::dir` fills this in as `<dir>/netmap-cache`.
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
    /// kind of key, it stays as it is, and no certificate is ordered. If `PersistState::acme_account_key` has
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
    /// `tsnet::Server` sets this to `certs` in its state directory.
    pub cert_dir: Option<std::path::PathBuf>,

    /// Pre-auth key for non-interactive registration (Go `tsnet.Server.AuthKey`). When set, used as
    /// the registration auth key. If it is an OAuth client secret (prefix `tskey-client-`) and the
    /// `identity-federation` feature is enabled, it is exchanged for an auth key before registration.
    /// Falls back to `TS_AUTHKEY`, then `TS_AUTH_KEY` (see [`auth_key_from_env`]). Defaults to `None`.
    pub auth_key: Option<String>,

    /// OAuth client ID for workload-identity federation (Go `tsnet.Server.ClientID`). SaaS-only;
    /// requires the `identity-federation` feature. With [`id_token`](Config::id_token) or
    /// [`audience`](Config::audience), the node exchanges an IdP-issued OIDC token for a Tailscale
    /// auth key. Defaults to `None` (`TS_CLIENT_ID` env fallback).
    pub client_id: Option<String>,

    /// OAuth client secret used to mint auth keys via OAuth (Go `tsnet.Server.ClientSecret`).
    /// SaaS-only; requires the `identity-federation` feature. Defaults to `None` (`TS_CLIENT_SECRET`).
    ///
    /// Used only when [`auth_key`](Config::auth_key) is empty. A value that does not start with
    /// `tskey-client-` is used unchanged as the auth key, as in Go. In both cases a non-empty value
    /// takes precedence over [`client_id`](Config::client_id), so no workload-identity exchange runs.
    ///
    /// Treat as **fully operator-trusted input**: a `tskey-client-…?baseURL=…` secret redirects the
    /// credential exchange to that host, so a hostile value would exfiltrate the secret and the
    /// minted auth key. Never source it from a less-trusted origin.
    pub client_secret: Option<String>,

    /// IdP-issued OIDC ID token to exchange with control for an auth key via workload-identity
    /// federation (Go `tsnet.Server.IDToken`). SaaS-only; requires the `identity-federation` feature
    /// and [`client_id`](Config::client_id). Mutually exclusive with [`audience`](Config::audience).
    /// Defaults to `None` (`TS_ID_TOKEN`).
    pub id_token: Option<String>,

    /// Audience for requesting an OIDC ID token from the ambient workload identity (GitHub Actions /
    /// GCP / AWS), to exchange for an auth key via workload-identity federation (Go
    /// `tsnet.Server.Audience`). SaaS-only; requires the `identity-federation` feature +
    /// [`client_id`](Config::client_id). Mutually exclusive with [`id_token`](Config::id_token).
    /// Defaults to `None` (`TS_AUDIENCE`).
    pub audience: Option<String>,

    /// Maximum number of attempts to acquire an OAuth or workload-identity-federation token
    /// (`up --auth-exchange-attempts`, Go `cmd/tailscale/cli/up.go:107`). Values `> 1` retry
    /// token exchange on transient errors (HTTP 5xx or per-attempt deadline exceeded) with
    /// quadratic backoff (`min(n² s, 30 s)` with 0.5–1.5x jitter); values `<= 1` make a single
    /// attempt. Defaults to `1`. Requires the `identity-federation` feature.
    pub auth_exchange_attempts: u32,
}

impl Config {
    /// Create a new config with its [`key_state`](Config::key_state) populated from the specified key file and using
    /// default options for other configuration.
    ///
    /// See [`load_key_file`] for more details and an alternative with more options for reading
    /// the key file.
    pub async fn default_with_key_file(p: impl AsRef<Path>) -> Result<Self, crate::Error> {
        Ok(Config {
            key_state: load_key_file(p, Default::default()).await?,
            ..Default::default()
        })
    }

    /// Run the application overlay over a real kernel **TUN** interface instead of the default
    /// userspace netstack — a builder shortcut for setting
    /// [`transport_mode`](Config::transport_mode) to
    /// [`TransportMode::Tun`](ts_control::TransportMode::Tun).
    ///
    /// `name` is the desired interface name (`None` takes the platform default: `tailscale0` on
    /// Linux, `Tailscale` on Windows, the next free `utunN` on macOS); `mtu` is the interface MTU
    /// (`None` uses the transport default; Tailscale's overlay MTU is 1280).
    /// TUN mode requires root / `CAP_NET_ADMIN` and the engine's `tun` feature to be enabled.
    /// Chainable: `Config::default().use_tun(Some("tailscale0".into()), None)`.
    #[must_use]
    pub fn use_tun(mut self, name: Option<String>, mtu: Option<u16>) -> Self {
        self.transport_mode = ts_control::TransportMode::Tun(ts_control::TunConfig { name, mtu });
        self
    }

    /// Construct a default config, setting certain fields from environment variables.
    ///
    /// The fields are only set if the corresponding environment variable is present, using
    /// the default value otherwise.
    ///
    /// Loads:
    ///
    /// - `control_server_url` from `TS_CONTROL_URL`
    /// - `requested_hostname` from `TS_HOSTNAME`
    /// - `auth_key` from `TS_AUTHKEY`, falling back to `TS_AUTH_KEY`
    /// - `client_id` from `TS_CLIENT_ID`
    /// - `client_secret` from `TS_CLIENT_SECRET`
    /// - `id_token` from `TS_ID_TOKEN`
    /// - `audience` from `TS_AUDIENCE`
    ///
    /// Empty environment variables are treated as unset, matching Go's `tsnet/tsnet.go:795-838`.
    pub fn default_from_env() -> Config {
        let mut config = Config::default();

        if let Some(u) = non_empty_env(CONTROL_URL_VAR) {
            match u.parse() {
                Ok(u) => config.control_server_url = u,
                Err(e) => {
                    tracing::error!(error = %e, "parsing {CONTROL_URL_VAR} (fall back to default value)");
                }
            }
        }

        config.requested_hostname = non_empty_env(HOSTNAME_VAR);

        if let Some(auth_key) = auth_key_from_env() {
            config.auth_key = Some(auth_key);
        }
        if let Some(client_id) = non_empty_env(CLIENT_ID_VAR) {
            config.client_id = Some(client_id);
        }
        if let Some(client_secret) = non_empty_env(CLIENT_SECRET_VAR) {
            config.client_secret = Some(client_secret);
        }
        if let Some(id_token) = non_empty_env(ID_TOKEN_VAR) {
            config.id_token = Some(id_token);
        }
        if let Some(audience) = non_empty_env(AUDIENCE_VAR) {
            config.audience = Some(audience);
        }

        config
    }

    /// Rotate this config's node key in place for an embedder-driven re-registration, mirroring Go's
    /// `regen` flow: the current node key is recorded as the old key and a fresh node key is
    /// generated. Re-create the [`Device`](crate::Device) from this config to perform the rotation;
    /// the next registration sends the prior key as `OldNodeKey` for key continuity.
    ///
    /// A device that starts with an expired key does this by itself, so it does not need this call.
    ///
    /// Reactive and embedder-driven by design (you decide when to rotate, e.g. after observing
    /// [`Device::self_key_expired`](crate::Device::self_key_expired) flip, or on a policy of your
    /// own). This fork does not auto-rotate before expiry — neither does Go, which treats key expiry
    /// as a deliberate periodic re-authentication checkpoint. Rotation still requires a valid auth
    /// key, exactly like a fresh registration.
    pub fn rotate_node_key(&mut self) {
        self.key_state.rotate_node_key();
    }

    /// Validate this configuration before connecting to control.
    ///
    /// Delegates to [`ts_control::Config::validate`], rejecting unsupported combinations (such as
    /// [`advertise_app_connector`](Self::advertise_app_connector) `= true` without
    /// [`peerapi_port`](Self::peerapi_port)) before any request is sent to control.
    pub fn validate(&self) -> Result<(), ts_control::ConfigError> {
        ts_control::Config::from(self).validate()
    }
}

/// Load an auth key from `TS_AUTHKEY`, falling back to `TS_AUTH_KEY` (Go `tsnet/tsnet.go:799-802`).
///
/// Empty values are treated as unset.
pub fn auth_key_from_env() -> Option<String> {
    non_empty_env(AUTHKEY_PRIMARY_VAR).or_else(|| non_empty_env(AUTHKEY_VAR))
}

/// Load key state from a path on the filesystem, or create a file with a new key state if
/// one doesn't exist.
///
/// The `bad_format` argument allows you to specify whether an existing file should be
/// overwritten if the contents can't be parsed.
pub async fn load_key_file(
    p: impl AsRef<Path>,
    bad_format: BadFormatBehavior,
) -> Result<PersistState, crate::Error> {
    load_key_file_guarded(p.as_ref(), bad_format, None).await
}

async fn load_key_file_guarded(
    p: &Path,
    bad_format: BadFormatBehavior,
    guard: Option<std::sync::Arc<KeyFileLeaseGuard>>,
) -> Result<PersistState, crate::Error> {
    tracing::trace!(key_file = %p.display(), "loading key file");

    let key_file = load_or_init::<KeyFile>(
        p,
        Default::default,
        |x| match x {
            #[allow(deprecated)]
            KeyFile::Old(old) => Some(KeyFile::New(KeyFileNew {
                key_state: PersistState::from(&old.key_state),
                node_key_held: false,
            })),
            _ => None,
        },
        bad_format,
        guard,
    )
    .await?;
    Ok(key_file.key_state())
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum KeyFile {
    #[deprecated]
    Old(KeyFileOld),
    New(KeyFileNew),
}

impl KeyFile {
    #[allow(deprecated)]
    pub fn key_state(&self) -> PersistState {
        match self {
            Self::Old(old) => (&old.key_state).into(),
            Self::New(new) => new.key_state.clone(),
        }
    }
}

impl Default for KeyFile {
    fn default() -> Self {
        KeyFile::New(KeyFileNew::default())
    }
}

impl serde::Serialize for KeyFile {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        KeyFileNew {
            key_state: self.key_state(),
            node_key_held: false,
        }
        .serialize(serializer)
    }
}

#[derive(serde::Deserialize, serde::Serialize, Default)]
struct KeyFileNew {
    key_state: PersistState,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    node_key_held: bool,
}

#[derive(serde::Deserialize)]
struct KeyFileOld {
    key_state: NodeState,
}

impl From<&Config> for ts_control::Config {
    fn from(value: &Config) -> ts_control::Config {
        ts_control::Config {
            client_name: value.client_name.clone(),
            hostname: value.requested_hostname.clone(),
            server_url: value.control_server_url.clone(),
            tags: value.requested_tags.clone(),
            ephemeral: value.ephemeral,
            reauth_on_expiry: value.reauth_on_expiry,
            accept_routes: value.accept_routes,
            accept_dns: value.accept_dns,
            exit_node: value.exit_node.clone(),
            advertise_routes: value.advertise_routes.clone(),
            advertise_exit_node: value.advertise_exit_node,
            forward_tcp_ports: value.forward_tcp_ports.clone(),
            forward_udp_ports: value.forward_udp_ports.clone(),
            forward_all_ports: value.forward_all_ports,
            forward_exit_egress: value.forward_exit_egress,
            block_incoming: value.block_incoming,
            exit_proxy: value.exit_proxy.clone(),
            exit_node_dns: value.exit_node_dns,
            tcp_receive_buffer_size: value.tcp_receive_buffer_size,
            tcp_buffer_size: value.tcp_buffer_size,
            forward_memory: value.forward_memory,
            persistent_keepalive_interval: value.persistent_keepalive_interval,
            peerapi_port: value.peerapi_port,
            taildrop_dir: value.taildrop_dir.clone(),
            netmap_cache_dir: value.netmap_cache_dir.clone(),
            cert_dir: value.cert_dir.clone(),
            enable_ipv6: value.enable_ipv6,
            network_monitor: value.network_monitor,
            wireguard_listen_port: value.wireguard_listen_port,
            disable_port_mapper: value.disable_port_mapper,
            port_mapper: value.port_mapper.clone(),
            transport_mode: value.transport_mode.clone(),
            linux_netfilter: value.linux_netfilter,
            relay_server_port: value.relay_server_port,
            relay_server_static_endpoints: value.relay_server_static_endpoints.clone(),
            wire_ingress: value.wire_ingress,
            // A fresh runtime-local flag (default `false`): the runtime flips it when
            // `Device::listen_funnel` starts a listener. Not derived from the embedder config.
            ingress_active: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            advertise_services: value.advertise_services.clone(),
            hosted_services: std::sync::Arc::new(ts_control::HostedServices::new()),
            ssh_servers: Default::default(),
            advertise_app_connector: value.advertise_app_connector,
            app_connector_initial_routes: value.app_connector_initial_routes.clone(),
            tailnet: value.tailnet.clone(),
            program: value.program.clone(),
            auto_update_apply: value.auto_update_apply,
            auto_update_check: value.auto_update_check,
            operator_user: value.operator_user.clone(),
            node_nickname: value.node_nickname.clone(),
            posture_checking: value.posture_checking,
            run_web_client: value.run_web_client,
            exit_node_allow_lan_access: value.exit_node_allow_lan_access,
            allow_http_key_fetch: value.allow_http_key_fetch,
            remote_config: value.remote_config,
            local_api: value.c2n_local_api.clone(),
            pinger: None,
            cert_cache: None,
            c2n_state: None,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            key_state: Default::default(),
            client_name: None,
            control_server_url: ts_control::DEFAULT_CONTROL_SERVER.clone(),
            allow_http_key_fetch: false,
            requested_hostname: None,
            requested_tags: vec![],
            ephemeral: true,
            reauth_on_expiry: false,
            accept_routes: false,
            accept_dns: true,
            exit_node: None,
            advertise_routes: vec![],
            advertise_exit_node: false,
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            tcp_receive_buffer_size: None,
            tcp_buffer_size: None,
            forward_memory: None,
            persistent_keepalive_interval: None,
            enable_ipv6: false,
            network_monitor: false,
            wireguard_listen_port: None,
            disable_port_mapper: false,
            port_mapper: ts_control::PortMapperOptions::default(),
            transport_mode: ts_control::TransportMode::default(),
            linux_netfilter: ts_control::LinuxNetfilter::default(),
            relay_server_port: None,
            relay_server_static_endpoints: vec![],
            wire_ingress: false,
            advertise_services: vec![],
            advertise_app_connector: false,
            app_connector_initial_routes: None,
            tailnet: None,
            program: ts_control::ProgramInfo::default(),
            auto_update_apply: None,
            auto_update_check: false,
            operator_user: None,
            node_nickname: None,
            posture_checking: false,
            run_web_client: false,
            exit_node_allow_lan_access: false,
            remote_config: false,
            c2n_local_api: None,
            taildrop_dir: None,
            netmap_cache_dir: None,
            cert_dir: None,
            auth_key: None,
            client_id: None,
            client_secret: None,
            id_token: None,
            audience: None,
            auth_exchange_attempts: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The `From<&Config> for ts_control::Config` impl hand-copies every field, so it silently
    // drops any field a future edit forgets to add. These tests assert each dataplane field
    // crosses the boundary, with special attention to the anti-leak ones (`forward_exit_egress`,
    // `exit_proxy`) whose loss would change egress behavior.
    #[tokio::test]
    async fn from_config_threads_all_dataplane_fields() {
        let cfg = Config {
            linux_netfilter: crate::LinuxNetfilter {
                mode: crate::NetfilterMode::NoDivert,
                snat_subnet_routes: false,
                stateful_filtering: true,
            },
            accept_routes: true,
            // Set to the non-default (`false`) so its crossing is observable (default is `true`).
            accept_dns: false,
            advertise_exit_node: true,
            forward_all_ports: true,
            forward_exit_egress: true,
            forward_tcp_ports: vec![80, 443],
            forward_udp_ports: vec![53],
            tcp_receive_buffer_size: Some(1024 * 512),
            tcp_buffer_size: Some(1024 * 128),
            forward_memory: Some(1 << 30),
            persistent_keepalive_interval: Some(std::time::Duration::from_secs(17)),
            enable_ipv6: true,
            network_monitor: true,
            wireguard_listen_port: Some(41641),
            disable_port_mapper: true,
            port_mapper: ts_control::PortMapperOptions {
                gateway_override: Some(("192.168.1.1".parse().unwrap(), None)),
                advertise_nonpublic_external: false,
                renew_while_idle: true,
            },
            wire_ingress: true,
            transport_mode: ts_control::TransportMode::Tun(ts_control::TunConfig {
                name: Some("tailscale0".to_owned()),
                mtu: Some(1280),
            }),
            advertise_routes: vec!["10.0.0.0/24".parse().unwrap()],
            requested_tags: vec!["tag:exit".to_owned()],
            advertise_services: vec!["svc:samba".to_owned()],
            advertise_app_connector: true,
            tailnet: Some("required:tn1".to_owned()),
            program: ts_control::ProgramInfo {
                package: "container".to_owned(),
                can_update: true,
                state_encrypted: Some(true),
            },
            auto_update_apply: Some(true),
            auto_update_check: true,
            operator_user: Some("alice".to_owned()),
            node_nickname: Some("laptop".to_owned()),
            posture_checking: true,
            run_web_client: true,
            exit_node_allow_lan_access: true,
            remote_config: true,
            c2n_local_api: Some(std::sync::Arc::new(NoRoutesLocalApi)),
            ephemeral: false,
            exit_proxy: Some(ExitProxyConfig {
                addr: "198.51.100.9:8080".parse().unwrap(),
                scheme: ts_control::ExitProxyScheme::Socks5,
                auth: Some(("u".to_owned(), "p".to_owned())),
            }),
            taildrop_dir: Some(std::path::PathBuf::from("/var/lib/taildrop")),
            ..Default::default()
        };

        let control: ts_control::Config = (&cfg).into();

        assert_eq!(control.linux_netfilter, cfg.linux_netfilter);
        assert!(control.accept_routes);
        assert!(
            !control.accept_dns,
            "accept_dns crosses the boundary (set false)"
        );
        assert!(control.advertise_exit_node);
        assert!(control.forward_all_ports);
        assert!(control.forward_exit_egress);
        assert!(!control.ephemeral);
        assert_eq!(control.forward_tcp_ports, vec![80, 443]);
        assert_eq!(control.forward_udp_ports, vec![53]);
        assert_eq!(control.tcp_receive_buffer_size, Some(1024 * 512));
        assert_eq!(control.tcp_buffer_size, Some(1024 * 128));
        assert_eq!(control.forward_memory, Some(1 << 30));
        assert_eq!(
            control.persistent_keepalive_interval,
            Some(std::time::Duration::from_secs(17))
        );
        assert_eq!(control.tags, vec!["tag:exit".to_owned()]);
        let proxy = control.exit_proxy.expect("exit_proxy crosses the boundary");
        assert_eq!(proxy.addr, "198.51.100.9:8080".parse().unwrap());
        assert_eq!(proxy.scheme, ts_control::ExitProxyScheme::Socks5);
        assert_eq!(proxy.auth, Some(("u".to_owned(), "p".to_owned())));
        assert!(control.enable_ipv6);
        assert!(
            control.network_monitor,
            "network_monitor crosses the boundary (set true)"
        );
        assert_eq!(
            control.wireguard_listen_port,
            Some(41641),
            "wireguard_listen_port crosses the boundary"
        );
        assert!(control.disable_port_mapper, "disable_port_mapper crosses");
        assert!(control.port_mapper.renew_while_idle);
        assert!(!control.port_mapper.advertise_nonpublic_external);
        assert!(control.port_mapper.gateway_override.is_some());
        assert!(control.wire_ingress);
        assert_eq!(control.advertise_services, vec!["svc:samba".to_owned()]);
        assert_eq!(
            control.taildrop_dir,
            Some(std::path::PathBuf::from("/var/lib/taildrop"))
        );
        assert_eq!(
            control.transport_mode,
            ts_control::TransportMode::Tun(ts_control::TunConfig {
                name: Some("tailscale0".to_owned()),
                mtu: Some(1280),
            })
        );
        // up/set pref fields cross the boundary: two advertise-side, six store-only carried prefs.
        assert!(control.advertise_app_connector);
        assert_eq!(control.tailnet.as_deref(), Some("required:tn1"));
        assert_eq!(control.program, cfg.program);
        assert_eq!(control.auto_update_apply, Some(true));
        assert!(control.auto_update_check);
        assert_eq!(control.operator_user.as_deref(), Some("alice"));
        assert_eq!(control.node_nickname.as_deref(), Some("laptop"));
        assert!(control.posture_checking);
        assert!(control.run_web_client);
        assert!(control.exit_node_allow_lan_access);
        assert!(
            control.remote_config,
            "remote_config crosses the boundary (set true)"
        );
        // The LocalAPI hook is the c2n `/remoteapi/localapi/*` proxy's target: losing it in the
        // hand-copy would silently unregister the prefix route rather than fail to compile.
        let local_api = control
            .local_api
            .as_ref()
            .expect("c2n_local_api crosses the boundary");
        assert_eq!(
            local_api.serve("GET", "/localapi/v0/status", "").await,
            NO_ROUTES_RESPONSE,
            "the installed LocalAPI is the one that crossed, not a stand-in"
        );
    }

    /// A [`ts_control::LocalApi`] that serves nothing, used to prove the hook itself crosses the
    /// `From<&Config>` boundary without standing up the facade's real LocalAPI server.
    struct NoRoutesLocalApi;

    /// What [`NoRoutesLocalApi`] answers with, whatever it is asked.
    const NO_ROUTES_RESPONSE: &str = "HTTP/1.1 404 Not Found\r\n\r\nnot found";

    impl ts_control::LocalApi for NoRoutesLocalApi {
        fn serve<'a>(
            &'a self,
            _method: &'a str,
            _target: &'a str,
            _body: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = String> + Send + 'a>> {
            Box::pin(async { NO_ROUTES_RESPONSE.to_owned() })
        }
    }

    /// All eight up/set pref fields default off/None on a fresh top-level `Config`, and the defaults
    /// cross the `From<&Config>` boundary unchanged. Fail-closed: a default node advertises no
    /// app-connector / auto-update and carries no operator/nickname/posture/webclient/LAN-access pref.
    #[test]
    fn from_config_default_up_set_pref_fields_off() {
        let cfg = Config::default();
        // Defaults on the top-level config.
        assert!(!cfg.advertise_app_connector);
        assert_eq!(cfg.auto_update_apply, None);
        assert!(!cfg.auto_update_check);
        assert_eq!(cfg.operator_user, None);
        assert_eq!(cfg.node_nickname, None);
        assert!(!cfg.posture_checking);
        assert!(!cfg.run_web_client);
        assert!(!cfg.exit_node_allow_lan_access);
        assert!(!cfg.remote_config);
        assert!(cfg.c2n_local_api.is_none());

        // And they cross the boundary defaulted off.
        let control: ts_control::Config = (&cfg).into();
        assert!(!control.advertise_app_connector);
        assert_eq!(control.auto_update_apply, None);
        assert!(!control.auto_update_check);
        assert_eq!(control.operator_user, None);
        assert_eq!(control.node_nickname, None);
        assert!(!control.posture_checking);
        assert!(!control.run_web_client);
        assert!(!control.exit_node_allow_lan_access);
        assert!(
            !control.remote_config,
            "fail-closed: control cannot drive the LocalAPI of a default node"
        );
        assert!(
            control.local_api.is_none(),
            "a default node registers no c2n LocalAPI proxy route"
        );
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

        let missing_peerapi = Config {
            advertise_app_connector: true,
            peerapi_port: None,
            ..Default::default()
        };
        assert_eq!(
            missing_peerapi.validate(),
            Err(ts_control::ConfigError::AppConnectorUnsupported)
        );

        let enabled = Config {
            advertise_app_connector: true,
            peerapi_port: Some(41234),
            ..Default::default()
        };
        assert_eq!(enabled.validate(), Ok(()));
    }

    #[test]
    fn from_config_default_is_netstack_transport() {
        // The unprivileged userspace netstack is the safe default; opting into a kernel TUN
        // interface (which needs root) must be explicit.
        let control: ts_control::Config = (&Config::default()).into();
        assert_eq!(control.transport_mode, ts_control::TransportMode::Netstack);
    }

    /// The WireGuard listen port defaults to `None` (OS-chosen ephemeral, today's behavior) and
    /// crosses the control boundary unchanged. A daemon that wants Go's `--port 41641` sets it
    /// explicitly; the engine never pins a port by default.
    /// The library default is Go's: the port mapper is on, advertises everything and renews
    /// lazily.
    #[test]
    fn port_mapper_defaults_are_go_like() {
        let cfg = Config::default();
        assert!(!cfg.disable_port_mapper);
        assert!(cfg.port_mapper.advertise_nonpublic_external);
        assert!(!cfg.port_mapper.renew_while_idle);
        assert!(cfg.port_mapper.gateway_override.is_none());
        let control: ts_control::Config = (&cfg).into();
        assert!(!control.disable_port_mapper);
        assert_eq!(control.port_mapper, cfg.port_mapper);
    }

    #[test]
    fn from_config_default_wireguard_listen_port_is_none() {
        let cfg = Config::default();
        assert_eq!(cfg.wireguard_listen_port, None);
        let control: ts_control::Config = (&cfg).into();
        assert_eq!(control.wireguard_listen_port, None);
    }

    #[test]
    fn from_config_default_has_no_exit_proxy() {
        let control: ts_control::Config = (&Config::default()).into();
        assert!(control.exit_proxy.is_none());
        assert!(!control.forward_exit_egress);
    }

    #[test]
    fn persistent_keepalive_defaults_off_across_the_control_boundary() {
        let cfg = Config::default();
        assert_eq!(cfg.persistent_keepalive_interval, None);
        let control: ts_control::Config = (&cfg).into();
        assert_eq!(control.persistent_keepalive_interval, None);
    }

    #[test]
    fn wif_fields_default_none() {
        // Workload-identity-federation config is SaaS-only and opt-in: a default config never
        // carries an auth key or any OAuth/OIDC federation material.
        let cfg = Config::default();
        assert!(cfg.auth_key.is_none());
        assert!(cfg.client_id.is_none());
        assert!(cfg.client_secret.is_none());
        assert!(cfg.id_token.is_none());
        assert!(cfg.audience.is_none());
    }

    #[test]
    fn from_config_default_is_ipv4_only() {
        // The IPv6-off posture is the safe default: enabling overlay IPv6 must be an explicit opt-in.
        let control: ts_control::Config = (&Config::default()).into();
        assert!(!control.enable_ipv6);
    }

    /// `use_tun` is a chainable builder that sets `transport_mode` to `Tun(TunConfig { name, mtu })`,
    /// and the selection threads through to the control config. Also exercises the facade re-exports
    /// `tailscale::TransportMode` / `tailscale::TunConfig` by naming them without the `ts_control::`
    /// path (the whole point of the re-export — a downstream crate can use only the facade).
    #[test]
    fn use_tun_builder_sets_transport_mode() {
        use crate::{TransportMode, TunConfig};

        // Default is netstack.
        assert_eq!(Config::default().transport_mode, TransportMode::Netstack);

        let cfg = Config::default().use_tun(Some("tailscale0".to_string()), Some(1280));
        assert_eq!(
            cfg.transport_mode,
            TransportMode::Tun(TunConfig {
                name: Some("tailscale0".to_string()),
                mtu: Some(1280),
            })
        );

        // The selection crosses the From<&Config> boundary into the control config.
        let control: ts_control::Config = (&cfg).into();
        assert_eq!(
            control.transport_mode,
            TransportMode::Tun(TunConfig {
                name: Some("tailscale0".to_string()),
                mtu: Some(1280),
            })
        );
    }

    #[test]
    fn env_authkey_and_empty_var_parity() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "config::tests::env_authkey_and_empty_var_child",
                "--nocapture",
            ])
            .env("TS_AUTHKEY", "tskey-primary")
            .env("TS_AUTH_KEY", "tskey-legacy")
            .env("TS_CONTROL_URL", "https://headscale.example.com")
            .env("TS_CLIENT_ID", "")
            .env("TS_CLIENT_SECRET", "csecret-env")
            .env("TS_ID_TOKEN", "idtok-env")
            .env("TS_AUDIENCE", "aud-env")
            .output()
            .unwrap();
        let report = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.status.success(), "{report}");
        assert!(
            report.contains("test result: ok. 1 passed; 0 failed"),
            "{report}"
        );
    }

    #[test]
    #[ignore]
    fn env_authkey_and_empty_var_child() {
        assert_eq!(auth_key_from_env().as_deref(), Some("tskey-primary"));
        let cfg = Config::default_from_env();
        assert_eq!(cfg.auth_key.as_deref(), Some("tskey-primary"));
        assert_eq!(
            cfg.control_server_url.as_str(),
            "https://headscale.example.com/"
        );
        assert_eq!(cfg.client_id, None, "empty TS_CLIENT_ID must be unset");
        assert_eq!(cfg.client_secret.as_deref(), Some("csecret-env"));
        assert_eq!(cfg.id_token.as_deref(), Some("idtok-env"));
        assert_eq!(cfg.audience.as_deref(), Some("aud-env"));
    }
}

/// What to do if the key file can't be parsed.
///
/// Default behavior: return an error.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub enum BadFormatBehavior {
    /// Return an error.
    #[default]
    Error,

    /// Overwrite the file with a newly-generated set of keys.
    Overwrite,
}

/// Older versions wrote the key file with the process umask, so an existing one may be readable by
/// other local users: make it owner-only.
#[cfg(unix)]
async fn restrict_existing_key_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let Ok(metadata) = tokio::fs::metadata(path).await else {
        return;
    };
    if metadata.permissions().mode() & 0o077 == 0 {
        return;
    }
    match tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await {
        Ok(()) => {
            tracing::warn!("key file was readable by other users; restricted it to owner-only")
        }
        Err(e) => {
            tracing::warn!(error = %e, "key file is readable by other users and could not be restricted")
        }
    }
}

/// Attempt to load a file from a path. If it doesn't exist, create it with the
/// specified default value.
#[tracing::instrument(skip_all, fields(?bad_format_behavior, path = %path.as_ref().display()))]
async fn load_or_init<KeyState>(
    path: impl AsRef<Path>,
    default: impl FnOnce() -> KeyState,
    migrate: impl FnOnce(&KeyState) -> Option<KeyState>,
    bad_format_behavior: BadFormatBehavior,
    guard: Option<std::sync::Arc<KeyFileLeaseGuard>>,
) -> Result<KeyState, crate::Error>
where
    KeyState: serde::Serialize + serde::de::DeserializeOwned,
{
    let path = path.as_ref();

    // Go `paths.MkStateDir`: the directory holding the key file is created owner-only.
    let Some(dir) = path.parent().map(Path::to_owned) else {
        tracing::error!(path = %path.display(), "key file path has no parent directory");
        return Err(crate::Error::KeyFileWrite);
    };
    let dir_guard = guard.clone();
    blocking(move || {
        let _guard = dir_guard;
        crate::state_file::mk_state_dir(&dir)
    })
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "creating parent dirs for key file");
        crate::Error::KeyFileWrite
    })?;

    #[cfg(unix)]
    restrict_existing_key_file(path).await;
    #[cfg(windows)]
    {
        let path = path.to_owned();
        blocking(move || {
            crate::state_file::restrict_existing_key_file(&path);
            Ok(())
        })
        .await
        .ok();
    }

    match tokio::fs::read(path).await {
        Ok(contents) => match serde_json::from_slice::<KeyState>(&contents) {
            Ok(state) => {
                if let Some(migrated) = migrate(&state) {
                    match try_write_guarded(path, &migrated, guard.clone()).await {
                        Ok(_) => {
                            tracing::info!("migrated key file to new disco-less format");
                            return Ok(migrated);
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "unable to migrate key file");
                        }
                    }
                }

                return Ok(state);
            }
            Err(e) => match bad_format_behavior {
                BadFormatBehavior::Error => {
                    tracing::error!(error = %e, "parsing key file");
                    return Err(crate::Error::KeyFileRead);
                }
                BadFormatBehavior::Overwrite => {
                    tracing::warn!(
                        error = %e,
                        config_file_contents_len = contents.len(),
                        "failed loading version from key file, overwriting",
                    );
                }
            },
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::error!(error = %e, path = %path.display(), "reading key file");
            return Err(crate::Error::KeyFileRead);
        }
    }

    let value = default();
    try_write_guarded(path, &value, guard).await?;
    Ok(value)
}

/// Atomically replace a key file with the identity returned by
/// [`Device::watch_key_state`](crate::Device::watch_key_state).
///
/// Use the same path as [`load_key_file`] or [`Config::default_with_key_file`]. The parent
/// directory must already exist. On Unix the file is written with mode `0600`. On Windows
/// only the current user and Administrators can open it, if the drive has access lists.
/// Serialize writes for each path so an older identity cannot replace a newer one. A timed-out
/// save may still finish in the background. Wait for completion before reusing the path.
pub async fn save_key_file(
    path: impl AsRef<Path>,
    key_state: PersistState,
) -> Result<(), crate::Error> {
    save_key_file_held(path, key_state, false).await
}

/// [`save_key_file`], with whether control accepted the node key and no logout deleted it since.
/// `tsnet::Server` reads that back; whoever writes the file without it makes no claim.
pub(crate) async fn save_key_file_held(
    path: impl AsRef<Path>,
    key_state: PersistState,
    node_key_held: bool,
) -> Result<(), crate::Error> {
    let file = KeyFileNew {
        key_state,
        node_key_held,
    };
    try_write(path, &file).await
}

async fn try_write(
    path: impl AsRef<Path>,
    value: &impl serde::Serialize,
) -> Result<(), crate::Error> {
    try_write_guarded(path, value, None).await
}

async fn try_write_guarded(
    path: impl AsRef<Path>,
    value: &impl serde::Serialize,
    guard: Option<std::sync::Arc<KeyFileLeaseGuard>>,
) -> Result<(), crate::Error> {
    let path = path.as_ref().to_owned();
    let bytes = serde_json::to_vec(value).map_err(|e| {
        tracing::error!(error = %e, "serializing key state");
        crate::Error::KeyFileWrite
    })?;

    // The file holds private keys. Write it the way Go's `atomicfile.WriteFile` does: owner-only,
    // into a temporary file that is renamed over the old one, so a crash mid-write leaves the old
    // keys intact instead of a truncated file that forces a re-registration. The rename also
    // replaces an older file written with the process umask by an owner-only one.
    blocking(move || {
        // Hold any active lease guard until the blocking write finishes, even if the async caller
        // timed out or was dropped.
        let _guard = guard;
        crate::state_file::write_atomic(&path, &bytes)
    })
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "saving key state");
        crate::Error::KeyFileWrite
    })
}

/// Run a blocking filesystem call off the async runtime, as `tokio::fs` does.
async fn blocking(f: impl FnOnce() -> std::io::Result<()> + Send + 'static) -> std::io::Result<()> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)))
}

// Go v1.106.0 `tsnet/tsnet.go:241-250` requires distinct state directories per instance and
// `ipn/store/stores.go:211-227` serializes `FileStore.WriteState` behind a mutex. Reserve each
// resolved key-file path in-process before boot I/O and hold the lease until the writer task and
// every admitted blocking write finish.
static OWNED_KEY_FILES: std::sync::Mutex<std::collections::BTreeSet<std::path::PathBuf>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

struct KeyFileLeaseGuard {
    path: std::path::PathBuf,
}

impl Drop for KeyFileLeaseGuard {
    fn drop(&mut self) {
        OWNED_KEY_FILES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.path);
    }
}

/// Exclusive in-process reservation of a resolved key-file path.
///
/// Resolving the path once prevents a later working-directory change from redirecting writes, and
/// retaining the lease until the writer and every admitted blocking write complete prevents two
/// device instances from overwriting the same key file out of order.
// Support for the language bindings (ts_ffi, ts_elixir, ts_python), not a stable API.
#[doc(hidden)]
pub struct KeyFileLease {
    guard: std::sync::Arc<KeyFileLeaseGuard>,
}

impl KeyFileLease {
    /// Resolve `path` to an absolute path and reserve it for exclusive use by one device.
    ///
    /// Returns [`crate::Error::KeyFileWrite`] when `path` is empty or has no parent directory,
    /// [`crate::Error::KeyFileRead`] if the absolute path cannot be resolved, and
    /// [`crate::Error::ProfileBusy`] if another device or in-flight writer still owns the path.
    pub fn acquire(path: impl AsRef<Path>) -> Result<Self, crate::Error> {
        let path = path.as_ref();
        if path.as_os_str().is_empty() || path.parent().is_none() {
            tracing::error!(path = %path.display(), "key file path has no parent directory");
            return Err(crate::Error::KeyFileWrite);
        }
        let abs_path = std::path::absolute(path).map_err(|e| {
            tracing::error!(error = %e, path = %path.display(), "resolving key file path");
            crate::Error::KeyFileRead
        })?;
        let mut owned = OWNED_KEY_FILES.lock().unwrap_or_else(|e| e.into_inner());
        if !owned.insert(abs_path.clone()) {
            return Err(crate::Error::ProfileBusy);
        }
        Ok(Self {
            guard: std::sync::Arc::new(KeyFileLeaseGuard { path: abs_path }),
        })
    }

    /// The resolved absolute path owned by this lease.
    pub fn path(&self) -> &Path {
        &self.guard.path
    }

    /// Load (or initialize) the key file at the leased absolute path, retaining the lease through
    /// any admitted blocking filesystem writes.
    pub async fn load(&self, bad_format: BadFormatBehavior) -> Result<PersistState, crate::Error> {
        load_key_file_guarded(&self.guard.path, bad_format, Some(self.guard.clone())).await
    }

    /// Atomically persist `key_state` to the leased absolute path, retaining the lease until the
    /// blocking write completes.
    pub async fn save(&self, key_state: PersistState) -> Result<(), crate::Error> {
        try_write_guarded(
            &self.guard.path,
            &KeyFileNew {
                key_state,
                node_key_held: false,
            },
            Some(self.guard.clone()),
        )
        .await
    }

    /// Spawn a serial background writer that commits each rotated identity published on `keys` to
    /// the leased path until the sender closes.
    ///
    /// Mirrors Go `tsnet`'s default file store (`tsnet/tsnet.go:997-1004`,
    /// `ipn/ipnlocal/profiles.go:563-572`, `ipn/store/stores.go:211-227`): one writer owns the
    /// path, retries a failed save within a bounded budget without waiting for another update,
    /// drops stale retries when a newer update supersedes them, and reports a final write failure
    /// through [`shutdown_and_drain`].
    pub fn spawn_writer(self, keys: tokio::sync::watch::Receiver<PersistState>) -> KeyFileWriter {
        let failures = std::sync::Arc::new((
            std::sync::atomic::AtomicU64::new(0),
            tokio::sync::Notify::new(),
        ));
        let handle = tokio::spawn(run_key_file_writer(self, keys, failures.clone()));
        KeyFileWriter { handle, failures }
    }
}

/// Handle to a background key-file writer spawned by [`KeyFileLease::spawn_writer`].
// Support for the language bindings (ts_ffi, ts_elixir, ts_python), not a stable API.
#[doc(hidden)]
pub struct KeyFileWriter {
    handle: tokio::task::JoinHandle<Result<(), crate::Error>>,
    failures: std::sync::Arc<(std::sync::atomic::AtomicU64, tokio::sync::Notify)>,
}

impl KeyFileWriter {
    /// Wait until at least one key-file save attempt has failed.
    #[doc(hidden)]
    pub async fn wait_for_failure(&self) {
        loop {
            let notified = self.failures.1.notified();
            if self.failures.0.load(std::sync::atomic::Ordering::Acquire) > 0 {
                return;
            }
            notified.await;
        }
    }
}

const KEY_FILE_MAX_RETRIES: u32 = 5;
const KEY_FILE_INITIAL_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(50);

async fn run_key_file_writer(
    lease: KeyFileLease,
    mut keys: tokio::sync::watch::Receiver<PersistState>,
    failures: std::sync::Arc<(std::sync::atomic::AtomicU64, tokio::sync::Notify)>,
) -> Result<(), crate::Error> {
    let mut pending: Option<PersistState> = None;
    let mut retry_count: u32 = 0;
    let mut channel_closed = false;

    loop {
        if let Some(state) = pending.take() {
            match lease.save(state.clone()).await {
                Ok(()) => {
                    retry_count = 0;
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        attempt = retry_count + 1,
                        "committing the rotated node key failed"
                    );
                    failures
                        .0
                        .fetch_add(1, std::sync::atomic::Ordering::Release);
                    failures.1.notify_waiters();
                    retry_count += 1;

                    // If a newer update arrived while this save was in flight, supersede the
                    // failed state immediately instead of retrying stale keys.
                    if !channel_closed && keys.has_changed().unwrap_or(false) {
                        pending = Some(keys.borrow_and_update().clone());
                        retry_count = 0;
                        continue;
                    }

                    if retry_count <= KEY_FILE_MAX_RETRIES {
                        let shift = (retry_count - 1).min(4);
                        let delay = KEY_FILE_INITIAL_RETRY_DELAY * (1u32 << shift);
                        if channel_closed {
                            tokio::time::sleep(delay).await;
                            pending = Some(state);
                        } else {
                            tokio::select! {
                                changed = keys.changed() => {
                                    match changed {
                                        Ok(()) => {
                                            pending = Some(keys.borrow_and_update().clone());
                                            retry_count = 0;
                                        }
                                        Err(_) => {
                                            channel_closed = true;
                                            pending = Some(state);
                                        }
                                    }
                                }
                                () = tokio::time::sleep(delay) => {
                                    pending = Some(state);
                                }
                            }
                        }
                        continue;
                    }

                    // Retry budget exhausted for this state.
                    if channel_closed {
                        return Err(e);
                    }

                    // Park until either a newer update supersedes this state or the sender closes
                    // (giving one final commit attempt on shutdown in case access returned).
                    match keys.changed().await {
                        Ok(()) => {
                            pending = Some(keys.borrow_and_update().clone());
                            retry_count = 0;
                        }
                        Err(_) => {
                            channel_closed = true;
                            pending = Some(state);
                        }
                    }
                    continue;
                }
            }
        }

        if channel_closed {
            return Ok(());
        }

        match keys.changed().await {
            Ok(()) => {
                pending = Some(keys.borrow_and_update().clone());
                retry_count = 0;
            }
            Err(_) => {
                channel_closed = true;
            }
        }
    }
}

/// Run `shutdown`, then drain `writer` within the shared `timeout`.
///
/// The writer is only awaited after a completed shutdown so the runtime's key sender is already
/// dropped and the writer exits after committing the final unseen rotation. Returns `false` if
/// shutdown fails, if draining times out (leaving the writer's lease held until any admitted write
/// completes), or if the final key-file save could not be committed.
// Support for the language bindings (ts_ffi, ts_elixir, ts_python), not a stable API.
#[doc(hidden)]
pub async fn shutdown_and_drain(
    shutdown: impl std::future::Future<Output = bool>,
    writer: Option<KeyFileWriter>,
    timeout: Option<std::time::Duration>,
) -> bool {
    let deadline = timeout.and_then(|t| tokio::time::Instant::now().checked_add(t));
    let stopped = shutdown.await;
    let Some(writer) = writer.filter(|_| stopped) else {
        return stopped;
    };
    let join = match deadline {
        None => writer.handle.await,
        Some(at) => match tokio::time::timeout_at(at, writer.handle).await {
            Ok(res) => res,
            Err(_) => return false,
        },
    };
    matches!(join, Ok(Ok(())))
}

#[cfg(all(test, unix))]
mod key_file_permission_tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[tokio::test]
    async fn empty_key_file_path_returns_error_not_panic() {
        assert!(
            load_key_file("", BadFormatBehavior::Error).await.is_err(),
            "empty path must return an error instead of panicking"
        );
        assert!(
            KeyFileLease::acquire("").is_err(),
            "empty path must be rejected by KeyFileLease::acquire"
        );
    }

    #[tokio::test]
    async fn key_file_lease_resolves_relative_path_and_serializes_owners() {
        let cwd = std::env::current_dir().expect("current dir");
        let name = format!("ts-lease-rel-{}.json", std::process::id());
        let rel = Path::new(&name);
        let expected_abs = cwd.join(rel);

        let lease = KeyFileLease::acquire(rel).expect("acquire relative lease");
        assert_eq!(lease.path(), expected_abs.as_path());
        assert_eq!(
            KeyFileLease::acquire(&expected_abs).err(),
            Some(crate::Error::ProfileBusy),
            "absolute alias for the same leased file must be rejected"
        );
        drop(lease);

        let lease2 = KeyFileLease::acquire(&expected_abs).expect("reacquire after drop");
        drop(lease2);
    }

    /// The key file holds private keys, so it must be owner-only regardless of the umask, and an
    /// existing world-readable file from an older version must be tightened on load and on write.
    #[tokio::test]
    async fn key_file_is_written_owner_only() {
        let dir = std::env::temp_dir().join(format!("ts-keyfile-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let path = dir.join("keys.json");

        load_key_file(&path, BadFormatBehavior::Error)
            .await
            .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "new key file must be owner-only, got {mode:o}");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        load_key_file(&path, BadFormatBehavior::Error)
            .await
            .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "load must tighten an existing key file, got {mode:o}"
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        try_write(&path, &KeyFile::default()).await.unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "rewrite must tighten an existing key file, got {mode:o}"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Go creates the state directory owner-only (`paths.MkStateDir`), so the key file's directory
    /// must be `0700` whatever the umask, including every parent the load had to create.
    #[tokio::test]
    async fn fresh_key_file_dir_is_owner_only() {
        let root = std::env::temp_dir().join(format!("ts-keydir-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&root));
        let dir = root.join("state");

        load_key_file(dir.join("keys.json"), BadFormatBehavior::Error)
            .await
            .unwrap();
        for d in [&root, &dir] {
            let mode = std::fs::metadata(d).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode,
                0o700,
                "{} must be owner-only, got {mode:o}",
                d.display()
            );
        }

        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A rewrite must never be observable half-done: the new keys land in a separate file that
    /// replaces the old one in one rename, so a reader holding the old file still sees the whole
    /// old contents, and nothing but the key file is left in the directory.
    #[tokio::test]
    async fn key_file_rewrite_replaces_the_file_in_one_step() {
        use std::{io::Read as _, os::unix::fs::MetadataExt as _};

        let dir = std::env::temp_dir().join(format!("ts-keyswap-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let path = dir.join("keys.json");

        load_key_file(&path, BadFormatBehavior::Error)
            .await
            .unwrap();
        let old_bytes = std::fs::read(&path).unwrap();
        let mut old_file = std::fs::File::open(&path).unwrap();
        let old_inode = old_file.metadata().unwrap().ino();

        try_write(&path, &KeyFile::default()).await.unwrap();

        let new_bytes = std::fs::read(&path).unwrap();
        assert_ne!(new_bytes, old_bytes, "fresh keys were written");
        let mut seen = Vec::new();
        old_file.read_to_end(&mut seen).unwrap();
        assert_eq!(
            seen, old_bytes,
            "the old file was rewritten in place, not replaced"
        );
        assert_ne!(
            std::fs::metadata(&path).unwrap().ino(),
            old_inode,
            "the key file must be a new file renamed into place"
        );
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["keys.json"], "no temporary file may be left behind");

        std::fs::remove_dir_all(&dir).unwrap();
    }
}

//! The single anti-leak chokepoint: where overlay flows become real OS sockets.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::RangeInclusive,
    sync::LazyLock,
    time::Duration,
};

use ipnet::{IpNet, Ipv4Net};
use tokio::sync::watch;

use crate::class::FlowClass;

/// Wall-clock cap on a single proxy handshake (connect + SOCKS5/HTTP-CONNECT round-trips).
///
/// Defense-in-depth: the forwarder's dial call site already wraps `dial_tcp` in its own timeout,
/// but this dialer is the anti-leak chokepoint and must be self-protecting regardless of caller —
/// a slow/malicious proxy that trickles bytes (slowloris) must not hang the dial indefinitely. On
/// elapse we fail closed ([`DialError::ProxyHandshake`]); we never fall back to a direct dial.
const PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors from dialing a real OS socket for an inbound overlay flow.
#[derive(Debug, thiserror::Error)]
pub enum DialError {
    /// Exit-node egress was requested but this dialer refuses it (anti-leak).
    ///
    /// Egressing a peer's traffic via our real IP is only allowed through an explicit exit
    /// dialer wired in deliberately; the default [`DirectDialer`] refuses it structurally.
    #[error("exit-node egress refused: no exit dialer configured (anti-leak)")]
    ExitEgressRefused,

    /// The destination was not covered by any advertised route.
    #[error("destination not advertised")]
    NotAdvertised,

    /// A destination that no peer may reach through this node. For an exit-node flow that is
    /// everything but the internet (loopback, private, link-local, CGNAT, multicast, ...). For a
    /// subnet flow it is a short list of IPv6 addresses, and the IPv4 targets that a 4via6 address
    /// may not name.
    #[error("destination forbidden: {0}")]
    ForbiddenDestination(SocketAddr),

    /// UDP egress was requested through an upstream proxy that cannot tunnel UDP (anti-leak).
    ///
    /// HTTP CONNECT cannot carry UDP at all, and SOCKS5 UDP-ASSOCIATE is not implemented here.
    /// We refuse rather than fall back to a direct host-IP UDP dial: a direct dial would leak
    /// this node's real origin IP, which is exactly what routing through the proxy exists to
    /// prevent. Fail closed.
    #[error("UDP egress unsupported through upstream proxy (anti-leak): no direct fallback")]
    ProxyUdpUnsupported,

    /// The upstream proxy rejected or mishandled the handshake (anti-leak).
    ///
    /// Any failure to establish the tunnel to `dst` is surfaced here; we never fall back to a
    /// direct host-IP dial, because that would leak the real origin IP.
    #[error("upstream proxy handshake failed: {0} (anti-leak: no direct fallback)")]
    ProxyHandshake(String),

    /// Underlying OS socket error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// A real-OS UDP socket connected to the flow's destination, plus the source address that
/// reply datagrams must be spoofed from.
pub struct DialedUdp {
    /// A real UDP socket, bound to the wildcard address and connected to the destination.
    pub sock: tokio::net::UdpSocket,
    /// The source address to spoof on replies: the original overlay destination the peer
    /// expected to talk to.
    pub spoof_src: IpAddr,
}

/// Turns an inbound overlay flow into a real OS socket.
///
/// This trait is THE anti-leak chokepoint: every overlay flow becomes a real socket here and
/// only here, so the policy about which flows are allowed to egress (and via what source IP)
/// lives in exactly one place.
pub trait RealDialer: Send + Sync + 'static {
    /// Dial a real TCP socket to `dst` (the original overlay destination).
    fn dial_tcp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
    ) -> impl Future<Output = Result<tokio::net::TcpStream, DialError>> + Send;

    /// Dial a real UDP socket connected to `dst` (the original overlay destination).
    ///
    /// `src_port` is the port that the peer sent from. The socket gets the same one if it is free,
    /// as in Go: some protocols expect a fixed source port.
    fn dial_udp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
        src_port: u16,
    ) -> impl Future<Output = Result<DialedUdp, DialError>> + Send;

    /// Whether an ICMP echo to a subnet-route destination may be answered by running a ping from
    /// this host (Go `wgengine/netstack/netstack.go:1494-1520` relays it with the host's `ping`).
    ///
    /// That ping leaves from this host's own address. Only a dialer whose subnet flows also leave
    /// from this host may allow it; a dialer that sends them through another egress (a proxy)
    /// must not, or a peer's ping would reveal the address the proxy hides. Defaults to `false`
    /// (fail closed): the echo is then consumed without a reply.
    fn relays_subnet_ping(&self) -> bool {
        false
    }

    /// Whether an open flow to `dst` may go on as exit traffic after its subnet route is gone: whether
    /// this dialer would dial it so. Defaults to `false` (fail closed).
    fn exits_to(&self, _dst: SocketAddr) -> bool {
        false
    }

    /// Whether a flow of `class` to `dst` goes to another address, which the operator chose. Such a flow
    /// belongs to the exit node, also if a subnet route covers `dst` later.
    fn redirects(&self, _class: FlowClass, _dst: SocketAddr) -> bool {
        false
    }
}

/// Dials real OS sockets for subnet routes, of the family of the destination; refuses exit-node
/// egress.
///
/// The exit-node refusal is structural, not a runtime flag: there is no field, constructor
/// argument, or setter that can enable exit egress here. Egressing a peer's traffic via our
/// real IP requires substituting a *different* [`RealDialer`] implementation (e.g. a proxy
/// dialer), which is an explicit, auditable act. This makes "no silent direct-dial of exit
/// traffic via our real IP" a type-level fact.
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectDialer;

impl RealDialer for DirectDialer {
    async fn dial_tcp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
    ) -> Result<tokio::net::TcpStream, DialError> {
        match class {
            FlowClass::Subnet => Ok(connect_tcp(dial_target(dst)?).await?),
            FlowClass::ExitNode => Err(DialError::ExitEgressRefused),
        }
    }

    async fn dial_udp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
        src_port: u16,
    ) -> Result<DialedUdp, DialError> {
        match class {
            FlowClass::Subnet => Ok(DialedUdp {
                sock: connect_udp(dial_target(dst)?, src_port).await?,
                spoof_src: dst.ip(),
            }),
            FlowClass::ExitNode => Err(DialError::ExitEgressRefused),
        }
    }

    fn relays_subnet_ping(&self) -> bool {
        // Subnet flows are dialed from this host, so a ping from here takes the same path.
        true
    }
}

/// Dials real OS sockets for **both** subnet routes and exit-node egress, of the family of the
/// destination.
///
/// # Leak surface — read before using
///
/// Unlike [`DirectDialer`], this dialer egresses exit-node (`0.0.0.0/0`, `::/0`) flows: a peer's
/// internet-bound traffic leaves through **this host's real origin IP**, IPv4 or IPv6. That is the
/// entire point of being an exit node, and it is exactly the behavior the anti-leak posture forbids by default.
/// Using this type is therefore an explicit, auditable opt-in: only wire it on a node whose real IP
/// *is* the intended egress (e.g. a residential exit), never on a node whose host IP must stay
/// hidden (e.g. a cloud VPS). It does not route through any proxy; egress follows the host's own
/// routing table. Proxy/residential egress via a separate source is a different [`RealDialer`]
/// implementation, layered on top, out of scope here.
///
/// Exit-node flows to destinations that are not public internet (loopback, RFC 1918, link-local,
/// the tailnet's CGNAT range, multicast, ...) are refused, see `exit_dst_is_forbidden`. The default
/// route classifies *every* destination as `ExitNode`, so without this an exit-node user could reach
/// this host's loopback services, its LAN, or other tailnet nodes via this host's sockets. Go
/// likewise carves those ranges out of the exit node's default route. Exit flows into a subnet this
/// host is attached to are refused too, even when it is a public range (a cloud LAN), except to the
/// host's own addresses; see `AttachedSubnets`. Ranges a peer should reach are advertised as subnet
/// routes, which are classified `Subnet` and dialed unchanged.
///
/// Subnet routes are dialed identically to [`DirectDialer`].
#[derive(Clone, Copy, Debug, Default)]
pub struct HostExitDialer;

impl RealDialer for HostExitDialer {
    async fn dial_tcp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
    ) -> Result<tokio::net::TcpStream, DialError> {
        // Both Subnet and ExitNode egress via the host's socket; the *decision* to permit exit
        // egress was made by choosing this dialer. Exit flows are still confined to the internet.
        refuse_forbidden_exit_dst(class, dst)?;
        Ok(connect_tcp(dial_target(dst)?).await?)
    }

    async fn dial_udp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
        src_port: u16,
    ) -> Result<DialedUdp, DialError> {
        refuse_forbidden_exit_dst(class, dst)?;
        Ok(DialedUdp {
            sock: connect_udp(dial_target(dst)?, src_port).await?,
            spoof_src: dst.ip(),
        })
    }

    fn relays_subnet_ping(&self) -> bool {
        // Subnet flows are dialed from this host, so a ping from here takes the same path.
        true
    }

    fn exits_to(&self, dst: SocketAddr) -> bool {
        refuse_forbidden_exit_dst(FlowClass::ExitNode, dst).is_ok()
    }
}

/// Answers exit-node DNS aimed at resolvers the exit node can't reach with this host's resolver.
///
/// A client using an exit node sends its whole default route through the tunnel, including DNS for
/// its local resolver (a phone hotspot's `172.20.10.1`, a home router's `192.168.1.1`). Those are
/// forbidden exit destinations, so its lookups would all fail. Go exit nodes avoid this by serving
/// DNS themselves (peerAPI DoH, resolved with the exit host's resolver). This wrapper gets the same
/// result for plain DNS: an exit-node flow to port 53 on a forbidden address is dialed to
/// `upstream` instead, and UDP replies keep the address the client asked, so the client sees its
/// own resolver answering, with the exit host's view of the internet.
///
/// Only DNS is redirected, only to the one operator-chosen `upstream`, and only for destinations
/// the inner dialer would refuse anyway; everything else goes to the inner dialer unchanged. The
/// client still never reaches the exit host's LAN.
#[derive(Clone, Debug)]
pub struct ExitDnsDialer<D> {
    inner: D,
    upstream: watch::Receiver<Option<SocketAddr>>,
}

impl<D> ExitDnsDialer<D> {
    /// Wrap `inner`, answering redirected DNS from `upstream` (e.g. this host's own resolver).
    pub fn new(inner: D, upstream: SocketAddr) -> Self {
        Self::with_resolver(inner, watch::channel(Some(upstream)).1)
    }

    /// Sample the trusted host resolver once per eligible new flow. A missing resolver
    /// leaves the original destination and flow class subject to the inner dialer's policy.
    pub fn with_resolver(inner: D, upstream: watch::Receiver<Option<SocketAddr>>) -> Self {
        Self { inner, upstream }
    }

    /// Whether this flow is DNS the client can only get answered via the exit host's resolver:
    /// port 53 to a forbidden address that could be a resolver. A broadcast, multicast or
    /// `0.0.0.0/8` destination is never one, and a UDP reply would be spoofed from it.
    fn redirect(&self, class: FlowClass, dst: SocketAddr) -> bool {
        class == FlowClass::ExitNode
            && dst.port() == 53
            && exit_dst_is_forbidden(dst)
            && is_unicast(dst.ip())
    }

    // Copy before awaiting the dial so resolver updates never wait for network I/O.
    fn upstream(&self) -> Option<SocketAddr> {
        *self.upstream.borrow()
    }
}

impl<D: RealDialer> RealDialer for ExitDnsDialer<D> {
    async fn dial_tcp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
    ) -> Result<tokio::net::TcpStream, DialError> {
        if self.redirect(class, dst)
            && let Some(upstream) = self.upstream()
        {
            tracing::debug!(%dst, %upstream, "exit DNS over TCP redirected to upstream");
            // `upstream` is operator-chosen, not peer-chosen, so it isn't an exit destination.
            return self.inner.dial_tcp(FlowClass::Subnet, upstream).await;
        }
        self.inner.dial_tcp(class, dst).await
    }

    async fn dial_udp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
        src_port: u16,
    ) -> Result<DialedUdp, DialError> {
        if self.redirect(class, dst)
            && let Some(upstream) = self.upstream()
        {
            tracing::debug!(%dst, %upstream, "exit DNS redirected to upstream");
            let mut dialed = self
                .inner
                .dial_udp(FlowClass::Subnet, upstream, src_port)
                .await?;
            dialed.spoof_src = dst.ip();
            return Ok(dialed);
        }
        self.inner.dial_udp(class, dst, src_port).await
    }

    fn relays_subnet_ping(&self) -> bool {
        self.inner.relays_subnet_ping()
    }

    fn exits_to(&self, dst: SocketAddr) -> bool {
        self.inner.exits_to(dst)
    }

    fn redirects(&self, class: FlowClass, dst: SocketAddr) -> bool {
        self.redirect(class, dst)
    }
}

/// Whether `ip` can be a single host's address: not multicast, not `0.0.0.0/8` ("this network",
/// the unspecified address included), and not `240.0.0.0/4` (reserved, the all-ones broadcast
/// included); for IPv6, not multicast or unspecified.
fn is_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let first = v4.octets()[0];
            !(v4.is_multicast() || first == 0 || first >= 240)
        }
        IpAddr::V6(v6) => !(v6.is_multicast() || v6.is_unspecified()),
    }
}

/// Refuse an exit-node flow aimed at a non-internet destination (see [`exit_dst_is_forbidden`]) or
/// at a subnet this host is attached to (see [`AttachedSubnets`]), read from the host right now.
fn refuse_forbidden_exit_dst(class: FlowClass, dst: SocketAddr) -> Result<(), DialError> {
    refuse_exit_dst_with(class, dst, AttachedSubnets::current)
}

/// [`refuse_forbidden_exit_dst`] with the attached-subnet source passed in, so [`ProxyExitDialer`]
/// and tests can supply it. Both exit dialers refuse through here, so a peer gets the same answer
/// whichever way its exit traffic leaves this host. `attached` is only called for an exit flow that
/// passed the fixed ranges, so subnet flows and already-refused exit flows never enumerate interfaces.
/// If the interfaces cannot be read the flow is refused: Go also drops its whole default route when
/// `interfaceRoutes` fails.
fn refuse_exit_dst_with(
    class: FlowClass,
    dst: SocketAddr,
    attached: impl FnOnce() -> std::io::Result<AttachedSubnets>,
) -> Result<(), DialError> {
    if class != FlowClass::ExitNode {
        return Ok(());
    }
    if exit_dst_is_forbidden(dst) {
        tracing::debug!(%dst, "exit dial refused: forbidden exit destination");
        return Err(DialError::ForbiddenDestination(dst));
    }
    let ip = dst.ip();
    // A translator on the way delivers to the IPv4 address inside, which may be on this LAN.
    let inner = match ip {
        IpAddr::V6(v6) => embedded_v4(v6).map(IpAddr::from),
        IpAddr::V4(_) => None,
    };
    match attached() {
        Ok(attached) if attached.forbids(ip) || inner.is_some_and(|ip| attached.forbids(ip)) => {
            tracing::debug!(%dst, "exit dial refused: on a subnet this host is attached to");
            Err(DialError::ForbiddenDestination(dst))
        }
        Ok(_) => Ok(()),
        Err(e) => {
            tracing::debug!(%dst, error = %e, "exit dial refused: cannot read this host's interfaces (fail closed)");
            Err(DialError::Io(e))
        }
    }
}

/// The subnets this host is attached to, which exit-node flows must not reach.
///
/// Ports Go's exit-node default route (`interfaceRoutes` and `shrinkDefaultRoute` in
/// `ipn/ipnlocal/local.go`): the exit route is the default route minus every interface prefix, plus
/// the host's own addresses, minus the fixed non-internet ranges. So an exit user gets the internet and
/// may reach the exit host's own public address, but not the rest of the LAN it sits on, even when
/// that LAN is a public range. A LAN peers should reach is advertised as a subnet route. Like Go,
/// every interface counts whatever its state, and Tailscale addresses and single-address prefixes
/// (`/32`, `/128`) are skipped.
#[derive(Debug, Default)]
struct AttachedSubnets {
    /// Each attached prefix, truncated to its network.
    nets: Vec<IpNet>,
    /// This host's own address on each of those prefixes; exit flows may still reach these.
    host_ips: Vec<IpAddr>,
}

impl AttachedSubnets {
    /// Read this host's interfaces now. Go recomputes the set on every link change, so a read per
    /// exit dial is never staler than Go's and needs no change watcher.
    fn current() -> std::io::Result<Self> {
        Ok(Self::from_interfaces(&if_addrs::get_if_addrs()?))
    }

    fn from_interfaces(ifaces: &[if_addrs::Interface]) -> Self {
        let mut out = Self::default();
        for iface in ifaces {
            let (ip, prefixlen) = match &iface.addr {
                if_addrs::IfAddr::V4(v4) if is_tailscale_v4(v4.ip) => continue,
                if_addrs::IfAddr::V6(v6) if is_tailscale_v6(v6.ip) => continue,
                if_addrs::IfAddr::V4(v4) => (IpAddr::V4(v4.ip), v4.prefixlen),
                if_addrs::IfAddr::V6(v6) => (IpAddr::V6(v6.ip), v6.prefixlen),
            };
            let Ok(net) = IpNet::new(ip, prefixlen) else {
                continue;
            };
            if net.prefix_len() == net.max_prefix_len() {
                continue;
            }
            out.nets.push(net.trunc());
            out.host_ips.push(ip);
        }
        out
    }

    /// Whether `ip` lies on an attached subnet without being one of this host's own addresses.
    fn forbids(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|net| net.contains(&ip)) && !self.host_ips.contains(&ip)
    }
}

/// Go `tsaddr.IsTailscaleIPv4`: in the CGNAT range `100.64.0.0/10` but not ChromeOS's VM range
/// `100.115.92.0/23`.
pub(crate) fn is_tailscale_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 0x40;
    let is_chromeos_vm = o[0] == 100 && o[1] == 115 && (o[2] & 0xfe) == 92;
    is_cgnat && !is_chromeos_vm
}

/// Go `tsaddr.TailscaleULARange`: `fd7a:115c:a1e0::/48`, which holds the 4via6 range too.
fn is_tailscale_v6(ip: Ipv6Addr) -> bool {
    ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0]
}

/// The IPv4 address that a 4via6 address (`fd7a:115c:a1e0:b1a::/64`) stands for (Go
/// `net/tsaddr/tsaddr.go:94-100`, `:302-308`). The bits between name the site and are not looked at.
pub(crate) fn unmap_via(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let o = ip.octets();
    (is_tailscale_v6(ip) && o[6..8] == [0x0b, 0x1a])
        .then(|| Ipv4Addr::new(o[12], o[13], o[14], o[15]))
}

/// The IPv4 address to which a translator or a tunnel on the way takes a packet for `ip`: NAT64
/// with the well-known prefix (`64:ff9b::/96`, RFC 6052) and 6to4 (`2002::/16`, RFC 3056).
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let o = ip.octets();
    match ip.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, ..] => Some(Ipv4Addr::new(o[12], o[13], o[14], o[15])),
        [0x2002, ..] => Some(Ipv4Addr::new(o[2], o[3], o[4], o[5])),
        _ => None,
    }
}

/// The environment variable that lists 4via6 targets to allow although they belong to this host or
/// its link, separated by commas: IPv4 addresses, prefixes (`127.1.0.0/16`) and ranges
/// (`127.0.0.1-127.0.0.9`). It is the same one as in Go v1.106.8 (`ipn/ipnlocal/via.go:20-28`).
const VIA_ADDITIONS_ENV: &str = "TS_4VIA6_ALLOW_LOCAL";

/// The targets of [`VIA_ADDITIONS_ENV`], read once.
static VIA_ADDITIONS: LazyLock<Vec<RangeInclusive<Ipv4Addr>>> = LazyLock::new(|| {
    // The unit tests expect no exceptions, whatever is set where they run.
    let value = if cfg!(test) {
        String::new()
    } else {
        std::env::var(VIA_ADDITIONS_ENV).unwrap_or_default()
    };
    let (ranges, rejected) = parse_via_additions(&value);
    for entry in rejected {
        tracing::warn!(
            entry,
            "{VIA_ADDITIONS_ENV}: not an IPv4 range, prefix or address"
        );
    }
    if !ranges.is_empty() {
        // Go calls it `4via6_allow_local`. Prometheus does not accept a name that starts with a digit,
        // and refuses all other metrics with it.
        ts_metrics::Metric::new_gauge("netstack_4via6_allow_local").set(1);
    }
    ranges
});

/// The ranges in the value of [`VIA_ADDITIONS_ENV`], and the entries that are none (Go
/// `generateViaTargetAdditions`, `ipn/ipnlocal/via.go:44-102`).
fn parse_via_additions(value: &str) -> (Vec<RangeInclusive<Ipv4Addr>>, Vec<&str>) {
    let parse = |entry: &str| {
        if let Some((from, to)) = entry.split_once('-') {
            let (from, to): (Ipv4Addr, Ipv4Addr) = (from.parse().ok()?, to.parse().ok()?);
            return (from <= to).then_some(from..=to);
        }
        let net: Ipv4Net = match entry.parse::<Ipv4Addr>() {
            Ok(ip) => ip.into(),
            Err(_) => entry.parse().ok()?,
        };
        Some(net.network()..=net.broadcast())
    };
    let (mut ranges, mut rejected) = (Vec::new(), Vec::new());
    for entry in value.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        match parse(entry) {
            Some(range) => ranges.push(range),
            None => rejected.push(entry),
        }
    }
    (ranges, rejected)
}

/// Counts refused 4via6 targets (Go `netstack.go:1534`).
fn metric_via_host_scoped_dropped() -> &'static ts_metrics::Metric {
    static M: LazyLock<&'static ts_metrics::Metric> =
        LazyLock::new(|| ts_metrics::Metric::new_counter("netstack_via_host_scoped_dropped"));
    &M
}

/// The address to dial from this host for a flow to `dst` that its class allows.
/// [`VIA_ADDITIONS_ENV`] can make exceptions for 4via6 targets.
pub(crate) fn dial_target(dst: SocketAddr) -> Result<SocketAddr, DialError> {
    dial_target_with(dst, &VIA_ADDITIONS)
}

/// [`dial_target`] with the exceptions passed in. Every dialer asks here.
///
/// IPv4 is dialed as it is. A 4via6 address stands for the IPv4 address inside it.
/// [`RouteTable::classify`](crate::RouteTable::classify) made sure that a 4via6 route covers it. The
/// packet filter saw only the outer address, so this is the only check of the inner one: the ranges of
/// Go's `routelimits.IsDisallowed` (`net/routelimits/routelimits.go:96-114`, by way of
/// `viaTargetAllowed` in `ipn/ipnlocal/via.go:107`) are refused, unless `via_additions` has them.
///
/// Refused whatever the operator advertises:
/// - the rest of the tailnet's own range. A wide route such as `fd00::/8` covers it, and a peer
///   could then reach other nodes of the tailnet in the name of this one;
/// - link-local and multicast, which the packet filter drops too;
/// - the unspecified address and the forms that hold an IPv4 address (`::ffff:0:0/96`, `::/96`).
///   The OS connects to that IPv4 address, for which no route was checked.
fn dial_target_with(
    dst: SocketAddr,
    via_additions: &[RangeInclusive<Ipv4Addr>],
) -> Result<SocketAddr, DialError> {
    let IpAddr::V6(ip) = dst.ip() else {
        return Ok(dst);
    };
    if let Some(v4) = unmap_via(ip) {
        // The other metadata addresses of `IsDisallowed` are link-local or Tailscale ones.
        let forbidden = v4.is_loopback()
            || v4.is_multicast()
            || v4.is_unspecified()
            || v4.is_broadcast()
            || v4.is_link_local()
            || is_tailscale_v4(v4);
        return if forbidden && !via_additions.iter().any(|range| range.contains(&v4)) {
            metric_via_host_scoped_dropped().add(1);
            tracing::debug!(%dst, target = %v4, "dial refused: forbidden 4via6 target");
            Err(DialError::ForbiddenDestination(dst))
        } else {
            Ok(SocketAddr::new(v4.into(), dst.port()))
        };
    }
    let holds_v4 = matches!(ip.segments(), [0, 0, 0, 0, 0, 0 | 0xffff, ..]) && !ip.is_loopback();
    let is_link_local = ip.segments()[0] & 0xffc0 == 0xfe80;
    if is_tailscale_v6(ip) || is_link_local || ip.is_multicast() || holds_v4 {
        tracing::debug!(%dst, "dial refused: forbidden IPv6 destination");
        return Err(DialError::ForbiddenDestination(dst));
    }
    Ok(dst)
}

/// Connect a socket of the family of `dst`. This and [`connect_udp`] make every socket through
/// which a peer's traffic leaves this host, apart from the connection to an upstream proxy.
///
/// On a host without IPv6 an IPv6 connect fails at once, so the peer gets its refusal at once.
async fn connect_tcp(dst: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    let sock = match dst {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    sock.set_nodelay(true)?;
    sock.bind(unspecified(dst))?;
    sock.connect(dst).await
}

/// [`connect_tcp`] for UDP. Sends from `src_port`, or from a random port if that one is taken (Go
/// v1.106.8 `wgengine/netstack/netstack.go:2138-2188`).
async fn connect_udp(dst: SocketAddr, src_port: u16) -> std::io::Result<tokio::net::UdpSocket> {
    let mut local = unspecified(dst);
    local.set_port(src_port);
    let sock = match tokio::net::UdpSocket::bind(local).await {
        Ok(sock) => sock,
        Err(e) => {
            tracing::debug!(%local, error = %e, "cannot keep the peer's UDP source port");
            tokio::net::UdpSocket::bind(unspecified(dst)).await?
        }
    };
    sock.connect(dst).await?;
    Ok(sock)
}

/// Which upstream proxy wire protocol to speak during the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyScheme {
    /// SOCKS5 (RFC 1928), with optional username/password auth (RFC 1929).
    Socks5,
    /// HTTP `CONNECT` tunnelling, with optional `Proxy-Authorization: Basic` auth.
    HttpConnect,
}

/// Configuration for an upstream proxy the [`ProxyExitDialer`] tunnels through.
#[derive(Clone)]
pub struct ProxyConfig {
    /// Address of the upstream proxy to connect to (e.g. a residential proxy endpoint).
    pub addr: SocketAddr,
    /// Wire protocol to speak to the proxy.
    pub scheme: ProxyScheme,
    /// Optional `(username, password)` credentials for proxy auth.
    pub auth: Option<(String, String)>,
}

// Manual Debug that NEVER prints the proxy credentials. `ProxyConfig` is `pub` (re-exported from
// the crate root), so a stray `tracing!(?cfg)`, `{:?}`, panic message, or test assertion must not
// be able to leak the residential-proxy username/password into logs or traces. The derived
// Debug would print `auth: Some(("user", "pass"))` verbatim; this elides it to `<redacted>`.
impl core::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("addr", &self.addr)
            .field("scheme", &self.scheme)
            .field("auth", &self.auth.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Dials destinations **through an upstream proxy**, so egress leaves via the proxy's IP rather
/// than this host's real origin IP.
///
/// # Why this exists
///
/// On a cloud exit node whose own IP must stay hidden, [`HostExitDialer`] would leak the host's
/// real IP. This dialer instead opens a TCP connection to the configured upstream proxy and
/// performs a SOCKS5 or HTTP `CONNECT` handshake to `dst`; the returned [`tokio::net::TcpStream`]
/// is the established tunnel, carrying raw bytes to `dst` exactly like a direct stream.
///
/// # Anti-leak posture (sacred)
///
/// On *any* proxy connect or handshake failure, this dialer returns `Err` — it never falls back
/// to a direct host-IP dial, because that would leak the real origin IP. UDP is refused for the
/// same reason ([`DialError::ProxyUdpUnsupported`]): HTTP CONNECT cannot carry UDP and SOCKS5
/// UDP-ASSOCIATE is not implemented, and we will not silently direct-dial UDP.
///
/// Exit-node flows are confined to the internet exactly as in [`HostExitDialer`], before the proxy
/// is contacted: the fixed non-internet ranges and every subnet this host is attached to are
/// refused with [`DialError::ForbiddenDestination`], and the flow is refused if the host's
/// interfaces cannot be read. The proxy reaches its targets from wherever it sits, so without this a
/// peer could have it connect into this host's LAN, or into the proxy's own LAN when the proxy runs
/// on that same network. Subnet flows are tunnelled unchanged.
///
/// IPv6 destinations are refused: the proxy may have no IPv6, and there is no other way out that
/// hides this host. A 4via6 address stands for an IPv4 address and goes through the proxy.
///
/// The handshake to the proxy is plaintext and needs no TLS, so this type adds no native-TLS
/// dependency.
#[derive(Clone, Debug)]
pub struct ProxyExitDialer {
    config: ProxyConfig,
    /// Where the exit guard reads this host's attached subnets; the live interfaces outside tests.
    attached: fn() -> std::io::Result<AttachedSubnets>,
}

impl ProxyExitDialer {
    /// Build a proxy dialer from an upstream proxy configuration.
    pub fn new(config: ProxyConfig) -> Self {
        Self {
            config,
            attached: AttachedSubnets::current,
        }
    }

    /// Where the proxy is to connect for this flow, if the flow is allowed.
    fn target(&self, class: FlowClass, dst: SocketAddr) -> Result<SocketAddr, DialError> {
        refuse_exit_dst_with(class, dst, self.attached)?;
        // No exceptions for 4via6 targets: they are for this host, and the proxy would connect to
        // its own loopback or link instead.
        match dial_target_with(dst, &[])? {
            target @ SocketAddr::V4(_) => Ok(target),
            SocketAddr::V6(_) => Err(DialError::ForbiddenDestination(dst)),
        }
    }

    /// Connect to the upstream proxy and tunnel to `dst`, returning the established stream.
    ///
    /// The whole handshake is bounded by [`PROXY_HANDSHAKE_TIMEOUT`] so a slow/malicious proxy
    /// cannot hang the dial; on timeout we fail closed rather than dial direct.
    async fn connect_through_proxy(
        &self,
        dst: SocketAddr,
    ) -> Result<tokio::net::TcpStream, DialError> {
        let handshake = async {
            // The proxy is reached over IPv4 only.
            let proxy_sock = tokio::net::TcpSocket::new_v4()?;
            proxy_sock.set_nodelay(true)?;
            proxy_sock.bind((Ipv4Addr::UNSPECIFIED, 0).into())?;
            let mut stream = proxy_sock.connect(self.config.addr).await?;

            match self.config.scheme {
                ProxyScheme::Socks5 => {
                    socks5_handshake(&mut stream, dst, &self.config.auth).await?
                }
                ProxyScheme::HttpConnect => {
                    http_connect_handshake(&mut stream, dst, &self.config.auth).await?
                }
            }
            Ok(stream)
        };

        match tokio::time::timeout(PROXY_HANDSHAKE_TIMEOUT, handshake).await {
            Ok(result) => result,
            Err(_elapsed) => Err(DialError::ProxyHandshake(format!(
                "proxy handshake timed out after {PROXY_HANDSHAKE_TIMEOUT:?}"
            ))),
        }
    }
}

/// Reject destinations that must never be reached through an exit-node egress: a peer could
/// otherwise drive this node to CONNECT the upstream proxy to loopback, link-local (incl. cloud
/// metadata `169.254.169.254`), or RFC1918 hosts on the proxy's side. Subnet routes legitimately
/// target private ranges (that *is* the subnet being routed), so this guard applies only to
/// exit-node flows.
///
/// In addition to loopback/private/link-local/unspecified, this also rejects:
/// - **CGNAT / shared `100.64.0.0/10` (RFC 6598)** — this is the Tailscale address range itself.
///   Without this, a malicious peer could aim an exit CONNECT at another tailnet node's `100.x`
///   address and reach internal tailnet hosts via the residential proxy.
/// - **Broadcast `255.255.255.255`** — never a legitimate egress target.
/// - **"This network" `0.0.0.0/8` (RFC 791)** — covers `0.0.0.0/8`, of which `0.0.0.0` (the
///   unspecified address) is one; the explicit `is_unspecified` check above is kept for clarity.
///
/// IPv6 is the other way round: only `2000::/3` is the internet (the IANA registry has no other
/// global unicast space), so everything else is refused. That covers `::1`, unique local addresses
/// (`fc00::/7`, with the tailnet and the metadata services of the clouds), link-local, multicast
/// and the forms that hold an IPv4 address. Where a packet ends up at an IPv4 address on the way
/// ([`embedded_v4`]), that address must be allowed. Teredo (`2001::/32`, RFC 4380) is refused as a
/// whole: it holds the IPv4 addresses of a server and of a client, and nothing uses it any more. This
/// is stricter than Go, which removes only link-local, multicast and the tailnet
/// (`ipn/ipnlocal/local.go:3788-3805`).
fn exit_dst_is_forbidden(dst: SocketAddr) -> bool {
    match dst.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // CGNAT / shared 100.64.0.0/10 (RFC 6598): the Tailscale range itself.
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 0x40;
            // "This network" 0.0.0.0/8 (RFC 791); includes the unspecified address.
            let is_this_network = o[0] == 0;
            // Class-E reserved 240.0.0.0/4 (RFC 1112). `Ipv4Addr::is_reserved` is nightly-only, so
            // check the octet; the all-ones broadcast 255.255.255.255 is already caught above.
            let is_class_e = o[0] >= 240;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                // Multicast 224.0.0.0/4 (RFC 5771) — incl. link-local multicast and SSDP
                // 239.255.255.250; never a valid unicast exit destination.
                || v4.is_multicast()
                || is_cgnat
                || is_this_network
                || is_class_e
        }
        IpAddr::V6(v6) => match embedded_v4(v6) {
            Some(v4) => exit_dst_is_forbidden(SocketAddr::new(v4.into(), dst.port())),
            None => {
                let is_teredo = v6.segments()[..2] == [0x2001, 0];
                v6.segments()[0] & 0xe000 != 0x2000 || is_teredo
            }
        },
    }
}

impl RealDialer for ProxyExitDialer {
    async fn dial_tcp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
    ) -> Result<tokio::net::TcpStream, DialError> {
        // Both Subnet and ExitNode flows tunnel through the upstream proxy; choosing this dialer
        // is the explicit decision to route all egress via the proxy's IP. SSRF guard: an
        // exit-node flow gets the same internet-only confinement as `HostExitDialer`, checked
        // before the proxy is contacted.
        let target = self.target(class, dst)?;

        match self.connect_through_proxy(target).await {
            Ok(stream) => {
                // No auth/credentials in the log line — only the scheme and destination.
                tracing::debug!(%dst, scheme = ?self.config.scheme, "proxy tunnel established");
                Ok(stream)
            }
            Err(e) => {
                tracing::debug!(%dst, scheme = ?self.config.scheme, error = %e, "proxy dial failed (fail-closed, no direct fallback)");
                Err(e)
            }
        }
    }

    async fn dial_udp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
        _src_port: u16,
    ) -> Result<DialedUdp, DialError> {
        // A forbidden exit destination is refused as such, as in `HostExitDialer`, so the guard
        // already holds should UDP tunnelling ever be added below.
        self.target(class, dst)?;
        // Fail closed: no UDP tunnelling is implemented, and a direct UDP dial would leak the
        // real origin IP. See [`DialError::ProxyUdpUnsupported`].
        tracing::debug!(%dst, "proxy UDP dial refused (anti-leak): no UDP tunnel, no direct fallback");
        Err(DialError::ProxyUdpUnsupported)
    }

    fn exits_to(&self, dst: SocketAddr) -> bool {
        self.target(FlowClass::ExitNode, dst).is_ok()
    }

    fn relays_subnet_ping(&self) -> bool {
        // Subnet flows leave through the proxy; a ping from this host would leak its address.
        false
    }
}

/// Perform a SOCKS5 (RFC 1928) handshake over `stream`, requesting a CONNECT tunnel to `dst`.
///
/// Sends the method greeting (optionally offering username/password per RFC 1929), runs the
/// auth sub-negotiation if the proxy selects it, then issues the CONNECT command and validates
/// the reply. Returns `Err(ProxyHandshake)` on any protocol violation or non-success reply.
async fn socks5_handshake(
    stream: &mut tokio::net::TcpStream,
    dst: SocketAddr,
    auth: &Option<(String, String)>,
) -> Result<(), DialError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const VER: u8 = 0x05;
    const NO_AUTH: u8 = 0x00;
    const USER_PASS: u8 = 0x02;

    // Greeting: offer no-auth, plus user/pass when credentials are configured.
    if auth.is_some() {
        stream.write_all(&[VER, 2, NO_AUTH, USER_PASS]).await?;
    } else {
        stream.write_all(&[VER, 1, NO_AUTH]).await?;
    }

    let mut sel = [0u8; 2];
    stream.read_exact(&mut sel).await?;
    if sel[0] != VER {
        return Err(DialError::ProxyHandshake(format!(
            "socks5: bad version byte 0x{:02x} in method reply",
            sel[0]
        )));
    }
    match sel[1] {
        NO_AUTH => {}
        USER_PASS => {
            let (user, pass) = auth.as_ref().ok_or_else(|| {
                DialError::ProxyHandshake(
                    "socks5: proxy demanded user/pass auth but none configured".to_owned(),
                )
            })?;
            socks5_userpass_auth(stream, user, pass).await?;
        }
        other => {
            return Err(DialError::ProxyHandshake(format!(
                "socks5: proxy selected unsupported auth method 0x{other:02x}"
            )));
        }
    }

    // CONNECT request. `ProxyExitDialer::target` lets only IPv4 through.
    let ip = match dst.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => {
            return Err(DialError::ProxyHandshake(
                "socks5: IPv6 destination refused".to_owned(),
            ));
        }
    };
    let port = dst.port();
    let mut req = Vec::with_capacity(10);
    req.extend_from_slice(&[VER, 0x01, 0x00, 0x01]); // CONNECT, reserved, ATYP=IPv4
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;

    // Reply header: VER REP RSV ATYP, then a bound address we discard.
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != VER {
        return Err(DialError::ProxyHandshake(format!(
            "socks5: bad version byte 0x{:02x} in connect reply",
            head[0]
        )));
    }
    if head[1] != 0x00 {
        return Err(DialError::ProxyHandshake(format!(
            "socks5: connect rejected with reply code 0x{:02x}",
            head[1]
        )));
    }
    // We only ever CONNECT to IPv4 destinations, so the only bound-address type we
    // expect back is IPv4. Reject anything else as a protocol violation rather than carrying dead
    // IPv6/domain parsing branches that this egress path can never legitimately produce.
    if head[3] != 0x01 {
        return Err(DialError::ProxyHandshake(format!(
            "socks5: unexpected bound-address type 0x{:02x} in reply (IPv4-only egress)",
            head[3]
        )));
    }
    let mut discard = [0u8; 4 + 2]; // IPv4 address + 2-byte port
    stream.read_exact(&mut discard).await?;
    Ok(())
}

/// RFC 1929 username/password sub-negotiation.
async fn socks5_userpass_auth(
    stream: &mut tokio::net::TcpStream,
    user: &str,
    pass: &str,
) -> Result<(), DialError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    if user.len() > 255 || pass.len() > 255 {
        return Err(DialError::ProxyHandshake(
            "socks5: username or password exceeds 255 bytes".to_owned(),
        ));
    }
    let mut msg = Vec::with_capacity(3 + user.len() + pass.len());
    msg.push(0x01); // auth sub-negotiation version
    msg.push(user.len() as u8);
    msg.extend_from_slice(user.as_bytes());
    msg.push(pass.len() as u8);
    msg.extend_from_slice(pass.as_bytes());
    stream.write_all(&msg).await?;

    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    if reply[1] != 0x00 {
        return Err(DialError::ProxyHandshake(format!(
            "socks5: user/pass auth rejected with status 0x{:02x}",
            reply[1]
        )));
    }
    Ok(())
}

/// Perform an HTTP `CONNECT` handshake over `stream`, tunnelling to `dst`.
///
/// Sends `CONNECT host:port HTTP/1.1` with a `Host` header (and optional `Proxy-Authorization:
/// Basic`), then reads the response head up to `\r\n\r\n` and requires a `200` status. Returns
/// `Err(ProxyHandshake)` on any non-2xx status or malformed response.
async fn http_connect_handshake(
    stream: &mut tokio::net::TcpStream,
    dst: SocketAddr,
    auth: &Option<(String, String)>,
) -> Result<(), DialError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let target = dst.to_string();
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some((user, pass)) = auth {
        let creds = base64_encode(format!("{user}:{pass}").as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {creds}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    // Read the response headers until the terminating CRLF CRLF. Cap to avoid unbounded reads.
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(DialError::ProxyHandshake(
                "http connect: proxy closed connection before response".to_owned(),
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if buf.len() > 8192 {
            return Err(DialError::ProxyHandshake(
                "http connect: response headers exceeded 8 KiB".to_owned(),
            ));
        }
    }

    // Status line: "HTTP/1.1 2xx ...". RFC 7231 §4.3.6 allows any 2xx for a successful CONNECT.
    let head = String::from_utf8_lossy(&buf);
    let status_line = head.lines().next().unwrap_or_default();
    let code = status_line.split_whitespace().nth(1).unwrap_or_default();
    let is_2xx =
        code.len() == 3 && code.starts_with('2') && code.bytes().all(|b| b.is_ascii_digit());
    if !is_2xx {
        return Err(DialError::ProxyHandshake(format!(
            "http connect: proxy returned status line {status_line:?}"
        )));
    }
    Ok(())
}

/// Standard base64 encoding (RFC 4648) for the `Proxy-Authorization: Basic` credential.
///
/// Hand-rolled to avoid adding a dependency; the input is only small credential strings.
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        // `chunks(3)` never yields an empty slice, but index symmetrically with b1/b2 so a future
        // refactor of the chunk size can't turn this into a panic.
        let b0 = *chunk.first().unwrap_or(&0) as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(n >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

/// The wildcard address to bind a socket to that connects to `dst`.
fn unspecified(dst: SocketAddr) -> SocketAddr {
    match dst {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A subnet ping runs from this host, so only dialers that send subnet flows from this host
    /// may relay one. A proxy dialer hides this host's address and must never ping from it.
    #[test]
    fn only_host_dialers_relay_subnet_pings() {
        let proxy = ProxyExitDialer::new(ProxyConfig {
            addr: "127.0.0.1:1080".parse().unwrap(),
            scheme: ProxyScheme::Socks5,
            auth: None,
        });
        let upstream = "127.0.0.1:53".parse().unwrap();
        assert!(DirectDialer.relays_subnet_ping());
        assert!(HostExitDialer.relays_subnet_ping());
        assert!(ExitDnsDialer::new(HostExitDialer, upstream).relays_subnet_ping());
        assert!(!proxy.relays_subnet_ping());
        assert!(!ExitDnsDialer::new(proxy, upstream).relays_subnet_ping());
    }

    #[tokio::test]
    async fn direct_dialer_refuses_exit_node_tcp() {
        let dst = "1.2.3.4:80".parse().unwrap();
        let err = DirectDialer.dial_tcp(FlowClass::ExitNode, dst).await;
        assert!(matches!(err, Err(DialError::ExitEgressRefused)));
    }

    #[tokio::test]
    async fn direct_dialer_refuses_exit_node_udp() {
        let dst = "1.2.3.4:53".parse().unwrap();
        let err = DirectDialer.dial_udp(FlowClass::ExitNode, dst, 0).await;
        assert!(matches!(err, Err(DialError::ExitEgressRefused)));
    }

    /// The opt-in exit dialer must not let an exit-node flow reach this host's loopback, even
    /// though a loopback listener is up and would accept: the default route classifies every
    /// destination as `ExitNode`, so this is the guard that keeps exit users off local services.
    #[tokio::test]
    async fn host_exit_dialer_refuses_exit_node_tcp_to_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = listener.local_addr().unwrap();

        let err = HostExitDialer.dial_tcp(FlowClass::ExitNode, dst).await;
        assert!(matches!(err, Err(DialError::ForbiddenDestination(d)) if d == dst));
    }

    /// The guard must not swallow legitimate exit traffic: an exit-node flow to a public address
    /// still egresses. A UDP connect needs no listener, so this exercises the real socket path.
    #[tokio::test]
    async fn host_exit_dialer_does_not_refuse_public_exit_udp() {
        let dst: SocketAddr = "203.0.113.1:9".parse().unwrap();
        let res = HostExitDialer.dial_udp(FlowClass::ExitNode, dst, 0).await;
        assert!(
            !matches!(
                res,
                Err(DialError::ForbiddenDestination(_)) | Err(DialError::ExitEgressRefused)
            ),
            "public exit UDP must not be refused"
        );
    }

    /// Every non-internet range is refused for exit-node TCP and UDP before any socket is created.
    #[tokio::test]
    async fn host_exit_dialer_refuses_forbidden_exit_destinations() {
        for dst in [
            "127.0.0.1:22",
            "10.0.0.1:80",
            "172.16.0.1:80",
            "192.168.50.1:80",
            "169.254.169.254:80",
            "100.100.100.100:53",
            "100.64.0.7:443",
            "224.0.0.251:5353",
            "255.255.255.255:67",
            "0.0.0.0:80",
        ] {
            let dst: SocketAddr = dst.parse().unwrap();
            let tcp = HostExitDialer.dial_tcp(FlowClass::ExitNode, dst).await;
            assert!(
                matches!(tcp, Err(DialError::ForbiddenDestination(_))),
                "exit TCP to {dst} must be refused"
            );
            let udp = HostExitDialer.dial_udp(FlowClass::ExitNode, dst, 0).await;
            assert!(
                matches!(udp, Err(DialError::ForbiddenDestination(_))),
                "exit UDP to {dst} must be refused"
            );
        }
    }

    /// Exit DNS for a resolver the exit node can't reach is answered by the upstream resolver, with
    /// replies still appearing to come from the address the client asked.
    #[tokio::test]
    async fn exit_dns_redirects_forbidden_resolvers_to_upstream() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let d = ExitDnsDialer::new(HostExitDialer, upstream_addr);

        let asked: SocketAddr = "172.20.10.1:53".parse().unwrap();
        let dialed = d.dial_udp(FlowClass::ExitNode, asked, 0).await.unwrap();
        assert_eq!(dialed.spoof_src, asked.ip());
        dialed.sock.send(b"query").await.unwrap();
        let mut b = [0u8; 16];
        let (n, _) = upstream.recv_from(&mut b).await.unwrap();
        assert_eq!(&b[..n], b"query");
    }

    #[tokio::test]
    async fn exit_dns_follows_resolver_changes_for_new_flows_only() {
        let (tx, rx) = watch::channel(None);
        let d = ExitDnsDialer::with_resolver(HostExitDialer, rx);
        let asked: SocketAddr = "127.0.0.2:53".parse().unwrap();
        let class = FlowClass::ExitNode;
        assert!(matches!(
            d.dial_udp(class, asked, 0).await,
            Err(DialError::ForbiddenDestination(_))
        ));

        let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tx.send_replace(Some(first.local_addr().unwrap()));
        let old = d.dial_udp(class, asked, 0).await.unwrap();
        let second = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let next = second.local_addr().unwrap();
        tx.send_replace(Some(next));
        assert_eq!(
            d.dial_tcp(class, asked).await.unwrap().peer_addr().unwrap(),
            next
        );
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tx.send_replace(Some(udp.local_addr().unwrap()));
        let new = d.dial_udp(class, asked, 0).await.unwrap();
        assert_eq!(new.sock.peer_addr().unwrap(), udp.local_addr().unwrap());
        assert_eq!(new.spoof_src, asked.ip());

        tx.send_replace(None);
        assert_eq!(old.sock.peer_addr().unwrap(), first.local_addr().unwrap());
        assert!(matches!(
            d.dial_tcp(class, asked).await,
            Err(DialError::ForbiddenDestination(_))
        ));
        assert!(matches!(
            d.dial_udp(class, asked, 0).await,
            Err(DialError::ForbiddenDestination(_))
        ));
    }

    /// Only DNS to forbidden resolvers is redirected: other ports stay forbidden, and DNS to a
    /// public resolver goes where the client sent it.
    #[tokio::test]
    async fn exit_dns_redirects_nothing_else() {
        let d = ExitDnsDialer::new(HostExitDialer, "127.0.0.1:9".parse().unwrap());
        for dst in ["192.168.50.1:80", "172.20.10.1:5353", "127.0.0.1:22"] {
            let dst: SocketAddr = dst.parse().unwrap();
            assert!(matches!(
                d.dial_udp(FlowClass::ExitNode, dst, 0).await,
                Err(DialError::ForbiddenDestination(_))
            ));
            assert!(matches!(
                d.dial_tcp(FlowClass::ExitNode, dst).await,
                Err(DialError::ForbiddenDestination(_))
            ));
        }
        assert!(!d.redirect(FlowClass::ExitNode, "203.0.113.1:53".parse().unwrap()));
        assert!(!d.redirect(FlowClass::Subnet, "192.168.1.1:53".parse().unwrap()));
    }

    /// DNS to a broadcast, multicast or `0.0.0.0/8` address is not redirected: none of them is a
    /// resolver, and the reply would be spoofed from it. It stays refused like any forbidden exit.
    #[tokio::test]
    async fn exit_dns_redirects_only_unicast_resolvers() {
        let d = ExitDnsDialer::new(HostExitDialer, "127.0.0.1:9".parse().unwrap());
        for dst in [
            "255.255.255.255:53",
            "224.0.0.251:53",
            "239.255.255.250:53",
            "0.0.0.0:53",
            "0.1.2.3:53",
            "[ff02::fb]:53",
        ] {
            let dst: SocketAddr = dst.parse().unwrap();
            assert!(!d.redirect(FlowClass::ExitNode, dst), "{dst} redirected");
            assert!(
                matches!(
                    d.dial_udp(FlowClass::ExitNode, dst, 0).await,
                    Err(DialError::ForbiddenDestination(_))
                ),
                "{dst} not refused"
            );
        }
        assert!(d.redirect(FlowClass::ExitNode, "192.168.1.1:53".parse().unwrap()));
    }

    /// Public destinations pass the guard (the connect itself is never attempted here).
    #[test]
    fn public_exit_destinations_are_not_forbidden() {
        for dst in [
            "203.0.113.1:443",
            "203.0.113.4:53",
            "203.0.113.5:80",
            "203.0.113.2:443",
        ] {
            assert!(!exit_dst_is_forbidden(dst.parse().unwrap()), "{dst}");
        }
    }

    /// An exit host on `198.51.100.0/24`, a public range, like a cloud LAN. It also has loopback, a
    /// Tailscale address, a public `/32` and an IPv6 address, none of which may add a subnet.
    fn exit_host_on_public_lan() -> AttachedSubnets {
        fn v4(name: &str, ip: &str, prefixlen: u8) -> if_addrs::Interface {
            let ip: Ipv4Addr = ip.parse().unwrap();
            if_addrs::Interface {
                name: name.to_owned(),
                addr: if_addrs::IfAddr::V4(if_addrs::Ifv4Addr {
                    ip,
                    netmask: ipnet::Ipv4Net::new(ip, prefixlen).unwrap().netmask(),
                    prefixlen,
                    broadcast: None,
                }),
                index: None,
                oper_status: if_addrs::IfOperStatus::Up,
                is_p2p: false,
                #[cfg(windows)]
                adapter_name: String::new(),
            }
        }
        let mut v6 = v4("en0", "198.51.100.5", 24);
        v6.addr = if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
            ip: "2001:db8::5".parse().unwrap(),
            netmask: "ffff:ffff:ffff:ffff::".parse().unwrap(),
            prefixlen: 64,
            broadcast: None,
        });
        let with_v6 = |ip: &str, prefixlen| {
            let mut iface = v6.clone();
            iface.addr = if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
                ip: ip.parse().unwrap(),
                netmask: Ipv6Addr::UNSPECIFIED,
                prefixlen,
                broadcast: None,
            });
            iface
        };
        AttachedSubnets::from_interfaces(&[
            with_v6("fd7a:115c:a1e0::5", 48),
            with_v6("2001:db8:9::9", 128),
            v4("lo0", "127.0.0.1", 8),
            v4("en0", "198.51.100.5", 24),
            v4("tailscale0", "100.101.102.103", 10),
            v4("en1", "203.0.113.9", 32),
            v6,
        ])
    }

    /// The set holds the attached prefixes Go's `interfaceRoutes` keeps and nothing else.
    #[test]
    fn attached_subnets_keep_what_go_interface_routes_keeps() {
        let host = exit_host_on_public_lan();
        assert_eq!(
            host.nets,
            [
                "127.0.0.0/8".parse::<IpNet>().unwrap(),
                "198.51.100.0/24".parse().unwrap(),
                "2001:db8::/64".parse().unwrap(),
            ]
        );
        assert!(host.forbids("198.51.100.7".parse().unwrap()));
        assert!(host.forbids("198.51.100.255".parse().unwrap()));
        assert!(
            !host.forbids("198.51.100.5".parse().unwrap()),
            "own address"
        );
        assert!(
            !host.forbids("203.0.113.9".parse().unwrap()),
            "single-address prefix"
        );
        assert!(
            !host.forbids("100.64.0.1".parse().unwrap()),
            "Tailscale prefix"
        );
        assert!(host.forbids("2001:db8::7".parse().unwrap()));
        assert!(!host.forbids("2001:db8::5".parse().unwrap()), "own address");
        assert!(!host.forbids("2001:db8:9::9".parse().unwrap()));
        assert!(!host.forbids("2001:db8:1::7".parse().unwrap()));
        assert!(!host.forbids("8.8.8.8".parse().unwrap()));
    }

    /// Regression: an exit user must not reach the exit host's own LAN when that LAN is a public
    /// range, which the fixed non-internet ranges miss. The host's own address and the internet stay
    /// reachable, and a subnet route over the same LAN still dials.
    #[test]
    fn exit_flow_to_the_hosts_attached_public_subnet_is_refused() {
        let check = |class, dst: &str| {
            let dst: SocketAddr = dst.parse().unwrap();
            refuse_exit_dst_with(class, dst, || Ok(exit_host_on_public_lan()))
        };
        assert!(matches!(
            check(FlowClass::ExitNode, "198.51.100.7:443"),
            Err(DialError::ForbiddenDestination(_))
        ));
        assert!(check(FlowClass::ExitNode, "198.51.100.5:443").is_ok());
        assert!(check(FlowClass::ExitNode, "8.8.8.8:443").is_ok());
        assert!(check(FlowClass::Subnet, "198.51.100.7:443").is_ok());

        // The same over IPv6, and for the IPv4 neighbour behind a NAT64 or 6to4 address.
        for dst in [
            "[2001:db8::7]:443",
            "[64:ff9b::198.51.100.7]:443",
            "[2002:c633:6407::1]:443",
        ] {
            assert!(
                matches!(
                    check(FlowClass::ExitNode, dst),
                    Err(DialError::ForbiddenDestination(_))
                ),
                "{dst}"
            );
        }
        assert!(check(FlowClass::ExitNode, "[2001:db8::5]:443").is_ok());
        assert!(check(FlowClass::ExitNode, "[2606:4700::1111]:443").is_ok());
        assert!(check(FlowClass::Subnet, "[2001:db8::7]:443").is_ok());
    }

    /// Without the list of interfaces the attached subnets are unknown, so nothing is dialed.
    #[test]
    fn ipv6_exit_flow_is_refused_when_the_interfaces_cannot_be_read() {
        let dst: SocketAddr = "[2606:4700::1111]:443".parse().unwrap();
        let unreadable = || Err(std::io::Error::other("no interface list"));
        assert!(refuse_exit_dst_with(FlowClass::ExitNode, dst, unreadable).is_err());
        assert!(refuse_exit_dst_with(FlowClass::Subnet, dst, unreadable).is_ok());
    }

    #[test]
    fn ipv6_exit_reaches_only_the_internet() {
        for ip in [
            "2606:4700:4700::1111",
            "2a00:1450::1",
            "2001:1::1",
            "2001:4860:4860::8888",
            "3fff:ffff::1",
            "64:ff9b::8.8.8.8",
            "2002:808:808::1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!exit_dst_is_forbidden(SocketAddr::new(ip, 443)), "{ip}");
        }
        for ip in [
            "::",
            "::1",
            "::8.8.8.8",
            "::ffff:8.8.8.8",
            "64:ff9b::127.0.0.1",
            "64:ff9b::192.168.1.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::808:808",
            "2002:7f00:1::1",
            "2002:c0a8:101::1",
            "2002:6440:1::1",
            // Teredo, with 127.0.0.1 and with 8.8.8.8 inside (each bit is inverted).
            "2001:0:4136:e378:8000:63bf:80ff:fffe",
            "2001:0:4136:e378:8000:63bf:f7f7:f7f7",
            "1fff::1",
            "4000::1",
            "fc00::1",
            "fd00:ec2::254",
            "fd7a:115c:a1e0::53",
            "fd7a:115c:a1e0:b1a::7:808:808",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "ff0e::1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(exit_dst_is_forbidden(SocketAddr::new(ip, 443)), "{ip}");
        }
    }

    #[test]
    fn subnet_routes_never_reach_these_ipv6_addresses() {
        for ip in [
            "::",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "fe80::1",
            "febf::1",
            "ff02::1",
            "ff0e::1",
            "fd7a:115c:a1e0::53",
            "fd7a:115c:a1e0:ab12::1",
        ] {
            let dst = SocketAddr::new(ip.parse().unwrap(), 80);
            assert!(
                matches!(dial_target(dst), Err(DialError::ForbiddenDestination(d)) if d == dst),
                "{ip}"
            );
        }
        for dst in [
            "[2001:db8::1]:80",
            "[fd00:1::1]:80",
            "[fd7a:115c:a1e1::1]:80",
            "[::1]:80",
            "127.0.0.1:80",
            "169.254.1.1:80",
        ] {
            let dst = dst.parse().unwrap();
            assert_eq!(dial_target(dst).unwrap(), dst);
        }
    }

    #[test]
    fn a_4via6_address_is_dialed_as_its_ipv4_target() {
        for site in ["0:7", "0:ffff", "1234:7"] {
            let dst = format!("[fd7a:115c:a1e0:b1a:{site}:a01:203]:8080");
            assert_eq!(
                dial_target(dst.parse().unwrap()).unwrap(),
                "10.1.2.3:8080".parse().unwrap(),
                "{site}"
            );
        }
        // The list of Go's `routelimits.IsDisallowed`.
        for target in [
            "127.0.0.1",
            "127.255.255.254",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "169.254.169.254",
            "169.254.1.1",
            "100.100.100.100",
            "100.64.0.1",
        ] {
            let v4: Ipv4Addr = target.parse().unwrap();
            let [a, b, c, d] = v4.octets();
            let dst = format!("[fd7a:115c:a1e0:b1a:0:7:{a:02x}{b:02x}:{c:02x}{d:02x}]:80");
            assert!(
                matches!(
                    dial_target(dst.parse().unwrap()),
                    Err(DialError::ForbiddenDestination(_))
                ),
                "{target}"
            );
        }
    }

    /// The cases of Go's `TestGenerateViaTargetAdditions` (`ipn/ipnlocal/via_test.go`).
    #[test]
    fn via_additions_are_parsed_as_in_go() {
        let range = |from: &str, to: &str| from.parse().unwrap()..=to.parse().unwrap();
        for (value, ranges, rejected) in [
            ("", vec![], vec![]),
            (" , ", vec![], vec![]),
            ("asdf,fdsa", vec![], vec!["asdf", "fdsa"]),
            (
                "100.0.0.0-100.1.0.0",
                vec![range("100.0.0.0", "100.1.0.0")],
                vec![],
            ),
            (
                "127.1.0.0/16",
                vec![range("127.1.0.0", "127.1.255.255")],
                vec![],
            ),
            (
                "255.255.255.255",
                vec![range("255.255.255.255", "255.255.255.255")],
                vec![],
            ),
            ("127.0.0.9-127.0.0.1", vec![], vec!["127.0.0.9-127.0.0.1"]),
            (
                "fe80::-fe80::ffff,fe80::/120,[fe80::],fe80::",
                vec![],
                vec!["fe80::-fe80::ffff", "fe80::/120", "[fe80::]", "fe80::"],
            ),
            (
                "\n\n192.0.0.5-192.0.0.10\n ,\tasdf,\t127.1.0.0/16,      8.8.8.8\t\t",
                vec![
                    range("192.0.0.5", "192.0.0.10"),
                    range("127.1.0.0", "127.1.255.255"),
                    range("8.8.8.8", "8.8.8.8"),
                ],
                vec!["asdf"],
            ),
        ] {
            assert_eq!(parse_via_additions(value), (ranges, rejected), "{value:?}");
        }
    }

    /// The reply must carry the 4via6 address that the peer sent to, not the IPv4 target.
    #[tokio::test]
    async fn a_4via6_udp_reply_comes_from_the_4via6_address() {
        let dst: SocketAddr = "[fd7a:115c:a1e0:b1a:0:7:c000:201]:9".parse().unwrap();
        for dialed in [
            DirectDialer.dial_udp(FlowClass::Subnet, dst, 0).await,
            HostExitDialer.dial_udp(FlowClass::Subnet, dst, 0).await,
        ] {
            let dialed = dialed.unwrap();
            assert_eq!(dialed.spoof_src, dst.ip());
            assert_eq!(
                dialed.sock.peer_addr().unwrap(),
                "192.0.2.1:9".parse().unwrap()
            );
        }
    }

    /// Both dialers reach an IPv6 service behind a subnet route, over TCP and UDP.
    #[tokio::test]
    async fn subnet_dialers_reach_an_ipv6_service() {
        let tcp = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let dst = tcp.local_addr().unwrap();
        let conn = DirectDialer.dial_tcp(FlowClass::Subnet, dst).await.unwrap();
        assert_eq!(conn.peer_addr().unwrap(), dst);
        let conn = HostExitDialer
            .dial_tcp(FlowClass::Subnet, dst)
            .await
            .unwrap();
        assert_eq!(conn.peer_addr().unwrap(), dst);

        let udp = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let dst = udp.local_addr().unwrap();
        for dialed in [
            DirectDialer.dial_udp(FlowClass::Subnet, dst, 0).await,
            HostExitDialer.dial_udp(FlowClass::Subnet, dst, 0).await,
        ] {
            let dialed = dialed.unwrap();
            assert_eq!(dialed.spoof_src, dst.ip());
            dialed.sock.send(b"hi").await.unwrap();
            let mut buf = [0; 8];
            assert_eq!(udp.recv(&mut buf).await.unwrap(), 2);
        }
    }

    /// Not knowing the host's subnets refuses the exit flow instead of dialing it; subnet flows and
    /// flows the fixed ranges refuse never read the interfaces at all.
    #[test]
    fn exit_flow_is_refused_when_the_interfaces_cannot_be_read() {
        let unreadable = || Err(std::io::Error::other("getifaddrs failed"));
        let public: SocketAddr = "8.8.8.8:443".parse().unwrap();
        assert!(matches!(
            refuse_exit_dst_with(FlowClass::ExitNode, public, unreadable),
            Err(DialError::Io(_))
        ));
        let unread = || -> std::io::Result<AttachedSubnets> { panic!("interfaces read") };
        assert!(refuse_exit_dst_with(FlowClass::Subnet, public, unread).is_ok());
        let lan: SocketAddr = "10.0.0.1:80".parse().unwrap();
        assert!(matches!(
            refuse_exit_dst_with(FlowClass::ExitNode, lan, unread),
            Err(DialError::ForbiddenDestination(_))
        ));
    }

    /// The host's real interfaces can be read, and its own addresses are never refused.
    #[test]
    fn this_hosts_own_addresses_are_never_attached_subnet_refusals() {
        let host = AttachedSubnets::current().expect("read this host's interfaces");
        for ip in &host.host_ips {
            assert!(!host.forbids(*ip), "{ip}");
        }
    }

    /// The opt-in exit dialer also egresses subnet flows, identically to [`DirectDialer`].
    #[tokio::test]
    async fn host_exit_dialer_egresses_subnet_tcp() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = listener.local_addr().unwrap();

        let stream = HostExitDialer
            .dial_tcp(FlowClass::Subnet, dst)
            .await
            .expect("host exit dialer should egress subnet TCP");
        assert_eq!(stream.peer_addr().unwrap(), dst);
    }

    /// A server that expects a fixed source port must see the one that the peer uses. If the host
    /// already uses that port, the flow gets another one instead of none.
    #[tokio::test]
    async fn udp_keeps_the_source_port_of_the_peer_if_it_is_free() {
        for ip in ["127.0.0.1", "::1"] {
            let Ok(server) = tokio::net::UdpSocket::bind((ip, 0)).await else {
                continue; // no IPv6 on this host
            };
            let dst = server.local_addr().unwrap();
            let seen_from = async |dialed: &DialedUdp| {
                dialed.sock.send(b"hi").await.unwrap();
                server.recv_from(&mut [0; 2]).await.unwrap().1.port()
            };
            // Another process can take the port between the probe and the dial.
            let mut kept = None;
            for _ in 0..10 {
                let probe = tokio::net::UdpSocket::bind(unspecified(dst)).await.unwrap();
                let port = probe.local_addr().unwrap().port();
                drop(probe);
                let dialed = DirectDialer.dial_udp(FlowClass::Subnet, dst, port).await;
                let dialed = dialed.unwrap();
                if seen_from(&dialed).await == port {
                    kept = Some((port, dialed));
                    break;
                }
            }
            let (port, _first) = kept.expect("the source port of the peer is never kept");

            let second = HostExitDialer.dial_udp(FlowClass::Subnet, dst, port).await;
            let second = second.expect("a port in use must not stop the flow");
            assert_ne!(seen_from(&second).await, port);
        }
    }

    /// The opt-in exit dialer egresses UDP, spoofing replies from the dialed destination. (Uses a
    /// subnet flow: a loopback destination is forbidden for exit flows, and the socket path is shared.)
    #[tokio::test]
    async fn host_exit_dialer_egresses_udp() {
        let dst = "127.0.0.1:53".parse().unwrap();
        let dialed = HostExitDialer
            .dial_udp(FlowClass::Subnet, dst, 0)
            .await
            .expect("host exit dialer should egress UDP");
        assert_eq!(dialed.spoof_src, dst.ip());
    }

    // ---- ProxyExitDialer ----

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    /// A loopback echo server: reads one chunk and writes it straight back. Acts as `dst`.
    async fn spawn_echo() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });
        addr
    }

    /// Pipe bytes both directions between two streams until either side closes.
    async fn splice(a: TcpStream, b: TcpStream) {
        let (mut ar, mut aw) = a.into_split();
        let (mut br, mut bw) = b.into_split();
        let f = tokio::io::copy(&mut ar, &mut bw);
        let g = tokio::io::copy(&mut br, &mut aw);
        let _outcome = tokio::join!(f, g);
    }

    /// Minimal in-process SOCKS5 proxy: no-auth greeting, IPv4 CONNECT, then splice to dst.
    async fn spawn_fake_socks5(expect_dst: SocketAddr) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            // Greeting: VER NMETHODS METHODS...
            let mut g = [0u8; 2];
            c.read_exact(&mut g).await.unwrap();
            let mut methods = vec![0u8; g[1] as usize];
            c.read_exact(&mut methods).await.unwrap();
            c.write_all(&[0x05, 0x00]).await.unwrap(); // select no-auth
            // CONNECT request: VER CMD RSV ATYP DST.ADDR(4) DST.PORT(2)
            let mut req = [0u8; 10];
            c.read_exact(&mut req).await.unwrap();
            assert_eq!(req[0], 0x05);
            assert_eq!(req[1], 0x01); // CONNECT
            assert_eq!(req[3], 0x01); // IPv4
            let dst_ip = std::net::Ipv4Addr::new(req[4], req[5], req[6], req[7]);
            let dst_port = u16::from_be_bytes([req[8], req[9]]);
            assert_eq!(SocketAddr::from((dst_ip, dst_port)), expect_dst);
            let upstream = TcpStream::connect(expect_dst).await.unwrap();
            // Reply: VER REP RSV ATYP BND.ADDR(4) BND.PORT(2)
            c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            splice(c, upstream).await;
        });
        addr
    }

    /// Minimal in-process HTTP CONNECT proxy: read request head, reply 200, then splice to dst.
    async fn spawn_fake_http_connect(expect_dst: SocketAddr) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                c.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&head);
            assert!(text.starts_with(&format!("CONNECT {expect_dst} HTTP/1.1")));
            c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let upstream = TcpStream::connect(expect_dst).await.unwrap();
            splice(c, upstream).await;
        });
        addr
    }

    async fn assert_tunnel_carries_bytes(dialer: &ProxyExitDialer, dst: SocketAddr) {
        // These tests exercise the tunnelling mechanism against a loopback echo/CONNECT target, so
        // they use `Subnet` (which legitimately targets private/loopback ranges). The exit-node
        // SSRF guard against forbidden destinations has its own test
        // (`proxy_dialer_refuses_forbidden_exit_destinations`).
        let mut stream = dialer
            .dial_tcp(FlowClass::Subnet, dst)
            .await
            .expect("proxy dialer should establish tunnel");
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[tokio::test]
    async fn proxy_dialer_socks5_tunnels_end_to_end() {
        let dst = spawn_echo().await;
        let proxy = spawn_fake_socks5(dst).await;
        let dialer = ProxyExitDialer::new(ProxyConfig {
            addr: proxy,
            scheme: ProxyScheme::Socks5,
            auth: None,
        });
        assert_tunnel_carries_bytes(&dialer, dst).await;
    }

    #[tokio::test]
    async fn proxy_dialer_http_connect_tunnels_end_to_end() {
        let dst = spawn_echo().await;
        let proxy = spawn_fake_http_connect(dst).await;
        let dialer = ProxyExitDialer::new(ProxyConfig {
            addr: proxy,
            scheme: ProxyScheme::HttpConnect,
            auth: Some(("user".to_owned(), "pass".to_owned())),
        });
        assert_tunnel_carries_bytes(&dialer, dst).await;
    }

    /// A proxy that immediately refuses the handshake must yield `Err`, never a direct fallback.
    #[tokio::test]
    async fn proxy_dialer_fails_closed_on_handshake_refusal() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            // Eat the greeting, then send a bogus version byte to reject.
            let mut g = [0u8; 2];
            let _read = c.read_exact(&mut g).await;
            let _written = c.write_all(&[0xff, 0xff]).await;
        });
        let dialer = ProxyExitDialer::new(ProxyConfig {
            addr: proxy,
            scheme: ProxyScheme::Socks5,
            auth: None,
        });
        let dst = "1.2.3.4:443".parse().unwrap();
        let err = dialer.dial_tcp(FlowClass::ExitNode, dst).await;
        assert!(matches!(err, Err(DialError::ProxyHandshake(_))));
    }

    /// A hostile SOCKS5 reply with a non-IPv4 bound-address type (here `ATYP=0x03` domain, plus an
    /// attacker-chosen huge length byte) must be REJECTED at the ATYP check, *before* any
    /// variable-length read — so a malicious proxy can't drive an unbounded/oversized read off the
    /// length field. The connect reply code is success (`0x00`), so the only thing standing between
    /// the proxy and a length-driven read is the `head[3] != 0x01` IPv4-only guard. We assert it
    /// fails closed with `ProxyHandshake` (no tunnel) rather than attempting to consume the
    /// advertised domain length. The fake proxy deliberately sends ONLY the 4-byte reply header and
    /// then nothing more: if the dialer tried to read the (non-existent) 255-byte domain it would
    /// block until `PROXY_HANDSHAKE_TIMEOUT` and surface a timeout `ProxyHandshake` instead — either
    /// way it fails closed, but the fast reject (no further read) is what this locks in.
    #[tokio::test]
    async fn proxy_dialer_socks5_rejects_non_ipv4_reply_atyp_before_unbounded_read() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            // Complete the greeting + method selection.
            let mut g = [0u8; 2];
            c.read_exact(&mut g).await.unwrap();
            let mut methods = vec![0u8; g[1] as usize];
            c.read_exact(&mut methods).await.unwrap();
            c.write_all(&[0x05, 0x00]).await.unwrap(); // no-auth
            // Consume the CONNECT request (VER CMD RSV ATYP DST.ADDR(4) DST.PORT(2)).
            let mut req = [0u8; 10];
            c.read_exact(&mut req).await.unwrap();
            // Hostile reply: VER=5, REP=0x00 (success), RSV=0, ATYP=0x03 (DOMAINNAME), then a length
            // byte of 0xFF claiming a 255-byte hostname — but send NOTHING after the header. A parser
            // that trusted ATYP/length would try to read 1 + 255 + 2 bytes that never arrive.
            let _written = c.write_all(&[0x05, 0x00, 0x00, 0x03, 0xff]).await;
            // Hold the connection open briefly so a (wrongly) reading dialer would block, not EOF.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });
        let dialer = ProxyExitDialer::new(ProxyConfig {
            addr: proxy,
            scheme: ProxyScheme::Socks5,
            auth: None,
        });
        let dst = "1.2.3.4:443".parse().unwrap();
        // Bound the call well under the proxy's 200ms hold: the ATYP guard rejects synchronously
        // after the 4-byte header read, so this returns near-instantly. If a regression instead
        // tried to read the (never-sent) 255-byte domain, it would block until the proxy drops the
        // socket (~200ms → EOF) or the handshake timeout — this 100ms bound makes "reject *before*
        // the read" independent of the error-type discrimination below (belt-and-suspenders).
        let err = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            dialer.dial_tcp(FlowClass::ExitNode, dst),
        )
        .await
        .expect("the ATYP guard must reject synchronously, not block on a variable-length read");
        assert!(
            matches!(err, Err(DialError::ProxyHandshake(_))),
            "a non-IPv4 reply ATYP must fail closed at the guard, got {err:?}"
        );
    }

    /// Connecting to a dead proxy address surfaces an error — no direct fallback.
    #[tokio::test]
    async fn proxy_dialer_fails_closed_when_proxy_unreachable() {
        let (_held, proxy) = ts_test_util::refusing_port().await;
        let dialer = ProxyExitDialer::new(ProxyConfig {
            addr: proxy,
            scheme: ProxyScheme::HttpConnect,
            auth: None,
        });
        let dst = "1.2.3.4:443".parse().unwrap();
        let err = dialer.dial_tcp(FlowClass::ExitNode, dst).await;
        assert!(err.is_err(), "unreachable proxy must fail, not fall back");
    }

    /// UDP egress through the proxy must fail closed (no UDP tunnelling, no direct-IP leak).
    #[tokio::test]
    async fn proxy_dialer_udp_fails_closed() {
        let dialer = ProxyExitDialer::new(ProxyConfig {
            addr: "127.0.0.1:1080".parse().unwrap(),
            scheme: ProxyScheme::Socks5,
            auth: None,
        });
        let dst = "1.2.3.4:53".parse().unwrap();
        let err = dialer.dial_udp(FlowClass::ExitNode, dst, 0).await;
        assert!(matches!(err, Err(DialError::ProxyUdpUnsupported)));
    }

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
    }

    /// SOCKS5 proxy that demands user/pass (RFC 1929), verifies the credentials, then CONNECTs.
    async fn spawn_fake_socks5_userpass(
        expect_dst: SocketAddr,
        expect_user: &'static str,
        expect_pass: &'static str,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            // Greeting: VER NMETHODS METHODS...
            let mut g = [0u8; 2];
            c.read_exact(&mut g).await.unwrap();
            let mut methods = vec![0u8; g[1] as usize];
            c.read_exact(&mut methods).await.unwrap();
            assert!(methods.contains(&0x02), "client must offer user/pass");
            c.write_all(&[0x05, 0x02]).await.unwrap(); // select user/pass
            // Auth sub-negotiation: VER ULEN USER PLEN PASS
            let mut hdr = [0u8; 2];
            c.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x01);
            let mut user = vec![0u8; hdr[1] as usize];
            c.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            c.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            c.read_exact(&mut pass).await.unwrap();
            assert_eq!(user, expect_user.as_bytes());
            assert_eq!(pass, expect_pass.as_bytes());
            c.write_all(&[0x01, 0x00]).await.unwrap(); // auth success
            // CONNECT request.
            let mut req = [0u8; 10];
            c.read_exact(&mut req).await.unwrap();
            let dst_ip = std::net::Ipv4Addr::new(req[4], req[5], req[6], req[7]);
            let dst_port = u16::from_be_bytes([req[8], req[9]]);
            assert_eq!(SocketAddr::from((dst_ip, dst_port)), expect_dst);
            let upstream = TcpStream::connect(expect_dst).await.unwrap();
            c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            splice(c, upstream).await;
        });
        addr
    }

    #[tokio::test]
    async fn proxy_dialer_socks5_userpass_auth_tunnels() {
        let dst = spawn_echo().await;
        let proxy = spawn_fake_socks5_userpass(dst, "alice", "s3cret").await;
        let dialer = ProxyExitDialer::new(ProxyConfig {
            addr: proxy,
            scheme: ProxyScheme::Socks5,
            auth: Some(("alice".to_owned(), "s3cret".to_owned())),
        });
        assert_tunnel_carries_bytes(&dialer, dst).await;
    }

    /// A SOCKS5 proxy that rejects the user/pass auth must fail closed.
    #[tokio::test]
    async fn proxy_dialer_socks5_auth_rejected_fails_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut g = [0u8; 2];
            c.read_exact(&mut g).await.unwrap();
            let mut methods = vec![0u8; g[1] as usize];
            c.read_exact(&mut methods).await.unwrap();
            c.write_all(&[0x05, 0x02]).await.unwrap(); // select user/pass
            // Drain the auth message, then reject with a non-zero status.
            let mut hdr = [0u8; 2];
            let _n = c.read_exact(&mut hdr).await;
            let mut user = vec![0u8; hdr[1] as usize];
            let _n = c.read_exact(&mut user).await;
            let mut plen = [0u8; 1];
            let _n = c.read_exact(&mut plen).await;
            let mut pass = vec![0u8; plen[0] as usize];
            let _n = c.read_exact(&mut pass).await;
            let _n = c.write_all(&[0x01, 0x01]).await; // auth failure
        });
        let dialer = ProxyExitDialer::new(ProxyConfig {
            addr: proxy,
            scheme: ProxyScheme::Socks5,
            auth: Some(("alice".to_owned(), "wrong".to_owned())),
        });
        let dst = "1.2.3.4:443".parse().unwrap();
        let err = dialer.dial_tcp(FlowClass::ExitNode, dst).await;
        assert!(matches!(err, Err(DialError::ProxyHandshake(_))));
    }

    /// HTTP CONNECT proxies may answer with any 2xx (not only `200`); the tunnel must establish.
    #[tokio::test]
    async fn proxy_dialer_http_connect_accepts_2xx() {
        let dst = spawn_echo().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let expect_dst = dst;
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                c.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            c.write_all(b"HTTP/1.1 201 Tunnel\r\n\r\n").await.unwrap();
            let upstream = TcpStream::connect(expect_dst).await.unwrap();
            splice(c, upstream).await;
        });
        let dialer = ProxyExitDialer::new(ProxyConfig {
            addr: proxy,
            scheme: ProxyScheme::HttpConnect,
            auth: None,
        });
        assert_tunnel_carries_bytes(&dialer, dst).await;
    }

    /// SSRF guard: an exit-node flow aimed at a loopback/private/link-local/metadata destination is
    /// refused before any proxy connection is attempted.
    #[tokio::test]
    async fn proxy_dialer_refuses_forbidden_exit_destinations() {
        let dialer = ProxyExitDialer::new(ProxyConfig {
            addr: "127.0.0.1:1080".parse().unwrap(),
            scheme: ProxyScheme::Socks5,
            auth: None,
        });
        for forbidden in [
            "127.0.0.1:80",
            "10.0.0.5:443",
            "192.168.1.1:443",
            "169.254.169.254:80", // cloud metadata
            "0.0.0.0:80",
        ] {
            let dst: SocketAddr = forbidden.parse().unwrap();
            let err = dialer.dial_tcp(FlowClass::ExitNode, dst).await;
            assert!(
                matches!(err, Err(DialError::ForbiddenDestination(d)) if d == dst),
                "exit dial to {forbidden} must be refused"
            );
            let err = dialer.dial_udp(FlowClass::ExitNode, dst, 0).await.err();
            assert!(
                matches!(err, Some(DialError::ForbiddenDestination(d)) if d == dst),
                "exit UDP to {forbidden} must be refused"
            );
        }
    }

    /// A proxy dialer on the exit host of [`exit_host_on_public_lan`], tunnelling via `proxy`.
    fn proxy_dialer_on_public_lan(proxy: SocketAddr) -> ProxyExitDialer {
        ProxyExitDialer {
            config: ProxyConfig {
                addr: proxy,
                scheme: ProxyScheme::Socks5,
                auth: None,
            },
            attached: || Ok(exit_host_on_public_lan()),
        }
    }

    /// Regression: an exit flow through the upstream proxy must not reach the exit host's own LAN
    /// when that LAN is a public range, and is refused before the proxy is contacted. The proxy
    /// here accepts connections, so a dialer that skipped the guard would open a SOCKS5 handshake
    /// for the LAN address and hang waiting for the reply.
    #[tokio::test]
    async fn proxy_exit_flow_to_the_hosts_attached_subnet_is_refused_before_the_proxy() {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dialer = proxy_dialer_on_public_lan(proxy.local_addr().unwrap());
        let lan: SocketAddr = "198.51.100.7:443".parse().unwrap();

        let tcp = tokio::time::timeout(
            Duration::from_secs(2),
            dialer.dial_tcp(FlowClass::ExitNode, lan),
        )
        .await
        .expect("the LAN dial must be refused at once, not handed to the proxy");
        assert!(
            matches!(tcp, Err(DialError::ForbiddenDestination(d)) if d == lan),
            "{tcp:?}"
        );
        let udp = dialer.dial_udp(FlowClass::ExitNode, lan, 0).await.err();
        assert!(
            matches!(udp, Some(DialError::ForbiddenDestination(d)) if d == lan),
            "{udp:?}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), proxy.accept())
                .await
                .is_err(),
            "the proxy must never be contacted"
        );
    }

    /// The guard keeps what Go's exit route keeps: the internet and the exit host's own address on
    /// its LAN, and a subnet flow over that LAN is not an exit flow at all. Each of these gets past
    /// the guard to the proxy, which here is not listening, so the TCP dial fails at the connect;
    /// UDP then fails closed because it is never tunnelled.
    #[tokio::test]
    async fn proxy_dialer_hands_internet_own_address_and_subnet_flows_to_the_proxy() {
        let (_held, proxy) = ts_test_util::refusing_port().await;
        let dialer = proxy_dialer_on_public_lan(proxy);
        for (class, dst) in [
            (FlowClass::ExitNode, "8.8.8.8:443"),
            (FlowClass::ExitNode, "198.51.100.5:443"),
            (FlowClass::Subnet, "198.51.100.7:443"),
        ] {
            let dst: SocketAddr = dst.parse().unwrap();
            let tcp = dialer.dial_tcp(class, dst).await;
            assert!(
                matches!(&tcp, Err(DialError::Io(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused),
                "{class:?} {dst}: {tcp:?}"
            );
            let udp = dialer.dial_udp(class, dst, 0).await.err();
            assert!(
                matches!(udp, Some(DialError::ProxyUdpUnsupported)),
                "{class:?} {dst}: {udp:?}"
            );
        }
    }

    /// Not knowing the host's subnets refuses a proxied exit flow too, before the proxy.
    #[tokio::test]
    async fn proxy_exit_flow_is_refused_when_the_interfaces_cannot_be_read() {
        let dialer = ProxyExitDialer {
            config: ProxyConfig {
                addr: "127.0.0.1:1".parse().unwrap(),
                scheme: ProxyScheme::Socks5,
                auth: None,
            },
            attached: || Err(std::io::Error::other("getifaddrs failed")),
        };
        let public: SocketAddr = "8.8.8.8:443".parse().unwrap();
        let tcp = dialer.dial_tcp(FlowClass::ExitNode, public).await;
        assert!(
            matches!(&tcp, Err(DialError::Io(e)) if e.kind() == std::io::ErrorKind::Other),
            "{tcp:?}"
        );
        let udp = dialer.dial_udp(FlowClass::ExitNode, public, 0).await.err();
        assert!(matches!(udp, Some(DialError::Io(_))), "{udp:?}");
    }

    /// SSRF guard ranges: CGNAT/shared `100.64.0.0/10` (the Tailscale range itself), broadcast
    /// `255.255.255.255`, and "this network" `0.0.0.0/8` must all be forbidden for an exit-node
    /// flow, while a normal public IP and a CGNAT-adjacent-but-outside address stay allowed.
    /// Tests the `exit_dst_is_forbidden` predicate directly (the dialer-level refusal is covered by
    /// `proxy_dialer_refuses_forbidden_exit_destinations`).
    #[test]
    fn exit_ssrf_guard_rejects_cgnat_broadcast_and_this_network() {
        // 100.64.0.0/10 (RFC 6598) — the Tailscale address range itself.
        for forbidden in [
            "100.64.0.1:443",       // bottom of 100.64/10
            "100.127.255.255:80",   // top of 100.64/10
            "255.255.255.255:80",   // broadcast
            "0.0.0.1:80",           // 0.0.0.0/8 "this network"
            "224.0.0.1:80",         // bottom of multicast 224.0.0.0/4 (all-systems)
            "239.255.255.250:1900", // SSDP multicast, top-ish of 224/4
            "240.0.0.1:80",         // bottom of class-E reserved 240.0.0.0/4
            "254.255.255.255:80",   // top of class-E (below the 255.255.255.255 broadcast)
        ] {
            let dst: SocketAddr = forbidden.parse().unwrap();
            assert!(
                exit_dst_is_forbidden(dst),
                "exit dst {forbidden} must be forbidden (SSRF guard)"
            );
        }

        // A normal public IP is still ALLOWED.
        let public: SocketAddr = "203.0.113.1:443".parse().unwrap();
        assert!(
            !exit_dst_is_forbidden(public),
            "public IP 203.0.113.1 must remain an allowed exit destination"
        );

        // 203.0.113.2 is OUTSIDE 100.64.0.0/10 (the /10 only covers 100.64–100.127), so it is a
        // normal public address and must NOT be caught by the CGNAT guard.
        let cgnat_adjacent: SocketAddr = "203.0.113.2:443".parse().unwrap();
        assert!(
            !exit_dst_is_forbidden(cgnat_adjacent),
            "203.0.113.2 is outside 100.64/10 and must remain allowed"
        );

        // 223.255.255.255 is the last unicast address BELOW multicast (224/4); it must remain
        // allowed — proving the multicast guard starts exactly at 224, not earlier.
        let below_multicast: SocketAddr = "223.255.255.255:443".parse().unwrap();
        assert!(
            !exit_dst_is_forbidden(below_multicast),
            "223.255.255.255 is below the 224/4 multicast block and must remain allowed"
        );
    }

    /// The SSRF guard applies only to exit-node flows: a subnet route legitimately targets a
    /// private range (that *is* the routed subnet), so a private dst is allowed for `Subnet`.
    #[tokio::test]
    async fn proxy_dialer_allows_private_subnet_destinations() {
        let dst = spawn_echo().await; // 127.0.0.1 — private/loopback
        let proxy = spawn_fake_socks5(dst).await;
        let dialer = ProxyExitDialer::new(ProxyConfig {
            addr: proxy,
            scheme: ProxyScheme::Socks5,
            auth: None,
        });
        // Subnet class is NOT subject to the exit SSRF guard.
        let mut stream = dialer
            .dial_tcp(FlowClass::Subnet, dst)
            .await
            .expect("subnet dial to private dst should be allowed");
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }

    /// The redacting `Debug` impl must never print the proxy credentials.
    #[test]
    fn proxy_config_debug_redacts_credentials() {
        let cfg = ProxyConfig {
            addr: "203.0.113.1:1080".parse().unwrap(),
            scheme: ProxyScheme::Socks5,
            auth: Some(("user-secret".to_owned(), "p@ssw0rd".to_owned())),
        };
        let rendered = format!("{cfg:?}");
        assert!(rendered.contains("<redacted>"), "auth must be redacted");
        assert!(!rendered.contains("user-secret"), "username must not leak");
        assert!(!rendered.contains("p@ssw0rd"), "password must not leak");
    }
}

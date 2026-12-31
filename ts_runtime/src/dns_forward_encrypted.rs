//! Encrypted DNS upstream forwarding (DoH, plus DoT classification), ported from Go v1.106.0
//! `net/dns/publicdns/publicdns.go`, `net/dns/resolver/forwarder.go`, `net/dns/resolver/tsdns.go`,
//! and `net/tsdial/tsdial.go`.
//!
//! - **Known public DoH providers** ([`doh_endpoint_from_ip`], [`doh_ips_of_base`]): maps
//!   well-known public DNS IPs (Cloudflare, Google, Quad9, Mullvad, Wikimedia, Control D, CIRA,
//!   NextDNS) to their DoH base URLs and static dial IPs so DoH never recurses through DNS to
//!   resolve its own hostname.
//! - **URL classification** ([`resolve_encrypted_upstream`]):
//!   - `https://` uses static known-provider IPs, else `BootstrapResolution`, else an IP-literal
//!     host; arbitrary hostnames with no bootstrap IPs are refused (Go `forwarder.go:554-585,
//!     732-751`).
//!   - `http://` is accepted for IP-literal WireGuard-overlay DoH endpoints (Go
//!     `forwarder.go:720-730`).
//!   - `tls://` (DoT) is parsed off the wire in `ts_control` but not dialed yet, matching Go
//!     `forwarder.go:752-755` (`"tls:// resolvers not supported yet"`).
//! - **Per-route dialing** ([`DialTransport`], Go `forwarder.go:611, 1084-1089`,
//!   `tsdial.go:645-674`): targets covered by a tailnet route (or when an exit node is active)
//!   dial through the overlay (`channel.tcp_connect`); public/unrouted `https://` targets
//!   dial through the host dialer (`tokio::net::TcpStream::connect`), keeping usable IPv6 targets.
//!   `http://` never uses the host dialer. Nothing does while an exit node is selected, except for a
//!   server on an attached subnet with LAN access on. The questions of peers go through the exit proxy
//!   instead of the host dialer if there is one.
//! - **Scheduling, delays, and deadlines** ([`plan_scheduled_upstreams`],
//!   [`forward_scheduled`], Go `forwarder.go:403-453, 1438-1464`, `tsdns.go:426-446`):
//!   - Each planned resolver races independently under a [`DNS_QUERY_TIMEOUT`] (10 s) total
//!     deadline.
//!   - Only an upgraded public provider's UDP fallback is delayed: [`DOH_HEAD_START`] (500 ms) for
//!     the first IP of each family, plus [`WELL_KNOWN_HOST_BACKUP_DELAY`] (200 ms -> 700 ms) for
//!     subsequent IPs of the same provider and family.
//!   - Non-upgraded UDP resolvers and explicit DoH/HTTP resolvers start immediately (`0 ms`).
//!   - The answer of such a fallback did not travel encrypted, so it is logged as a warning.
//!   - Multiple dial addresses for one DoH upstream race with Go's happy-eyeballs
//!     [`USER_DIAL_FALLBACK_DELAY`] (300 ms, `tsdial.go:679`).
//! - **HTTP version**: the TLS handshake offers HTTP/2 and HTTP/1.1, and the server chooses. Quad9 and
//!   CIRA only answer over HTTP/2. Its connections are kept for the next query ([`connections`]).

mod connections;

use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use futures::{StreamExt, stream::FuturesUnordered};
use ipnet::IpNet;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
    time::{sleep, timeout},
};
use ts_bart::RoutingTable as _;
use ts_control::{DnsResolver, ResolverTransport, is_tailscale_ip};
use ts_forwarder::{FlowClass, RealDialer as _};
use ts_overlay_router::outbound::RouteAction;
use ts_tls_util::ServerName;
use ts_transport::PeerId;
use url::{Host, Url};

pub(crate) use self::connections::Connections;
use self::connections::Failed;
use crate::{
    magic_dns::{
        ClientTransport, DnsView, RecursivePlan, cap_doh_response, forward_query, is_soft_error,
        plan_question, response_matches_query, response_rcode,
    },
    overlay_dialer::{OverlayDialer, OverlayStream},
};

/// RFC 8484 media type for DNS wire-format messages (`forwarder.go:639`).
const DOH_MEDIA_TYPE: &str = "application/dns-message";

/// How long a query waits for the packet routes of its plan ([`LivePlan::run`]).
const ROUTES_TIMEOUT: Duration = Duration::from_secs(5);

/// Total per-query deadline across all racing resolvers (Go v1.106.0
/// `net/dns/resolver/tsdns.go:426`: `dnsQueryTimeout = 10 * time.Second`).
pub(crate) const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Head start given to an upgraded DoH provider before its plaintext UDP fallback starts
/// (Go v1.106.0 `net/dns/resolver/forwarder.go:98`: `dohHeadStart = 500 * time.Millisecond`).
pub(crate) const DOH_HEAD_START: Duration = Duration::from_millis(500);

/// Additional delay for a second/backup UDP IP of the same well-known provider and address family
/// (Go v1.106.0 `net/dns/resolver/forwarder.go:103`: `wellKnownHostBackupDelay = 200ms`).
pub(crate) const WELL_KNOWN_HOST_BACKUP_DELAY: Duration = Duration::from_millis(200);

/// How long an upstream REFUSED or SERVFAIL is held after the last resolver has started, in case a
/// healthier one answers (Go v1.106.0 `net/dns/resolver/forwarder.go:123`:
/// `rcodeHoldGrace = udpRaceTimeout`, 2 s).
pub(crate) const RCODE_HOLD_GRACE: Duration = Duration::from_secs(2);

/// Happy-eyeballs stagger between successive dial addresses of one DoH upstream
/// (Go v1.106.0 `net/tsdial/tsdial.go:679`: `userDialFallbackDelay = 300 * time.Millisecond`).
pub(crate) const USER_DIAL_FALLBACK_DELAY: Duration = Duration::from_millis(300);

/// Per-attempt timeout for a single DoH dial + HTTP exchange.
pub(crate) const DOH_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum DNS wire message size (RFC 1035 / RFC 8484). Caps response buffering to bound memory.
const MAX_DOH_RESPONSE: usize = 65_535;
/// The number of TLS 1.3 in a handshake (RFC 8446 section 4.2.1).
const TLS13: u16 = 0x0304;

/// Maximum HTTP response header block size accepted from a DoH upstream.
const MAX_DOH_HEADER_BYTES: usize = 16 * 1024;

/// RCODE 5 (REFUSED), used to preserve refusal relay parity with `magic_dns::forward_walk`.
const RCODE_REFUSED: u8 = 5;

const NEXTDNS_BASE: &str = "https://dns.nextdns.io/";
const CONTROLD_BASE: &str = "https://dns.controld.com/";

const NEXTDNS_V4_ONE: Ipv4Addr = Ipv4Addr::new(45, 90, 28, 0);
const NEXTDNS_V4_TWO: Ipv4Addr = Ipv4Addr::new(45, 90, 30, 0);
const NEXTDNS_V6_A_HI: u32 = 0x2a07_a8c0;
const NEXTDNS_V6_B_HI: u32 = 0x2a07_a8c1;

const WIKIMEDIA_V4: Ipv4Addr = Ipv4Addr::new(185, 71, 138, 138);
const WIKIMEDIA_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x067c, 0x0930, 0, 0, 0, 0, 1);

const CONTROLD_V4_ONE: Ipv4Addr = Ipv4Addr::new(76, 76, 2, 22);
const CONTROLD_V4_TWO: Ipv4Addr = Ipv4Addr::new(76, 76, 10, 22);
const CONTROLD_V6_ONE: Ipv6Addr = Ipv6Addr::new(0x2606, 0x1a40, 0, 0, 0, 0, 0, 0x22);
const CONTROLD_V6_TWO: Ipv6Addr = Ipv6Addr::new(0x2606, 0x1a40, 1, 0, 0, 0, 0, 0x22);

/// Static IP -> DoH base URL table ported verbatim from Go v1.106.0
/// `net/dns/publicdns/publicdns.go:167-315`.
///
/// OpenDNS is deliberately omitted (matching `publicdns.go:194-201`) because its DoH hostnames
/// resolve to different IPs than its port-53 resolvers. Control D customer ID-encoded IPv6 ranges
/// are deliberately omitted (matching `publicdns.go:60-68`) because they serve port-53 only.
const KNOWN_DOH_TABLE: &[(&str, &str)] = &[
    // Cloudflare
    ("1.1.1.1", "https://cloudflare-dns.com/dns-query"),
    ("1.0.0.1", "https://cloudflare-dns.com/dns-query"),
    (
        "2606:4700:4700::1111",
        "https://cloudflare-dns.com/dns-query",
    ),
    (
        "2606:4700:4700::1001",
        "https://cloudflare-dns.com/dns-query",
    ),
    // Cloudflare -Malware
    ("1.1.1.2", "https://security.cloudflare-dns.com/dns-query"),
    ("1.0.0.2", "https://security.cloudflare-dns.com/dns-query"),
    (
        "2606:4700:4700::1112",
        "https://security.cloudflare-dns.com/dns-query",
    ),
    (
        "2606:4700:4700::1002",
        "https://security.cloudflare-dns.com/dns-query",
    ),
    // Cloudflare -Malware -Adult
    ("1.1.1.3", "https://family.cloudflare-dns.com/dns-query"),
    ("1.0.0.3", "https://family.cloudflare-dns.com/dns-query"),
    (
        "2606:4700:4700::1113",
        "https://family.cloudflare-dns.com/dns-query",
    ),
    (
        "2606:4700:4700::1003",
        "https://family.cloudflare-dns.com/dns-query",
    ),
    // Google
    ("8.8.8.8", "https://dns.google/dns-query"),
    ("8.8.4.4", "https://dns.google/dns-query"),
    ("2001:4860:4860::8888", "https://dns.google/dns-query"),
    ("2001:4860:4860::8844", "https://dns.google/dns-query"),
    // Quad9
    ("9.9.9.9", "https://dns.quad9.net/dns-query"),
    ("149.112.112.112", "https://dns.quad9.net/dns-query"),
    ("2620:fe::fe", "https://dns.quad9.net/dns-query"),
    ("2620:fe::9", "https://dns.quad9.net/dns-query"),
    // Quad9 +ECS +DNSSEC
    ("9.9.9.11", "https://dns11.quad9.net/dns-query"),
    ("149.112.112.11", "https://dns11.quad9.net/dns-query"),
    ("2620:fe::11", "https://dns11.quad9.net/dns-query"),
    ("2620:fe::fe:11", "https://dns11.quad9.net/dns-query"),
    // Quad9 -DNSSEC
    ("9.9.9.10", "https://dns10.quad9.net/dns-query"),
    ("149.112.112.10", "https://dns10.quad9.net/dns-query"),
    ("2620:fe::10", "https://dns10.quad9.net/dns-query"),
    ("2620:fe::fe:10", "https://dns10.quad9.net/dns-query"),
    // Mullvad (default, adblock, base, extended, family, all)
    ("194.242.2.2", "https://dns.mullvad.net/dns-query"),
    ("2a07:e340::2", "https://dns.mullvad.net/dns-query"),
    ("194.242.2.3", "https://adblock.dns.mullvad.net/dns-query"),
    ("2a07:e340::3", "https://adblock.dns.mullvad.net/dns-query"),
    ("194.242.2.4", "https://base.dns.mullvad.net/dns-query"),
    ("2a07:e340::4", "https://base.dns.mullvad.net/dns-query"),
    ("194.242.2.5", "https://extended.dns.mullvad.net/dns-query"),
    ("2a07:e340::5", "https://extended.dns.mullvad.net/dns-query"),
    ("194.242.2.6", "https://family.dns.mullvad.net/dns-query"),
    ("2a07:e340::6", "https://family.dns.mullvad.net/dns-query"),
    ("194.242.2.9", "https://all.dns.mullvad.net/dns-query"),
    ("2a07:e340::9", "https://all.dns.mullvad.net/dns-query"),
    // Wikimedia
    ("185.71.138.138", "https://wikimedia-dns.org/dns-query"),
    ("2001:67c:930::1", "https://wikimedia-dns.org/dns-query"),
    // Control D free anycast resolvers
    ("76.76.2.0", "https://freedns.controld.com/p0"),
    ("76.76.10.0", "https://freedns.controld.com/p0"),
    ("2606:1a40::", "https://freedns.controld.com/p0"),
    ("2606:1a40:1::", "https://freedns.controld.com/p0"),
    ("76.76.2.1", "https://freedns.controld.com/p1"),
    ("76.76.10.1", "https://freedns.controld.com/p1"),
    ("2606:1a40::1", "https://freedns.controld.com/p1"),
    ("2606:1a40:1::1", "https://freedns.controld.com/p1"),
    ("76.76.2.2", "https://freedns.controld.com/p2"),
    ("76.76.10.2", "https://freedns.controld.com/p2"),
    ("2606:1a40::2", "https://freedns.controld.com/p2"),
    ("2606:1a40:1::2", "https://freedns.controld.com/p2"),
    ("76.76.2.3", "https://freedns.controld.com/p3"),
    ("76.76.10.3", "https://freedns.controld.com/p3"),
    ("2606:1a40::3", "https://freedns.controld.com/p3"),
    ("2606:1a40:1::3", "https://freedns.controld.com/p3"),
    ("76.76.2.4", "https://freedns.controld.com/family"),
    ("76.76.10.4", "https://freedns.controld.com/family"),
    ("2606:1a40::4", "https://freedns.controld.com/family"),
    ("2606:1a40:1::4", "https://freedns.controld.com/family"),
    // CIRA Canadian Shield (Private, Protected, Family)
    (
        "149.112.121.10",
        "https://private.canadianshield.cira.ca/dns-query",
    ),
    (
        "149.112.122.10",
        "https://private.canadianshield.cira.ca/dns-query",
    ),
    (
        "2620:10a:80bb::10",
        "https://private.canadianshield.cira.ca/dns-query",
    ),
    (
        "2620:10a:80bc::10",
        "https://private.canadianshield.cira.ca/dns-query",
    ),
    (
        "149.112.121.20",
        "https://protected.canadianshield.cira.ca/dns-query",
    ),
    (
        "149.112.122.20",
        "https://protected.canadianshield.cira.ca/dns-query",
    ),
    (
        "2620:10a:80bb::20",
        "https://protected.canadianshield.cira.ca/dns-query",
    ),
    (
        "2620:10a:80bc::20",
        "https://protected.canadianshield.cira.ca/dns-query",
    ),
    (
        "149.112.121.30",
        "https://family.canadianshield.cira.ca/dns-query",
    ),
    (
        "149.112.122.30",
        "https://family.canadianshield.cira.ca/dns-query",
    ),
    (
        "2620:10a:80bb::30",
        "https://family.canadianshield.cira.ca/dns-query",
    ),
    (
        "2620:10a:80bc::30",
        "https://family.canadianshield.cira.ca/dns-query",
    ),
];

fn in_nextdns_v6_range(ip: Ipv6Addr) -> bool {
    let octets = ip.octets();
    let hi = u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
    let bit32_clear = (octets[4] & 0x80) == 0;
    bit32_clear && (hi == NEXTDNS_V6_A_HI || hi == NEXTDNS_V6_B_HI)
}

fn in_controld_v6_range(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    segs[0] == 0x2606 && segs[1] == 0x1a40 && (segs[2] == 0 || segs[2] == 1)
}

fn in_nextdns_v4_range(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 45 && b == 90 && (c == 28 || c == 30)
}

fn nextdns_v6_gen(hi: u32, id: &[u8]) -> Ipv6Addr {
    let mut octets = [0u8; 16];
    octets[..4].copy_from_slice(&hi.to_be_bytes());
    let start = 16 - id.len();
    octets[start..].copy_from_slice(id);
    Ipv6Addr::from(octets)
}

fn decode_hex_bytes(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Return the DoH base URL for a known public DNS IP and whether it is DoH-only (does not speak
/// plaintext DNS on port 53). Ported from Go v1.106.0 `net/dns/publicdns/publicdns.go:39-70`.
pub(crate) fn doh_endpoint_from_ip(ip: IpAddr) -> Option<(String, bool)> {
    for &(ip_str, base) in KNOWN_DOH_TABLE {
        if ip_str.parse::<IpAddr>().ok() == Some(ip) {
            return Some((base.to_owned(), false));
        }
    }

    if let IpAddr::V6(v6) = ip
        && in_nextdns_v6_range(v6)
    {
        let octets = v6.octets();
        let trimmed = &octets[4..];
        let first_nonzero = trimmed
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(trimmed.len());
        let mut url = String::with_capacity(NEXTDNS_BASE.len() + 24);
        url.push_str(NEXTDNS_BASE);
        for &b in &trimmed[first_nonzero..] {
            use std::fmt::Write;
            let _ = write!(&mut url, "{b:02x}");
        }
        return Some((url, true));
    }

    None
}

/// Return the static dial IPs for a known DoH base URL. Ported from Go v1.106.0
/// `net/dns/publicdns/publicdns.go:97-137`.
pub(crate) fn doh_ips_of_base(doh_base: &str) -> Vec<IpAddr> {
    let mut ips: Vec<IpAddr> = KNOWN_DOH_TABLE
        .iter()
        .filter(|&&(_, base)| base == doh_base)
        .filter_map(|&(ip_str, _)| ip_str.parse::<IpAddr>().ok())
        .collect();
    if !ips.is_empty() {
        return ips;
    }

    if let Some(rest) = doh_base.strip_prefix(NEXTDNS_BASE) {
        let hex_str = rest
            .split_once(['/', '?'])
            .map_or(rest, |(prefix, _)| prefix);
        if let Some(id) = decode_hex_bytes(hex_str)
            && !id.is_empty()
            && id.len() <= 12
        {
            ips.push(IpAddr::V4(NEXTDNS_V4_ONE));
            ips.push(IpAddr::V4(NEXTDNS_V4_TWO));
            ips.push(IpAddr::V6(nextdns_v6_gen(NEXTDNS_V6_A_HI, &id)));
            ips.push(IpAddr::V6(nextdns_v6_gen(NEXTDNS_V6_B_HI, &id)));
            return ips;
        }
    }

    if doh_base.starts_with(CONTROLD_BASE) {
        return vec![
            IpAddr::V4(CONTROLD_V4_ONE),
            IpAddr::V4(CONTROLD_V4_TWO),
            IpAddr::V6(CONTROLD_V6_ONE),
            IpAddr::V6(CONTROLD_V6_TWO),
        ];
    }

    Vec::new()
}

/// Whether `ip` is a public DNS server that should only use DoH, not port-53 DNS.
/// Ported from Go v1.106.0 `net/dns/publicdns/publicdns.go:349-356`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn ip_is_doh_only_server(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            in_nextdns_v4_range(v4)
                || v4 == WIKIMEDIA_V4
                || v4 == CONTROLD_V4_ONE
                || v4 == CONTROLD_V4_TWO
        }
        IpAddr::V6(v6) => in_nextdns_v6_range(v6) || v6 == WIKIMEDIA_V6 || in_controld_v6_range(v6),
    }
}

/// Wire transport scheme of a dialable URL-based DNS upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EncryptedScheme {
    /// RFC 8484 DNS-over-HTTPS (`https://...`), dialed over TLS.
    Https,
    /// WireGuard-overlay DNS-over-HTTP (`http://...`, e.g. peerAPI DoH).
    Http,
}

/// Which network stack carries a DoH TCP connection, matching Go v1.106.0
/// `net/tsdial/tsdial.go:645-674` (`dialOneUser`) and `forwarder.go:611, 1084-1089`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DialTransport {
    /// Target is covered by a tailnet route (peer IP, subnet route, or active exit node):
    /// dial through the overlay netstack (`channel.tcp_connect`).
    Overlay,
    /// Target is not covered by any tailnet route (e.g. public DoH like `1.1.1.1` / `8.8.8.8` /
    /// IPv6 public or bootstrap resolver): dial through the host TCP stack (`SystemDial`).
    Host,
    /// Past a selected exit node, to a server on an attached subnet: a socket of the host that stays on
    /// that network ([`crate::lan_dns`]). It is not [`Self::Host`], so that selecting an exit node ends
    /// what is under way without one.
    Lan,
    /// As [`Self::Host`], but for a question of a peer behind an exit proxy: dial through that proxy.
    Proxy,
}

impl DialTransport {
    /// Whether this node asks with a socket of the host, outside the overlay.
    pub(crate) fn is_outside(self) -> bool {
        matches!(self, Self::Host | Self::Lan)
    }
}

/// A resolved socket address paired with the transport that reaches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DialTarget {
    /// Remote socket address (IPv4 or IPv6).
    pub(crate) addr: SocketAddr,
    /// Whether to dial over the overlay netstack or the host TCP stack.
    pub(crate) transport: DialTransport,
}

/// A validated, dialable DoH (or HTTP-over-WireGuard) upstream target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EncryptedUpstream {
    /// Original upstream URL (e.g. `https://dns.google/dns-query`).
    pub(crate) url: String,
    /// Scheme (`Https` or `Http`).
    pub(crate) scheme: EncryptedScheme,
    /// Host header value (authority host, plus `:port` when non-default).
    pub(crate) host_header: String,
    /// TLS SNI / certificate verification name (only used for `Https`).
    pub(crate) tls_host: String,
    /// Request target (`path` + optional `?query`).
    pub(crate) path_and_query: String,
    /// Resolved IPv4 and IPv6 dial targets with per-route transport selection.
    pub(crate) dial_addrs: Vec<DialTarget>,
}

impl EncryptedUpstream {
    fn attempt(&self, to: DialTarget) -> Attempt<'_> {
        Attempt {
            server: Server::Encrypted(&self.url),
            to,
        }
    }
}

/// What the forwarder does with a question: the exit node's DNS proxy, or these resolvers.
pub(crate) type QuestionPlan = (RecursivePlan, Vec<ScheduledUpstream>);

/// The view a question was planned with, and how to plan it again.
///
/// A query can wait for its task, for its turn or for a retry after it was planned. Every connection
/// and every packet of it goes out through [`run`](Self::run), which allows an [`Attempt`] only while
/// the same question, planned with the current view, still gives it. Go looks the routes up at each
/// dial (v1.106.0 `net/tsdial/tsdial.go:645-674`); ending work under way goes beyond Go.
#[derive(Clone)]
pub(crate) struct LivePlan {
    planned: Arc<DnsView>,
    live: watch::Receiver<Arc<DnsView>>,
    replan: Arc<dyn Fn(&DnsView) -> QuestionPlan + Send + Sync>,
}

/// One server that a query is sent to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Attempt<'a> {
    pub(crate) server: Server<'a>,
    pub(crate) to: DialTarget,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Server<'a> {
    /// The DNS proxy of the exit node, always over the overlay.
    Proxy,
    /// A plain resolver, over UDP or TCP.
    Plain,
    /// The resolver of this host, for a question of a peer.
    HostResolver,
    /// The [`EncryptedUpstream`] with this URL.
    Encrypted(&'a str),
}

impl Attempt<'_> {
    fn is_in(&self, (plan, scheduled): &QuestionPlan, now: &DnsView) -> bool {
        let DialTarget { addr, transport } = self.to;
        match self.server {
            Server::Proxy => *plan == RecursivePlan::Doh(addr),
            Server::Plain => {
                (scheduled.iter()).any(|s| s.target == UpstreamTarget::Udp(addr))
                    && udp_transport(now, addr.ip()) == transport
            }
            Server::HostResolver => {
                (scheduled.iter()).any(|s| s.target == UpstreamTarget::Udp(addr))
            }
            Server::Encrypted(url) => scheduled.iter().any(|s| {
                matches!(&s.target, UpstreamTarget::Encrypted(up)
                    if up.url == url && up.dial_addrs.contains(&self.to))
            }),
        }
    }
}

impl LivePlan {
    /// The plan of a question that this node or its host asks.
    pub(crate) fn new(
        planned: Arc<DnsView>,
        live: watch::Receiver<Arc<DnsView>>,
        query: Vec<u8>,
    ) -> Self {
        Self::replanned_by(planned, live, move |now| plan_question(now, &query))
    }

    pub(crate) fn replanned_by(
        planned: Arc<DnsView>,
        live: watch::Receiver<Arc<DnsView>>,
        replan: impl Fn(&DnsView) -> QuestionPlan + Send + Sync + 'static,
    ) -> Self {
        Self {
            planned,
            live,
            replan: Arc::new(replan),
        }
    }

    pub(crate) fn view(&self) -> &DnsView {
        &self.planned
    }

    /// Whether the question still goes to this server, over this network and through this peer.
    fn holds(&self, attempt: &Attempt<'_>) -> bool {
        let now = self
            .live
            .borrow()
            .for_peers(self.planned.exit_proxy.as_ref());
        let ip = attempt.to.addr.ip();
        attempt.is_in(&(self.replan)(&now), &now)
            && (attempt.to.transport != DialTransport::Overlay
                || overlay_peer(&now, ip) == overlay_peer(&self.planned, ip))
    }

    /// Run `work`, which makes `attempt`, once the installed packet routes send it to the peer that the
    /// current view names, and for as long as they do and the plan holds. `None` once that ends, or
    /// when the routes do not come in time.
    ///
    /// The DNS view and the packet routes come from two actors, in any order. Go installs the routes
    /// before the DNS configuration (v1.106.0 `wgengine/userspace.go:935-948`).
    ///
    /// This follows what the dataplane reports, not each packet. Another peer can still get a packet
    /// between a change of the routes and its report, or one that was already queued.
    pub(crate) async fn run<T>(
        &self,
        attempt: Attempt<'_>,
        work: impl Future<Output = T>,
    ) -> Option<T> {
        tokio::select! {
            biased;
            () = self.outdated(&attempt) => {
                tracing::debug!("dns: the plan changed, dropping the query to this server");
                None
            }
            res = async {
                timeout(ROUTES_TIMEOUT, self.until_routed(&attempt, true)).await.ok()?;
                tokio::select! {
                    biased;
                    () = self.until_routed(&attempt, false) => {
                        tracing::debug!("dns: the packet routes changed, dropping the query");
                        None
                    }
                    res = work => Some(res),
                }
            } => res,
        }
    }

    /// Whether the installed packet routes send `attempt` to the peer that the current view names. A
    /// query over the host's network or to this node itself needs no peer.
    fn is_routed(&self, attempt: &Attempt<'_>) -> bool {
        let Some(installed) = &self.planned.installed_routes else {
            return true;
        };
        if attempt.to.transport != DialTransport::Overlay {
            return true;
        }
        let ip = attempt.to.addr.ip();
        let viewed = match tailnet_route(&self.live.borrow(), ip) {
            Some((_, None)) => return true,
            route => route.and_then(|(_, peer)| peer),
        };
        let peer = match installed.borrow().overlay_out_routes.lookup(ip) {
            Some(RouteAction::Wireguard(peer)) => Some(*peer),
            _ => None,
        };
        viewed == peer
    }

    async fn until_routed(&self, attempt: &Attempt<'_>, routed: bool) {
        let mut live = Some(self.live.clone());
        let mut installed = self.planned.installed_routes.clone();
        while self.is_routed(attempt) != routed {
            tokio::select! {
                () = changed(&mut live) => {}
                () = changed(&mut installed) => {}
            }
        }
    }

    async fn outdated(&self, attempt: &Attempt<'_>) {
        let mut live = Some(self.live.clone());
        let mut exit_node = self.planned.live_exit_node.clone();
        let mut lan_access = self.planned.live_exit_node_allow_lan_access.clone();
        while self.holds(attempt) {
            tokio::select! {
                () = changed(&mut live) => {}
                () = changed(&mut exit_node) => {}
                () = changed(&mut lan_access) => {}
            }
        }
    }
}

/// Without a sender the value cannot change any more.
async fn changed<T>(rx: &mut Option<watch::Receiver<T>>) {
    let gone = match rx {
        Some(rx) => rx.changed().await.is_err(),
        None => true,
    };
    if gone {
        std::future::pending::<()>().await;
    }
}

/// One upstream in the per-query race schedule (Go `resolverAndDelay`, `forwarder.go:394-455`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScheduledUpstream {
    /// The resolver to query.
    pub(crate) target: UpstreamTarget,
    /// Delay before starting this resolver's attempt (`0` for DoH/HTTP and non-upgraded UDP;
    /// `500ms` or `700ms` for an upgraded provider's UDP fallback).
    pub(crate) start_delay: Duration,
}

/// Target of a [`ScheduledUpstream`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UpstreamTarget {
    /// DNS-over-HTTPS or HTTP-over-WireGuard upstream.
    Encrypted(EncryptedUpstream),
    /// Plaintext UDP (+ TCP race) upstream ([`udp_transport`]).
    Udp(SocketAddr),
}

/// The installed tailnet routes of `view`, each with the peer that has it, `None` for this node's own
/// addresses: the exact route set (`src_filter::peer_routes`, honoring `accept_routes`,
/// `exit_node_id` including WireGuard-only exit nodes, peer expiry, and contested keys) plus
/// `self_node`'s own tailnet addresses. [`DnsView::refresh_exit`] keeps them in the view, as Go keeps
/// its table (v1.106.0 `net/tsdial/tsdial.go:199-210`, `SetRoutes`).
pub(crate) fn dial_routes(view: &DnsView) -> Vec<DialRoute> {
    let own = view.self_node.iter().flat_map(|node| {
        let addrs = &node.tailnet_address;
        let v6 = (view.enable_ipv6 || view.tailnet_ipv6).then(|| IpAddr::from(addrs.ipv6.addr()));
        [Some(IpAddr::from(addrs.ipv4.addr())), v6]
    });
    let own = (own.flatten())
        .filter(|own| !own.is_unspecified())
        .map(|own| (None, IpNet::from(own)));
    let peers = view.peers.iter().flat_map(|peers| {
        crate::src_filter::peer_routes(peers, view.accept_routes, view.exit_node_id.as_ref())
            .map(|(id, route)| (Some(id), *route))
    });
    own.chain(peers).collect()
}

/// A route and the peer that has it.
pub(crate) type DialRoute = (Option<PeerId>, IpNet);

/// The longest installed tailnet route in `view` that covers `ip`: its length and its peer. Mirrors
/// Go `tsdial.go:658-664` (`routes.Lookup`). A view that no actor made has no kept routes.
fn tailnet_route(view: &DnsView, ip: IpAddr) -> Option<(u8, Option<PeerId>)> {
    let longest = |routes: &[DialRoute]| {
        let covering = routes.iter().filter(|(_, route)| route.contains(&ip));
        covering
            .map(|(peer, route)| (route.prefix_len(), *peer))
            .max_by_key(|(len, _)| *len)
    };
    match &view.dial_routes {
        Some(routes) => longest(routes),
        None => longest(&dial_routes(view)),
    }
}

/// The peer that a packet for `ip` goes to.
fn overlay_peer(view: &DnsView, ip: IpAddr) -> Option<&ts_control::StableNodeId> {
    let (_, peer) = tailnet_route(view, ip)?;
    Some(&view.peers.as_ref()?.peers().get(&peer?)?.stable_id)
}

/// The subnets of this host's interfaces, which stay reachable past an exit node with
/// `ExitNodeAllowLANAccess` (`LocalRoutes`, Go v1.106.0 `ipn/ipnlocal/local.go:6978-6991`). An
/// interface list that cannot be read gives none.
fn attached_subnets() -> Vec<IpNet> {
    let interfaces = if_addrs::get_if_addrs().unwrap_or_else(|e| {
        tracing::warn!(error = %e, "cannot read the interfaces: no DNS server counts as local");
        Vec::new()
    });
    local_prefixes(&interfaces)
}

/// The subnets of `interfaces` as Go builds them (v1.106.0 `ipn/ipnlocal/local.go:3822-3866`): one
/// canonical set for the loopback and one for the others, so a subnet inside another one or beside
/// its other half has no prefix of its own. Tailscale's own addresses and single addresses do not
/// count.
fn local_prefixes(interfaces: &[if_addrs::Interface]) -> Vec<IpNet> {
    let (loopback, others): (Vec<_>, Vec<_>) = (interfaces.iter()).partition(|i| i.is_loopback());
    let canonical = |set: Vec<&if_addrs::Interface>| {
        IpNet::aggregate(&set.into_iter().filter_map(subnet_of).collect())
    };
    [canonical(loopback), canonical(others)].concat()
}

/// The subnet of `interface`, `None` if that is a single address or one of Tailscale.
pub(crate) fn subnet_of(interface: &if_addrs::Interface) -> Option<IpNet> {
    let (ip, prefix_len) = match &interface.addr {
        if_addrs::IfAddr::V4(v4) => (IpAddr::V4(v4.ip), v4.prefixlen),
        if_addrs::IfAddr::V6(v6) => (IpAddr::V6(v6.ip), v6.prefixlen),
    };
    let subnet = IpNet::new(ip, prefix_len).ok()?;
    let usable = (1..subnet.max_prefix_len()).contains(&prefix_len);
    (usable && !is_tailscale_ip(ip)).then(|| subnet.trunc())
}

/// The overlay, if a tailnet route covers `ip` and the overlay can carry it ([`overlay_carries`]).
fn overlay_transport(view: &DnsView, ip: IpAddr) -> Option<DialTransport> {
    tailnet_route(view, ip)?;
    overlay_carries(view, ip).then_some(DialTransport::Overlay)
}

/// Whether the overlay can carry a query to `ip`.
///
/// IPv6 needs `enable_ipv6`, unless this host has its tailnet IPv6 address without it (TUN mode) and
/// the server is in the tailnet or behind a subnet route. An exit node's default route does not
/// count: a public IPv6 server follows the setting.
fn overlay_carries(view: &DnsView, ip: IpAddr) -> bool {
    ip.is_ipv4()
        || view.enable_ipv6
        || (view.tailnet_ipv6 && tailnet_route(view, ip).is_some_and(|(len, _)| len > 0))
}

/// How this node reaches `ip` now, `None` if it must not or cannot. Not for `http://`, which only the
/// overlay may carry.
///
/// Every question goes by this, so it keeps those of peers behind an exit proxy off the host's sockets.
/// The proxy carries only IPv4, and no traffic of this node while that uses an exit node.
pub(crate) fn select_dial_transport(view: Option<&DnsView>, ip: IpAddr) -> Option<DialTransport> {
    let transport = select_own_transport(view, ip)?;
    if view.is_none_or(|view| view.exit_proxy.is_none()) {
        return Some(transport);
    }
    match transport {
        DialTransport::Host => ip.is_ipv4().then_some(DialTransport::Proxy),
        DialTransport::Lan => None,
        DialTransport::Overlay | DialTransport::Proxy => Some(transport),
    }
}

/// The same without the exit proxy.
fn select_own_transport(view: Option<&DnsView>, ip: IpAddr) -> Option<DialTransport> {
    #[cfg(test)]
    if let Some(subnets) = view.and_then(|view| view.attached_subnets.clone()) {
        return select_dial_transport_with(view, ip, || subnets.lock().unwrap().clone());
    }
    select_dial_transport_with(view, ip, attached_subnets)
}

fn select_dial_transport_with(
    view: Option<&DnsView>,
    ip: IpAddr,
    attached: impl Fn() -> Vec<IpNet>,
) -> Option<DialTransport> {
    let Some(view) = view else {
        return Some(DialTransport::Host);
    };
    let overlay = tailnet_route(view, ip).map(|(len, _)| len);
    let exit_node_selected = view.exit_node_is_selected();
    // With `ExitNodeAllowLANAccess` the attached subnets are Go's `LocalRoutes` (v1.106.0
    // `ipn/ipnlocal/local.go:6978-6991`), even when the exit node is gone, unmatched, or lacks /0.
    // `net/tsdial/tsdial.go:199-210,656-661` takes the longest prefix, and the local one of two
    // equal ones. Without a TUN, Go asks for a peer route first, of any length
    // (`cmd/tailscaled/tailscaled.go:771-776`, `tsnet/tsnet.go:967-971`).
    if exit_node_selected
        && view.exit_node_allows_lan_access()
        && (view.tun || overlay.is_none())
        && (attached().iter())
            .any(|local| local.contains(&ip) && overlay.is_none_or(|len| local.prefix_len() >= len))
    {
        return Some(DialTransport::Lan);
    }
    match overlay {
        Some(_) => overlay_transport(view, ip),
        // Fail closed for all non-LAN targets whenever any exit node is selected (even if gone
        // from the netmap, unmatched, without /0, expired, unreachable, or IPv4-only for an IPv6
        // target): never dial over the host network. Matches Go v1.106.0
        // `net/routemanager/routemanager.go:115-123, 917-922` + `ipn/ipnlocal/node_backend.go:971-1006`
        // + `wgengine/userspace.go:938` + `net/tsdial/tsdial.go:199-210, 658-664`.
        None if exit_node_selected => None,
        None => Some(DialTransport::Host),
    }
}

/// How plain DNS reaches the resolver `ip`: over the overlay, except a resolver on an attached subnet
/// past a selected exit node, and the host's own resolvers without one ([`select_dial_transport`]).
/// Go uses the host's network for every resolver without a tailnet route; here such a query stays in
/// the overlay, which drops it.
fn udp_transport(view: &DnsView, ip: IpAddr) -> DialTransport {
    let is_base = || {
        let mut base = view.base_resolvers.iter();
        base.any(|r| r.udp_addr().is_some_and(|addr| addr.ip() == ip))
    };
    match select_dial_transport(Some(view), ip) {
        Some(DialTransport::Lan) => DialTransport::Lan,
        Some(DialTransport::Host) if is_base() => DialTransport::Host,
        _ => DialTransport::Overlay,
    }
}

fn build_encrypted_upstream(
    view: Option<&DnsView>,
    url: &str,
    scheme: EncryptedScheme,
    bootstrap: &[IpAddr],
) -> Option<EncryptedUpstream> {
    let parsed = Url::parse(url).ok()?;
    let expected_scheme = match scheme {
        EncryptedScheme::Https => "https",
        EncryptedScheme::Http => "http",
    };
    if parsed.scheme() != expected_scheme {
        return None;
    }

    let port = parsed.port_or_known_default()?;
    let host_str = parsed.host_str()?.to_owned();
    let default_port = match scheme {
        EncryptedScheme::Https => 443,
        EncryptedScheme::Http => 80,
    };
    let host_header = if port == default_port {
        host_str.clone()
    } else {
        format!("{host_str}:{port}")
    };

    let mut path_and_query = parsed.path().to_owned();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    // Go v1.106.0 net/dns/resolver/forwarder.go:554-585:
    // 1. Known public DoH providers use their static IPs.
    // 2. Arbitrary HTTPS providers use BootstrapResolution if supplied.
    // 3. Otherwise the URL host must be an IP literal (we cannot resolve the DoH server's own
    //    hostname via DNS without recursing through ourselves).
    // For HTTP-over-WireGuard, only IP-literal hosts are accepted.
    let candidate_ips: Vec<IpAddr> = match scheme {
        EncryptedScheme::Https => {
            let known = doh_ips_of_base(url);
            if !known.is_empty() {
                known
            } else if !bootstrap.is_empty() {
                bootstrap.to_vec()
            } else {
                match parsed.host()? {
                    Host::Ipv4(v4) => vec![IpAddr::V4(v4)],
                    Host::Ipv6(v6) => vec![IpAddr::V6(v6)],
                    Host::Domain(_) => return None,
                }
            }
        }
        EncryptedScheme::Http => match parsed.host()? {
            Host::Ipv4(v4) => vec![IpAddr::V4(v4)],
            Host::Ipv6(v6) => vec![IpAddr::V6(v6)],
            Host::Domain(_) => return None,
        },
    };

    let dial_addrs: Vec<DialTarget> = candidate_ips
        .into_iter()
        .filter_map(|ip| {
            let transport = match scheme {
                EncryptedScheme::Https => select_dial_transport(view, ip),
                // `http://` has no TLS and relies on WireGuard, so it only ever uses the overlay,
                // also for an address on the local network: Go sends it through its
                // client for peers (v1.106.0 `net/dns/resolver/forwarder.go:720-731`,
                // `net/tsdial/tsdial.go:726-746`).
                EncryptedScheme::Http => view.and_then(|view| overlay_transport(view, ip)),
            }?;
            Some(DialTarget {
                addr: SocketAddr::new(ip, port),
                transport,
            })
        })
        .collect();
    if dial_addrs.is_empty() {
        return None;
    }

    // `ServerName` for IP literals expects the unbracketed IP string (Url::host_str wraps IPv6 in
    // brackets).
    let tls_host = match parsed.host()? {
        Host::Ipv4(v4) => v4.to_string(),
        Host::Ipv6(v6) => v6.to_string(),
        Host::Domain(d) => d.to_owned(),
    };

    Some(EncryptedUpstream {
        url: url.to_owned(),
        scheme,
        host_header,
        tls_host,
        path_and_query,
        dial_addrs,
    })
}

/// Classify a single [`DnsResolver`] into a dialable [`EncryptedUpstream`], or `None` if it is
/// plaintext UDP, unsupported (`tls://`, Go `forwarder.go:752-755`), or an `https://` URL with no
/// known provider IPs, no bootstrap resolution, and a non-IP host (Go `forwarder.go:748-751`).
pub(crate) fn resolve_encrypted_upstream(
    view: Option<&DnsView>,
    r: &DnsResolver,
) -> Option<EncryptedUpstream> {
    match &r.transport {
        ResolverTransport::Doh {
            url,
            bootstrap_resolution,
        } => build_encrypted_upstream(view, url, EncryptedScheme::Https, bootstrap_resolution),
        ResolverTransport::Http(url) => {
            build_encrypted_upstream(view, url, EncryptedScheme::Http, &[])
        }
        ResolverTransport::Dot { url, .. } => {
            tracing::debug!(%url, "tls:// DNS resolvers are not supported yet");
            None
        }
        ResolverTransport::Udp(_) => None,
    }
}

/// Plan the independent race schedule for `resolvers`, matching Go v1.106.0
/// `net/dns/resolver/forwarder.go:394-455` (`resolversWithDelays`).
///
/// Returns `(scheduled, fallback_udp)` where `fallback_udp` is the IPv4 UDP subset preserved for
/// `Decision::Forward::upstreams` callers.
/// - Pass 1 upgrades every known public DNS IP (regardless of explicit port, matching Go
///   `forwarder.go:405-410`) to its DoH endpoint at `start_delay = 0`, deduplicated by base URL.
/// - Pass 2 adds explicit dialable `https://` / `http://` resolvers at `start_delay = 0`,
///   non-upgraded IPv4 UDP resolvers at `start_delay = 0`, and upgraded non-DoH-only IPv4 UDP
///   resolvers at `500 ms` (`+200 ms = 700 ms` for each backup IP of the same provider and family).
pub(crate) fn plan_scheduled_upstreams(
    view: Option<&DnsView>,
    resolvers: &[DnsResolver],
) -> (Vec<ScheduledUpstream>, Vec<SocketAddr>) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum DohUpgrade {
        Added,
        AddedSkipUdp,
    }

    let mut scheduled: Vec<ScheduledUpstream> = Vec::new();
    let mut fallback_udp: Vec<SocketAddr> = Vec::new();
    let mut did_doh: HashMap<String, DohUpgrade> = HashMap::new();

    // Pass 1: upgrade known public DNS IPs to DoH first, starting immediately (forwarder.go:403-420).
    for r in resolvers {
        let ResolverTransport::Udp(addr) = r.transport else {
            continue;
        };
        let Some((doh_base, doh_only)) = doh_endpoint_from_ip(addr.ip()) else {
            continue;
        };
        if did_doh.contains_key(&doh_base) {
            continue;
        }
        let state = if doh_only {
            DohUpgrade::AddedSkipUdp
        } else {
            DohUpgrade::Added
        };
        did_doh.insert(doh_base.clone(), state);
        if let Some(up) = build_encrypted_upstream(view, &doh_base, EncryptedScheme::Https, &[]) {
            scheduled.push(ScheduledUpstream {
                target: UpstreamTarget::Encrypted(up),
                start_delay: Duration::ZERO,
            });
        }
    }

    // Pass 2: explicit encrypted resolvers and UDP resolvers with Go's exact delays
    // (forwarder.go:427-453).
    let mut done_per_host_fam: HashMap<(String, bool), usize> = HashMap::new();
    for r in resolvers {
        match &r.transport {
            ResolverTransport::Udp(addr) => {
                let mut start_delay = Duration::ZERO;
                if let Some((host, _)) = doh_endpoint_from_ip(addr.ip()) {
                    if did_doh.get(&host) == Some(&DohUpgrade::AddedSkipUdp) {
                        continue;
                    }
                    start_delay = DOH_HEAD_START;
                    let count = done_per_host_fam.entry((host, addr.is_ipv6())).or_insert(0);
                    if *count > 0 {
                        start_delay += WELL_KNOWN_HOST_BACKUP_DELAY;
                    }
                    *count += 1;
                }
                // An IPv6 server on the local network does not need the overlay.
                let udp_usable = view.is_none_or(|v| {
                    overlay_carries(v, addr.ip()) || udp_transport(v, addr.ip()).is_outside()
                });
                if udp_usable {
                    if addr.is_ipv4() {
                        fallback_udp.push(*addr);
                    }
                    scheduled.push(ScheduledUpstream {
                        target: UpstreamTarget::Udp(*addr),
                        start_delay,
                    });
                }
            }
            ResolverTransport::Doh { .. }
            | ResolverTransport::Http(_)
            | ResolverTransport::Dot { .. } => {
                if let Some(up) = resolve_encrypted_upstream(view, r) {
                    let already = scheduled.iter().any(
                        |s| matches!(&s.target, UpstreamTarget::Encrypted(e) if e.url == up.url),
                    );
                    if !already {
                        scheduled.push(ScheduledUpstream {
                            target: UpstreamTarget::Encrypted(up),
                            start_delay: Duration::ZERO,
                        });
                    }
                }
            }
        }
    }

    (scheduled, fallback_udp)
}

/// Forward a DNS query across `scheduled` upstreams racing independently under
/// [`DNS_QUERY_TIMEOUT`] (10 s, Go `tsdns.go:426`, `forwarder.go:1438-1495`).
///
/// Every schedule — including UDP-only configs — runs through the bounded concurrent race.
pub(crate) async fn forward_scheduled(
    channel: &OverlayDialer,
    scheduled: &[ScheduledUpstream],
    _fallback_udp: &[SocketAddr],
    query: &[u8],
    servfail: Vec<u8>,
    client: ClientTransport,
    plan: &LivePlan,
) -> (Vec<u8>, Vec<SocketAddr>) {
    let retry = plan.view().upstream_tcp_retry();
    race_scheduled_upstreams(
        DNS_QUERY_TIMEOUT,
        scheduled,
        servfail,
        async |target| match target {
            UpstreamTarget::Encrypted(up) => {
                match ask_encrypted_upstream(channel, up, query, plan).await {
                    Ok((resp, addr)) => {
                        let resp = cap_doh_response(query, resp, client);
                        Ok((resp, addr))
                    }
                    Err(e) => Err(e.cap(query, client)),
                }
            }
            UpstreamTarget::Udp(addr) => {
                let udp_slice = [*addr];
                let via = udp_transport(plan.view(), addr.ip());
                let attempt = Attempt {
                    server: Server::Plain,
                    to: DialTarget {
                        addr: *addr,
                        transport: via,
                    },
                };
                let allowed = || plan.holds(&attempt);
                let none = Vec::new();
                let ask = forward_query(
                    channel, via, &udp_slice, query, none, client, retry, allowed,
                );
                let resp = plan.run(attempt, ask).await.unwrap_or_default();
                if resp.is_empty() {
                    Err(EncryptedAttemptError::Other)
                } else if is_soft_error(&resp) {
                    if response_rcode(&resp) == Some(RCODE_REFUSED) {
                        Err(EncryptedAttemptError::Refused(resp))
                    } else {
                        Err(EncryptedAttemptError::Servfail(resp))
                    }
                } else {
                    if let Some((doh, _)) = doh_endpoint_from_ip(addr.ip())
                        && plan.view().doh_connections.report_plain_dns(&doh)
                    {
                        tracing::warn!(
                            server = %addr,
                            "DNS over HTTPS of this provider gave no answer in time; its plain DNS \
                             answered, without encryption"
                        );
                    }
                    Ok((resp, *addr))
                }
            }
        },
    )
    .await
}

#[derive(Debug, Clone)]
enum EncryptedAttemptError {
    /// HTTP 5xx: a failure that carries no DNS response.
    ServerFailure,
    /// DNS SERVFAIL (soft error; relayed if no resolver answers).
    Servfail(Vec<u8>),
    /// DNS REFUSED (soft error; relayed only if every resolver that failed refused).
    Refused(Vec<u8>),
    /// Transport, TLS, timeout, HTTP non-200/non-5xx, Content-Type, or wire mismatch.
    Other,
}

impl EncryptedAttemptError {
    /// Bound the response this failure carries to what `client` can receive.
    fn cap(self, query: &[u8], client: ClientTransport) -> Self {
        match self {
            Self::Servfail(resp) => Self::Servfail(cap_doh_response(query, resp, client)),
            Self::Refused(resp) => Self::Refused(cap_doh_response(query, resp, client)),
            other => other,
        }
    }
}

/// Race every scheduled resolver independently under `query_timeout` (Go `forwarder.go:1438-1495`).
///
/// Each entry sleeps its own `start_delay` before calling `ask`. The first non-soft-error answer
/// wins and cancels all remaining in-flight attempts by dropping the `FuturesUnordered`.
///
/// A SERVFAIL or REFUSED is held, not relayed at once: a healthier resolver may still answer. The
/// hold ends [`RCODE_HOLD_GRACE`] after the last resolver's start, so a resolver that never answers
/// cannot delay the failure until the client gives up. The client then gets the held upstream
/// response, extended DNS error included, or `servfail` when the held failure carried none. A
/// REFUSED never displaces another failure and any other failure displaces a REFUSED, so a refusal
/// is relayed only when nothing else failed (Go `noteErr`, `deliverHeldResponse`).
async fn race_scheduled_upstreams<'a, F, Fut>(
    query_timeout: Duration,
    scheduled: &'a [ScheduledUpstream],
    servfail: Vec<u8>,
    mut ask: F,
) -> (Vec<u8>, Vec<SocketAddr>)
where
    F: FnMut(&'a UpstreamTarget) -> Fut,
    Fut: Future<Output = Result<(Vec<u8>, SocketAddr), EncryptedAttemptError>>,
{
    let consulted: Vec<SocketAddr> = scheduled
        .iter()
        .filter_map(|s| match &s.target {
            UpstreamTarget::Encrypted(up) => up.dial_addrs.first().map(|d| d.addr),
            UpstreamTarget::Udp(addr) => Some(*addr),
        })
        .collect();

    let mut futs = FuturesUnordered::new();
    for entry in scheduled {
        let delay = entry.start_delay;
        let fut = ask(&entry.target);
        futs.push(async move {
            if !delay.is_zero() {
                sleep(delay).await;
            }
            fut.await
        });
    }

    let last_start = scheduled
        .iter()
        .map(|s| s.start_delay)
        .max()
        .unwrap_or_default();
    let hold = sleep(last_start + RCODE_HOLD_GRACE);
    let deadline = sleep(query_timeout);
    tokio::pin!(hold, deadline);
    let mut holding = false;
    let mut held: Option<EncryptedAttemptError> = None;

    loop {
        // Biased: an answer that is ready together with a timer wins.
        tokio::select! {
            biased;
            res = futs.next() => match res {
                Some(Ok((resp, addr))) => return (resp, vec![addr]),
                Some(Err(err)) => {
                    holding |= matches!(
                        err,
                        EncryptedAttemptError::Servfail(_) | EncryptedAttemptError::Refused(_)
                    );
                    let displaces = match &held {
                        None => true,
                        Some(EncryptedAttemptError::Refused(_)) => {
                            !matches!(err, EncryptedAttemptError::Refused(_))
                        }
                        Some(_) => false,
                    };
                    if displaces {
                        held = Some(err);
                    }
                }
                None => break,
            },
            () = &mut hold, if holding => break,
            () = &mut deadline => break,
        }
    }

    let resp = match held {
        Some(EncryptedAttemptError::Servfail(resp) | EncryptedAttemptError::Refused(resp)) => resp,
        _ => servfail,
    };
    (resp, consulted)
}

/// Interleave dial targets with IPv6 first, matching RFC 6555 / Go Happy Eyeballs
/// (`net/tsdial/tsdial.go:679-740`).
fn interleave_happy_eyeballs(addrs: &[DialTarget]) -> Vec<DialTarget> {
    let mut v6 = addrs.iter().copied().filter(|t| t.addr.is_ipv6());
    let mut v4 = addrs.iter().copied().filter(|t| t.addr.is_ipv4());
    let mut out = Vec::with_capacity(addrs.len());
    loop {
        let a = v6.next();
        let b = v4.next();
        if let Some(t) = a {
            out.push(t);
        }
        if let Some(t) = b {
            out.push(t);
        }
        if a.is_none() && b.is_none() {
            break;
        }
    }
    out
}

async fn dial_one_tcp(
    channel: Option<&OverlayDialer>,
    attempt: Attempt<'_>,
    plan: &LivePlan,
) -> Result<(Box<dyn OverlayStream>, DialTarget), EncryptedAttemptError> {
    plan.run(attempt, connect_one_tcp(channel, attempt.to, plan.view()))
        .await
        .unwrap_or(Err(EncryptedAttemptError::Other))
}

async fn connect_one_tcp(
    channel: Option<&OverlayDialer>,
    target: DialTarget,
    view: &DnsView,
) -> Result<(Box<dyn OverlayStream>, DialTarget), EncryptedAttemptError> {
    match target.transport {
        DialTransport::Proxy => {
            let proxy = view.exit_proxy.as_ref();
            let proxy = proxy.ok_or(EncryptedAttemptError::Other)?;
            let tcp = (proxy.dial_tcp(FlowClass::ExitNode, target.addr).await)
                .map_err(|_| EncryptedAttemptError::Other)?;
            Ok((Box::new(tcp), target))
        }
        DialTransport::Overlay => {
            let channel = channel.ok_or(EncryptedAttemptError::Other)?;
            let tcp = channel
                .tcp_connect(target.addr)
                .await
                .map_err(|_| EncryptedAttemptError::Other)?;
            Ok((tcp, target))
        }
        // The mark of the other host sockets would take it around the exit node on another network.
        DialTransport::Lan => {
            let tcp = crate::lan_dns::tcp_connect(channel, target.addr).await;
            let tcp = tcp.map_err(|error| {
                tracing::debug!(%error, server = %target.addr, "cannot connect to a local DNS server");
                EncryptedAttemptError::Other
            })?;
            Ok((tcp, target))
        }
        DialTransport::Host => {
            let tcp = ts_netns::connect_tcp(target.addr)
                .await
                .map_err(|_| EncryptedAttemptError::Other)?;
            Ok((Box::new(tcp), target))
        }
    }
}

/// Happy-Eyeballs TCP dial across the addresses of `up` (IPv6-first interleaved, 300 ms fallback
/// delay, advancing immediately when a connection attempt fails, and cancelling losers at the first
/// successful TCP connection so only ONE DoH HTTP request is ever sent).
async fn race_dial_tcp(
    channel: Option<&OverlayDialer>,
    up: &EncryptedUpstream,
    plan: &LivePlan,
) -> Result<(Box<dyn OverlayStream>, DialTarget), EncryptedAttemptError> {
    let ordered = interleave_happy_eyeballs(&up.dial_addrs);
    let dial = |to| dial_one_tcp(channel, up.attempt(to), plan);
    if ordered.is_empty() {
        return Err(EncryptedAttemptError::Other);
    }

    let mut pending = FuturesUnordered::new();
    let mut next_idx = 0usize;

    loop {
        if next_idx < ordered.len() && pending.is_empty() {
            let t = ordered[next_idx];
            next_idx += 1;
            pending.push(dial(t));
        }

        if next_idx < ordered.len() {
            let fallback_timer = sleep(USER_DIAL_FALLBACK_DELAY);
            tokio::pin!(fallback_timer);
            tokio::select! {
                res = pending.next() => {
                    match res {
                        Some(Ok(win)) => return Ok(win),
                        Some(Err(_)) => {
                            // Failed early: immediately start the next candidate without waiting
                            // out the rest of USER_DIAL_FALLBACK_DELAY.
                            let t = ordered[next_idx];
                            next_idx += 1;
                            pending.push(dial(t));
                        }
                        None => return Err(EncryptedAttemptError::Other),
                    }
                }
                () = &mut fallback_timer => {
                    let t = ordered[next_idx];
                    next_idx += 1;
                    pending.push(dial(t));
                }
            }
        } else {
            match pending.next().await {
                Some(Ok(win)) => return Ok(win),
                Some(Err(_)) => continue,
                None => return Err(EncryptedAttemptError::Other),
            }
        }
    }
}

/// Dial one DoH upstream using Happy Eyeballs (`race_dial_tcp`), then send a single HTTP DoH
/// request over the winning connection (no duplicate HTTP queries).
async fn ask_encrypted_upstream(
    channel: &OverlayDialer,
    up: &EncryptedUpstream,
    query: &[u8],
    plan: &LivePlan,
) -> Result<(Vec<u8>, SocketAddr), EncryptedAttemptError> {
    ask_encrypted_upstream_with(Some(channel), up, query, plan).await
}

async fn ask_encrypted_upstream_with(
    channel: Option<&OverlayDialer>,
    up: &EncryptedUpstream,
    query: &[u8],
    plan: &LivePlan,
) -> Result<(Vec<u8>, SocketAddr), EncryptedAttemptError> {
    let round_trip = async {
        match up.scheme {
            EncryptedScheme::Https => ask_over_tls(channel, up, query, plan).await,
            EncryptedScheme::Http => {
                let (mut stream, target) = race_dial_tcp(channel, up, plan).await?;
                let exchange = exchange_http_doh(&mut stream, up, query);
                let body = run_attempt(plan, up, target, exchange).await?;
                Ok((body, target.addr))
            }
        }
    };

    match timeout(DOH_QUERY_TIMEOUT, round_trip).await {
        Ok(Ok((body, addr))) => {
            if !response_matches_query(query, &body) {
                tracing::debug!(url = %up.url, %addr, "doh response failed question/txid check");
                return Err(EncryptedAttemptError::Other);
            }
            if is_soft_error(&body) {
                if response_rcode(&body) == Some(RCODE_REFUSED) {
                    return Err(EncryptedAttemptError::Refused(body));
                }
                return Err(EncryptedAttemptError::Servfail(body));
            }
            Ok((body, addr))
        }
        Ok(Err(e)) => {
            tracing::debug!(url = %up.url, ?e, "doh upstream attempt failed");
            Err(e)
        }
        Err(_) => {
            tracing::debug!(url = %up.url, "doh upstream attempt timed out");
            Err(EncryptedAttemptError::Other)
        }
    }
}

/// [`LivePlan::run`] for one connection of `up`. A plan that ended is a failure.
async fn run_attempt<T>(
    plan: &LivePlan,
    up: &EncryptedUpstream,
    to: DialTarget,
    work: impl Future<Output = Result<T, EncryptedAttemptError>>,
) -> Result<T, EncryptedAttemptError> {
    (plan.run(up.attempt(to), work).await).unwrap_or(Err(EncryptedAttemptError::Other))
}

/// Ask an `https://` server, over its kept HTTP/2 connection if there is one.
///
/// A kept connection can be dead, or end with a GOAWAY just now, and the host can move to another
/// network. The query then goes out once more, on another connection. A DNS query changes nothing on
/// the server, so this is safe although it is a POST. A new connection that fails is not tried again.
async fn ask_over_tls(
    channel: Option<&OverlayDialer>,
    up: &EncryptedUpstream,
    query: &[u8],
    plan: &LivePlan,
) -> Result<(Vec<u8>, SocketAddr), EncryptedAttemptError> {
    let connections = &plan.view().doh_connections;
    for _ in 0..2 {
        let server = connections.server(plan.view(), up);
        let answer = tokio::select! {
            biased;
            () = server.left() => Err(Failed::Lost),
            answer = ask_server(channel, up, query, plan, &server) => answer,
        };
        match answer {
            Ok(answer) => return Ok(answer),
            Err(Failed::Answered(error)) => return Err(error),
            Err(Failed::Lost) => {
                tracing::debug!(url = %up.url, "the doh connection is gone");
            }
        }
    }
    Err(EncryptedAttemptError::Other)
}

/// One try of [`ask_over_tls`]. Whichever comes first: a connection that another query opened, or one
/// of its own.
async fn ask_server(
    channel: Option<&OverlayDialer>,
    up: &EncryptedUpstream,
    query: &[u8],
    plan: &LivePlan,
    server: &Arc<connections::Server>,
) -> Result<(Vec<u8>, SocketAddr), Failed> {
    let open = async {
        let _turn = server.turn().await;
        // The query before may have left one with the turn.
        if let Some(kept) = server.kept().await {
            return Ok(Ok((kept, false)));
        }
        let (stream, to) = race_dial_tcp(channel, up, plan).await?;
        let start = async {
            let tls = connect_doh_tls(stream, up).await?;
            if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
                return Ok(Err(tls));
            }
            let client = connections::open(tls).await;
            client.map(Ok).map_err(|_| EncryptedAttemptError::Other)
        };
        match run_attempt(plan, up, to, start).await? {
            Ok(client) => Ok(Ok(server.keep(client, to).await)),
            Err(tls) => {
                server.set_http1();
                Ok(Err((tls, to)))
            }
        }
    };
    let opened = tokio::select! {
        biased;
        kept = server.wait_kept() => Ok((kept, false)),
        opened = open => opened.map_err(Failed::Answered)?,
    };
    let (connection, is_new) = match opened {
        Ok(connection) => connection,
        Err((mut tls, to)) => {
            let exchange = exchange_http_doh(&mut tls, up, query);
            let body = run_attempt(plan, up, to, exchange).await;
            return Ok((body.map_err(Failed::Answered)?, to.addr));
        }
    };
    let exchange = async { Ok(connection.exchange(up, query).await) };
    match run_attempt(plan, up, connection.to, exchange).await {
        Ok(Ok(body)) => Ok((body, connection.to.addr)),
        Ok(Err(Failed::Lost)) => {
            server.discard(&connection);
            Err(match is_new {
                true => Failed::Answered(EncryptedAttemptError::Other),
                false => Failed::Lost,
            })
        }
        Ok(Err(answered)) => Err(answered),
        Err(error) => Err(Failed::Answered(error)),
    }
}

/// The TLS handshake with the server of `up`, which chooses the HTTP version.
async fn connect_doh_tls(
    stream: Box<dyn OverlayStream>,
    up: &EncryptedUpstream,
) -> Result<ts_tls_util::TlsStream<Box<dyn OverlayStream>>, EncryptedAttemptError> {
    let name = ServerName::try_from(up.tls_host.as_str());
    let name = name.map_err(|_| EncryptedAttemptError::Other)?;
    let versions = [b"h2".to_vec(), b"http/1.1".to_vec()];
    let tls = ts_tls_util::connect_alpn(name, stream, versions).await;
    let tls = tls.map_err(|_| EncryptedAttemptError::Other)?;
    // Go offers nothing older (`forwarder.go:616-620`). A server that has TLS 1.3 chooses it, so an
    // older version here means that it has not.
    if tls.get_ref().1.protocol_version().map(u16::from) != Some(TLS13) {
        tracing::debug!(url = %up.url, "a doh server without TLS 1.3 is not asked");
        return Err(EncryptedAttemptError::Other);
    }
    Ok(tls)
}

async fn exchange_http_doh<Io>(
    io: &mut Io,
    up: &EncryptedUpstream,
    query: &[u8],
) -> Result<Vec<u8>, EncryptedAttemptError>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    let EncryptedUpstream {
        host_header,
        path_and_query,
        ..
    } = up;
    let request = format!(
        "POST {path_and_query} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: {DOH_MEDIA_TYPE}\r\n\
         Accept: {DOH_MEDIA_TYPE}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        query.len()
    );
    io.write_all(request.as_bytes())
        .await
        .map_err(|_| EncryptedAttemptError::Other)?;
    io.write_all(query)
        .await
        .map_err(|_| EncryptedAttemptError::Other)?;
    io.flush().await.map_err(|_| EncryptedAttemptError::Other)?;

    read_http_doh_response(io).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    ContentLength(usize),
    Chunked,
    UntilEof,
}

async fn read_http_doh_response<Io>(io: &mut Io) -> Result<Vec<u8>, EncryptedAttemptError>
where
    Io: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_DOH_HEADER_BYTES {
            return Err(EncryptedAttemptError::Other);
        }
        let n = io
            .read(&mut tmp)
            .await
            .map_err(|_| EncryptedAttemptError::Other)?;
        if n == 0 {
            return Err(EncryptedAttemptError::Other);
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let framing = parse_doh_response_head(&buf[..header_end])?;
    let mut rest = buf[header_end..].to_vec();

    match framing {
        BodyFraming::ContentLength(len) => {
            while rest.len() < len {
                let n = io
                    .read(&mut tmp)
                    .await
                    .map_err(|_| EncryptedAttemptError::Other)?;
                if n == 0 {
                    return Err(EncryptedAttemptError::Other);
                }
                rest.extend_from_slice(&tmp[..n]);
                if rest.len() > MAX_DOH_RESPONSE + 1024 {
                    return Err(EncryptedAttemptError::Other);
                }
            }
            rest.truncate(len);
            Ok(rest)
        }
        BodyFraming::Chunked => loop {
            match decode_chunked(&rest) {
                ChunkDecode::Complete(body) => return Ok(body),
                ChunkDecode::Invalid => return Err(EncryptedAttemptError::Other),
                ChunkDecode::Incomplete => {
                    if rest.len() > MAX_DOH_RESPONSE + 4096 {
                        return Err(EncryptedAttemptError::Other);
                    }
                    let n = io
                        .read(&mut tmp)
                        .await
                        .map_err(|_| EncryptedAttemptError::Other)?;
                    if n == 0 {
                        return Err(EncryptedAttemptError::Other);
                    }
                    rest.extend_from_slice(&tmp[..n]);
                }
            }
        },
        BodyFraming::UntilEof => {
            loop {
                if rest.len() > MAX_DOH_RESPONSE {
                    return Err(EncryptedAttemptError::Other);
                }
                let n = io
                    .read(&mut tmp)
                    .await
                    .map_err(|_| EncryptedAttemptError::Other)?;
                if n == 0 {
                    break;
                }
                rest.extend_from_slice(&tmp[..n]);
            }
            if rest.len() > MAX_DOH_RESPONSE {
                return Err(EncryptedAttemptError::Other);
            }
            Ok(rest)
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Validate the status and `Content-Type` of a DoH response (Go `forwarder.go:658-671`).
/// - Status 200 required; 5xx maps to [`EncryptedAttemptError::ServerFailure`].
/// - `Content-Type` must equal `application/dns-message`.
fn check_doh_status(code: u16, content_type: Option<&str>) -> Result<(), EncryptedAttemptError> {
    if (500..600).contains(&code) {
        return Err(EncryptedAttemptError::ServerFailure);
    }
    if code != 200 || content_type.map(str::trim) != Some(DOH_MEDIA_TYPE) {
        return Err(EncryptedAttemptError::Other);
    }
    Ok(())
}

/// Validate an HTTP/1.1 DoH response head ([`check_doh_status`]) and find where its body ends.
fn parse_doh_response_head(head: &[u8]) -> Result<BodyFraming, EncryptedAttemptError> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) | Err(_) => return Err(EncryptedAttemptError::Other),
    }

    let code = resp.code.ok_or(EncryptedAttemptError::Other)?;
    let content_type = resp
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .and_then(|h| std::str::from_utf8(h.value).ok());
    check_doh_status(code, content_type)?;

    let is_chunked = resp.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("transfer-encoding")
            && std::str::from_utf8(h.value)
                .ok()
                .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    });
    if is_chunked {
        return Ok(BodyFraming::Chunked);
    }

    if let Some(cl_hdr) = resp
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-length"))
    {
        let len = std::str::from_utf8(cl_hdr.value)
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .ok_or(EncryptedAttemptError::Other)?;
        if len > MAX_DOH_RESPONSE {
            return Err(EncryptedAttemptError::Other);
        }
        return Ok(BodyFraming::ContentLength(len));
    }

    Ok(BodyFraming::UntilEof)
}

enum ChunkDecode {
    Complete(Vec<u8>),
    Incomplete,
    Invalid,
}

fn decode_chunked(data: &[u8]) -> ChunkDecode {
    let mut pos = 0;
    let mut out = Vec::new();
    loop {
        let Some(crlf) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return ChunkDecode::Incomplete;
        };
        let size_line = &data[pos..pos + crlf];
        let size_str = match std::str::from_utf8(size_line) {
            Ok(s) => s.split(';').next().unwrap_or("").trim(),
            Err(_) => return ChunkDecode::Invalid,
        };
        let Ok(chunk_len) = usize::from_str_radix(size_str, 16) else {
            return ChunkDecode::Invalid;
        };
        pos += crlf + 2;
        if chunk_len == 0 {
            if data.get(pos..pos + 2) == Some(b"\r\n") {
                return ChunkDecode::Complete(out);
            }
            if data[pos..].windows(4).any(|w| w == b"\r\n\r\n") {
                return ChunkDecode::Complete(out);
            }
            return ChunkDecode::Incomplete;
        }
        if out.len().saturating_add(chunk_len) > MAX_DOH_RESPONSE {
            return ChunkDecode::Invalid;
        }
        if data.len() < pos + chunk_len + 2 {
            return ChunkDecode::Incomplete;
        }
        out.extend_from_slice(&data[pos..pos + chunk_len]);
        if &data[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return ChunkDecode::Invalid;
        }
        pos += chunk_len + 2;
    }
}

#[cfg(test)]
mod tests {
    mod over_tls;

    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use tokio::time::Instant;

    use super::*;

    fn udp_resolver(addr: &str) -> DnsResolver {
        DnsResolver {
            transport: ResolverTransport::Udp(addr.parse().unwrap()),
            use_with_exit_node: false,
        }
    }

    fn doh_resolver(url: &str, bootstrap: Vec<IpAddr>) -> DnsResolver {
        DnsResolver {
            transport: ResolverTransport::Doh {
                url: url.into(),
                bootstrap_resolution: bootstrap,
            },
            use_with_exit_node: false,
        }
    }

    fn tailnet_routed(view: &DnsView, ip: IpAddr) -> bool {
        tailnet_route(view, ip).is_some()
    }

    pub(super) fn peer(
        id: u8,
        stable: &str,
        ip4: &str,
        routes: &[&str],
        expired: bool,
    ) -> ts_control::Node {
        let v4: ipnet::Ipv4Net = format!("{ip4}/32").parse().unwrap();
        let v6: ipnet::Ipv6Net = format!("fd7a::{id}/128").parse().unwrap();
        let routes = routes.iter().map(|route| route.parse().unwrap());
        ts_control::Node {
            id: id.into(),
            accepted_routes: [v4.into(), v6.into()].into_iter().chain(routes).collect(),
            tailnet_address: ts_control::TailnetAddress { ipv4: v4, ipv6: v6 },
            expired,
            derp_region: Some(ts_derp::RegionId(core::num::NonZeroU32::MIN)),
            ..crate::peer_tracker::tka_tests::peer_node(stable, [id; 32], Vec::new())
        }
    }

    #[test]
    fn known_publicdns_table_matches_go_providers() {
        for (ip, expected_url) in [
            ("1.1.1.1", "https://cloudflare-dns.com/dns-query"),
            ("1.1.1.2", "https://security.cloudflare-dns.com/dns-query"),
            ("1.1.1.3", "https://family.cloudflare-dns.com/dns-query"),
            ("8.8.8.8", "https://dns.google/dns-query"),
            ("2001:4860:4860::8844", "https://dns.google/dns-query"),
            ("9.9.9.9", "https://dns.quad9.net/dns-query"),
            ("9.9.9.11", "https://dns11.quad9.net/dns-query"),
            ("9.9.9.10", "https://dns10.quad9.net/dns-query"),
            ("194.242.2.2", "https://dns.mullvad.net/dns-query"),
            ("194.242.2.9", "https://all.dns.mullvad.net/dns-query"),
            ("185.71.138.138", "https://wikimedia-dns.org/dns-query"),
            ("76.76.2.0", "https://freedns.controld.com/p0"),
            ("76.76.2.4", "https://freedns.controld.com/family"),
            (
                "149.112.121.10",
                "https://private.canadianshield.cira.ca/dns-query",
            ),
            (
                "149.112.122.30",
                "https://family.canadianshield.cira.ca/dns-query",
            ),
        ] {
            let addr: IpAddr = ip.parse().unwrap();
            assert_eq!(
                doh_endpoint_from_ip(addr),
                Some((expected_url.to_owned(), false)),
                "unexpected DoH mapping for {ip}"
            );
            assert!(
                doh_ips_of_base(expected_url).contains(&addr),
                "reverse lookup for {expected_url} must contain {ip}"
            );
        }

        // OpenDNS and Control D customer ID-encoded IPv6 are deliberately not upgraded (Go parity).
        assert_eq!(
            doh_endpoint_from_ip("208.67.222.222".parse().unwrap()),
            None
        );
        assert_eq!(
            doh_endpoint_from_ip("2606:1a40::dead:beef".parse().unwrap()),
            None
        );
    }

    #[test]
    fn nextdns_and_controld_dynamic_mappings_match_go() {
        let v6: IpAddr = "2a07:a8c0::c3:a884".parse().unwrap();
        assert_eq!(
            doh_endpoint_from_ip(v6),
            Some(("https://dns.nextdns.io/c3a884".to_owned(), true))
        );
        assert!(ip_is_doh_only_server(v6));

        let ips = doh_ips_of_base("https://dns.nextdns.io/c3a884/my-host?foo=1");
        assert_eq!(ips.len(), 4);
        assert_eq!(ips[0], IpAddr::V4(NEXTDNS_V4_ONE));
        assert_eq!(ips[1], IpAddr::V4(NEXTDNS_V4_TWO));
        assert_eq!(ips[2], v6);
        assert_eq!(ips[3], "2a07:a8c1::c3:a884".parse::<IpAddr>().unwrap());

        assert!(doh_ips_of_base("https://dns.nextdns.io/not-hex").is_empty());

        let cd_ips = doh_ips_of_base("https://dns.controld.com/myprofile");
        assert_eq!(cd_ips.len(), 4);
        assert_eq!(cd_ips[0], IpAddr::V4(CONTROLD_V4_ONE));
        assert_eq!(cd_ips[1], IpAddr::V4(CONTROLD_V4_TWO));
    }

    #[test]
    fn url_classification_keeps_ipv6_targets_and_selects_host_vs_overlay() {
        // Known provider keeps both IPv4 and IPv6 dial targets, using Host when no tailnet route
        // covers them.
        let google = resolve_encrypted_upstream(
            None,
            &doh_resolver("https://dns.google/dns-query", Vec::new()),
        )
        .expect("known provider must be dialable");
        assert_eq!(google.scheme, EncryptedScheme::Https);
        assert_eq!(google.tls_host, "dns.google");
        assert_eq!(google.path_and_query, "/dns-query");
        assert_eq!(google.dial_addrs.len(), 4);
        assert!(
            google
                .dial_addrs
                .iter()
                .all(|d| d.transport == DialTransport::Host)
        );
        assert!(google.dial_addrs.iter().any(|d| d.addr.is_ipv6()));

        // IPv6-only bootstrap resolution must be retained (not dropped).
        let v6_only = resolve_encrypted_upstream(
            None,
            &doh_resolver(
                "https://dns.v6.example/dns-query",
                vec!["2001:db8::53".parse().unwrap()],
            ),
        )
        .expect("IPv6-only bootstrap must be dialable");
        assert_eq!(
            v6_only.dial_addrs,
            vec![DialTarget {
                addr: "[2001:db8::53]:443".parse().unwrap(),
                transport: DialTransport::Host,
            }]
        );

        // IPv6 literal HTTPS URL is dialable without bootstrap; tls_host is unbracketed.
        let v6_lit = resolve_encrypted_upstream(
            None,
            &doh_resolver("https://[2001:db8::53]:8443/dns-query", Vec::new()),
        )
        .expect("IPv6-literal HTTPS must be dialable");
        assert_eq!(v6_lit.tls_host, "2001:db8::53");
        assert_eq!(v6_lit.host_header, "[2001:db8::53]:8443");

        // Arbitrary HTTPS provider with hostname and NO bootstrap is rejected (would recurse).
        assert_eq!(
            resolve_encrypted_upstream(
                None,
                &doh_resolver("https://unknown.example/dns-query", Vec::new()),
            ),
            None
        );

        // tls:// (DoT) is not supported yet (Go forwarder.go:752-755).
        assert_eq!(
            resolve_encrypted_upstream(
                None,
                &DnsResolver {
                    transport: ResolverTransport::Dot {
                        url: "tls://dns.quad9.net:853".into(),
                        bootstrap_resolution: vec!["9.9.9.9".parse().unwrap()],
                    },
                    use_with_exit_node: false,
                },
            ),
            None
        );
    }

    #[test]
    fn plan_scheduled_upstreams_matches_go_delays_and_explicit_port_upgrades() {
        let resolvers = vec![
            udp_resolver("8.8.8.8:53"),
            udp_resolver("8.8.4.4:53"),
            udp_resolver("10.0.0.53:53"),
            // Go forwarder.go:405-410 upgrades known public IPs even with explicit non-53 ports.
            udp_resolver("1.1.1.1:5353"),
            // NextDNS IPv6 is DoH-only: upgraded to DoH, no UDP entry.
            udp_resolver("[2a07:a8c0::c3:a884]:53"),
        ];

        let (scheduled, fallback_udp) = plan_scheduled_upstreams(None, &resolvers);
        assert_eq!(
            fallback_udp,
            vec![
                "8.8.8.8:53".parse().unwrap(),
                "8.8.4.4:53".parse().unwrap(),
                "10.0.0.53:53".parse().unwrap(),
                "1.1.1.1:5353".parse().unwrap(),
            ]
        );

        // Upgraded DoH entries come first at 0 ms (deduplicated).
        let enc_urls: Vec<(&str, Duration)> = scheduled
            .iter()
            .filter_map(|s| match &s.target {
                UpstreamTarget::Encrypted(e) => Some((e.url.as_str(), s.start_delay)),
                UpstreamTarget::Udp(_) => None,
            })
            .collect();
        assert_eq!(
            enc_urls,
            vec![
                ("https://dns.google/dns-query", Duration::ZERO),
                ("https://cloudflare-dns.com/dns-query", Duration::ZERO),
                ("https://dns.nextdns.io/c3a884", Duration::ZERO),
            ]
        );

        // UDP delays: 8.8.8.8 -> 500ms, 8.8.4.4 (same provider+v4) -> 700ms,
        // 10.0.0.53 (non-upgraded) -> 0ms, 1.1.1.1:5353 (upgraded) -> 500ms.
        let udp_delays: Vec<(SocketAddr, Duration)> = scheduled
            .iter()
            .filter_map(|s| match &s.target {
                UpstreamTarget::Udp(a) => Some((*a, s.start_delay)),
                UpstreamTarget::Encrypted(_) => None,
            })
            .collect();
        assert_eq!(
            udp_delays,
            vec![
                ("8.8.8.8:53".parse().unwrap(), Duration::from_millis(500)),
                ("8.8.4.4:53".parse().unwrap(), Duration::from_millis(700)),
                ("10.0.0.53:53".parse().unwrap(), Duration::ZERO),
                ("1.1.1.1:5353".parse().unwrap(), Duration::from_millis(500)),
            ]
        );
    }

    #[test]
    fn doh_response_over_4096_is_valid_truncated_dns_for_udp_and_intact_for_tcp_retry() {
        let q = ts_dns_wire::Question {
            name: ts_dns_wire::Name(vec!["big".into(), "example".into()]),
            qtype: ts_dns_wire::QType::A,
            qclass: 1,
        };
        let query = ts_dns_wire::encode_query(0x4242, &q.name, &q.qtype, q.qclass);
        // Build a valid 5,149-byte DNS response carrying 320 compressed IN A records (matching a
        // real DoH response that exceeds the 4096-byte UDP netstack buffer).
        let mut big = query.clone();
        big[2] = 0x81;
        big[3] = 0x80;
        big[6..8].copy_from_slice(&320u16.to_be_bytes());
        for i in 0..320u16 {
            big.extend_from_slice(&[
                0xc0,
                12, // compression pointer to QNAME at offset 12
                0,
                1, // TYPE A
                0,
                1, // CLASS IN
                0,
                0,
                0,
                60, // TTL 60
                0,
                4, // RDLENGTH 4
                192,
                0,
                (i >> 8) as u8,
                (i & 0xff) as u8,
            ]);
        }
        assert_eq!(big.len(), 5149);
        assert_eq!(u16::from_be_bytes([big[6], big[7]]), 320);

        // UDP client: valid truncated DNS (header with TC, zeroed RR counts, intact question)
        // well under the 4096-byte netstack UDP buffer — never chopped mid-record.
        let udp = cap_doh_response(&query, big.clone(), ClientTransport::Udp);
        assert!(udp.len() <= 4095);
        assert_ne!(udp[2] & 0x02, 0, "UDP response > 4095 must set TC");
        assert_eq!(u16::from_be_bytes([udp[4], udp[5]]), 1, "QDCOUNT must be 1");
        assert_eq!(u16::from_be_bytes([udp[6], udp[7]]), 0, "ANCOUNT must be 0");
        assert_eq!(u16::from_be_bytes([udp[8], udp[9]]), 0, "NSCOUNT must be 0");
        assert_eq!(
            u16::from_be_bytes([udp[10], udp[11]]),
            0,
            "ARCOUNT must be 0"
        );
        let decoded = ts_dns_wire::decode_first_question(&udp)
            .expect("truncated UDP reply must be valid DNS");
        assert_eq!(decoded.name.to_canon(), "big.example");

        // TCP retry: full 5+ KiB answer with all 320 records returned intact without TC.
        let tcp = cap_doh_response(&query, big.clone(), ClientTransport::Tcp);
        assert_eq!(tcp.len(), big.len());
        assert_eq!(u16::from_be_bytes([tcp[6], tcp[7]]), 320);
        assert_eq!(tcp[2] & 0x02, 0, "TCP retry must not truncate or set TC");
    }

    #[test]
    fn routing_uses_installed_peer_routes_for_wg_exit_subnets_and_expiry() {
        use std::sync::Arc;

        use crate::peer_tracker::PeerDb;

        let mut db = PeerDb::default();
        let mut wg_exit = peer(1, "wg-exit", "100.64.0.10", &["0.0.0.0/0"], false);
        wg_exit.is_wireguard_only = true;
        let subnet_router = peer(2, "router", "100.64.0.20", &["10.20.0.0/24"], false);
        let expired_peer = peer(3, "expired", "100.64.0.30", &[], true);
        db.upsert(&wg_exit);
        db.upsert(&subnet_router);
        db.upsert(&expired_peer);
        let peers = Arc::new(db);

        // 1. WireGuard-only exit node (exit_doh = None, exit_node_id = Some) routes public DoH
        //    through the Overlay, not Host.
        let view_wg_exit = DnsView {
            peers: Some(peers.clone()),
            exit_doh: None,
            exit_node_id: Some(wg_exit.stable_id.clone()),
            accept_routes: false,
            ..DnsView::default()
        };
        let google = resolve_encrypted_upstream(
            Some(&view_wg_exit),
            &doh_resolver("https://dns.google/dns-query", Vec::new()),
        )
        .unwrap();
        assert!(
            google
                .dial_addrs
                .iter()
                .all(|d| d.transport == DialTransport::Overlay),
            "WireGuard-only exit node must route public DoH through Overlay"
        );

        // 2. Subnet route honors accept_routes: false -> Host, true -> Overlay.
        let view_no_routes = DnsView {
            peers: Some(peers.clone()),
            accept_routes: false,
            ..DnsView::default()
        };
        assert!(!tailnet_routed(
            &view_no_routes,
            "10.20.0.53".parse().unwrap()
        ));
        let view_with_routes = DnsView {
            peers: Some(peers.clone()),
            accept_routes: true,
            ..DnsView::default()
        };
        assert!(tailnet_routed(
            &view_with_routes,
            "10.20.0.53".parse().unwrap()
        ));

        // 3. Expired peer's own IP is NOT routed over the overlay.
        assert!(!tailnet_routed(
            &view_with_routes,
            "100.64.0.30".parse().unwrap()
        ));
        // Live peer's own IP IS routed over the overlay.
        assert!(tailnet_routed(
            &view_with_routes,
            "100.64.0.20".parse().unwrap()
        ));

        // 4. `http://` reaches a peer over the overlay and never leaves over the host network.
        let http = |addr: &str| DnsResolver {
            transport: ResolverTransport::Http(format!("http://{addr}/dns-query")),
            use_with_exit_node: false,
        };
        let peer = resolve_encrypted_upstream(Some(&view_no_routes), &http("100.64.0.20:8080"));
        assert_eq!(
            peer.unwrap().dial_addrs[0].transport,
            DialTransport::Overlay
        );
        // A server on the local network is no exception, unlike for `https://`.
        let view_lan = DnsView {
            exit_selector: some_exit_node(),
            exit_node_allow_lan_access: true,
            tun: true,
            ..view_no_routes.clone()
        };
        let on_lan = [doh_at("127.0.0.53:80".parse().unwrap()), http("127.0.0.53")];
        let on_lan = on_lan.map(|r| resolve_encrypted_upstream(Some(&view_lan), &r).is_some());
        assert_eq!(on_lan, [true, false]);
        for view in [Some(&view_no_routes), None] {
            assert_eq!(
                resolve_encrypted_upstream(view, &http("203.0.113.53")),
                None
            );
        }

        // 5. A configured exit node that matches no peer keeps public DNS off the host network.
        let view_unmatched_exit = DnsView {
            exit_selector: some_exit_node(),
            ..view_no_routes.clone()
        };
        let public = [udp_resolver("8.8.8.8:53")];
        let encrypted = |view: &DnsView| {
            plan_scheduled_upstreams(Some(view), &public)
                .0
                .iter()
                .any(|s| matches!(s.target, UpstreamTarget::Encrypted(_)))
        };
        assert!(encrypted(&view_no_routes), "no exit node: host DoH");
        assert!(!encrypted(&view_unmatched_exit));
    }

    /// The resolvers of the host are asked over the network of the host, except behind an exit node.
    /// Other resolvers are not, and a name of the tailnet never gets there.
    #[test]
    fn resolvers_of_the_host_are_asked_from_the_host() {
        let view = DnsView {
            base_resolvers: vec![
                udp_resolver("192.0.2.53:53"),
                udp_resolver("[2001:db8::53]:53"),
            ],
            tun: true,
            accept_dns: true,
            cfg: ts_control::DnsConfig {
                magic_dns: true,
                routes: [("corp.test".to_owned(), vec![udp_resolver("192.0.2.54:53")])].into(),
                ..Default::default()
            },
            ..DnsView::default()
        };
        let asked = |view: &DnsView, name: &[&str]| {
            let mut query = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in name {
                query.push(label.len() as u8);
                query.extend(label.as_bytes());
            }
            query.extend([0, 0, 1, 0, 1]);
            let (_, scheduled) = crate::magic_dns::plan_question(view, &query);
            let udp = scheduled.into_iter().map(|s| match s.target {
                UpstreamTarget::Udp(addr) => (addr.to_string(), udp_transport(view, addr.ip())),
                UpstreamTarget::Encrypted(up) => panic!("{}", up.url),
            });
            udp.collect::<Vec<_>>()
        };
        let host = DialTransport::Host;
        let overlay = DialTransport::Overlay;
        assert_eq!(
            asked(&view, &["example", "com"]),
            [
                ("192.0.2.53:53".to_owned(), host),
                ("[2001:db8::53]:53".to_owned(), host)
            ]
        );
        assert_eq!(
            asked(&view, &["a", "corp", "test"]),
            [("192.0.2.54:53".to_owned(), overlay)]
        );
        let behind = DnsView {
            exit_selector: some_exit_node(),
            ..view.clone()
        };
        assert_eq!(
            asked(&behind, &["example", "com"]),
            [("192.0.2.53:53".to_owned(), overlay)]
        );

        // The tailnet has a resolver for all names, which this node cannot reach without an exit node.
        let mut unreachable = view;
        unreachable.cfg.resolvers = vec![udp_resolver("10.20.0.53:53")];
        assert_eq!(
            asked(&unreachable, &["example", "com"])[0].0,
            "192.0.2.53:53"
        );
        let behind = DnsView {
            exit_selector: some_exit_node(),
            ..unreachable
        };
        assert_eq!(
            asked(&behind, &["example", "com"]),
            [("10.20.0.53:53".to_owned(), overlay)]
        );
    }

    /// A public one, behind the exit node, needs the setting in both modes.
    #[test]
    fn an_ipv6_server_in_the_tailnet_needs_enable_ipv6_only_in_netstack_mode() {
        let exit = peer(
            4,
            "exit",
            "100.64.0.40",
            &["::/0", "2001:db8:1::/64"],
            false,
        );
        let mut db = crate::peer_tracker::PeerDb::default();
        db.upsert(&exit);
        let netstack = DnsView {
            peers: Some(Arc::new(db)),
            self_node: Some(peer(9, "self", "100.64.0.90", &[], false)),
            exit_node_id: Some(exit.stable_id.clone()),
            exit_selector: some_exit_node(),
            accept_routes: true,
            ..DnsView::default()
        };
        let tun = DnsView {
            tailnet_ipv6: true,
            ..netstack.clone()
        };
        let both = DnsView {
            enable_ipv6: true,
            ..tun.clone()
        };
        for (server, view, asked) in [
            ("fd7a::4", &netstack, false),
            ("fd7a::4", &tun, true),
            ("2001:db8:1::53", &netstack, false),
            ("2001:db8:1::53", &tun, true),
            ("fd7a::9", &netstack, false),
            ("fd7a::9", &tun, true),
            ("2001:db8:2::53", &tun, false),
            ("2001:db8:2::53", &both, true),
        ] {
            let plain = udp_resolver(&format!("[{server}]:53"));
            let (scheduled, _) = plan_scheduled_upstreams(Some(view), &[plain]);
            assert_eq!(!scheduled.is_empty(), asked, "{server} over UDP");
            let http = DnsResolver {
                transport: ResolverTransport::Http(format!("http://[{server}]/dns-query")),
                use_with_exit_node: false,
            };
            let doh = resolve_encrypted_upstream(Some(view), &http);
            assert_eq!(doh.is_some(), asked, "{server} over HTTP");
        }
    }

    #[test]
    fn ipv6_udp_resolvers_and_upgraded_ipv6_fallbacks_are_scheduled_when_ipv6_enabled() {
        let resolvers = vec![
            udp_resolver("[2001:4860:4860::8888]:53"),
            udp_resolver("[2001:4860:4860::8844]:53"),
            udp_resolver("[fd7a::53]:53"),
        ];

        let view_v6_on = DnsView {
            enable_ipv6: true,
            ..DnsView::default()
        };
        let (scheduled, _) = plan_scheduled_upstreams(Some(&view_v6_on), &resolvers);
        let udp_v6: Vec<(SocketAddr, Duration)> = scheduled
            .iter()
            .filter_map(|s| match &s.target {
                UpstreamTarget::Udp(a) => Some((*a, s.start_delay)),
                UpstreamTarget::Encrypted(_) => None,
            })
            .collect();
        assert_eq!(
            udp_v6,
            vec![
                (
                    "[2001:4860:4860::8888]:53".parse().unwrap(),
                    Duration::from_millis(500)
                ),
                (
                    "[2001:4860:4860::8844]:53".parse().unwrap(),
                    Duration::from_millis(700)
                ),
                ("[fd7a::53]:53".parse().unwrap(), Duration::ZERO),
            ]
        );

        // When overlay IPv6 is disabled, IPv6 UDP overlay targets are skipped, while the public
        // IPv6 resolver still upgrades to DoH.
        let view_v6_off = DnsView {
            enable_ipv6: false,
            ..DnsView::default()
        };
        let (scheduled_off, _) = plan_scheduled_upstreams(Some(&view_v6_off), &resolvers);
        assert!(
            scheduled_off
                .iter()
                .all(|s| matches!(s.target, UpstreamTarget::Encrypted(_)))
        );
    }

    /// An IPv6 server on the local network needs neither `enable_ipv6` nor the overlay: with an exit
    /// node and LAN access on, the host asks it. No other server is asked past the exit node, and this
    /// one no longer once LAN access goes off, not even by a query that was planned before.
    #[tokio::test]
    async fn an_ipv6_server_on_the_lan_is_asked_past_an_exit_node() {
        use netstack::HasChannel as _;

        let server = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let lan = server.local_addr().unwrap();
        let elsewhere = "[2001:db8::53]:53".parse().unwrap();
        let exit = peer(4, "exit", "100.64.0.40", &["0.0.0.0/0", "::/0"], false);
        let mut peers = crate::peer_tracker::PeerDb::default();
        peers.upsert(&exit);
        let (allow, lan_access) = watch::channel(true);
        let mut view = DnsView {
            accept_dns: true,
            peers: Some(Arc::new(peers)),
            exit_node_id: Some(exit.stable_id.clone()),
            exit_selector: some_exit_node(),
            live_exit_node_allow_lan_access: Some(lan_access),
            attached_subnets: Some(Arc::new(Mutex::new(vec!["::/64".parse().unwrap()]))),
            ..DnsView::default()
        };
        view.cfg.resolvers = vec![
            udp_resolver(&lan.to_string()),
            udp_resolver(&SocketAddr::to_string(&elsewhere)),
        ];
        let planned = |view: &DnsView| -> Vec<SocketAddr> {
            let (_, scheduled) = plan_question(view, &a_query());
            let udp = |s: &ScheduledUpstream| match s.target {
                UpstreamTarget::Udp(addr) => Some(addr),
                UpstreamTarget::Encrypted(_) => None,
            };
            scheduled.iter().filter_map(udp).collect()
        };
        assert!(
            planned(&view).is_empty(),
            "without a TUN the exit node has every address"
        );
        view.tun = true;
        assert_eq!(planned(&view), [lan]);

        // Nobody runs this netstack, so only a host socket gets an answer.
        let (stack, _pipe) = netstack::piped(netstack::netcore::Config::default());
        let channel = stack.command_channel().into();
        let query = a_query();
        let (_, scheduled) = plan_question(&view, &query);
        let view = Arc::new(view);
        let plan = LivePlan::new(view.clone(), watch::channel(view.clone()).1, query.clone());
        let ask = || {
            let client = ClientTransport::Udp;
            forward_scheduled(&channel, &scheduled, &[], &query, Vec::new(), client, &plan)
        };
        let answer = async {
            let mut buf = [0; 512];
            let (len, from) = tokio::time::timeout(DNS_QUERY_TIMEOUT, server.recv_from(&mut buf))
                .await
                .expect("no UDP query reached the LAN server")
                .unwrap();
            // The same message as a response.
            buf[2] |= 0x80;
            server.send_to(&buf[..len], from).await.unwrap();
        };
        let ((response, from), ()) = tokio::join!(ask(), answer);
        assert!(response_matches_query(&query, &response));
        assert_eq!(from, [lan]);

        allow.send_replace(false);
        assert!(planned(&view).is_empty());
        assert!(ask().await.0.is_empty());
        let nothing = server.try_recv_from(&mut [0; 512]).unwrap_err();
        assert_eq!(nothing.kind(), std::io::ErrorKind::WouldBlock);
    }

    /// What happens after the first question of [`lan_query`].
    #[derive(Clone, Copy, PartialEq)]
    enum Then {
        Nothing,
        HostLeaves,
        /// There was none before, so the socket of the first question can follow any route.
        ExitNodeSelected,
    }

    /// A server on the local network that does not answer over UDP, or not in full, is asked over TCP
    /// too, but no longer once the host has left that network. Nothing reports that to a query under
    /// way.
    #[tokio::test]
    async fn a_lan_server_gets_no_tcp_retry_after_the_host_left_the_lan() {
        use Then::{HostLeaves, Nothing};
        for truncated in [false, true] {
            tokio::join!(
                lan_query("127.0.0.1", "127.0.0.0/8", truncated, Nothing),
                lan_query("127.0.0.1", "127.0.0.0/8", truncated, HostLeaves),
                lan_query("::1", "::/64", truncated, Nothing),
                lan_query("::1", "::/64", truncated, HostLeaves),
            );
        }
    }

    /// The user selects an exit node, with LAN access, between the UDP and the TCP hop. The server may
    /// still be asked then, but only by a question that is planned with the exit node.
    #[tokio::test]
    async fn selecting_an_exit_node_ends_a_question_to_a_lan_server() {
        for truncated in [false, true] {
            let then = Then::ExitNodeSelected;
            tokio::join!(
                lan_query("127.0.0.1", "127.0.0.0/8", truncated, then),
                lan_query("::1", "::/64", truncated, then),
            );
        }
    }

    async fn lan_query(ip: &str, subnet: &str, truncated: bool, then: Then) {
        use netstack::HasChannel as _;

        let ip: IpAddr = ip.parse().unwrap();
        let tcp = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
        let lan = tcp.local_addr().unwrap();
        let udp = tokio::net::UdpSocket::bind(lan).await.unwrap();
        let subnets = Arc::new(Mutex::new(vec![subnet.parse().unwrap()]));
        let selected = match then {
            Then::ExitNodeSelected => None,
            Then::Nothing | Then::HostLeaves => some_exit_node(),
        };
        let (select, exit_node) = watch::channel(selected.clone());
        let mut view = DnsView {
            accept_dns: true,
            tun: true,
            exit_selector: selected,
            live_exit_node: Some(exit_node),
            live_exit_node_allow_lan_access: Some(watch::channel(true).1),
            attached_subnets: Some(subnets.clone()),
            // Without an exit node, the host asks only its own resolvers outside the overlay.
            base_resolvers: vec![udp_resolver(&lan.to_string())],
            ..DnsView::default()
        };
        view.cfg.resolvers = vec![udp_resolver(&lan.to_string())];
        let (stack, _pipe) = netstack::piped(netstack::netcore::Config::default());
        let channel = stack.command_channel().into();
        let query = a_query();
        let mut cut_answer = query.clone();
        cut_answer[2] |= 0x82;
        let (_, scheduled) = plan_question(&view, &query);
        let view = Arc::new(view);
        let (views, live) = watch::channel(view.clone());
        let plan = LivePlan::new(view.clone(), live, query.clone());
        let (client, servfail) = (ClientTransport::Udp, b"servfail".to_vec());
        let start = Instant::now();
        let ask = forward_scheduled(&channel, &scheduled, &[], &query, servfail, client, &plan);
        let server = async {
            let (_, from) = udp.recv_from(&mut [0; 512]).await.unwrap();
            match then {
                Then::Nothing => {}
                Then::HostLeaves => subnets.lock().unwrap().clear(),
                // The view for it is there before the question sees the selection. Without that view,
                // nothing would be forwarded anyway.
                Then::ExitNodeSelected => {
                    select.send_replace(some_exit_node());
                    views.send_replace(Arc::new(DnsView {
                        exit_selector: some_exit_node(),
                        ..(*view).clone()
                    }));
                }
            }
            if truncated {
                udp.send_to(&cut_answer, from).await.unwrap();
            }
            udp.recv_from(&mut [0; 512]).await.unwrap();
        };
        let result = tokio::select! {
            () = server => panic!("asked twice over UDP"),
            _ = tcp.accept() => None,
            (response, _) = ask => Some(response),
        };
        // The host has no other way to the server, so the query fails, in time.
        let expected = match then {
            Then::Nothing => None,
            Then::HostLeaves if truncated => Some(cut_answer.clone()),
            Then::HostLeaves | Then::ExitNodeSelected => Some(b"servfail".to_vec()),
        };
        assert_eq!(result, expected, "{ip}");
        assert!(start.elapsed() < DNS_QUERY_TIMEOUT);
    }

    /// The host can also leave the network while the connection opens. The question then stays here.
    #[tokio::test]
    async fn a_question_does_not_follow_a_connection_that_opened_too_late() {
        use netstack::HasChannel as _;
        use tokio::io::AsyncReadExt as _;

        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lan = [tcp.local_addr().unwrap()];
        let (stack, _pipe) = netstack::piped(netstack::netcore::Config::default());
        let channel = stack.command_channel().into();
        let checks = AtomicUsize::new(0);
        let allowed = || checks.fetch_add(1, Ordering::SeqCst) == 0;
        let query = a_query();
        // For a client that asks over TCP the TCP hop starts at once.
        let ask = forward_query(
            &channel,
            DialTransport::Lan,
            &lan,
            &query,
            Vec::new(),
            ClientTransport::Tcp,
            crate::magic_dns::TcpRetry::Enabled,
            allowed,
        );
        let server = async {
            let (mut stream, _) = tokio::time::timeout(DNS_QUERY_TIMEOUT, tcp.accept())
                .await
                .expect("no TCP connection reached the LAN server")
                .unwrap();
            let mut received = Vec::new();
            tokio::time::timeout(DNS_QUERY_TIMEOUT, stream.read_to_end(&mut received))
                .await
                .expect("the TCP connection was not closed")
                .unwrap();
            received
        };
        let (received, _) = tokio::join!(server, ask);
        assert!(received.is_empty());
    }

    #[test]
    fn happy_eyeballs_interleaves_ipv6_first() {
        let mk = |s: &str| DialTarget {
            addr: s.parse().unwrap(),
            transport: DialTransport::Host,
        };
        let input = vec![
            mk("8.8.8.8:443"),
            mk("8.8.4.4:443"),
            mk("[2001:4860:4860::8888]:443"),
            mk("[2001:4860:4860::8844]:443"),
        ];
        let ordered = interleave_happy_eyeballs(&input);
        assert_eq!(
            ordered,
            vec![
                mk("[2001:4860:4860::8888]:443"),
                mk("8.8.8.8:443"),
                mk("[2001:4860:4860::8844]:443"),
                mk("8.8.4.4:443"),
            ]
        );
    }

    /// Happy Eyeballs advances past a refused port at once and sends ONE HTTP query, over real
    /// loopback sockets.
    #[tokio::test(start_paused = true)]
    async fn production_host_dialer_and_happy_eyeballs_skip_refused_port_with_single_query() {
        // The local port of an open connection: nobody listens there, so the kernel refuses new
        // connections, and while it is open no other test or process can take the port. (macOS
        // does not refuse a port that is only bound; it drops the SYN.)
        let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refusing = tokio::net::TcpStream::connect(peer.local_addr().unwrap())
            .await
            .unwrap();
        let closed_addr = refusing.local_addr().unwrap();
        assert_eq!(
            tokio::net::TcpStream::connect(closed_addr)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::ConnectionRefused
        );

        // A paused clock jumps to the next timer when the runtime only waits for a socket. A
        // running blocking task prevents that, so the clock stands still and the fallback timer
        // cannot start the second dial. The limit only ends a run where the refusal does not
        // start it: the clock then moves and the elapsed-time assertion below fails.
        let (release_clock, clock_held) = std::sync::mpsc::channel::<()>();
        let clock_hold = tokio::task::spawn_blocking(move || {
            let _ = clock_held.recv_timeout(Duration::from_secs(30));
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = listener.local_addr().unwrap();

        let query = ts_dns_wire::encode_query(
            0x1337,
            &ts_dns_wire::Name(vec!["example".into(), "com".into()]),
            &ts_dns_wire::QType::A,
            1,
        );
        let mut reply = query.clone();
        reply[2] = 0x81;
        reply[3] = 0x80;

        let (reply_srv, query_srv) = (reply.clone(), query.clone());
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Read the whole request. The client writes head and body separately, and closing a
            // socket with unread data resets the connection, which can destroy the reply.
            let mut request = Vec::new();
            let body = loop {
                assert_ne!(sock.read_buf(&mut request).await.unwrap(), 0);
                if let Some(end) = find_header_end(&request)
                    && request.len() >= end + query_srv.len()
                {
                    break request.split_off(end);
                }
            };
            assert_eq!(body, query_srv);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                reply_srv.len()
            );
            sock.write_all(hdr.as_bytes()).await.unwrap();
            sock.write_all(&reply_srv).await.unwrap();
            listener
        });

        // Production transport selection via DnsView (no tailnet route for 127.0.0.1 -> Host). Only
        // `https://` may use the host network, so the test server's plain HTTP is set afterwards.
        let view = DnsView::default();
        let mut up = resolve_encrypted_upstream(
            Some(&view),
            &DnsResolver {
                transport: ResolverTransport::Doh {
                    url: format!("https://{live_addr}/dns-query"),
                    bootstrap_resolution: Vec::new(),
                },
                use_with_exit_node: false,
            },
        )
        .unwrap();
        up.scheme = EncryptedScheme::Http;
        assert_eq!(up.dial_addrs[0].transport, DialTransport::Host);
        // Prepend the refused port so Happy Eyeballs tries it first and advances immediately.
        up.dial_addrs.insert(
            0,
            DialTarget {
                addr: closed_addr,
                transport: DialTransport::Host,
            },
        );

        let as_planned = vec![ScheduledUpstream {
            target: UpstreamTarget::Encrypted(up.clone()),
            start_delay: Duration::ZERO,
        }];
        let view = Arc::new(view);
        let plan = LivePlan::replanned_by(view.clone(), watch::channel(view).1, move |_| {
            (RecursivePlan::Udp(vec![]), as_planned.clone())
        });

        let started = Instant::now();
        let (got, dialed) = ask_encrypted_upstream_with(None, &up, &query, &plan)
            .await
            .unwrap();
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "a refused connection must start the next dial without the fallback timer"
        );
        assert_eq!(got, reply);
        assert_eq!(dialed, live_addr);
        // A second dial would wait in the listener's queue.
        let listener = srv.await.unwrap().into_std().unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        drop(release_clock);
        clock_hold.await.unwrap();
        drop((refusing, peer));
    }

    #[tokio::test(start_paused = true)]
    async fn udp_only_schedule_races_concurrently_and_enforces_10s_query_deadline() {
        let ok_udp = vec![0, 0, 0x80, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        let servfail = vec![0, 0, 0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];

        let resolvers = vec![udp_resolver("10.0.0.53:53"), udp_resolver("10.0.0.54:53")];
        let (scheduled, _) = plan_scheduled_upstreams(None, &resolvers);
        assert!(
            scheduled
                .iter()
                .all(|s| matches!(s.target, UpstreamTarget::Udp(_)))
        );

        // Concurrent race: second UDP answers at 10ms while first stalls for 60s.
        let started = Instant::now();
        let (resp, addrs) =
            race_scheduled_upstreams(DNS_QUERY_TIMEOUT, &scheduled, servfail.clone(), |target| {
                let ok_udp = ok_udp.clone();
                async move {
                    match target {
                        UpstreamTarget::Udp(a) if *a == "10.0.0.54:53".parse().unwrap() => {
                            sleep(Duration::from_millis(10)).await;
                            Ok((ok_udp, *a))
                        }
                        _ => {
                            sleep(Duration::from_secs(60)).await;
                            Err(EncryptedAttemptError::Other)
                        }
                    }
                }
            })
            .await;
        assert_eq!(resp, ok_udp);
        assert_eq!(addrs, vec!["10.0.0.54:53".parse().unwrap()]);
        assert!(started.elapsed() < Duration::from_secs(1));

        // Total 10s deadline: all UDP resolvers stall for 60s -> bounded at DNS_QUERY_TIMEOUT (10s).
        let started = Instant::now();
        let (resp, _) = race_scheduled_upstreams(
            DNS_QUERY_TIMEOUT,
            &scheduled,
            servfail.clone(),
            async |_| {
                sleep(Duration::from_secs(60)).await;
                Err(EncryptedAttemptError::Other)
            },
        )
        .await;
        assert_eq!(resp, servfail);
        assert_eq!(started.elapsed(), DNS_QUERY_TIMEOUT);
    }

    #[tokio::test]
    async fn independent_race_does_not_delay_unrelated_udp_and_respects_query_deadline() {
        let ok_udp = vec![0, 0, 0x80, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        let servfail = vec![0, 0, 0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];

        let resolvers = vec![udp_resolver("8.8.8.8:53"), udp_resolver("10.0.0.53:53")];
        let (scheduled, _) = plan_scheduled_upstreams(None, &resolvers);

        // Unrelated UDP (10.0.0.53) has start_delay = 0 and wins immediately even while DoH stalls.
        let started = Instant::now();
        let (resp, addrs) = race_scheduled_upstreams(
            Duration::from_secs(5),
            &scheduled,
            servfail.clone(),
            |target| {
                let ok_udp = ok_udp.clone();
                async move {
                    match target {
                        UpstreamTarget::Encrypted(_) => {
                            sleep(Duration::from_secs(5)).await;
                            Err(EncryptedAttemptError::Other)
                        }
                        UpstreamTarget::Udp(addr) if *addr == "10.0.0.53:53".parse().unwrap() => {
                            Ok((ok_udp, *addr))
                        }
                        UpstreamTarget::Udp(_) => {
                            sleep(Duration::from_secs(5)).await;
                            Err(EncryptedAttemptError::Other)
                        }
                    }
                }
            },
        )
        .await;
        assert_eq!(resp, ok_udp);
        assert_eq!(addrs, vec!["10.0.0.53:53".parse().unwrap()]);
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "non-upgraded UDP must not wait for DoH head start"
        );

        // Early DoH failure does NOT bypass the upgraded UDP's start_delay (Go forwarder.go:1441).
        let upgraded_only = vec![
            ScheduledUpstream {
                target: scheduled[0].target.clone(),
                start_delay: Duration::ZERO,
            },
            ScheduledUpstream {
                target: UpstreamTarget::Udp("8.8.8.8:53".parse().unwrap()),
                start_delay: Duration::from_millis(80),
            },
        ];
        let started = Instant::now();
        let udp_hits = Arc::new(AtomicUsize::new(0));
        let (resp, _) = race_scheduled_upstreams(
            Duration::from_secs(2),
            &upgraded_only,
            servfail.clone(),
            |target| {
                let ok_udp = ok_udp.clone();
                let udp_hits = udp_hits.clone();
                async move {
                    match target {
                        UpstreamTarget::Encrypted(_) => Err(EncryptedAttemptError::Other),
                        UpstreamTarget::Udp(addr) => {
                            udp_hits.fetch_add(1, Ordering::SeqCst);
                            Ok((ok_udp, *addr))
                        }
                    }
                }
            },
        )
        .await;
        assert_eq!(resp, ok_udp);
        assert_eq!(udp_hits.load(Ordering::SeqCst), 1);
        assert!(
            started.elapsed() >= Duration::from_millis(60),
            "upgraded UDP must keep its scheduled start_delay even on early DoH failure"
        );

        // Total query deadline bounds stalled resolvers.
        let started = Instant::now();
        let (resp, _) = race_scheduled_upstreams(
            Duration::from_millis(40),
            &upgraded_only,
            servfail.clone(),
            async |_| {
                sleep(Duration::from_secs(5)).await;
                Err(EncryptedAttemptError::Other)
            },
        )
        .await;
        assert_eq!(resp, servfail);
        assert!(started.elapsed() < Duration::from_millis(300));
    }

    type Outcome = Result<Vec<u8>, EncryptedAttemptError>;

    /// One UDP entry per outcome: how long it takes, and what it returns (`None`: it never
    /// answers). Returns the relayed response and how long the client waited for it.
    async fn race_outcomes(
        outcomes: &[(u64, Option<Outcome>)],
        servfail: &[u8],
    ) -> (Vec<u8>, Duration) {
        let scheduled: Vec<_> = (0..outcomes.len())
            .map(|i| ScheduledUpstream {
                target: UpstreamTarget::Udp(SocketAddr::from(([10, 0, 0, i as u8], 53))),
                start_delay: Duration::ZERO,
            })
            .collect();
        let started = Instant::now();
        let (resp, _) = race_scheduled_upstreams(
            DNS_QUERY_TIMEOUT,
            &scheduled,
            servfail.to_vec(),
            async |target| {
                let UpstreamTarget::Udp(addr) = target else {
                    unreachable!()
                };
                let IpAddr::V4(ip) = addr.ip() else {
                    unreachable!()
                };
                let (ms, outcome) = &outcomes[ip.octets()[3] as usize];
                sleep(Duration::from_millis(*ms)).await;
                match outcome.clone() {
                    None => std::future::pending().await,
                    Some(outcome) => outcome.map(|resp| (resp, *addr)),
                }
            },
        )
        .await;
        (resp, started.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn upstream_rcode_is_held_for_a_healthier_answer_then_relayed() {
        use EncryptedAttemptError::{Other, Refused, Servfail};
        let synthesized = b"synthesized".to_vec();
        let sf = b"upstream servfail".to_vec();
        let rf = b"upstream refused".to_vec();
        let ok = b"answer".to_vec();

        // A resolver that never answers does not hold the upstream's SERVFAIL past the grace.
        let (resp, waited) = race_outcomes(
            &[(10, Some(Err(Servfail(sf.clone())))), (0, None)],
            &synthesized,
        )
        .await;
        assert_eq!(resp, sf);
        assert_eq!(waited, RCODE_HOLD_GRACE);

        // An answer inside the grace still wins.
        let (resp, waited) = race_outcomes(
            &[
                (10, Some(Err(Servfail(sf.clone())))),
                (1500, Some(Ok(ok.clone()))),
            ],
            &synthesized,
        )
        .await;
        assert_eq!((resp, waited), (ok, Duration::from_millis(1500)));

        // Every resolver failed: no hold. A refusal gives way to any other failure.
        for (outcomes, want) in [
            (
                [
                    (1, Some(Err(Refused(rf.clone())))),
                    (2, Some(Err(Refused(sf.clone())))),
                ],
                &rf,
            ),
            (
                [
                    (1, Some(Err(Refused(rf.clone())))),
                    (2, Some(Err(Servfail(sf.clone())))),
                ],
                &sf,
            ),
            (
                [
                    (1, Some(Err(Servfail(sf.clone())))),
                    (2, Some(Err(Refused(rf.clone())))),
                ],
                &sf,
            ),
            (
                [(1, Some(Err(Refused(rf.clone())))), (2, Some(Err(Other)))],
                &synthesized,
            ),
        ] {
            let (resp, waited) = race_outcomes(&outcomes, &synthesized).await;
            assert_eq!(&resp, want);
            assert_eq!(waited, Duration::from_millis(2));
        }

        // A failure without a response starts no hold: the slow resolver keeps its full budget.
        let (resp, waited) = race_outcomes(
            &[(1, Some(Err(Other))), (6000, Some(Ok(sf.clone())))],
            &synthesized,
        )
        .await;
        assert_eq!((resp, waited), (sf, Duration::from_secs(6)));
    }

    #[test]
    fn doh_response_head_validates_status_and_content_type() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\n\r\n";
        assert_eq!(
            parse_doh_response_head(ok).unwrap(),
            BodyFraming::ContentLength(12)
        );

        let chunked = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(
            parse_doh_response_head(chunked).unwrap(),
            BodyFraming::Chunked
        );

        let err502 = b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/dns-message\r\nContent-Length: 0\r\n\r\n";
        assert!(matches!(
            parse_doh_response_head(err502),
            Err(EncryptedAttemptError::ServerFailure)
        ));

        let err404 = b"HTTP/1.1 404 Not Found\r\nContent-Type: application/dns-message\r\nContent-Length: 0\r\n\r\n";
        assert!(matches!(
            parse_doh_response_head(err404),
            Err(EncryptedAttemptError::Other)
        ));

        let wrong_ct = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n";
        assert!(matches!(
            parse_doh_response_head(wrong_ct),
            Err(EncryptedAttemptError::Other)
        ));
    }

    #[tokio::test]
    async fn http_doh_exchange_handles_content_length_and_chunked_bodies() {
        let query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let body = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        let google = doh_resolver("https://dns.google/dns-query", Vec::new());
        let up = resolve_encrypted_upstream(None, &google).unwrap();

        let (mut client, mut server) = tokio::io::duplex(4096);
        let body_clone = body.clone();
        let srv = tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let n = server.read(&mut req_buf).await.unwrap();
            let req = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req.starts_with("POST /dns-query HTTP/1.1\r\n"));
            assert!(req.contains("Content-Type: application/dns-message\r\n"));
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                body_clone.len()
            );
            server.write_all(hdr.as_bytes()).await.unwrap();
            server.write_all(&body_clone).await.unwrap();
        });
        let got = exchange_http_doh(&mut client, &up, &query).await.unwrap();
        srv.await.unwrap();
        assert_eq!(got, body);

        let (mut client, mut server) = tokio::io::duplex(4096);
        let body_clone = body.clone();
        let srv = tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let _ = server.read(&mut req_buf).await.unwrap();
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n";
            server.write_all(hdr.as_bytes()).await.unwrap();
            let chunk_hdr = format!("{:x}\r\n", body_clone.len());
            server.write_all(chunk_hdr.as_bytes()).await.unwrap();
            server.write_all(&body_clone).await.unwrap();
            server.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        });
        let got = exchange_http_doh(&mut client, &up, &query).await.unwrap();
        srv.await.unwrap();
        assert_eq!(got, body);
    }

    fn doh_at(server: SocketAddr) -> DnsResolver {
        doh_resolver(&format!("https://{server}/dns-query"), Vec::new())
    }

    /// A plan for a DoH server on this host, made while no exit node is selected, and the cell that
    /// selects one.
    fn host_plan(
        resolver: DnsResolver,
    ) -> (
        EncryptedUpstream,
        LivePlan,
        watch::Sender<Option<ts_control::ExitNodeSelector>>,
    ) {
        let (select, selection) = watch::channel(None);
        let mut peers = crate::peer_tracker::PeerDb::default();
        peers.upsert(&peer(9, "peer", "100.64.0.9", &[], false));
        let mut view = DnsView {
            accept_dns: true,
            peers: Some(Arc::new(peers)),
            live_exit_node: Some(selection),
            ..DnsView::default()
        };
        view.cfg.resolvers = vec![resolver.clone()];
        let up = resolve_encrypted_upstream(Some(&view), &resolver).unwrap();
        let last = up.dial_addrs.last().unwrap();
        assert_eq!(last.transport, DialTransport::Host);
        let view = Arc::new(view);
        let plan = LivePlan::new(view.clone(), watch::channel(view).1, a_query());
        (up, plan, select)
    }

    fn some_exit_node() -> Option<ts_control::ExitNodeSelector> {
        let id = ts_control::StableNodeId("gone".into());
        Some(ts_control::ExitNodeSelector::StableId(id))
    }

    fn proxy_at(addr: SocketAddr) -> Arc<ts_forwarder::ProxyExitDialer> {
        let config = ts_forwarder::ProxyConfig {
            addr,
            scheme: ts_forwarder::ProxyScheme::HttpConnect,
            auth: None,
        };
        Arc::new(ts_forwarder::ProxyExitDialer::new(config))
    }

    /// No question of a peer gets the transport of the host behind an exit proxy, whatever the resolver
    /// and the exit node of this node are. Those of the node itself do as before.
    #[test]
    fn the_way_of_a_question_behind_an_exit_proxy() {
        use DialTransport::{Host, Lan, Overlay, Proxy};

        let lan: IpAddr = "192.0.2.53".parse().unwrap();
        let mut peers = crate::peer_tracker::PeerDb::default();
        peers.upsert(&peer(9, "router", "100.64.0.9", &["10.1.0.0/16"], false));
        let own = Arc::new(DnsView {
            accept_dns: true,
            accept_routes: true,
            enable_ipv6: true,
            exit_node_allow_lan_access: true,
            peers: Some(Arc::new(peers)),
            attached_subnets: Some(Arc::new(std::sync::Mutex::new(vec![
                "192.0.2.0/24".parse().unwrap(),
            ]))),
            ..DnsView::default()
        });
        let behind_exit = Arc::new(DnsView {
            exit_selector: some_exit_node(),
            ..(*own).clone()
        });
        let proxy = proxy_at("127.0.0.1:9".parse().unwrap());
        for (view, ip, for_node, for_peers) in [
            (&own, "8.8.8.8", Some(Host), Some(Proxy)),
            (&own, "2001:4860:4860::8888", Some(Host), None),
            (&own, "10.1.0.53", Some(Overlay), Some(Overlay)),
            (&own, "192.0.2.53", Some(Host), Some(Proxy)),
            (&behind_exit, "8.8.8.8", None, None),
            (&behind_exit, "192.0.2.53", Some(Lan), None),
        ] {
            let ip = ip.parse().unwrap();
            assert_eq!(select_dial_transport(Some(view), ip), for_node, "{ip}");
            let peers = view.for_peers(Some(&proxy));
            assert_eq!(select_dial_transport(Some(&peers), ip), for_peers, "{ip}");
            assert_eq!(
                select_dial_transport(Some(&view.for_peers(None)), ip),
                for_node
            );
            assert_eq!(udp_transport(&peers, ip), Overlay, "plain DNS to {ip}");
        }
        assert_eq!(udp_transport(&behind_exit, lan), Lan);

        // The two do not share a connection either.
        let peers = own.for_peers(Some(&proxy));
        for resolver in [
            udp_resolver("8.8.8.8:53"),
            doh_resolver(
                "https://dns.example/q",
                vec!["203.0.113.7".parse().unwrap()],
            ),
        ] {
            let upstream = |view: &DnsView| {
                let (scheduled, _) =
                    plan_scheduled_upstreams(Some(view), std::slice::from_ref(&resolver));
                let up = scheduled.into_iter().find_map(|one| match one.target {
                    UpstreamTarget::Encrypted(up) => Some(up),
                    UpstreamTarget::Udp(_) => None,
                });
                up.unwrap()
            };
            let (node, peer) = (upstream(&own), upstream(&peers));
            assert!(node.dial_addrs.iter().all(|to| to.transport == Host));
            assert!(peer.dial_addrs.iter().all(|to| to.transport == Proxy));
            let connections = &own.doh_connections;
            assert!(Arc::ptr_eq(
                &connections.server(&own, &node),
                &connections.server(&own, &node)
            ));
            assert!(!Arc::ptr_eq(
                &connections.server(&own, &node),
                &connections.server(&peers, &peer)
            ));
        }
    }

    fn a_query() -> Vec<u8> {
        let name = ts_dns_wire::Name(vec!["example".into(), "com".into()]);
        ts_dns_wire::encode_query(0x1337, &name, &ts_dns_wire::QType::A, 1)
    }

    /// Whether nobody has connected to `listener`.
    fn untouched(listener: tokio::net::TcpListener) -> bool {
        let accepted = listener.into_std().unwrap().accept();
        accepted.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
    }

    /// A query planned before the user selected an exit node does not connect from the host after.
    #[tokio::test]
    async fn a_plan_older_than_the_exit_node_selection_does_not_dial_from_the_host() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (up, plan, select) = host_plan(doh_at(listener.local_addr().unwrap()));
        select.send_replace(some_exit_node());
        assert!(
            ask_encrypted_upstream_with(None, &up, &a_query(), &plan)
                .await
                .is_err()
        );
        assert!(untouched(listener), "the host connected");
    }

    /// The selection is made while the first Happy Eyeballs attempt is still open: the next one,
    /// from the host, is not started.
    #[tokio::test(start_paused = true)]
    async fn the_next_happy_eyeballs_attempt_sees_a_new_exit_node_selection() {
        use netstack::HasChannel as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // The overlay address comes first.
        let addrs = ["100.64.0.9", "127.0.0.1"].map(|ip| ip.parse().unwrap());
        let url = format!("https://dns.example:{port}/dns-query");
        let (up, plan, select) = host_plan(doh_resolver(&url, addrs.to_vec()));
        // Nobody runs this netstack, so its dial stays open.
        let (stack, _pipe) = netstack::piped(netstack::netcore::Config::default());
        let channel = stack.command_channel().into();
        let query = a_query();
        let mut ask = std::pin::pin!(ask_encrypted_upstream_with(
            Some(&channel),
            &up,
            &query,
            &plan
        ));
        assert!(futures::poll!(&mut ask).is_pending());
        select.send_replace(some_exit_node());
        assert!(ask.await.is_err());
        assert!(untouched(listener), "the host connected");
    }

    /// A query that already waits for its answer over the host ends when an exit node is selected.
    #[tokio::test]
    async fn selecting_an_exit_node_ends_a_host_query_under_way() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (up, plan, select) = host_plan(doh_at(listener.local_addr().unwrap()));
        let query = a_query();
        let mut ask = std::pin::pin!(ask_encrypted_upstream_with(None, &up, &query, &plan));
        // The server takes the connection and never answers.
        let _connection = tokio::select! {
            _ = &mut ask => panic!("no answer was sent"),
            accepted = listener.accept() => accepted.unwrap(),
        };
        assert!(futures::poll!(&mut ask).is_pending());
        select.send_replace(some_exit_node());
        assert!(matches!(
            futures::poll!(&mut ask),
            std::task::Poll::Ready(Err(_))
        ));
    }

    fn interface(ip: &str, prefixlen: u8) -> if_addrs::Interface {
        if_addrs::Interface {
            name: "en0".into(),
            addr: if_addrs::IfAddr::V4(if_addrs::Ifv4Addr {
                ip: ip.parse().unwrap(),
                netmask: Ipv4Addr::UNSPECIFIED,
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

    /// Go compares a peer route with the canonical local prefixes (v1.106.0
    /// `ipn/ipnlocal/local.go:3822-3866`): a subnet inside another one, or beside its other half, is
    /// part of the larger prefix.
    #[test]
    fn nested_and_adjacent_local_subnets_count_as_the_prefix_that_covers_them() {
        use DialTransport::{Lan, Overlay};
        for (local, route, ip, expected) in [
            (
                &[("192.168.1.7", 24)][..],
                "192.168.1.0/24",
                "192.168.1.53",
                Lan,
            ),
            (
                &[("192.168.0.7", 16), ("192.168.1.7", 24)],
                "192.168.1.0/24",
                "192.168.1.53",
                Overlay,
            ),
            (
                &[("192.168.0.7", 16), ("192.168.1.7", 24)],
                "192.168.0.0/16",
                "192.168.1.53",
                Lan,
            ),
            (
                &[("192.168.0.7", 25), ("192.168.0.130", 25)],
                "192.168.0.128/25",
                "192.168.0.200",
                Overlay,
            ),
        ] {
            let mut peers = crate::peer_tracker::PeerDb::default();
            peers.upsert(&peer(9, "router", "100.64.0.9", &[route], false));
            let view = DnsView {
                peers: Some(Arc::new(peers)),
                exit_selector: some_exit_node(),
                exit_node_allow_lan_access: true,
                accept_routes: true,
                tun: true,
                ..DnsView::default()
            };
            let interfaces: Vec<_> = (local.iter())
                .map(|(ip, len)| interface(ip, *len))
                .collect();
            let attached = || local_prefixes(&interfaces);
            let got = select_dial_transport_with(Some(&view), ip.parse().unwrap(), attached);
            assert_eq!(got, Some(expected), "{local:?} against {route}");
        }

        // The loopback is a set of its own.
        let beside = [interface("127.0.0.1", 8), interface("126.0.0.1", 8)];
        let expected = ["127.0.0.0/8", "126.0.0.0/8"].map(|net| net.parse().unwrap());
        assert_eq!(local_prefixes(&beside), expected);
    }

    /// Only a subnet of one of this host's interfaces is local. Another private address could be
    /// anywhere behind the host's default route.
    #[test]
    fn only_attached_subnets_are_dialed_past_a_selected_exit_node() {
        let subnets = local_prefixes(&[
            interface("192.168.1.7", 24),
            interface("203.0.113.9", 28),
            interface("10.9.9.9", 32),
            interface("100.64.0.1", 10),
        ]);

        let view = DnsView {
            exit_selector: Some(ts_control::ExitNodeSelector::StableId(
                ts_control::StableNodeId("gone".into()),
            )),
            exit_node_allow_lan_access: true,
            ..DnsView::default()
        };
        let dial = |ip: &str| {
            select_dial_transport_with(Some(&view), ip.parse().unwrap(), || subnets.clone())
        };
        for local in ["192.168.1.53", "203.0.113.1"] {
            assert_eq!(dial(local), Some(DialTransport::Lan), "{local}");
        }
        for remote in [
            "10.213.77.53",
            "192.168.2.53",
            "10.9.9.9",
            "100.64.0.53",
            "1.1.1.1",
        ] {
            assert_eq!(dial(remote), None, "{remote}");
        }
    }

    #[test]
    fn lan_doh_dials_host_only_when_lan_access_enabled_and_live_exit_pref_blocks_host_immediately()
    {
        let lan_doh = DnsResolver {
            transport: ResolverTransport::Doh {
                url: "https://127.0.0.53/dns-query".into(),
                bootstrap_resolution: vec![],
            },
            use_with_exit_node: false,
        };
        let public_doh = udp_resolver("1.1.1.1:53");

        // 127.0.0.0/8 is the one attached subnet that every test host has. Exit node gone (selected in prefs, no peer): LAN access ON allows LAN DoH directly over
        // host (Go LocalRoutes, local.go:6978-6991) while public 1.1.1.1 still fails closed.
        let view_lan_on = DnsView {
            exit_selector: Some(ts_control::ExitNodeSelector::StableId(
                ts_control::StableNodeId("gone".into()),
            )),
            exit_node_allow_lan_access: true,
            ..DnsView::default()
        };
        let (lan_sched, _) =
            plan_scheduled_upstreams(Some(&view_lan_on), std::slice::from_ref(&lan_doh));
        assert!(matches!(
            lan_sched.as_slice(),
            [ScheduledUpstream {
                target: UpstreamTarget::Encrypted(up),
                ..
            }] if up.dial_addrs.iter().any(|t| t.transport == DialTransport::Lan)
        ));
        let (pub_sched, _) =
            plan_scheduled_upstreams(Some(&view_lan_on), std::slice::from_ref(&public_doh));
        assert!(
            pub_sched
                .iter()
                .all(|s| !matches!(&s.target, UpstreamTarget::Encrypted(up) if up.dial_addrs.iter().any(|t| t.transport.is_outside()))),
            "public resolver must still fail closed even with LAN access on"
        );

        // LAN access OFF: LAN DoH also fails closed (no host dial).
        let view_lan_off = DnsView {
            exit_selector: Some(ts_control::ExitNodeSelector::StableId(
                ts_control::StableNodeId("gone".into()),
            )),
            exit_node_allow_lan_access: false,
            ..DnsView::default()
        };
        let (lan_sched_off, _) =
            plan_scheduled_upstreams(Some(&view_lan_off), std::slice::from_ref(&lan_doh));
        assert!(lan_sched_off.is_empty());

        // Live exit-node watch cell mutated before DnsView is refreshed: select_dial_transport
        // reads the live preference at dial-plan time and immediately stops host dials.
        let (exit_tx, exit_rx) =
            tokio::sync::watch::channel::<Option<ts_control::ExitNodeSelector>>(None);
        let live_view = DnsView {
            live_exit_node: Some(exit_rx),
            ..DnsView::default()
        };
        assert_eq!(
            select_dial_transport(Some(&live_view), "1.1.1.1".parse().unwrap()),
            Some(DialTransport::Host)
        );
        exit_tx.send_replace(Some(ts_control::ExitNodeSelector::StableId(
            ts_control::StableNodeId("n-exit".into()),
        )));
        assert_eq!(
            select_dial_transport(Some(&live_view), "1.1.1.1".parse().unwrap()),
            None,
            "live preference flip must block host dials before view refresh"
        );
    }
}

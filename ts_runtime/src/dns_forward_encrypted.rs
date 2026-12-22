//! Encrypted DNS upstream forwarding (DoH, plus DoT classification), ported from Go v1.106.0
//! `net/dns/publicdns/publicdns.go` and `net/dns/resolver/forwarder.go`.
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
//! - **Fallback and timeouts** ([`forward_encrypted_or_udp`]): upgraded DoH endpoints get a
//!   [`DOH_HEAD_START`] (500 ms, Go `forwarder.go:98`) head start before plaintext UDP fallback
//!   joins the race. Each DoH attempt rides the overlay netstack (`channel.tcp_connect` from
//!   `0.0.0.0:0` + `ts_tls_util::connect` for `https://`, never a host socket), bounded by
//!   [`DOH_QUERY_TIMEOUT`] (5 s).

use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use netstack::{CreateSocket, netcore::Channel};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{sleep, timeout},
};
use ts_control::{DnsResolver, ResolverTransport};
use ts_tls_util::ServerName;
use url::{Host, Url};

use crate::magic_dns::{
    ClientTransport, TcpRetry, check_response_size_and_set_tc, forward_query, is_soft_error,
    response_matches_query, response_rcode,
};

/// RFC 8484 media type for DNS wire-format messages (`forwarder.go:639`).
const DOH_MEDIA_TYPE: &str = "application/dns-message";

/// Head start given to DoH before plaintext UDP fallback joins the race (Go v1.106.0
/// `net/dns/resolver/forwarder.go:98`: `dohHeadStart = 500 * time.Millisecond`).
pub(crate) const DOH_HEAD_START: Duration = Duration::from_millis(500);

/// Per-attempt timeout for a DoH query (matches Go `tcpQueryTimeout = 5s` and `UPSTREAM_TIMEOUT`,
/// `forwarder.go:112`).
pub(crate) const DOH_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum DNS wire message size (RFC 1035 / RFC 8484). Caps response buffering to bound memory.
const MAX_DOH_RESPONSE: usize = 65_535;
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
    /// RFC 8484 DNS-over-HTTPS (`https://...`), dialed over TLS on the overlay netstack.
    Https,
    /// WireGuard-overlay DNS-over-HTTP (`http://...`, e.g. peerAPI DoH).
    Http,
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
    /// Resolved IPv4 socket addresses to dial over the overlay netstack.
    pub(crate) dial_addrs: Vec<SocketAddr>,
}

fn build_encrypted_upstream(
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

    // Anti-leak / IPv4-only overlay posture (matches magic_dns.rs): only dial IPv4 addresses.
    let dial_addrs: Vec<SocketAddr> = candidate_ips
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(SocketAddr::new(IpAddr::V4(v4), port)),
            IpAddr::V6(_) => None,
        })
        .collect();
    if dial_addrs.is_empty() {
        return None;
    }

    Some(EncryptedUpstream {
        url: url.to_owned(),
        scheme,
        host_header,
        tls_host: host_str,
        path_and_query,
        dial_addrs,
    })
}

/// Classify a single [`DnsResolver`] into a dialable [`EncryptedUpstream`], or `None` if it is
/// plaintext UDP, unsupported (`tls://`, Go `forwarder.go:752-755`), or an `https://` URL with no
/// known provider IPs, no bootstrap resolution, and a non-IP host (Go `forwarder.go:748-751`).
pub(crate) fn resolve_encrypted_upstream(r: &DnsResolver) -> Option<EncryptedUpstream> {
    match &r.transport {
        ResolverTransport::Doh {
            url,
            bootstrap_resolution,
        } => build_encrypted_upstream(url, EncryptedScheme::Https, bootstrap_resolution),
        ResolverTransport::Http(url) => build_encrypted_upstream(url, EncryptedScheme::Http, &[]),
        ResolverTransport::Dot { url, .. } => {
            tracing::debug!(%url, "tls:// DNS resolvers are not supported yet");
            None
        }
        ResolverTransport::Udp(_) => None,
    }
}

/// Split a resolver list into its encrypted (DoH / HTTP-over-WG) upstreams and plaintext IPv4 UDP
/// fallback addresses, matching Go v1.106.0 `net/dns/resolver/forwarder.go:394-455`
/// (`resolversWithDelays`).
///
/// Well-known public DNS port-53 IPs are upgraded to their DoH endpoint first (deduplicated by DoH
/// base URL), keeping non-DoH-only IPv4 addresses in the UDP fallback list. Explicit `https://`
/// and `http://` resolvers are kept as encrypted upstreams when dialable; `tls://` resolvers are
/// rejected as unsupported.
pub(crate) fn plan_encrypted_upstreams(
    resolvers: &[DnsResolver],
) -> (Vec<EncryptedUpstream>, Vec<SocketAddr>) {
    let mut encrypted: Vec<EncryptedUpstream> = Vec::new();
    let mut fallback_udp: Vec<SocketAddr> = Vec::new();

    // Pass 1: upgrade known public DNS port-53 IPs to DoH first, deduplicated by base URL.
    for r in resolvers {
        let ResolverTransport::Udp(addr) = r.transport else {
            continue;
        };
        if addr.port() != 53 {
            continue;
        }
        let Some((doh_base, _doh_only)) = doh_endpoint_from_ip(addr.ip()) else {
            continue;
        };
        if encrypted.iter().any(|u| u.url == doh_base) {
            continue;
        }
        if let Some(up) = build_encrypted_upstream(&doh_base, EncryptedScheme::Https, &[]) {
            encrypted.push(up);
        }
    }

    // Pass 2: explicit encrypted resolvers and UDP fallbacks.
    for r in resolvers {
        match &r.transport {
            ResolverTransport::Udp(addr) => {
                if addr.port() == 53
                    && let Some((_, doh_only)) = doh_endpoint_from_ip(addr.ip())
                    && doh_only
                {
                    continue;
                }
                if addr.is_ipv4() {
                    fallback_udp.push(*addr);
                }
            }
            ResolverTransport::Doh { .. }
            | ResolverTransport::Http(_)
            | ResolverTransport::Dot { .. } => {
                if let Some(up) = resolve_encrypted_upstream(r)
                    && !encrypted.iter().any(|existing| existing.url == up.url)
                {
                    encrypted.push(up);
                }
            }
        }
    }

    (encrypted, fallback_udp)
}

/// Forward a DNS query to encrypted upstreams (if any) and/or plaintext UDP upstreams, matching Go
/// v1.106.0 `forwarder.go:98, 394-455, 643-755`.
///
/// Returns `(response_bytes, consulted_addrs)`.
/// - When `encrypted` is empty, delegates straight to `magic_dns::forward_query`.
/// - When `fallback_udp` is empty, walks `encrypted` in order.
/// - When both are present, gives `encrypted` a [`DOH_HEAD_START`] (500 ms) head start before
///   racing `fallback_udp` alongside it.
pub(crate) async fn forward_encrypted_or_udp(
    channel: &Channel,
    encrypted: &[EncryptedUpstream],
    fallback_udp: &[SocketAddr],
    query: &[u8],
    servfail: Vec<u8>,
    client: ClientTransport,
    retry: TcpRetry,
) -> (Vec<u8>, Vec<SocketAddr>) {
    if encrypted.is_empty() {
        let resp = forward_query(channel, fallback_udp, query, servfail, client, retry).await;
        return (resp, fallback_udp.to_vec());
    }

    let enc_fut = async {
        forward_encrypted_walk(encrypted, query, client, |up| {
            ask_encrypted_upstream(channel, up, query)
        })
        .await
    };

    if fallback_udp.is_empty() {
        return match enc_fut.await {
            EncryptedWalkOutcome::Answer(resp, addr) => (resp, vec![addr]),
            EncryptedWalkOutcome::AllRefused(resp, addrs) => (resp, addrs),
            EncryptedWalkOutcome::Failed(addrs) => (servfail, addrs),
        };
    }

    let udp_servfail = servfail.clone();
    race_encrypted_and_udp(
        DOH_HEAD_START,
        enc_fut,
        async move || {
            let resp =
                forward_query(channel, fallback_udp, query, udp_servfail, client, retry).await;
            (resp, fallback_udp.to_vec())
        },
        servfail,
    )
    .await
}

#[derive(Debug)]
enum EncryptedAttemptError {
    /// HTTP 5xx or DNS SERVFAIL (soft error; try next upstream / UDP fallback).
    ServerFailure,
    /// DNS REFUSED (soft error; relayed if every upstream refused).
    Refused(Vec<u8>),
    /// Transport, TLS, timeout, HTTP non-200/non-5xx, Content-Type, or wire mismatch.
    Other,
}

#[derive(Debug, PartialEq, Eq)]
enum EncryptedWalkOutcome {
    Answer(Vec<u8>, SocketAddr),
    AllRefused(Vec<u8>, Vec<SocketAddr>),
    Failed(Vec<SocketAddr>),
}

async fn forward_encrypted_walk<'a, F, Fut>(
    upstreams: &'a [EncryptedUpstream],
    query: &[u8],
    client: ClientTransport,
    mut ask: F,
) -> EncryptedWalkOutcome
where
    F: FnMut(&'a EncryptedUpstream) -> Fut,
    Fut: Future<Output = Result<(Vec<u8>, SocketAddr), EncryptedAttemptError>>,
{
    let mut consulted = Vec::new();
    let mut first_refused: Option<Vec<u8>> = None;
    let mut all_refused = !upstreams.is_empty();

    for up in upstreams {
        if let Some(&first_addr) = up.dial_addrs.first() {
            consulted.push(first_addr);
        }
        match ask(up).await {
            Ok((resp, addr)) => {
                let resp = check_response_size_and_set_tc(query, resp, client);
                return EncryptedWalkOutcome::Answer(resp, addr);
            }
            Err(EncryptedAttemptError::Refused(resp)) => {
                first_refused.get_or_insert(resp);
            }
            Err(EncryptedAttemptError::ServerFailure | EncryptedAttemptError::Other) => {
                all_refused = false;
            }
        }
    }

    if all_refused && let Some(refused) = first_refused {
        let refused = check_response_size_and_set_tc(query, refused, client);
        EncryptedWalkOutcome::AllRefused(refused, consulted)
    } else {
        EncryptedWalkOutcome::Failed(consulted)
    }
}

/// Race the encrypted DoH walk against a delayed UDP fallback (Go `dohHeadStart`).
/// If DoH returns a usable answer before `head_start`, UDP is never started. If DoH fails early or
/// `head_start` elapses, UDP starts and races against the remaining DoH attempt.
async fn race_encrypted_and_udp<EncFut, UdpFn, UdpFut>(
    head_start: Duration,
    enc_fut: EncFut,
    start_udp: UdpFn,
    servfail: Vec<u8>,
) -> (Vec<u8>, Vec<SocketAddr>)
where
    EncFut: Future<Output = EncryptedWalkOutcome>,
    UdpFn: FnOnce() -> UdpFut,
    UdpFut: Future<Output = (Vec<u8>, Vec<SocketAddr>)>,
{
    tokio::pin!(enc_fut);
    let timer = sleep(head_start);
    tokio::pin!(timer);

    // Phase 1: DoH head start.
    tokio::select! {
        outcome = &mut enc_fut => {
            return match outcome {
                EncryptedWalkOutcome::Answer(resp, addr) => (resp, vec![addr]),
                EncryptedWalkOutcome::AllRefused(_, _) | EncryptedWalkOutcome::Failed(_) => {
                    // DoH failed before head start elapsed: fall back to UDP immediately.
                    start_udp().await
                }
            };
        }
        () = &mut timer => {}
    }

    // Phase 2: head start elapsed without a DoH answer; start UDP and race both.
    let udp_fut = start_udp();
    tokio::pin!(udp_fut);

    let mut enc_done = false;
    let mut udp_done = false;
    let mut last_udp: Option<(Vec<u8>, Vec<SocketAddr>)> = None;

    loop {
        tokio::select! {
            outcome = &mut enc_fut, if !enc_done => {
                enc_done = true;
                if let EncryptedWalkOutcome::Answer(resp, addr) = outcome {
                    return (resp, vec![addr]);
                }
                if udp_done {
                    return last_udp.unwrap_or_else(|| (servfail, Vec::new()));
                }
            }
            (resp, addrs) = &mut udp_fut, if !udp_done => {
                udp_done = true;
                if !is_soft_error(&resp) {
                    return (resp, addrs);
                }
                last_udp = Some((resp, addrs));
                if enc_done {
                    return last_udp.unwrap_or_else(|| (servfail, Vec::new()));
                }
            }
        }
    }
}

async fn ask_encrypted_upstream(
    channel: &Channel,
    up: &EncryptedUpstream,
    query: &[u8],
) -> Result<(Vec<u8>, SocketAddr), EncryptedAttemptError> {
    let mut last_err = EncryptedAttemptError::Other;
    for &addr in &up.dial_addrs {
        match timeout(DOH_QUERY_TIMEOUT, doh_round_trip(channel, up, addr, query)).await {
            Ok(Ok(body)) => {
                if !response_matches_query(query, &body) {
                    tracing::debug!(url = %up.url, %addr, "doh response failed question/txid check");
                    last_err = EncryptedAttemptError::Other;
                    continue;
                }
                if is_soft_error(&body) {
                    if response_rcode(&body) == Some(RCODE_REFUSED) {
                        last_err = EncryptedAttemptError::Refused(body);
                    } else {
                        last_err = EncryptedAttemptError::ServerFailure;
                    }
                    continue;
                }
                return Ok((body, addr));
            }
            Ok(Err(e)) => {
                tracing::debug!(url = %up.url, %addr, ?e, "doh upstream attempt failed");
                last_err = e;
            }
            Err(_) => {
                tracing::debug!(url = %up.url, %addr, "doh upstream attempt timed out");
                last_err = EncryptedAttemptError::Other;
            }
        }
    }
    Err(last_err)
}

async fn doh_round_trip(
    channel: &Channel,
    up: &EncryptedUpstream,
    addr: SocketAddr,
    query: &[u8],
) -> Result<Vec<u8>, EncryptedAttemptError> {
    let local = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
    let tcp = channel
        .tcp_connect(local, addr)
        .await
        .map_err(|_| EncryptedAttemptError::Other)?;

    match up.scheme {
        EncryptedScheme::Https => {
            let server_name = ServerName::try_from(up.tls_host.as_str())
                .map_err(|_| EncryptedAttemptError::Other)?;
            let mut tls = ts_tls_util::connect(server_name, tcp)
                .await
                .map_err(|_| EncryptedAttemptError::Other)?;
            exchange_http_doh(&mut tls, &up.host_header, &up.path_and_query, query).await
        }
        EncryptedScheme::Http => {
            let mut tcp = tcp;
            exchange_http_doh(&mut tcp, &up.host_header, &up.path_and_query, query).await
        }
    }
}

async fn exchange_http_doh<Io>(
    io: &mut Io,
    host_header: &str,
    path_and_query: &str,
    query: &[u8],
) -> Result<Vec<u8>, EncryptedAttemptError>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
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
        BodyFraming::Chunked => {
            // Read until EOF (we sent `Connection: close`) or chunked decoding completes.
            loop {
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
            }
        }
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

/// Validate an HTTP/1.1 DoH response head (Go `forwarder.go:658-671`).
/// - Status 200 required; 5xx maps to [`EncryptedAttemptError::ServerFailure`].
/// - `Content-Type` must equal `application/dns-message`.
fn parse_doh_response_head(head: &[u8]) -> Result<BodyFraming, EncryptedAttemptError> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) | Err(_) => return Err(EncryptedAttemptError::Other),
    }

    let code = resp.code.ok_or(EncryptedAttemptError::Other)?;
    if code != 200 {
        return if (500..600).contains(&code) {
            Err(EncryptedAttemptError::ServerFailure)
        } else {
            Err(EncryptedAttemptError::Other)
        };
    }

    let content_type = resp
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .map(str::trim);
    if content_type != Some(DOH_MEDIA_TYPE) {
        return Err(EncryptedAttemptError::Other);
    }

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
            // Expect final CRLF (or trailers ending in CRLF).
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
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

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

    #[test]
    fn known_publicdns_table_matches_go_providers() {
        // Cloudflare, Google, Quad9, Mullvad, Wikimedia, Control D free, CIRA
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
        // NextDNS IPv6 -> DoH URL (doh_only = true)
        let v6: IpAddr = "2a07:a8c0::c3:a884".parse().unwrap();
        assert_eq!(
            doh_endpoint_from_ip(v6),
            Some(("https://dns.nextdns.io/c3a884".to_owned(), true))
        );
        assert!(ip_is_doh_only_server(v6));

        // NextDNS URL -> IPv4 + IPv6 dial targets, ignoring extra path/query segments
        let ips = doh_ips_of_base("https://dns.nextdns.io/c3a884/my-host?foo=1");
        assert_eq!(ips.len(), 4);
        assert_eq!(ips[0], IpAddr::V4(NEXTDNS_V4_ONE));
        assert_eq!(ips[1], IpAddr::V4(NEXTDNS_V4_TWO));
        assert_eq!(ips[2], v6);
        assert_eq!(ips[3], "2a07:a8c1::c3:a884".parse::<IpAddr>().unwrap());

        // Invalid NextDNS hex is rejected
        assert!(doh_ips_of_base("https://dns.nextdns.io/not-hex").is_empty());

        // Control D premium URL -> static anycast IPs
        let cd_ips = doh_ips_of_base("https://dns.controld.com/myprofile");
        assert_eq!(cd_ips.len(), 4);
        assert_eq!(cd_ips[0], IpAddr::V4(CONTROLD_V4_ONE));
        assert_eq!(cd_ips[1], IpAddr::V4(CONTROLD_V4_TWO));
    }

    #[test]
    fn url_classification_matches_go_forwarder_rules() {
        // Known provider URL needs no bootstrap.
        let google =
            resolve_encrypted_upstream(&doh_resolver("https://dns.google/dns-query", Vec::new()))
                .expect("known provider must be dialable");
        assert_eq!(google.scheme, EncryptedScheme::Https);
        assert_eq!(google.tls_host, "dns.google");
        assert_eq!(google.path_and_query, "/dns-query");
        assert_eq!(
            google.dial_addrs,
            vec![
                "8.8.8.8:443".parse().unwrap(),
                "8.8.4.4:443".parse().unwrap()
            ]
        );

        // Arbitrary HTTPS provider with bootstrap IPs is dialable.
        let corp = resolve_encrypted_upstream(&doh_resolver(
            "https://dns.corp.example:8443/dns-query?tenant=a",
            vec!["192.0.2.53".parse().unwrap()],
        ))
        .expect("bootstrapped HTTPS must be dialable");
        assert_eq!(corp.host_header, "dns.corp.example:8443");
        assert_eq!(corp.tls_host, "dns.corp.example");
        assert_eq!(corp.path_and_query, "/dns-query?tenant=a");
        assert_eq!(corp.dial_addrs, vec!["192.0.2.53:8443".parse().unwrap()]);

        // Arbitrary HTTPS provider with IP literal host is dialable without bootstrap.
        let ip_doh = resolve_encrypted_upstream(&doh_resolver(
            "https://198.51.100.10/dns-query",
            Vec::new(),
        ))
        .expect("IP-literal HTTPS must be dialable");
        assert_eq!(
            ip_doh.dial_addrs,
            vec!["198.51.100.10:443".parse().unwrap()]
        );

        // Arbitrary HTTPS provider with hostname and NO bootstrap is rejected (would recurse).
        assert_eq!(
            resolve_encrypted_upstream(&doh_resolver(
                "https://unknown.example/dns-query",
                Vec::new()
            )),
            None
        );

        // HTTP-over-WireGuard with IP literal is dialable; hostname is rejected.
        let peer_http = resolve_encrypted_upstream(&DnsResolver {
            transport: ResolverTransport::Http("http://100.64.0.2:41234/dns-query".into()),
            use_with_exit_node: false,
        })
        .expect("IP-literal http:// must be dialable");
        assert_eq!(peer_http.scheme, EncryptedScheme::Http);
        assert_eq!(
            peer_http.dial_addrs,
            vec!["100.64.0.2:41234".parse().unwrap()]
        );
        assert_eq!(
            resolve_encrypted_upstream(&DnsResolver {
                transport: ResolverTransport::Http("http://peer.example/dns-query".into()),
                use_with_exit_node: false,
            }),
            None
        );

        // tls:// (DoT) is not supported yet (Go forwarder.go:752-755).
        assert_eq!(
            resolve_encrypted_upstream(&DnsResolver {
                transport: ResolverTransport::Dot {
                    url: "tls://dns.quad9.net:853".into(),
                    bootstrap_resolution: vec!["9.9.9.9".parse().unwrap()],
                },
                use_with_exit_node: false,
            }),
            None
        );
    }

    #[test]
    fn plan_encrypted_upstreams_upgrades_and_deduplicates_public_resolvers() {
        let resolvers = vec![
            udp_resolver("8.8.8.8:53"),
            udp_resolver("8.8.4.4:53"),
            udp_resolver("10.0.0.53:53"),
            // Non-53 port is not upgraded to DoH.
            udp_resolver("1.1.1.1:5353"),
            // NextDNS IPv6 is DoH-only: upgraded to DoH (with IPv4 anycast dial addrs), no UDP.
            udp_resolver("[2a07:a8c0::c3:a884]:53"),
        ];

        let (encrypted, fallback_udp) = plan_encrypted_upstreams(&resolvers);
        assert_eq!(encrypted.len(), 2);
        assert_eq!(encrypted[0].url, "https://dns.google/dns-query");
        assert_eq!(encrypted[1].url, "https://dns.nextdns.io/c3a884");
        assert_eq!(
            fallback_udp,
            vec![
                "8.8.8.8:53".parse().unwrap(),
                "8.8.4.4:53".parse().unwrap(),
                "10.0.0.53:53".parse().unwrap(),
                "1.1.1.1:5353".parse().unwrap(),
            ]
        );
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

        // Content-Length response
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
        let got = exchange_http_doh(&mut client, "dns.google", "/dns-query", &query)
            .await
            .unwrap();
        srv.await.unwrap();
        assert_eq!(got, body);

        // Chunked response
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
        let got = exchange_http_doh(&mut client, "dns.google", "/dns-query", &query)
            .await
            .unwrap();
        srv.await.unwrap();
        assert_eq!(got, body);
    }

    #[tokio::test]
    async fn head_start_skips_udp_when_doh_answers_and_falls_back_on_failure_or_timeout() {
        let ok_resp = vec![0, 0, 0x80, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        let udp_resp = vec![0, 0, 0x80, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        let servfail = vec![0, 0, 0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
        let doh_addr: SocketAddr = "8.8.8.8:443".parse().unwrap();
        let udp_addr: SocketAddr = "8.8.8.8:53".parse().unwrap();

        // 1. DoH succeeds immediately -> UDP fallback is never started.
        let udp_calls = Arc::new(AtomicUsize::new(0));
        let udp_calls_c = udp_calls.clone();
        let udp_resp_1 = udp_resp.clone();
        let (resp, addrs) = race_encrypted_and_udp(
            Duration::from_millis(200),
            async { EncryptedWalkOutcome::Answer(ok_resp.clone(), doh_addr) },
            async move || {
                udp_calls_c.fetch_add(1, Ordering::SeqCst);
                (udp_resp_1, vec![udp_addr])
            },
            servfail.clone(),
        )
        .await;
        assert_eq!(resp, ok_resp);
        assert_eq!(addrs, vec![doh_addr]);
        assert_eq!(udp_calls.load(Ordering::SeqCst), 0);

        // 2. DoH fails immediately -> UDP fallback runs right away.
        let (resp, addrs) = race_encrypted_and_udp(
            Duration::from_secs(10),
            async { EncryptedWalkOutcome::Failed(vec![doh_addr]) },
            async || (udp_resp.clone(), vec![udp_addr]),
            servfail.clone(),
        )
        .await;
        assert_eq!(resp, udp_resp);
        assert_eq!(addrs, vec![udp_addr]);

        // 3. DoH stalls past head_start -> UDP fallback starts and wins.
        let (resp, addrs) = race_encrypted_and_udp(
            Duration::from_millis(15),
            async {
                sleep(Duration::from_secs(5)).await;
                EncryptedWalkOutcome::Failed(vec![doh_addr])
            },
            async || (udp_resp.clone(), vec![udp_addr]),
            servfail,
        )
        .await;
        assert_eq!(resp, udp_resp);
        assert_eq!(addrs, vec![udp_addr]);
    }
}

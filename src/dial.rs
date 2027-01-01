//! String-address dialing — the Go `tsnet.Server.Dial` / `ListenPacket` / `HTTPClient` consumer
//! entry points.
//!
//! Go `tsnet` lets an embedder write `srv.Dial(ctx, "tcp", "myhost:443")` and
//! `srv.ListenPacket("udp", "0.0.0.0:0")` — a `network` string plus a `host:port` string, where
//! `host` may be a MagicDNS name or an IP literal. This module provides the parsing + dispatch that
//! [`crate::Device::dial`], [`crate::Device::dial_tcp`], and [`crate::Device::listen_packet`] build
//! on, mirroring Go `tsnet.go`'s `resolveListenAddr` (the `host:port` parser) and the `listen`
//! network-validation set.
//!
//! The actual transport is the existing netstack: TCP reuses [`crate::Device::tcp_connect`]; UDP
//! reuses [`crate::Device::udp_bind`] wrapped by [`ConnectedUdpSocket`], which remembers a fixed
//! peer so it presents the connected-`net.Conn` shape Go's `Dial("udp", …)` returns.

use core::net::{IpAddr, SocketAddr};

use crate::{Error, InternalErrorKind, netstack};

/// The transport selected by a `network` string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Tcp,
    Udp,
}

/// The address family forced by a `network` string suffix (`tcp4`/`udp6`/…), or `Any` for the
/// unsuffixed `tcp`/`udp` (family then follows the resolved/parsed address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    Any,
    V4,
    V6,
}

/// A parsed `network` string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Network {
    pub transport: Transport,
    pub family: Family,
}

/// Parse a Go-style `network` string into a [`Network`], mirroring the accepted set in Go
/// `tsnet.go`'s `listen` switch (`"tcp"`, `"tcp4"`, `"tcp6"`, `"udp"`, `"udp4"`, `"udp6"`). Anything
/// else is [`InternalErrorKind::BadRequest`] ("unsupported network type").
///
/// Unlike Go's `listen`, the empty string `""` is **not** accepted here: a bare dial/connect with no
/// transport is meaningless (Go's `Dial` would route `""` through `tsdial`, which defaults it, but
/// the typed Rust surface is clearer requiring an explicit transport).
pub(crate) fn parse_network(network: &str) -> Result<Network, Error> {
    let n = match network {
        "tcp" => Network {
            transport: Transport::Tcp,
            family: Family::Any,
        },
        "tcp4" => Network {
            transport: Transport::Tcp,
            family: Family::V4,
        },
        "tcp6" => Network {
            transport: Transport::Tcp,
            family: Family::V6,
        },
        "udp" => Network {
            transport: Transport::Udp,
            family: Family::Any,
        },
        "udp4" => Network {
            transport: Transport::Udp,
            family: Family::V4,
        },
        "udp6" => Network {
            transport: Transport::Udp,
            family: Family::V6,
        },
        _ => return Err(Error::Internal(InternalErrorKind::BadRequest)),
    };
    Ok(n)
}

/// Split a `host:port` string into its host and numeric port, mirroring Go's
/// `net.SplitHostPort` + `net.LookupPort` as used by `tsnet`'s `resolveListenAddr`.
///
/// - The host may be a MagicDNS name, an IPv4 literal, or a **bracketed** IPv6 literal
///   (`[2001:db8::1]:443`) — brackets are required for v6 exactly as Go/`SplitHostPort` requires.
/// - The port must be **numeric** in `0..=65535`. Go's `LookupPort` also resolves named ports
///   (`"http"`→80) via the OS services database; this fork deliberately does **not** pull a
///   services-file dependency, so named ports are unsupported (a small, documented divergence).
/// - A missing `:port` is rejected (Go's `SplitHostPort` errors), as is a host with no port.
///
/// Returns the host slice (brackets stripped for v6) and the parsed port.
pub(crate) fn split_host_port(addr: &str) -> Result<(&str, u16), Error> {
    let bad = || Error::Internal(InternalErrorKind::BadRequest);

    // Bracketed IPv6: "[<v6>]:port". The colon that separates host from port is the one *after*
    // the closing bracket, so a v6 literal's own colons don't confuse the split.
    let (host, port_str) = if let Some(rest) = addr.strip_prefix('[') {
        let close = rest.find(']').ok_or_else(bad)?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port_str = after.strip_prefix(':').ok_or_else(bad)?;
        (host, port_str)
    } else {
        // Unbracketed: split on the LAST colon. A bare IPv6 literal (multiple colons, no brackets)
        // is therefore rejected — matching Go, which requires brackets for a v6 host:port.
        let idx = addr.rfind(':').ok_or_else(bad)?;
        let host = &addr[..idx];
        let port_str = &addr[idx + 1..];
        if host.contains(':') {
            // More than one colon and not bracketed → a bare v6 literal; Go rejects this form.
            return Err(bad());
        }
        (host, port_str)
    };

    if port_str.is_empty() {
        return Err(bad());
    }
    let port: u16 = port_str.parse().map_err(|_| bad())?;
    Ok((host, port))
}

/// Go v1.106.0 `tsnet/dns_lookup.go:102-128,345-370`: ndots=1, with the MagicDNS
/// suffix last. Validate before asking the responder, which normalizes empty labels.
fn search_candidates(host: &str, cfg: &crate::DnsConfig, suffix: Option<&str>) -> Vec<String> {
    fn valid(name: &str) -> bool {
        name.len() <= 253
            && name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            && name.split('.').all(|s| (1..=63).contains(&s.len()))
    }

    let bare = host.strip_suffix('.').unwrap_or(host);
    if !valid(bare) {
        return vec![];
    }
    if host.ends_with('.') {
        return vec![bare.to_owned()];
    }
    let mut names = Vec::new();
    let dotted = bare.contains('.');
    if dotted {
        names.push(bare.to_owned());
    }
    for domain in cfg.search_domains.iter().map(String::as_str).chain(suffix) {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        let candidate = format!("{bare}.{domain}");
        if valid(&candidate) && !names.iter().any(|n| n.eq_ignore_ascii_case(&candidate)) {
            names.push(candidate);
        }
    }
    if !dotted {
        names.push(bare.to_owned());
    }
    names
}

/// Outcome of one MagicDNS lookup during dial search expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnsLookupOutcome {
    /// A usable address was returned.
    Address(IpAddr),
    /// No address was returned, and search expansion may continue.
    Miss,
    /// MagicDNS kept this name local (authoritative NXDOMAIN/NODATA, negative split-DNS route,
    /// `.onion`, Bonjour browse, or refused). Do not search-expand the original name past this.
    LocalNoForward,
}

/// After a peer/self miss, check exact service records before search expansion (Go v1.106.0
/// `ipn/ipnlocal/resolve.go:59-75`, `net/tsdial/tsdial.go:448-470`). All subsequent queries
/// stay inside MagicDNS, even on NXDOMAIN, SERVFAIL or a transport failure.
///
/// `query` is not an `AsyncFn(&str, u16)`: the compiler cannot prove for every lifetime that the
/// future of such a bound is `Send`, and then no dial can run inside `tokio::spawn`.
pub(crate) async fn lookup_dns<Q>(
    host: &str,
    family: Family,
    enable_ipv6: bool,
    cfg: &crate::DnsConfig,
    suffix: Option<&str>,
    query: impl Fn(String, u16) -> Q,
) -> Result<Option<IpAddr>, Error>
where
    Q: Future<Output = Result<DnsLookupOutcome, Error>>,
{
    let name = host.strip_suffix('.').unwrap_or(host);
    // Keep .onion local even during search expansion. The responder rejects the
    // absolute name (Go net/dns/resolver/tsdns.go:757-761), but adding a suffix
    // would turn it into an ordinary forwardable name.
    if name
        .rsplit_once('.')
        .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("onion"))
    {
        return Ok(None);
    }
    let want4 = family != Family::V6;
    let want6 = enable_ipv6 && family != Family::V4;
    let mut exact = false;
    let mut v6 = None;
    for record in &cfg.extra_records {
        if !record.name.eq_ignore_ascii_case(name) {
            continue;
        }
        exact = true;
        if record.addr.is_unspecified() {
            continue;
        }
        match record.addr {
            IpAddr::V4(_) if want4 => return Ok(Some(record.addr)),
            IpAddr::V6(ip) if want6 && ip.to_ipv4_mapped().is_none() => {
                v6.get_or_insert(record.addr);
            }
            _ => {}
        }
    }
    if exact {
        // Never forward an authoritative service name just because the caller
        // cannot use the address family it advertises.
        return Ok(v6);
    }

    // Go tsnet/dns_lookup.go:36-80,157-194. A failure in one family must not hide
    // a usable answer in the other. The socket API consumes the first address only.
    let mut last = Ok(None);
    for candidate in search_candidates(host, cfg, suffix) {
        let is_original = candidate.eq_ignore_ascii_case(name);
        match (want4, want6) {
            (true, true) => {
                let (a, aaaa) = tokio::join!(query(candidate.clone(), 1), query(candidate, 28));
                match (a, aaaa) {
                    (Ok(DnsLookupOutcome::Address(ip)), _)
                    | (_, Ok(DnsLookupOutcome::Address(ip))) => return Ok(Some(ip)),
                    (Ok(DnsLookupOutcome::LocalNoForward), _)
                    | (_, Ok(DnsLookupOutcome::LocalNoForward))
                        if is_original =>
                    {
                        return Ok(None);
                    }
                    (Err(e), _) | (_, Err(e)) => last = Err(e),
                    _ => last = Ok(None),
                }
            }
            (true, false) => match query(candidate, 1).await {
                Ok(DnsLookupOutcome::Address(ip)) => return Ok(Some(ip)),
                Ok(DnsLookupOutcome::LocalNoForward) if is_original => return Ok(None),
                Ok(DnsLookupOutcome::LocalNoForward | DnsLookupOutcome::Miss) => last = Ok(None),
                Err(e) => last = Err(e),
            },
            (false, true) => match query(candidate, 28).await {
                Ok(DnsLookupOutcome::Address(ip)) => return Ok(Some(ip)),
                Ok(DnsLookupOutcome::LocalNoForward) if is_original => return Ok(None),
                Ok(DnsLookupOutcome::LocalNoForward | DnsLookupOutcome::Miss) => last = Ok(None),
                Err(e) => last = Err(e),
            },
            (false, false) => return Ok(None),
        }
    }
    last
}

/// A UDP socket bound to a fixed remote peer — the connected-`net.Conn` shape Go's
/// `Dial(ctx, "udp", …)` returns (a `*gonet.UDPConn` with a fixed destination).
///
/// The fork's netstack [`netstack::UdpSocket`] is unconnected (`send_to`/`recv_from` carry the peer
/// per datagram, the `net.PacketConn` shape). This wrapper stores the peer so [`send`](Self::send)
/// targets it implicitly and [`recv`](Self::recv) **filters to datagrams from that peer**, dropping
/// any from other sources — exactly what a kernel `connect(2)` on a UDP socket does. UDP stays
/// message-oriented (one `send`/`recv` = one datagram), as it is for Go's UDP `net.Conn`.
pub struct ConnectedUdpSocket {
    sock: netstack::UdpSocket,
    peer: SocketAddr,
}

impl ConnectedUdpSocket {
    pub(crate) fn new(sock: netstack::UdpSocket, peer: SocketAddr) -> Self {
        Self { sock, peer }
    }

    /// The connected peer this socket sends to / receives from.
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// The local address the underlying socket is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.sock.local_addr()
    }

    /// Send one datagram to the connected peer (Go UDP `net.Conn::Write`).
    pub async fn send(&self, data: &[u8]) -> Result<(), Error> {
        self.sock.send_to(self.peer, data).await.map_err(Into::into)
    }

    /// Receive one datagram from the connected peer into `buf`, returning the byte count (Go UDP
    /// `net.Conn::Read`). Datagrams from any other source are discarded (connected-UDP semantics),
    /// so this loops until a datagram from the connected peer arrives or the socket errors.
    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize, Error> {
        loop {
            let (from, n) = self.sock.recv_from(buf).await?;
            if from == self.peer {
                return Ok(n);
            }
            // Not from our connected peer — drop it and keep waiting (mirrors connect(2) filtering).
        }
    }
}

/// The result of a [`crate::Device::dial`]: a connected stream whose transport matches the dialed
/// `network`. Rust has no `net.Conn` trait object, so this is an explicit enum; the TCP arm is an
/// async byte stream (`AsyncRead`+`AsyncWrite`), the UDP arm is the message-oriented connected
/// socket. Use [`crate::Device::dial_tcp`] when you know it's TCP and want the stream directly.
pub enum DialConn {
    /// A connected TCP stream (Go `Dial("tcp", …)`).
    Tcp(netstack::TcpStream),
    /// A connected UDP socket bound to the dialed peer (Go `Dial("udp", …)`).
    Udp(ConnectedUdpSocket),
}

/// Validate a resolved/parsed destination IP against the family forced by the `network` suffix
/// (`tcp4` with a v6 address → error, and vice versa), mirroring `resolveListenAddr`'s
/// `…4`/`…6` checks.
pub(crate) fn check_family(family: Family, ip: IpAddr) -> Result<(), Error> {
    let ok = match family {
        Family::Any => true,
        Family::V4 => ip.is_ipv4(),
        Family::V6 => ip.is_ipv6(),
    };
    if ok {
        Ok(())
    } else {
        Err(Error::Internal(InternalErrorKind::BadRequest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_search_order_and_validation() {
        let cfg = crate::DnsConfig {
            search_domains: vec!["corp.test".into(), "CORP.test.".into(), ".".into()],
            ..Default::default()
        };
        let names = |host| search_candidates(host, &cfg, Some("tail.test"));
        assert_eq!(names("db"), ["db.corp.test", "db.tail.test", "db"]);
        assert_eq!(
            names("db.eu"),
            ["db.eu", "db.eu.corp.test", "db.eu.tail.test"]
        );
        assert_eq!(names("db."), ["db"]);
        assert_eq!(names("db.eu."), ["db.eu"]);
        for invalid in ["", ".", "bad..label", "a b", "a:b", &"a".repeat(64)] {
            assert!(names(invalid).is_empty());
        }
    }

    #[tokio::test]
    async fn dns_exact_extra_record_precedes_queries_and_respects_family() {
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        let v6: IpAddr = "2001:db8::7".parse().unwrap();
        let cfg = crate::DnsConfig {
            extra_records: [v6, v4]
                .map(|addr| crate::ExtraRecord {
                    name: "vip.test".into(),
                    addr,
                })
                .into(),
            ..Default::default()
        };
        for (family, expected) in [(Family::Any, v4), (Family::V4, v4), (Family::V6, v6)] {
            let result = lookup_dns("VIP.Test.", family, true, &cfg, None, async |_, _| {
                panic!("exact extra record must not query an upstream")
            })
            .await;
            assert_eq!(result, Ok(Some(expected)));
        }
    }

    #[tokio::test]
    async fn dns_does_not_forward_a_disabled_family_or_search_onion_names() {
        let cfg = crate::DnsConfig {
            extra_records: vec![crate::ExtraRecord {
                name: "vip.test".into(),
                addr: "2001:db8::1".parse().unwrap(),
            }],
            search_domains: vec!["corp.test".into()],
            ..Default::default()
        };
        for name in ["vip.test", "hidden.ONION"] {
            let result = lookup_dns(name, Family::Any, false, &cfg, None, async |_, _| {
                panic!("name must stay local")
            })
            .await;
            assert_eq!(result, Ok(None));
        }
    }

    #[tokio::test]
    async fn dns_tries_search_candidates_by_family_and_stops_at_first_answer() {
        let cfg = crate::DnsConfig {
            search_domains: vec!["corp.test".into()],
            ..Default::default()
        };
        let v4: IpAddr = "192.0.2.8".parse().unwrap();
        let v6: IpAddr = "2001:db8::8".parse().unwrap();
        for (family, enabled, types, expected) in [
            (Family::Any, true, vec![1, 28], v4),
            (Family::Any, false, vec![1], v4),
            (Family::V4, true, vec![1], v4),
            (Family::V6, true, vec![28], v6),
        ] {
            let calls = std::cell::RefCell::new(Vec::new());
            let result = lookup_dns(
                "db",
                family,
                enabled,
                &cfg,
                Some("tail.test"),
                async |name, ty| {
                    calls.borrow_mut().push((name.clone(), ty));
                    match name.as_str() {
                        "db.corp.test" => Ok(DnsLookupOutcome::Miss),
                        "db.tail.test" => {
                            Ok(DnsLookupOutcome::Address(if ty == 1 { v4 } else { v6 }))
                        }
                        _ => panic!("must stop before querying the bare name"),
                    }
                },
            )
            .await;
            assert_eq!(result, Ok(Some(expected)));
            let mut observed = calls.into_inner();
            observed.sort();
            let expected_calls: Vec<_> = ["db.corp.test", "db.tail.test"]
                .into_iter()
                .flat_map(|name| types.iter().map(move |ty| (name.to_owned(), *ty)))
                .collect();
            assert_eq!(observed, expected_calls);
        }
    }

    #[tokio::test]
    async fn dns_family_failure_does_not_mask_a_good_answer_or_use_host_dns() {
        let v6 = "2001:db8::9".parse().unwrap();
        let cfg = crate::DnsConfig::default();
        let result = lookup_dns("db.test.", Family::Any, true, &cfg, None, async |_, ty| {
            if ty == 1 {
                Err(Error::Timeout)
            } else {
                Ok(DnsLookupOutcome::Address(v6))
            }
        })
        .await;
        assert_eq!(result, Ok(Some(v6)));
        let result = lookup_dns("localhost.", Family::Any, true, &cfg, None, async |_, _| {
            Ok(DnsLookupOutcome::Miss)
        })
        .await;
        assert_eq!(result, Ok(None));
    }

    #[tokio::test]
    async fn dns_search_stops_when_original_name_is_kept_local() {
        let cfg = crate::DnsConfig {
            search_domains: vec!["corp.test".into()],
            ..Default::default()
        };
        let calls = std::cell::RefCell::new(Vec::new());
        let result = lookup_dns(
            "secret.private",
            Family::Any,
            true,
            &cfg,
            Some("tail.test"),
            async |name, ty| {
                calls.borrow_mut().push((name.clone(), ty));
                if name == "secret.private" {
                    Ok(DnsLookupOutcome::LocalNoForward)
                } else {
                    panic!("must not search-expand {name} after original name was kept local")
                }
            },
        )
        .await;
        assert_eq!(result, Ok(None));
        let mut observed = calls.into_inner();
        observed.sort();
        assert_eq!(
            observed,
            vec![("secret.private".into(), 1), ("secret.private".into(), 28)]
        );
    }

    #[tokio::test]
    async fn dns_search_continues_after_non_original_local_nxdomain() {
        let cfg = crate::DnsConfig {
            search_domains: vec!["local.test".into()],
            ..Default::default()
        };
        let v4: IpAddr = "192.0.2.15".parse().unwrap();
        let result = lookup_dns(
            "db",
            Family::V4,
            false,
            &cfg,
            Some("tail.test"),
            async |name, _| match name.as_str() {
                "db.local.test" => Ok(DnsLookupOutcome::LocalNoForward),
                "db.tail.test" => Ok(DnsLookupOutcome::Address(v4)),
                _ => panic!("unexpected query {name}"),
            },
        )
        .await;
        assert_eq!(result, Ok(Some(v4)));
    }

    #[test]
    fn parse_network_accepts_the_tsnet_set() {
        assert_eq!(parse_network("tcp").unwrap().transport, Transport::Tcp);
        assert_eq!(parse_network("tcp4").unwrap().family, Family::V4);
        assert_eq!(parse_network("tcp6").unwrap().family, Family::V6);
        assert_eq!(parse_network("udp").unwrap().transport, Transport::Udp);
        assert_eq!(parse_network("udp4").unwrap().family, Family::V4);
        assert_eq!(parse_network("udp6").unwrap().family, Family::V6);
    }

    #[test]
    fn parse_network_rejects_unsupported() {
        for n in ["", "sctp", "ip", "tcp5", "unix", "TCP"] {
            assert!(parse_network(n).is_err(), "{n:?} must be rejected");
        }
    }

    #[test]
    fn split_host_port_ipv4() {
        assert_eq!(split_host_port("1.2.3.4:80").unwrap(), ("1.2.3.4", 80));
    }

    #[test]
    fn split_host_port_ipv6_bracketed() {
        assert_eq!(
            split_host_port("[2001:db8::1]:443").unwrap(),
            ("2001:db8::1", 443)
        );
    }

    #[test]
    fn split_host_port_name() {
        assert_eq!(split_host_port("myhost:22").unwrap(), ("myhost", 22));
        assert_eq!(
            split_host_port("host.tail.ts.net:8080").unwrap(),
            ("host.tail.ts.net", 8080)
        );
    }

    #[test]
    fn split_host_port_rejects_missing_port() {
        assert!(split_host_port("myhost").is_err());
        assert!(split_host_port("1.2.3.4").is_err());
        assert!(split_host_port("host:").is_err());
    }

    #[test]
    fn split_host_port_rejects_bare_ipv6() {
        // Unbracketed v6 (multiple colons) is rejected — Go requires brackets.
        assert!(split_host_port("2001:db8::1:443").is_err());
    }

    #[test]
    fn split_host_port_rejects_bad_port() {
        assert!(split_host_port("host:99999").is_err()); // > u16::MAX
        assert!(split_host_port("host:http").is_err()); // named port unsupported (numeric only)
        assert!(split_host_port("host:-1").is_err());
    }

    #[test]
    fn check_family_matches() {
        let v4: IpAddr = "1.2.3.4".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(check_family(Family::Any, v4).is_ok());
        assert!(check_family(Family::V4, v4).is_ok());
        assert!(check_family(Family::V6, v6).is_ok());
        assert!(check_family(Family::V4, v6).is_err());
        assert!(check_family(Family::V6, v4).is_err());
    }
}

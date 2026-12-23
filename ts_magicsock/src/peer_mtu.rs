//! Peer path MTU discovery: which packet sizes reach a peer without being fragmented.
//!
//! Go's `wgengine/magicsock/peermtu.go`. While it is on, the underlay socket sets the don't-fragment
//! bit and every discovery ping goes out once per size in [`WIRE_MTUS`], padded to it, so the pongs
//! tell the largest size the path carries. The receive buffers grow to answer a peer's probes. As in
//! Go the result is recorded and reported, not used: the tunnel's own MTU does not change. Unlike in
//! Go, a data packet the socket refuses as too large goes over DERP. Off unless control sets the
//! `peer-mtu-enable` node attribute; `TS_DEBUG_ENABLE_PMTUD` overrides control either way.

use core::net::SocketAddr;
use std::io;

use socket2::SockRef;

/// Go has this on Linux and macOS, not on Android or iOS.
pub(crate) const SUPPORTED: bool = cfg!(any(target_os = "macos", target_os = "linux"));

/// The on-the-wire MTUs to probe (Go `tstun.WireMTUsToProbe`).
pub(crate) const WIRE_MTUS: [u16; 6] = [1280, SAFE_WIRE_MTU, 1400, 1500, 8000, 9000];

/// What a path is taken to carry when an unpadded ping confirmed it (Go `tstun.SafeWireMTU`).
pub(crate) const SAFE_WIRE_MTU: u16 = 1360;

/// The UDP payload that makes a packet to `to` exactly `mtu` bytes (Go `pktLenToPingSize`). A packet
/// to an IPv4-mapped address is IPv4 on the wire.
pub(crate) fn ping_len(mtu: u16, to: SocketAddr) -> usize {
    let ip_header = if to.ip().to_canonical().is_ipv6() {
        40
    } else {
        20
    };
    usize::from(mtu) - ip_header - 8
}

/// The size on the wire of `payload` bytes sent to `to` over UDP (Go `pingSizeToPktLen`).
pub(crate) fn wire_len(payload: usize, to: SocketAddr) -> usize {
    payload + usize::from(WIRE_MTUS[0]) - ping_len(WIRE_MTUS[0], to)
}

/// What `TS_DEBUG_ENABLE_PMTUD` says, if it is set.
pub(crate) fn from_env() -> Option<bool> {
    parse(&std::env::var("TS_DEBUG_ENABLE_PMTUD").ok()?)
}

/// The spellings of Go's `strconv.ParseBool`.
fn parse(value: &str) -> Option<bool> {
    match value {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// Whether a send failed because the packet is larger than the interface or known path MTU.
pub(crate) fn is_too_big(err: &io::Error) -> bool {
    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    let too_big = err.raw_os_error() == Some(libc::EMSGSIZE);
    #[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
    let too_big = {
        let _ = err;
        false
    };
    too_big
}

/// Set or clear the don't-fragment bit on a UDP socket, for every address family it sends to.
#[cfg(target_vendor = "apple")]
pub(crate) fn set_dont_fragment(s: SockRef<'_>, ipv6: bool, on: bool) -> io::Result<()> {
    // netinet/in.h and netinet6/in6.h. An IPv6 socket refuses the IPv4 option, and its own option
    // covers IPv4-mapped destinations too.
    const IP_DONTFRAG: libc::c_int = 28;
    const IPV6_DONTFRAG: libc::c_int = 62;
    if ipv6 {
        set_option(&s, libc::IPPROTO_IPV6, IPV6_DONTFRAG, on.into())
    } else {
        set_option(&s, libc::IPPROTO_IP, IP_DONTFRAG, on.into())
    }
}

/// Set or clear the don't-fragment bit on a UDP socket, for every address family it sends to.
#[cfg(target_os = "linux")]
pub(crate) fn set_dont_fragment(s: SockRef<'_>, ipv6: bool, on: bool) -> io::Result<()> {
    let mode = if on {
        libc::IP_PMTUDISC_DO
    } else {
        libc::IP_PMTUDISC_DONT
    };
    if ipv6 {
        set_option(&s, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, mode)?;
    }
    // On a dual-stack socket this one covers IPv4-mapped destinations.
    set_option(&s, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, mode)
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
pub(crate) fn set_dont_fragment(_: SockRef<'_>, _: bool, _: bool) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(any(target_vendor = "apple", target_os = "linux"))]
fn set_option(
    s: &SockRef<'_>,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: `s` is an open socket for the duration of the call; the option value points at a
    // live `c_int` and its exact size is passed.
    let r = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            core::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The values of [`dont_fragment`] that [`set_dont_fragment`] sets.
    #[cfg(target_os = "linux")]
    pub(crate) const ON: libc::c_int = libc::IP_PMTUDISC_DO;
    #[cfg(target_os = "linux")]
    pub(crate) const OFF: libc::c_int = libc::IP_PMTUDISC_DONT;

    /// The don't-fragment option of `s` for each address family it sends to. macOS does not let a
    /// socket read its own.
    #[cfg(target_os = "linux")]
    pub(crate) fn dont_fragment(s: &impl std::os::fd::AsRawFd, ipv6: bool) -> Vec<libc::c_int> {
        let options = [
            (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER),
            (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
        ];
        let options = &options[..1 + usize::from(ipv6)];
        let get = |(level, name): &(libc::c_int, libc::c_int)| {
            let mut value: libc::c_int = -1;
            let mut len = core::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: `s` is an open socket for the duration of the call; both pointers are to live
            // values of the sizes given.
            let r = unsafe {
                libc::getsockopt(
                    s.as_raw_fd(),
                    *level,
                    *name,
                    (&raw mut value).cast(),
                    &raw mut len,
                )
            };
            assert_eq!(r, 0, "{}", io::Error::last_os_error());
            value
        };
        options.iter().map(get).collect()
    }

    #[test]
    fn the_environment_override_reads_like_a_go_bool() {
        assert_eq!(parse("1"), Some(true));
        assert_eq!(parse("true"), Some(true));
        assert_eq!(parse("0"), Some(false));
        assert_eq!(parse("False"), Some(false));
        assert_eq!(parse(""), None);
        assert_eq!(parse("yes"), None);
    }

    #[test]
    fn the_header_is_that_of_the_packet_on_the_wire() {
        for (to, payload) in [
            ("192.0.2.1:1", 1472),
            ("[::ffff:192.0.2.1]:1", 1472),
            ("[2001:db8::1]:1", 1452),
        ] {
            let to = to.parse().unwrap();
            assert_eq!(ping_len(1500, to), payload, "{to}");
            assert_eq!(wire_len(payload, to), 1500, "{to}");
        }
    }

    /// The kernel accepts the option on both socket kinds this crate binds, and then refuses a
    /// packet larger than the loopback MTU instead of fragmenting it.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_dont_fragment_socket_refuses_to_fragment() {
        use socket2::{Domain, Socket, Type};
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let v4 = sink.local_addr().unwrap();
        let mapped: SocketAddr = format!("[::ffff:127.0.0.1]:{}", v4.port()).parse().unwrap();
        // Larger than macOS's loopback MTU (16384). Linux's (65536) is larger than any datagram, so
        // there only the option being accepted is checked.
        let big = vec![0u8; 20_000];
        for (domain, to) in [(Domain::IPV4, v4), (Domain::IPV6, mapped)] {
            let s = Socket::new(domain, Type::DGRAM, None).unwrap();
            let ipv6 = domain == Domain::IPV6;
            if ipv6 {
                s.set_only_v6(false).unwrap();
            }
            s.set_send_buffer_size(60_000).unwrap();
            set_dont_fragment(SockRef::from(&s), ipv6, true).unwrap();
            if cfg!(target_os = "macos") {
                let refused = s.send_to(&big, &to.into()).unwrap_err();
                assert!(is_too_big(&refused));
            }
            set_dont_fragment(SockRef::from(&s), ipv6, false).unwrap();
            assert_eq!(s.send_to(&big, &to.into()).unwrap(), big.len());
        }
    }
}

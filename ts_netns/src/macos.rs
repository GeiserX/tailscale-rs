//! macOS underlay socket bypass via `IP_BOUND_IF` / `IPV6_BOUND_IF`.
//!
//! Port of Go v1.106.0 `net/netns/netns_darwin.go:39-115,295-315`.
//!
//! Finds the host's unscoped default-route interface index from the routing-table dump
//! `sysctl(CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_DUMP2, 0)` and binds underlay sockets
//! to it with `IP_BOUND_IF` (IPv4) or `IPV6_BOUND_IF` (IPv6). The parser is pure and
//! bounds-checked so it compiles and is unit-tested on every platform.

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

#[cfg(target_os = "macos")]
use std::{io, num::NonZeroU32};

#[cfg(target_os = "macos")]
use socket2::SockRef;

/// Largest routing-table dump accepted.
const MAX_DUMP: usize = 4 << 20;

/// `RTM_VERSION` on macOS.
const RTM_VERSION: u8 = 5;
/// `RTM_GET2`: the message type `NET_RT_DUMP2` returns.
const RTM_GET2: u8 = 0x14;
/// `sizeof(struct rt_msghdr2)`.
const HDR2_LEN: usize = 92;
const OFF_VERSION: usize = 2;
const OFF_TYPE: usize = 3;
const OFF_INDEX: usize = 4;
const OFF_FLAGS: usize = 8;
const OFF_ADDRS: usize = 12;

const RTF_UP: u32 = 0x1;
const RTF_GATEWAY: u32 = 0x2;
const RTF_IFSCOPE: u32 = 0x100_0000;

const RTAX_DST: usize = 0;
const RTAX_GATEWAY: usize = 1;
const RTAX_NETMASK: usize = 2;
const RTAX_MAX: usize = 8;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 30;

/// Default-route interface indices discovered from a `NET_RT_DUMP2` buffer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DefaultIfIndices {
    /// First usable unscoped IPv4 default-route interface index.
    pub(crate) v4: Option<u32>,
    /// First usable unscoped IPv6 default-route interface index.
    pub(crate) v6: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sa {
    V4([u8; 4]),
    V6([u8; 16]),
    Mask { zero: bool },
    Other,
}

fn ne_u16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at + 2).map(|s| u16::from_ne_bytes([s[0], s[1]]))
}

fn ne_u32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_ne_bytes([s[0], s[1], s[2], s[3]]))
}

/// Darwin `ROUNDUP32` for routing-socket sockaddrs.
const fn roundup(sa_len: usize) -> usize {
    if sa_len == 0 {
        4
    } else {
        1 + ((sa_len - 1) | 3)
    }
}

fn decode_sa(rtax: usize, sa: &[u8]) -> Sa {
    let family = sa.get(1).copied().unwrap_or(0);
    if rtax == RTAX_NETMASK {
        return Sa::Mask {
            zero: sa.iter().skip(2).all(|&b| b == 0),
        };
    }
    match family {
        AF_INET => match sa.get(4..8) {
            Some(a) => Sa::V4([a[0], a[1], a[2], a[3]]),
            None => Sa::Other,
        },
        AF_INET6 => match sa.get(8..24) {
            Some(a) => {
                let mut v = [0u8; 16];
                v.copy_from_slice(a);
                Sa::V6(v)
            }
            None => Sa::Other,
        },
        _ => Sa::Other,
    }
}

/// Parse a macOS `NET_RT_DUMP2` buffer and return the first usable unscoped IPv4 and IPv6
/// default-route interface indices (`RTF_UP | RTF_GATEWAY`, not `RTF_IFSCOPE`, `/0` mask,
/// non-zero interface index, and an IP gateway).
///
/// Split-default `/1` routes and point-to-point `utun` interface routes (which carry an
/// `AF_LINK` gateway and no `RTF_GATEWAY`) are ignored by construction.
pub(crate) fn parse_default_if_indices(b: &[u8]) -> DefaultIfIndices {
    let mut out = DefaultIfIndices::default();
    let mut off = 0;
    while off < b.len() {
        let msg = &b[off..];
        let Some(msglen) = ne_u16(msg, 0).map(usize::from) else {
            break;
        };
        if msglen < 4 || msglen > msg.len() {
            break;
        }
        let msg = &msg[..msglen];
        if msg[OFF_VERSION] != RTM_VERSION {
            break;
        }
        if msg[OFF_TYPE] == RTM_GET2 && msglen >= HDR2_LEN {
            parse_one_route(msg, &mut out);
        }
        off += msglen;
    }
    out
}

fn parse_one_route(msg: &[u8], out: &mut DefaultIfIndices) {
    let index = u32::from(ne_u16(msg, OFF_INDEX).unwrap_or(0));
    if index == 0 {
        return;
    }
    let flags = ne_u32(msg, OFF_FLAGS).unwrap_or(0);
    let usable = flags & RTF_UP != 0 && flags & RTF_GATEWAY != 0 && flags & RTF_IFSCOPE == 0;
    if !usable {
        return;
    }
    let present = ne_u32(msg, OFF_ADDRS).unwrap_or(0);
    let mut addrs: [Option<Sa>; RTAX_MAX] = [None; RTAX_MAX];
    let mut at = HDR2_LEN;
    for (rtax, slot) in addrs.iter_mut().enumerate() {
        if present & (1 << rtax) == 0 {
            continue;
        }
        let Some(&sa_len) = msg.get(at) else {
            return;
        };
        let sa_len = usize::from(sa_len);
        if sa_len > msg.len() - at {
            return;
        }
        *slot = Some(decode_sa(rtax, &msg[at..at + sa_len]));
        at += roundup(sa_len).min(msg.len() - at);
    }

    if addrs[RTAX_NETMASK] != Some(Sa::Mask { zero: true }) {
        return;
    }
    match (addrs[RTAX_DST], addrs[RTAX_GATEWAY]) {
        (Some(Sa::V4([0, 0, 0, 0])), Some(Sa::V4(gw)))
            if gw != [0, 0, 0, 0] && out.v4.is_none() =>
        {
            out.v4 = Some(index);
        }
        (Some(Sa::V6(dst)), Some(Sa::V6(gw)))
            if dst == [0; 16] && gw != [0; 16] && out.v6.is_none() =>
        {
            out.v6 = Some(index);
        }
        _ => {}
    }
}

/// Bind `sock` to `if_index` via `IP_BOUND_IF` (v4) or `IPV6_BOUND_IF` (v6).
///
/// Mirrors Go v1.106.0 `net/netns/netns_darwin.go:295-315` (`bindConnToInterface`).
#[cfg(target_os = "macos")]
pub(crate) fn bind_socket_to_interface(
    sock: &SockRef<'_>,
    is_v6: bool,
    if_index: NonZeroU32,
) -> io::Result<()> {
    if is_v6 {
        sock.bind_device_by_index_v6(Some(if_index))
    } else {
        sock.bind_device_by_index_v4(Some(if_index))
    }
}

/// Bind `sock` to the host's default-route interface index, if one exists.
///
/// If the host has no default route (e.g. offline), returns `Ok(())` without binding,
/// matching Go `net/netns/netns_darwin.go:48-55`.
#[cfg(target_os = "macos")]
pub(crate) fn bind_to_default_interface(sock: &SockRef<'_>, is_v6: bool) -> io::Result<()> {
    let dump = match fetch_rt_dump() {
        Ok(b) => b,
        Err(e) => {
            tracing::debug!(error = %e, "ts_netns: failed to fetch macOS routing table");
            return Ok(());
        }
    };
    let indices = parse_default_if_indices(&dump);
    let chosen = if is_v6 {
        indices.v6.or(indices.v4)
    } else {
        indices.v4
    };
    let Some(if_index) = chosen.and_then(NonZeroU32::new) else {
        return Ok(());
    };
    bind_socket_to_interface(sock, is_v6, if_index)
}

#[cfg(target_os = "macos")]
fn fetch_rt_dump() -> io::Result<Vec<u8>> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_UNSPEC,
        libc::NET_RT_DUMP2,
        0,
    ];
    let miblen = mib.len() as libc::c_uint;
    for _ in 0..3 {
        let mut need: libc::size_t = 0;
        // SAFETY: size query; `mib` has `miblen` ints, oldp/newp are null, `need` is valid.
        let r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                miblen,
                std::ptr::null_mut(),
                &mut need,
                std::ptr::null_mut(),
                0,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        if need > MAX_DUMP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "routing table dump exceeds cap",
            ));
        }
        let cap = (need + need / 4).clamp(512, MAX_DUMP);
        let mut buf = vec![0u8; cap];
        let mut got: libc::size_t = cap;
        // SAFETY: `buf` is valid for writes of `got` bytes; `got` receives the written length.
        let r = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                miblen,
                buf.as_mut_ptr().cast(),
                &mut got,
                std::ptr::null_mut(),
                0,
            )
        };
        if r != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOMEM) {
                continue;
            }
            return Err(e);
        }
        buf.truncate(got.min(cap));
        return Ok(buf);
    }
    Err(io::Error::new(
        io::ErrorKind::OutOfMemory,
        "routing table grew across retries",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const UG: u32 = RTF_UP | RTF_GATEWAY;

    fn sin(ip: [u8; 4]) -> Vec<u8> {
        let mut s = vec![16, AF_INET, 0, 0];
        s.extend_from_slice(&ip);
        s.extend_from_slice(&[0; 8]);
        s
    }

    fn sin6(ip: [u8; 16]) -> Vec<u8> {
        let mut s = vec![28, AF_INET6, 0, 0, 0, 0, 0, 0];
        s.extend_from_slice(&ip);
        s.extend_from_slice(&[0; 4]);
        s
    }

    fn mask0() -> Vec<u8> {
        vec![0, 0, 0, 0]
    }

    fn mask1() -> Vec<u8> {
        vec![5, 0xff, 0, 0, 0x80, 0, 0, 0]
    }

    fn msg(flags: u32, index: u16, sas: &[(usize, Vec<u8>)]) -> Vec<u8> {
        let mut m = vec![0u8; HDR2_LEN];
        m[OFF_VERSION] = RTM_VERSION;
        m[OFF_TYPE] = RTM_GET2;
        m[OFF_INDEX..OFF_INDEX + 2].copy_from_slice(&index.to_ne_bytes());
        m[OFF_FLAGS..OFF_FLAGS + 4].copy_from_slice(&flags.to_ne_bytes());
        let mut present = 0u32;
        for (rtax, sa) in sas {
            present |= 1 << rtax;
            let mut sa = sa.clone();
            sa.resize(roundup(usize::from(sa[0])), 0);
            m.extend_from_slice(&sa);
        }
        m[OFF_ADDRS..OFF_ADDRS + 4].copy_from_slice(&present.to_ne_bytes());
        let len = u16::try_from(m.len()).unwrap();
        m[0..2].copy_from_slice(&len.to_ne_bytes());
        m
    }

    #[test]
    fn parser_picks_unscoped_v4_and_v6_defaults_and_skips_split_defaults() {
        let scoped_v4 = msg(
            UG | RTF_IFSCOPE,
            5,
            &[
                (RTAX_DST, sin([0; 4])),
                (RTAX_GATEWAY, sin([10, 0, 0, 1])),
                (RTAX_NETMASK, mask0()),
            ],
        );
        let mut link_gw = vec![0u8; 20];
        link_gw[0] = 20;
        link_gw[1] = 18;
        link_gw[2] = 14;
        // TUN split-default 0.0.0.0/1 via utun9 (index 14) must be ignored.
        let tun_half = msg(
            RTF_UP,
            14,
            &[
                (RTAX_DST, sin([0; 4])),
                (RTAX_GATEWAY, link_gw),
                (RTAX_NETMASK, mask1()),
            ],
        );
        let real_v4 = msg(
            UG,
            4,
            &[
                (RTAX_DST, sin([0; 4])),
                (RTAX_GATEWAY, sin([192, 168, 1, 1])),
                (RTAX_NETMASK, mask0()),
            ],
        );
        let real_v6 = msg(
            UG,
            6,
            &[
                (RTAX_DST, sin6([0; 16])),
                (
                    RTAX_GATEWAY,
                    sin6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                ),
                (RTAX_NETMASK, mask0()),
            ],
        );
        let dump = [scoped_v4, tun_half, real_v4, real_v6].concat();
        assert_eq!(
            parse_default_if_indices(&dump),
            DefaultIfIndices {
                v4: Some(4),
                v6: Some(6),
            }
        );
    }

    #[test]
    fn parser_handles_empty_and_truncated_buffers() {
        assert_eq!(parse_default_if_indices(&[]), DefaultIfIndices::default());
        assert_eq!(
            parse_default_if_indices(&[10, 0, RTM_VERSION, RTM_GET2]),
            DefaultIfIndices::default()
        );
    }

    /// Go reads past what it cannot parse (golang.org/x/net/route): a malformed dump must
    /// never panic, whatever its bytes. Deterministic pseudo-random buffers, plus every
    /// truncation of a valid two-route dump.
    #[test]
    fn parser_never_panics_on_malformed_input() {
        let good = [
            msg(
                UG,
                4,
                &[
                    (RTAX_DST, sin([0; 4])),
                    (RTAX_GATEWAY, sin([192, 168, 1, 1])),
                    (RTAX_NETMASK, mask0()),
                ],
            ),
            msg(
                UG,
                6,
                &[
                    (RTAX_DST, sin6([0; 16])),
                    (
                        RTAX_GATEWAY,
                        sin6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                    ),
                    (RTAX_NETMASK, mask0()),
                ],
            ),
        ]
        .concat();
        for end in 0..=good.len() {
            let _ = parse_default_if_indices(&good[..end]);
        }
        // Corrupt every byte of the valid dump in turn.
        for at in 0..good.len() {
            for v in [0u8, 1, 3, 0x7f, 0xff] {
                let mut b = good.clone();
                b[at] = v;
                let _ = parse_default_if_indices(&b);
            }
        }
        let mut x: u32 = 0x1234_5678;
        for len in 0..512 {
            let b: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x.to_le_bytes()[0]
                })
                .collect();
            let _ = parse_default_if_indices(&b);
        }
    }

    /// A route whose sockaddr claims more bytes than the message holds is skipped, and the
    /// parser still finds the next message's default route.
    #[test]
    fn parser_skips_a_route_with_an_overlong_sockaddr() {
        let mut bad = msg(
            UG,
            9,
            &[
                (RTAX_DST, sin([0; 4])),
                (RTAX_GATEWAY, sin([10, 0, 0, 1])),
                (RTAX_NETMASK, mask0()),
            ],
        );
        // Gateway sa_len says 200 bytes; the message holds far fewer.
        bad[HDR2_LEN + 16] = 200;
        let good = msg(
            UG,
            4,
            &[
                (RTAX_DST, sin([0; 4])),
                (RTAX_GATEWAY, sin([192, 168, 1, 1])),
                (RTAX_NETMASK, mask0()),
            ],
        );
        assert_eq!(parse_default_if_indices(&[bad, good].concat()).v4, Some(4));
    }

    /// Live check against this Mac's routing table: the parsed IPv4 default interface is the
    /// one `route -n get default` names (Go net/netmon/interfaces_bsd.go:30-67 reads the same
    /// NET_RT_DUMP2 table), and a socket bound through the real path reads it back.
    #[cfg(target_os = "macos")]
    #[test]
    fn live_default_interface_matches_route_get_default() {
        use socket2::{Domain, Protocol, Socket, Type};

        let out = std::process::Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
            .expect("run route");
        let text = String::from_utf8_lossy(&out.stdout);
        let Some(ifname) = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("interface: "))
            .map(str::trim)
        else {
            // No default route on this host: nothing to compare.
            return;
        };
        let cname = std::ffi::CString::new(ifname).unwrap();
        // SAFETY: `cname` is a valid NUL-terminated string.
        let want = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        assert_ne!(want, 0, "if_nametoindex({ifname})");

        let dump = fetch_rt_dump().expect("NET_RT_DUMP2 sysctl");
        assert_eq!(parse_default_if_indices(&dump).v4, Some(want));

        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let r = SockRef::from(&s);
        bind_to_default_interface(&r, false).unwrap();
        assert_eq!(r.device_index_v4().unwrap(), NonZeroU32::new(want));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bind_socket_to_interface_sets_ip_bound_if_v4_and_v6() {
        use socket2::{Domain, Protocol, Socket, Type};

        // Interface index 1 is always lo0 on macOS.
        let idx = NonZeroU32::new(1).unwrap();

        for (ty, proto) in [(Type::DGRAM, Protocol::UDP), (Type::STREAM, Protocol::TCP)] {
            let s4 = Socket::new(Domain::IPV4, ty, Some(proto)).unwrap();
            let r4 = SockRef::from(&s4);
            bind_socket_to_interface(&r4, false, idx).unwrap();
            assert_eq!(r4.device_index_v4().unwrap(), Some(idx));

            let s6 = Socket::new(Domain::IPV6, ty, Some(proto)).unwrap();
            let r6 = SockRef::from(&s6);
            bind_socket_to_interface(&r6, true, idx).unwrap();
            assert_eq!(r6.device_index_v6().unwrap(), Some(idx));
        }
    }
}

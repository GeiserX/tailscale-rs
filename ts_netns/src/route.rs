//! The interface that the routes of the host lead to for one address, asked from the kernel.
//!
//! The request says only what the packets of a plain socket would say: destination, and on Linux protocol
//! and port, because `ip rule` can look at those. It has an interface only if the destination names one, no
//! source address and no firewall mark. The sockets that this is for have no mark either, and with
//! [`crate::LINUX_BYPASS_MARK`] the answer would come from other rules than theirs.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::{
    io::{Read as _, Write as _},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use crate::RouteProtocol;

/// How long to wait for the kernel. It answers in well under a millisecond.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const WAIT: Duration = Duration::from_millis(250);

/// The interface that a socket without a mark, a bound address or a bound interface would send to `to`
/// through now. For a route through a gateway, it is the interface to the gateway.
///
/// The scope id of a link-local address such as `fe80::1` counts. That of a multicast address does not: this
/// is not for multicast.
///
/// An error if there is no route, or if the kernel does not say. Then nothing is known about the way, and a
/// caller must not take another interface instead. Go does (v1.106.8 `net/netns/netns_darwin.go:128-132`).
///
/// This blocks, normally for some microseconds and at most for 250 ms. It needs no root rights. An app in
/// the App Sandbox of macOS needs the right to use the network, as for every other socket.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn interface_of_route(to: SocketAddr, protocol: RouteProtocol) -> io::Result<NonZeroU32> {
    use socket2::{Domain, Protocol, Socket, Type};
    /// So that two lookups at the same time have different numbers. Other code in this process can ask the
    /// kernel too, and starts at 0 or 1 more often than here.
    static NEXT: AtomicU32 = AtomicU32::new(0x5453_0001);

    let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
    #[cfg(target_os = "linux")]
    let (domain, request) = (libc::AF_NETLINK, netlink::request(to, protocol, sequence));
    #[cfg(target_os = "macos")]
    let (domain, request) = {
        let _ = protocol;
        let process = std::process::id();
        (libc::AF_ROUTE, routing::request(to, process, sequence))
    };
    // Protocol 0 is `NETLINK_ROUTE` on Linux, and every address family on macOS.
    let mut socket = Socket::new(Domain::from(domain), Type::RAW, Some(Protocol::from(0)))?;
    // Every routing socket gets the answers to all others. The 8 KiB of the system were too small already for
    // 8 threads that ask at the same time: answers were lost. This is a limit, and takes no memory by itself.
    #[cfg(target_os = "macos")]
    if let Err(error) = socket.set_recv_buffer_size(1 << 20) {
        tracing::debug!(%error, "a lookup of a route can lose its answer");
    }
    // `write_all` would send the rest of a short write as a message of its own.
    let written = loop {
        match socket.write(&request) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            written => break written?,
        }
    };
    if written != request.len() {
        return Err(io::Error::other("the question about the route was cut off"));
    }

    let until = Instant::now() + WAIT;
    let mut answer = [0; 4096];
    loop {
        // Look once more at the end: the answer can be there if this thread did not run for a while.
        let left = until.saturating_duration_since(Instant::now());
        socket.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
        let len = match socket.read(&mut answer) {
            Ok(len) => len,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(error) => return Err(error),
        };
        #[cfg(target_os = "linux")]
        let found = netlink::answer(&answer[..len], sequence);
        #[cfg(target_os = "macos")]
        let found = routing::answer(&answer[..len], std::process::id(), sequence);
        if let Some(found) = found {
            return found;
        }
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
}

/// The interface that a link-local address names. The same address can be on every network. 0 if `to` is
/// another address, or names none.
fn scope(to: SocketAddr) -> u32 {
    match to {
        SocketAddr::V6(to) if to.ip().is_unicast_link_local() => to.scope_id(),
        _ => 0,
    }
}

fn ne_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let bytes = bytes.get(at..)?.first_chunk()?;
    Some(u16::from_ne_bytes(*bytes))
}

fn ne_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..)?.first_chunk()?;
    Some(u32::from_ne_bytes(*bytes))
}

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn index(index: Option<u32>) -> io::Result<NonZeroU32> {
    index
        .and_then(NonZeroU32::new)
        .ok_or_else(|| io::Error::other("the answer about the route names no interface"))
}

/// `RTM_GETROUTE` of `rtnetlink(7)`.
#[cfg(any(target_os = "linux", test))]
mod netlink {
    use super::*;

    const NLMSG_ERROR: u16 = 2;
    const RTM_NEWROUTE: u16 = 24;
    const RTM_GETROUTE: u16 = 26;
    const NLM_F_REQUEST: u16 = 1;
    /// `sizeof(struct nlmsghdr)`: length, type, flags, sequence number, port.
    const HEADER: usize = 16;
    /// With `sizeof(struct rtmsg)` after it. The attributes start here.
    const ROUTE: usize = HEADER + 12;

    const RTA_DST: u16 = 1;
    const RTA_OIF: u16 = 4;
    const RTA_IP_PROTO: u16 = 27;
    const RTA_DPORT: u16 = 29;

    pub(super) fn request(to: SocketAddr, protocol: RouteProtocol, sequence: u32) -> Vec<u8> {
        // Also the numbers of `AF_INET` and `AF_INET6` on Linux.
        let (family, address) = match to.ip() {
            IpAddr::V4(ip) => (2, ip.octets().to_vec()),
            IpAddr::V6(ip) => (10, ip.octets().to_vec()),
        };
        let protocol = match protocol {
            RouteProtocol::Tcp => 6,
            RouteProtocol::Udp => 17,
        };
        let scope = scope(to);
        let mut message = vec![0; ROUTE];
        put(&mut message, 4, &RTM_GETROUTE.to_ne_bytes());
        put(&mut message, 6, &NLM_F_REQUEST.to_ne_bytes());
        put(&mut message, 8, &sequence.to_ne_bytes());
        message[HEADER] = family;
        message[HEADER + 1] = address.len() as u8 * 8;
        for (kind, value) in [
            (RTA_DST, &address[..]),
            // Linux before 4.19 does not know these two, and does not look at them.
            (RTA_IP_PROTO, &[protocol]),
            (RTA_DPORT, &to.port().to_be_bytes()),
            (RTA_OIF, &scope.to_ne_bytes()),
        ] {
            if kind == RTA_OIF && scope == 0 {
                continue;
            }
            message.extend((4 + value.len() as u16).to_ne_bytes());
            message.extend(kind.to_ne_bytes());
            message.extend(value);
            message.resize(message.len().next_multiple_of(4), 0);
        }
        let len = message.len() as u32;
        put(&mut message, 0, &len.to_ne_bytes());
        message
    }

    /// `None` if none of the messages in `bytes` is the answer to `sequence`.
    ///
    /// The kernel sends an answer only to the socket that asked. Another program can send to that socket
    /// only with `CAP_NET_ADMIN`, and that can change the routes too. So the port in the header says
    /// nothing more.
    pub(super) fn answer(mut bytes: &[u8], sequence: u32) -> Option<io::Result<NonZeroU32>> {
        loop {
            let len = ne_u32(bytes, 0)? as usize;
            if len < HEADER {
                return None;
            }
            let message = bytes.get(..len)?;
            if ne_u32(message, 8) == Some(sequence) {
                match ne_u16(message, 4)? {
                    NLMSG_ERROR => return Some(Err(error(message))),
                    RTM_NEWROUTE => return Some(index(attribute(message))),
                    _ => {}
                }
            }
            bytes = bytes.get(len.next_multiple_of(4)..)?;
        }
    }

    fn error(message: &[u8]) -> io::Error {
        match ne_u32(message, HEADER).map(u32::cast_signed) {
            Some(code @ -4095..0) => io::Error::from_raw_os_error(-code),
            _ => io::Error::other("the kernel gave no route"),
        }
    }

    /// The outgoing interface. A multipath route has the chosen one here too.
    fn attribute(message: &[u8]) -> Option<u32> {
        let mut rest = message.get(ROUTE..)?;
        loop {
            let len = usize::from(ne_u16(rest, 0)?);
            let value = rest.get(4..len)?;
            if ne_u16(rest, 2)? == RTA_OIF {
                return ne_u32(value, 0);
            }
            rest = rest.get(len.next_multiple_of(4)..)?;
        }
    }
}

/// `RTM_GET` of `route(4)`, as in Go v1.106.8 `net/netns/netns_darwin.go:176-277`.
#[cfg(any(target_os = "macos", test))]
mod routing {
    use super::*;

    const RTM_VERSION: u8 = 5;
    const RTM_GET: u8 = 4;
    const RTF_UP: u32 = 1;
    const RTF_REJECT: u32 = 0x8;
    const RTF_LLINFO: u32 = 0x400;
    const RTF_BLACKHOLE: u32 = 0x1000;
    const RTA_DST: u32 = 1;
    /// `sizeof(struct rt_msghdr)`: length 0, version 2, type 3, index 4, flags 8, addresses 12, process 16,
    /// sequence number 20, error 24.
    const HEADER: usize = 92;

    pub(super) fn request(to: SocketAddr, process: u32, sequence: u32) -> Vec<u8> {
        // `sockaddr_in` and `sockaddr_in6`: length, family, the address after the port and the flow, and the
        // scope id.
        let address = match to.ip() {
            IpAddr::V4(ip) => {
                let mut address = vec![0; 16];
                put(&mut address, 0, &[16, 2]);
                put(&mut address, 4, &ip.octets());
                address
            }
            IpAddr::V6(ip) => {
                let mut address = vec![0; 28];
                put(&mut address, 0, &[28, 30]);
                put(&mut address, 8, &ip.octets());
                put(&mut address, 24, &scope(to).to_ne_bytes());
                address
            }
        };
        let mut message = vec![0; HEADER];
        let len = (HEADER + address.len()) as u16;
        put(&mut message, 0, &len.to_ne_bytes());
        put(&mut message, 2, &[RTM_VERSION, RTM_GET]);
        put(&mut message, 8, &RTF_UP.to_ne_bytes());
        put(&mut message, 12, &RTA_DST.to_ne_bytes());
        put(&mut message, 16, &process.to_ne_bytes());
        put(&mut message, 20, &sequence.to_ne_bytes());
        message.extend(address);
        message
    }

    /// `None` if `bytes` is not the answer. The socket gets what the kernel tells every program, also the
    /// answers to others. Each read gives one message.
    pub(super) fn answer(
        bytes: &[u8],
        process: u32,
        sequence: u32,
    ) -> Option<io::Result<NonZeroU32>> {
        let message = bytes.get(..usize::from(ne_u16(bytes, 0)?))?;
        if message.len() < HEADER
            || message[2..4] != [RTM_VERSION, RTM_GET]
            || ne_u32(message, 16)? != process
            || ne_u32(message, 20)? != sequence
        {
            return None;
        }
        let flags = ne_u32(message, 8)?;
        Some(match ne_u32(message, 24)?.cast_signed() {
            0 if !carries(flags) => Err(io::Error::other("the route carries no packets")),
            0 => index(ne_u16(message, 4).map(u32::from)),
            code => Err(io::Error::from_raw_os_error(code)),
        })
    }

    /// The kernel answers without an error also for a route that discards packets, and names an interface.
    ///
    /// A neighbour that did not answer ARP has `RTF_REJECT` too, with `RTF_LLINFO`. The kernel refuses to
    /// send there for some seconds, and the next packet after that asks for the neighbour again (XNU
    /// `bsd/netinet/in_arp.c`, `arp_lookup_ip`). So such a route must count, or a server that was away for a
    /// moment could stay without questions.
    fn carries(flags: u32) -> bool {
        let refuses = flags & RTF_REJECT != 0 && flags & RTF_LLINFO == 0;
        flags & RTF_UP != 0 && flags & RTF_BLACKHOLE == 0 && !refuses
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: &str = "192.0.2.53:53";
    const V6: &str = "[2001:db8::53]:443";

    const LINK_LOCAL: &str = "[fe80::53%3]:53";

    /// The bytes of the requests, so that no mark, source address or interface can come in unseen. With one
    /// of them, the answer would be about other packets than those of the socket. Only a link-local address
    /// names an interface.
    #[test]
    #[cfg(target_endian = "little")]
    fn a_request_has_only_the_destination_the_protocol_and_the_port() {
        let v4 = netlink::request(V4.parse().unwrap(), RouteProtocol::Udp, 7);
        let mut expected = vec![52, 0, 0, 0, 26, 0, 1, 0, 7, 0, 0, 0, 0, 0, 0, 0];
        expected.extend([2, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        expected.extend([8, 0, 1, 0, 192, 0, 2, 53]);
        expected.extend([5, 0, 27, 0, 17, 0, 0, 0]);
        expected.extend([6, 0, 29, 0, 0, 53, 0, 0]);
        assert_eq!(v4, expected);

        let v6 = netlink::request(V6.parse().unwrap(), RouteProtocol::Tcp, 7);
        let mut expected = vec![64, 0, 0, 0, 26, 0, 1, 0, 7, 0, 0, 0, 0, 0, 0, 0];
        expected.extend([10, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        expected.extend([20, 0, 1, 0, 0x20, 1, 0xd, 0xb8]);
        expected.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53]);
        expected.extend([5, 0, 27, 0, 6, 0, 0, 0]);
        expected.extend([6, 0, 29, 0, 1, 187, 0, 0]);
        assert_eq!(v6, expected);

        let v4 = routing::request(V4.parse().unwrap(), 9, 7);
        let mut expected = vec![108, 0, 5, 4, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0];
        expected.extend([9, 0, 0, 0, 7, 0, 0, 0]);
        expected.resize(92, 0);
        expected.extend([16, 2, 0, 0, 192, 0, 2, 53, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(v4, expected);

        let v6 = routing::request(V6.parse().unwrap(), 9, 7);
        assert_eq!((v6[0], v6.len()), (120, 120));
        assert_eq!(v6[92..100], [28, 30, 0, 0, 0, 0, 0, 0]);
        assert_eq!(v6[100..104], [0x20, 1, 0xd, 0xb8]);
        assert_eq!(
            v6[104..],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53, 0, 0, 0, 0]
        );

        let scoped = netlink::request(LINK_LOCAL.parse().unwrap(), RouteProtocol::Udp, 7);
        let mut expected = vec![72, 0, 0, 0, 26, 0, 1, 0, 7, 0, 0, 0, 0, 0, 0, 0];
        expected.extend([10, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        expected.extend([20, 0, 1, 0, 0xfe, 0x80, 0, 0]);
        expected.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53]);
        expected.extend([5, 0, 27, 0, 17, 0, 0, 0]);
        expected.extend([6, 0, 29, 0, 0, 53, 0, 0]);
        expected.extend([8, 0, 4, 0, 3, 0, 0, 0]);
        assert_eq!(scoped, expected);

        let scoped = routing::request(LINK_LOCAL.parse().unwrap(), 9, 7);
        assert_eq!(scoped[92..102], [28, 30, 0, 0, 0, 0, 0, 0, 0xfe, 0x80]);
        assert_eq!(scoped[112..], [0, 0, 0, 0x53, 3, 0, 0, 0]);

        // The number on another address, and none on a link-local one.
        for (with, without) in [
            ("[2001:db8::53%3]:443", V6),
            ("[ff02::fb%3]:53", "[ff02::fb]:53"),
            ("[fe80::53%0]:53", "[fe80::53]:53"),
        ] {
            let [with, without] = [with, without].map(|to| to.parse().unwrap());
            let netlink = |to| netlink::request(to, RouteProtocol::Tcp, 7);
            assert_eq!(netlink(with), netlink(without), "{with}");
            assert_eq!(netlink(with).len(), 64, "{with}");
            assert_eq!(
                routing::request(with, 9, 7),
                routing::request(without, 9, 7),
                "{with}"
            );
        }
    }

    /// The index, `Err` with the error, or `None` if it is not the answer.
    type Read = Option<Result<u32, Option<i32>>>;

    fn read(found: Option<io::Result<NonZeroU32>>) -> Read {
        found.map(|found| match found {
            Ok(index) => Ok(index.get()),
            Err(error) => Err(error.raw_os_error()),
        })
    }

    /// A netlink message with a `struct rtmsg` and these attributes.
    fn netlink_message(kind: u16, sequence: u32, attributes: &[(u16, &[u8])]) -> Vec<u8> {
        let mut message = vec![0; 28];
        put(&mut message, 4, &kind.to_ne_bytes());
        put(&mut message, 8, &sequence.to_ne_bytes());
        for (kind, value) in attributes {
            message.extend((4 + value.len() as u16).to_ne_bytes());
            message.extend(kind.to_ne_bytes());
            message.extend(*value);
            message.resize(message.len().next_multiple_of(4), 0);
        }
        let len = message.len() as u32;
        put(&mut message, 0, &len.to_ne_bytes());
        message
    }

    #[test]
    fn a_netlink_answer_gives_the_interface() {
        let answer = |bytes: &[u8]| read(netlink::answer(bytes, 7));
        let five = 5_u32.to_ne_bytes();
        let route = netlink_message(24, 7, &[(1, &[192, 0, 2, 53]), (9, &[1]), (4, &five)]);
        assert_eq!(answer(&route), Some(Ok(5)));

        // Not ours, or of another kind. Ours can come behind it.
        let other = netlink_message(24, 8, &[(9, &[1]), (4, &9_u32.to_ne_bytes())]);
        let done = netlink_message(3, 7, &[]);
        assert_eq!(answer(&other), None);
        assert_eq!(answer(&done), None);
        assert_eq!(answer(&[other, done, route.clone()].concat()), Some(Ok(5)));

        // No interface, the number 0, and an attribute that is too short for a number.
        let none = [(1, &[192, 0, 2, 53][..])];
        assert_eq!(answer(&netlink_message(24, 7, &none)), Some(Err(None)));
        let zero = [(4, &[0; 4][..])];
        assert_eq!(answer(&netlink_message(24, 7, &zero)), Some(Err(None)));
        let short = [(4, &[5, 0][..])];
        assert_eq!(answer(&netlink_message(24, 7, &short)), Some(Err(None)));

        // An error, and one with a number that is none.
        let error = |code: i32| {
            let mut message = netlink_message(2, 7, &[]);
            put(&mut message, 16, &code.to_ne_bytes());
            answer(&message)
        };
        assert_eq!(error(-101), Some(Err(Some(101))));
        for code in [0, 1, i32::MIN] {
            assert_eq!(error(code), Some(Err(None)), "{code}");
        }

        // Cut off at every byte, and with every length in the header and in the first attribute.
        for len in 0..route.len() {
            assert_eq!(answer(&route[..len]), None, "{len}");
        }
        for len in 0..=u8::MAX {
            for at in [0, 28] {
                let mut wrong = route.clone();
                wrong[at] = len;
                let found = answer(&wrong);
                assert!(
                    matches!(found, None | Some(Ok(5) | Err(None))),
                    "{at} {len} {found:?}"
                );
            }
        }
    }

    /// The bytes that count of a `struct rt_msghdr`, and an address that does not.
    fn routing_message(kind: u8, process: u32, sequence: u32, index: u16, error: i32) -> Vec<u8> {
        let mut message = vec![0; 108];
        put(&mut message, 0, &108_u16.to_ne_bytes());
        put(&mut message, 2, &[5, kind]);
        put(&mut message, 4, &index.to_ne_bytes());
        // Up, host, done.
        put(&mut message, 8, &0x45_u32.to_ne_bytes());
        put(&mut message, 16, &process.to_ne_bytes());
        put(&mut message, 20, &sequence.to_ne_bytes());
        put(&mut message, 24, &error.to_ne_bytes());
        message
    }

    #[test]
    fn a_routing_answer_gives_the_interface() {
        let answer = |bytes: &[u8]| read(routing::answer(bytes, 9, 7));
        let route = routing_message(4, 9, 7, 5, 0);
        assert_eq!(answer(&route), Some(Ok(5)));
        assert_eq!(answer(&routing_message(4, 9, 7, 0, 0)), Some(Err(None)));
        assert_eq!(answer(&routing_message(4, 9, 7, 5, 3)), Some(Err(Some(3))));

        // Of another process, to another question, a change of a route, and another version.
        assert_eq!(answer(&routing_message(4, 8, 7, 5, 0)), None);
        assert_eq!(answer(&routing_message(4, 9, 8, 5, 0)), None);
        assert_eq!(answer(&routing_message(1, 9, 7, 5, 0)), None);
        let mut other = route.clone();
        other[2] = 6;
        assert_eq!(answer(&other), None);

        // The flags. The kernel names an interface with each of them.
        for (flags, carries) in [
            (0x1, true),
            (0x0, false),
            (0x44, false),
            // Reject, alone and on a neighbour that did not answer.
            (0x9, false),
            (0x409, true),
            (0x408, false),
            (0x401, true),
            // Blackhole.
            (0x1001, false),
            (0x1401, false),
            (0x1409, false),
        ] {
            let mut message = route.clone();
            put(&mut message, 8, &u32::to_ne_bytes(flags));
            let expected = if carries { Ok(5) } else { Err(None) };
            assert_eq!(answer(&message), Some(expected), "{flags:#x}");
        }

        for len in 0..route.len() {
            assert_eq!(answer(&route[..len]), None, "{len}");
        }
        for len in 0..=u16::MAX {
            let mut wrong = route.clone();
            put(&mut wrong, 0, &len.to_ne_bytes());
            let whole = (92..=108).contains(&len);
            assert_eq!(answer(&wrong), whole.then_some(Ok(5)), "{len}");
        }
    }

    /// The kernel of this host, without root rights.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn the_route_to_a_loopback_address_leads_to_the_loopback_interface() {
        let name = if cfg!(target_os = "macos") {
            c"lo0"
        } else {
            c"lo"
        };
        // SAFETY: `name` is a valid NUL-terminated C string.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        assert_ne!(index, 0);
        let mut servers: Vec<SocketAddr> = vec!["127.0.0.1:53".parse().unwrap()];
        // A host can have no IPv6.
        if std::net::UdpSocket::bind("[::1]:0").is_ok() {
            servers.push("[::1]:53".parse().unwrap());
            // Without the number, there is no route to it or one out of another interface.
            if cfg!(target_os = "macos") {
                servers.push(format!("[fe80::1%{index}]:53").parse().unwrap());
            }
        }
        // Some at the same time: each gets its own answer, also on macOS, where every socket gets all. Not
        // more of them: `route get` of another program waits for ever if so many answers push out its own.
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for &to in &servers {
                        for protocol in [RouteProtocol::Udp, RouteProtocol::Tcp] {
                            let found = interface_of_route(to, protocol).unwrap();
                            assert_eq!(found.get(), index, "{to}");
                        }
                    }
                });
            }
        });
    }
}

//! Shares the node's addresses between the kernel and the netstack in TUN mode.
//!
//! The kernel has the addresses, and the netstack has the sockets of this process
//! ([`Channel`](netstack::netcore::Channel)). A packet from a peer to one of the addresses goes to
//! the netstack only when the netstack has an endpoint for it. All others are the kernel's (Go
//! v1.106.0 `wgengine/netstack/netstack.go:1375-1413`, `CheckLocalTransportEndpoints`).
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, PoisonError, RwLock},
};

use netstack::netcore::{
    Endpoint, EndpointChange,
    smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket},
};
use tokio::sync::mpsc;
use ts_packet::PacketMut;

/// The open endpoints of the netstack and the addresses they are reachable at.
#[derive(Clone, Default)]
pub struct TunEndpoints(Arc<RwLock<Table>>);

#[derive(Default)]
struct Table {
    /// The node's own addresses. A packet to any other address is never for an endpoint, not even
    /// for one that is bound to all addresses: it can be for a subnet behind this node.
    addresses: Vec<IpAddr>,
    /// How often each endpoint is open.
    open: BTreeMap<Endpoint, usize>,
}

impl TunEndpoints {
    pub(crate) fn set_addresses(&self, addresses: Vec<IpAddr>) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .addresses = addresses;
    }

    pub(crate) fn change(&self, endpoint: Endpoint, change: EndpointChange) {
        let open = &mut self.0.write().unwrap_or_else(PoisonError::into_inner).open;
        match change {
            EndpointChange::Opened => *open.entry(endpoint).or_default() += 1,
            EndpointChange::Closed => {
                if let Some(count) = open.get_mut(&endpoint) {
                    *count -= 1;
                    if *count == 0 {
                        open.remove(&endpoint);
                    }
                }
            }
        }
    }
}

impl Table {
    fn takes(&self, packet: &[u8]) -> bool {
        let Some((protocol, src, dst)) = five_tuple(packet) else {
            return false;
        };
        if !self.addresses.contains(&dst.ip()) {
            return false;
        }
        let port = dst.port();
        let is_open = |endpoint| self.open.contains_key(&endpoint);
        match protocol {
            Protocol::Tcp => {
                is_open(Endpoint::TcpFlow {
                    local: dst,
                    remote: src,
                }) || [Some(dst.ip()), None]
                    .into_iter()
                    .any(|addr| is_open(Endpoint::TcpListener { addr, port }))
            }
            Protocol::Udp => [Some(dst.ip()), None]
                .into_iter()
                .any(|addr| is_open(Endpoint::Udp { addr, port })),
        }
    }
}

enum Protocol {
    Tcp,
    Udp,
}

/// The protocol, source and destination of a whole TCP or UDP packet. `None` for everything else.
/// A fragment and a packet with IPv6 extension headers are for the kernel, which can put them
/// together.
fn five_tuple(packet: &[u8]) -> Option<(Protocol, SocketAddr, SocketAddr)> {
    let (src, dst, protocol, payload): (IpAddr, IpAddr, _, _) = match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if ip.more_frags() || ip.frag_offset() != 0 {
                return None;
            }
            let (src, dst) = (ip.src_addr().into(), ip.dst_addr().into());
            (src, dst, ip.next_header(), ip.payload())
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            let (src, dst) = (ip.src_addr().into(), ip.dst_addr().into());
            (src, dst, ip.next_header(), ip.payload())
        }
        _ => return None,
    };
    let (protocol, src_port, dst_port) = match protocol {
        IpProtocol::Tcp => {
            let tcp = TcpPacket::new_checked(payload).ok()?;
            (Protocol::Tcp, tcp.src_port(), tcp.dst_port())
        }
        IpProtocol::Udp => {
            let udp = UdpPacket::new_checked(payload).ok()?;
            (Protocol::Udp, udp.src_port(), udp.dst_port())
        }
        _ => return None,
    };
    let (src, dst) = ((src, src_port).into(), (dst, dst_port).into());
    Some((protocol, src, dst))
}

/// Takes the netstack's packets out of the packets for the TUN device.
pub struct ToNetstack {
    pub(crate) endpoints: TunEndpoints,
    pub(crate) queue: mpsc::UnboundedSender<Vec<PacketMut>>,
}

impl ToNetstack {
    /// Give the netstack its share of `packets`, and return the rest, for the device.
    ///
    /// `packets` must be what the dataplane delivers to this node: decrypted, with a source that
    /// belongs to the peer, and admitted by the packet filter.
    pub(crate) fn divert(&self, packets: Vec<PacketMut>) -> Vec<PacketMut> {
        let (own, device): (Vec<_>, Vec<_>) = {
            let table = self
                .endpoints
                .0
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if table.open.is_empty() {
                return packets;
            }
            packets.into_iter().partition(|p| table.takes(p.as_ref()))
        };
        // Without a netstack the runtime is on its way down. Its packets are not the kernel's.
        if !own.is_empty() && self.queue.send(own).is_err() {
            tracing::debug!("the netstack is gone; dropping its packets");
        }
        device
    }
}

#[cfg(all(test, feature = "tun"))]
mod tests {
    use etherparse::PacketBuilder;

    use super::*;

    const OWN: &str = "100.64.0.1";
    const OWN_V6: &str = "fd7a:115c:a1e0::1";
    const PEER: &str = "100.64.0.2:4000";
    const PEER_V6: &str = "[fd7a:115c:a1e0::2]:4000";

    fn addr(ip: &str) -> IpAddr {
        ip.parse().unwrap()
    }

    fn packet(protocol: Protocol, src: &str, dst: (&str, u16)) -> Vec<u8> {
        let src: SocketAddr = src.parse().unwrap();
        let builder = match (src.ip(), addr(dst.0)) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                PacketBuilder::ipv6(src.octets(), dst.octets(), 64)
            }
            _ => panic!("one family"),
        };
        let mut packet = Vec::new();
        match protocol {
            Protocol::Tcp => builder
                .tcp(src.port(), dst.1, 1, 1024)
                .write(&mut packet, b"data"),
            Protocol::Udp => builder.udp(src.port(), dst.1).write(&mut packet, b"data"),
        }
        .unwrap();
        packet
    }

    fn tcp(dst: (&str, u16)) -> Vec<u8> {
        packet(Protocol::Tcp, PEER, dst)
    }

    fn udp(dst: (&str, u16)) -> Vec<u8> {
        packet(Protocol::Udp, PEER, dst)
    }

    struct Tun {
        to_netstack: ToNetstack,
        netstack: mpsc::UnboundedReceiver<Vec<PacketMut>>,
    }

    impl Tun {
        fn new(open: &[Endpoint]) -> Self {
            let endpoints = TunEndpoints::default();
            endpoints.set_addresses(vec![addr(OWN), addr(OWN_V6)]);
            for &endpoint in open {
                endpoints.change(endpoint, EndpointChange::Opened);
            }
            let (queue, netstack) = mpsc::unbounded_channel();
            let to_netstack = ToNetstack { endpoints, queue };
            Self {
                to_netstack,
                netstack,
            }
        }

        /// Whether the netstack gets `packet`. The device gets it otherwise, and never both.
        fn takes(&mut self, packet: &[u8]) -> bool {
            let device = self.to_netstack.divert(vec![PacketMut::from(packet)]);
            let own = self.netstack.try_recv().unwrap_or_default();
            assert_eq!(device.len() + own.len(), 1, "one of them gets the packet");
            assert_eq!(device.first().or(own.first()).unwrap().as_ref(), packet);
            !own.is_empty()
        }
    }

    fn listener(addr: Option<IpAddr>, port: u16) -> Endpoint {
        Endpoint::TcpListener { addr, port }
    }

    #[test]
    fn a_listener_takes_only_its_protocol_port_and_address() {
        let mut tun = Tun::new(&[listener(Some(addr(OWN)), 80)]);
        assert!(tun.takes(&tcp((OWN, 80))));
        assert!(!tun.takes(&tcp((OWN, 81))));
        assert!(!tun.takes(&udp((OWN, 80))));
        assert!(!tun.takes(&packet(Protocol::Tcp, PEER_V6, (OWN_V6, 80))));

        let bound = Endpoint::Udp {
            addr: Some(addr(OWN)),
            port: 53,
        };
        let mut tun = Tun::new(&[bound]);
        assert!(tun.takes(&udp((OWN, 53))));
        assert!(!tun.takes(&udp((OWN, 54))));
        assert!(!tun.takes(&tcp((OWN, 53))));
        assert!(!tun.takes(&packet(Protocol::Udp, PEER_V6, (OWN_V6, 53))));
    }

    /// Bound to all addresses means all of the node's. A subnet behind the node, the MagicDNS
    /// address and the addresses of other interfaces stay with the kernel.
    #[test]
    fn a_wildcard_takes_only_the_nodes_addresses() {
        let any_udp = Endpoint::Udp {
            addr: None,
            port: 80,
        };
        let mut tun = Tun::new(&[listener(None, 80), any_udp]);
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            let is_tcp = matches!(protocol, Protocol::Tcp);
            let to = |src, dst| {
                let protocol = if is_tcp { Protocol::Tcp } else { Protocol::Udp };
                packet(protocol, src, (dst, 80))
            };
            assert!(tun.takes(&to(PEER, OWN)));
            assert!(tun.takes(&to(PEER_V6, OWN_V6)));
            for other in ["192.168.1.10", "100.100.100.100", "100.64.0.3"] {
                assert!(!tun.takes(&to(PEER, other)), "{other}");
            }
            assert!(!tun.takes(&to(PEER_V6, "fd7a:115c:a1e0::53")));
        }
        // Without an address of its own the node takes nothing.
        tun.to_netstack.endpoints.set_addresses(vec![]);
        assert!(!tun.takes(&tcp((OWN, 80))));
    }

    /// The replies to a dial come back to the netstack. Another peer that uses the same local port
    /// talks to the kernel.
    #[test]
    fn a_connection_takes_only_its_own_peer() {
        let flow = Endpoint::TcpFlow {
            local: (addr(OWN), 50000).into(),
            remote: PEER.parse().unwrap(),
        };
        let mut tun = Tun::new(&[flow]);
        assert!(tun.takes(&tcp((OWN, 50000))));
        for src in ["100.64.0.2:4001", "100.64.0.3:4000"] {
            assert!(
                !tun.takes(&packet(Protocol::Tcp, src, (OWN, 50000))),
                "{src}"
            );
        }
    }

    #[test]
    fn a_closed_endpoint_gives_its_port_back() {
        let endpoint = listener(None, 80);
        // Open twice, as when a port is used again while its old socket still closes.
        let mut tun = Tun::new(&[endpoint, endpoint]);
        let close = |tun: &Tun| {
            let endpoints = &tun.to_netstack.endpoints;
            endpoints.change(endpoint, EndpointChange::Closed);
        };
        close(&tun);
        assert!(tun.takes(&tcp((OWN, 80))));
        close(&tun);
        assert!(!tun.takes(&tcp((OWN, 80))));
    }

    /// Only a whole packet says which port it is for.
    #[test]
    fn what_is_not_a_whole_tcp_or_udp_packet_goes_to_the_kernel() {
        let any_udp = Endpoint::Udp {
            addr: None,
            port: 80,
        };
        let mut tun = Tun::new(&[listener(None, 80), any_udp]);
        let whole = udp((OWN, 80));
        for (byte, value) in [(6, 0x20), (7, 1)] {
            let mut fragment = whole.clone();
            fragment[byte] = value;
            assert!(!tun.takes(&fragment), "fragment byte {byte}");
        }
        assert!(!tun.takes(&whole[..22]), "cut off");
        let mut icmp = Vec::new();
        let (src, dst) = ([100, 64, 0, 2], [100, 64, 0, 1]);
        PacketBuilder::ipv4(src, dst, 64)
            .icmpv4_echo_request(1, 80)
            .write(&mut icmp, b"ping")
            .unwrap();
        assert!(!tun.takes(&icmp));
        assert!(tun.takes(&whole));
    }

    /// A packet of the netstack never reaches the kernel, also when the netstack is gone: a host
    /// socket on the same port would get the middle of someone else's connection.
    #[test]
    fn without_a_netstack_its_packets_are_dropped() {
        let Tun {
            to_netstack,
            netstack,
        } = Tun::new(&[listener(None, 80)]);
        drop(netstack);
        let packets = [tcp((OWN, 80)), tcp((OWN, 81))];
        let device = to_netstack.divert(packets.iter().map(|p| PacketMut::from(&p[..])).collect());
        assert_eq!(device.len(), 1);
        assert_eq!(device[0].as_ref(), packets[1]);
    }
}

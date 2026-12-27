//! Shares the node's addresses between the kernel and the netstack in TUN mode.
//!
//! The kernel has the addresses, and the netstack has the sockets of this process
//! ([`Channel`](netstack::netcore::Channel)). A packet from a peer to one of the addresses goes to
//! the netstack only when the netstack has an endpoint for it. All others are the kernel's (Go
//! v1.106.0 `wgengine/netstack/netstack.go:1375-1413`, `CheckLocalTransportEndpoints`).
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock, PoisonError, RwLock},
};

use netstack::netcore::{
    Endpoint, EndpointChange,
    smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet},
};
use ts_dataplane::packet_queue;
use ts_packet::PacketMut;

/// The open endpoints of the netstack and the addresses they are reachable at.
#[derive(Clone, Default)]
pub struct TunEndpoints(Arc<RwLock<Table>>);

#[derive(Default)]
struct Table {
    /// The addresses that the node has or had. A packet to any other address is never for an
    /// endpoint, not even for one that is bound to all addresses: it can be for a subnet behind this
    /// node.
    addresses: Vec<IpAddr>,
    /// How often each endpoint is open.
    open: BTreeMap<Endpoint, usize>,
}

impl TunEndpoints {
    /// Take the packets to these addresses of the node too. An address stays after control assigns
    /// another: the interface can still have it, and packets to it can still be on their way.
    pub(crate) fn add_addresses(&self, new: impl IntoIterator<Item = IpAddr>) {
        let addresses = &mut self
            .0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .addresses;
        for address in new {
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn addresses(&self) -> Vec<IpAddr> {
        self.0.read().unwrap().addresses.clone()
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

/// Who gets a packet.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Receiver {
    Netstack,
    Kernel,
    Nobody,
}

impl Table {
    fn receiver(&self, packet: &[u8]) -> Receiver {
        let Some(start) = Start::of(packet) else {
            return Receiver::Kernel;
        };
        if !self.addresses.contains(&start.dst) {
            return Receiver::Kernel;
        }
        let Some((protocol, src_port, port)) = start.ports else {
            return Receiver::Nobody;
        };
        let dst = SocketAddr::new(start.dst, port);
        let is_open = |endpoint| self.open.contains_key(&endpoint);
        let is_taken = match protocol {
            Protocol::Tcp => {
                is_open(Endpoint::TcpFlow {
                    local: dst,
                    remote: (start.src, src_port).into(),
                }) || [Some(dst.ip()), None]
                    .into_iter()
                    .any(|addr| is_open(Endpoint::TcpListener { addr, port }))
            }
            Protocol::Udp => [Some(dst.ip()), None]
                .into_iter()
                .any(|addr| is_open(Endpoint::Udp { addr, port })),
        };
        match (is_taken, start.is_plain) {
            (false, _) => Receiver::Kernel,
            (true, true) => Receiver::Netstack,
            (true, false) => Receiver::Nobody,
        }
    }
}

#[derive(Clone, Copy)]
enum Protocol {
    Tcp,
    Udp,
}

/// A packet with the start of a TCP segment or UDP datagram: a whole one or the first fragment.
struct Start {
    src: IpAddr,
    dst: IpAddr,
    /// The source and the destination port. `None` when the packet ends before them.
    ports: Option<(Protocol, u16, u16)>,
    /// Neither a fragment nor a packet with IPv6 extension headers. The netstack reads no others.
    is_plain: bool,
}

impl Start {
    /// `None` for all other packets, later fragments among them. They do not say which port they
    /// are for, and the kernel can do nothing with them unless it has the first one.
    fn of(packet: &[u8]) -> Option<Self> {
        let (src, dst, mut protocol, mut payload, mut is_plain): (IpAddr, IpAddr, _, _, _) =
            match packet.first()? >> 4 {
                4 => {
                    let ip = Ipv4Packet::new_checked(packet).ok()?;
                    if ip.frag_offset() != 0 {
                        return None;
                    }
                    let (src, dst) = (ip.src_addr().into(), ip.dst_addr().into());
                    (src, dst, ip.next_header(), ip.payload(), !ip.more_frags())
                }
                6 => {
                    let ip = Ipv6Packet::new_checked(packet).ok()?;
                    let (src, dst) = (ip.src_addr().into(), ip.dst_addr().into());
                    (src, dst, ip.next_header(), ip.payload(), true)
                }
                _ => return None,
            };
        let ports = loop {
            let len = match protocol {
                IpProtocol::Tcp | IpProtocol::Udp => {
                    // Not from a checked header: the rest of it can be in the next fragment.
                    break payload.first_chunk().map(|&[a, b, c, d]| {
                        let protocol = match protocol {
                            IpProtocol::Tcp => Protocol::Tcp,
                            _ => Protocol::Udp,
                        };
                        let (src, dst) = ([a, b], [c, d]);
                        (protocol, u16::from_be_bytes(src), u16::from_be_bytes(dst))
                    });
                }
                IpProtocol::Ipv6Frag if dst.is_ipv6() => 8,
                IpProtocol::HopByHop | IpProtocol::Ipv6Route | IpProtocol::Ipv6Opts
                    if dst.is_ipv6() =>
                {
                    8 * (1 + payload.get(1).copied().map_or(0, usize::from))
                }
                _ => return None,
            };
            is_plain = false;
            let Some((header, rest)) = payload.split_at_checked(len) else {
                break None;
            };
            if protocol == IpProtocol::Ipv6Frag && (header[2] != 0 || header[3] >> 3 != 0) {
                return None;
            }
            protocol = header[0].into();
            payload = rest;
        };
        Some(Self {
            src,
            dst,
            ports,
            is_plain,
        })
    }
}

/// Packets dropped because the netstack beside a TUN device did not take the ones before them.
fn metric_netstack_queue_full_dropped() -> &'static ts_metrics::Metric {
    static M: OnceLock<&'static ts_metrics::Metric> = OnceLock::new();
    M.get_or_init(|| ts_metrics::Metric::new_counter("tun_netstack_queue_full_dropped_packets"))
}

/// Takes the netstack's packets out of the packets for the TUN device.
pub struct ToNetstack {
    pub(crate) endpoints: TunEndpoints,
    pub(crate) queue: packet_queue::Sender<Vec<PacketMut>>,
}

impl ToNetstack {
    /// Give the netstack its share of `packets`, and return the rest, for the device.
    ///
    /// The netstack reads no fragments. The first one of a packet for an endpoint is dropped: the
    /// kernel would put the packet together and give it to a program of the host on the same port.
    ///
    /// `packets` must be what the dataplane delivers to this node: decrypted, with a source that
    /// belongs to the peer, and admitted by the packet filter.
    ///
    /// A packet for the netstack is dropped while the netstack's queue is full. The device's packets
    /// do not wait for that.
    pub(crate) fn divert(&self, mut packets: Vec<PacketMut>) -> Vec<PacketMut> {
        let own: Vec<_> = {
            let table = self
                .endpoints
                .0
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if table.open.is_empty() {
                return packets;
            }
            let mut own = Vec::new();
            packets = packets
                .into_iter()
                .filter_map(|packet| match table.receiver(packet.as_ref()) {
                    Receiver::Kernel => Some(packet),
                    Receiver::Netstack => {
                        own.push(packet);
                        None
                    }
                    Receiver::Nobody => {
                        tracing::debug!("dropping a fragment for a socket of this process");
                        None
                    }
                })
                .collect();
            own
        };
        // Without a netstack the runtime is on its way down. Its packets are not the kernel's.
        if !own.is_empty() {
            match self.queue.try_send(own) {
                Ok(0) => {}
                Ok(dropped) => {
                    metric_netstack_queue_full_dropped().add(dropped as i64);
                    tracing::trace!(dropped, "the netstack's queue is full; dropped packets");
                }
                Err(_) => tracing::debug!("the netstack is gone; dropping its packets"),
            }
        }
        packets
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
        netstack: packet_queue::Receiver<Vec<PacketMut>>,
    }

    impl Tun {
        fn new(open: &[Endpoint]) -> Self {
            let endpoints = TunEndpoints::default();
            endpoints.add_addresses([addr(OWN), addr(OWN_V6)]);
            for &endpoint in open {
                endpoints.change(endpoint, EndpointChange::Opened);
            }
            let (queue, netstack) = crate::dataplane::overlay_queue();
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

        /// Whether neither of them gets `packet`.
        fn drops(&mut self, packet: &[u8]) -> bool {
            let device = self.to_netstack.divert(vec![PacketMut::from(packet)]);
            device.is_empty() && self.netstack.try_recv().is_err()
        }
    }

    fn listener(addr: Option<IpAddr>, port: u16) -> Endpoint {
        Endpoint::TcpListener { addr, port }
    }

    /// A netstack that takes nothing holds a limited number of packets, and the device still gets all
    /// of its own.
    #[test]
    fn a_stalled_netstack_does_not_hold_up_the_device() {
        use ts_dataplane::{async_tokio::OVERLAY_OUTPUT_BYTES, packet_queue::MIN_PACKET_COST};

        let mut tun = Tun::new(&[listener(None, 80)]);
        let limit = OVERLAY_OUTPUT_BYTES / MIN_PACKET_COST;
        let (own, other) = (tcp((OWN, 80)), tcp((OWN, 81)));
        let dropped = metric_netstack_queue_full_dropped();
        let before = dropped.value();
        for _ in 0..limit + 100 {
            let batch = [&own, &other].map(|p| PacketMut::from(&p[..]));
            let device = tun.to_netstack.divert(batch.into());
            assert_eq!(device, [PacketMut::from(&other[..])]);
        }
        let held = std::iter::from_fn(|| tun.netstack.try_recv().ok());
        assert_eq!(held.count(), limit);
        assert_eq!(dropped.value(), before + 100);
        assert!(tun.takes(&own));
        assert_eq!(dropped.value(), before + 100, "there is room again");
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

    /// `packet` with an IPv6 extension header of 8 bytes, of the given type.
    fn extended(mut packet: Vec<u8>, header: u8, body: [u8; 7]) -> Vec<u8> {
        let next = std::mem::replace(&mut packet[6], header);
        packet[5] += 8;
        packet.splice(40..40, [next].into_iter().chain(body));
        packet
    }

    /// A fragment of `packet` at `offset` (in blocks of 8 bytes), with `more` to follow or not.
    fn fragment(mut packet: Vec<u8>, offset: u8, more: bool) -> Vec<u8> {
        if packet[0] >> 4 == 6 {
            let offset = offset << 3 | u8::from(more);
            return extended(packet, FRAGMENT, [0, 0, offset, 0, 0, 0, 7]);
        }
        packet[6] = if more { 0x20 } else { 0 };
        packet[7] = offset;
        packet
    }

    const FRAGMENT: u8 = 44;
    const DESTINATION_OPTIONS: u8 = 60;
    /// Padding, as the body of a header with options.
    const PADDING: [u8; 7] = [0, 1, 4, 0, 0, 0, 0];

    /// Port 80 of every protocol, and a dial from port 50000 to [`PEER`] and [`PEER_V6`].
    fn busy() -> Tun {
        let flow = |local, remote: &str| Endpoint::TcpFlow {
            local: (addr(local), 50000).into(),
            remote: remote.parse().unwrap(),
        };
        let any_udp = Endpoint::Udp {
            addr: None,
            port: 80,
        };
        let flows = [flow(OWN, PEER), flow(OWN_V6, PEER_V6)];
        Tun::new(&[listener(None, 80), any_udp, flows[0], flows[1]])
    }

    /// The kernel would put the fragments together and give them to a program of the host on the
    /// same port. Without the first one it has nothing to put together, so the others may pass.
    #[test]
    fn the_first_fragment_for_an_endpoint_goes_nowhere() {
        let mut tun = busy();
        for (src, own, other) in [
            (PEER, OWN, "192.168.1.10"),
            (PEER_V6, OWN_V6, "fd7a:115c:a1e0::53"),
        ] {
            let tcp = |dst| packet(Protocol::Tcp, src, dst);
            let udp = |dst| packet(Protocol::Udp, src, dst);
            // TCP options, and a datagram, that go on in the next fragment.
            let mut options = tcp((own, 80));
            let header = options.len() - 24;
            options[header + 12] = 0xf0;
            let mut long = udp((own, 80));
            let length = long.len() - 12 + 4;
            long[length] = 0x20;
            for whole in [tcp((own, 80)), tcp((own, 50000)), udp((own, 80))] {
                assert!(tun.takes(&whole));
            }
            for first in [tcp((own, 80)), tcp((own, 50000)), options, long] {
                assert!(tun.drops(&fragment(first.clone(), 0, true)), "{own}");
                assert!(!tun.takes(&fragment(first, 10, true)), "a later one");
            }
            for others in [tcp((own, 81)), udp((own, 81)), tcp((other, 80))] {
                assert!(!tun.takes(&fragment(others, 0, true)), "{own}");
            }
            // Too short for the ports.
            let mut short = tcp((own, 81));
            short.truncate(header + 2);
            let total = short.len() as u8;
            if own == OWN {
                short[3] = total;
            } else {
                short[5] = total - 40;
            }
            assert!(tun.drops(&fragment(short, 0, true)));
        }
        // IPv6 also has a fragment that is the whole packet.
        let whole = packet(Protocol::Tcp, PEER_V6, (OWN_V6, 80));
        assert!(tun.drops(&fragment(whole, 0, false)));
    }

    /// The kernel steps over the extension headers of IPv6, so they do not hide a port.
    #[test]
    fn extension_headers_do_not_hide_an_endpoint() {
        let mut tun = busy();
        let to = |port| packet(Protocol::Udp, PEER_V6, (OWN_V6, port));
        for header in [0, 43, DESTINATION_OPTIONS] {
            assert!(tun.drops(&extended(to(80), header, PADDING)), "{header}");
            assert!(!tun.takes(&extended(to(81), header, PADDING)), "{header}");
        }
        let nested = extended(to(80), DESTINATION_OPTIONS, PADDING);
        assert!(tun.drops(&fragment(nested, 0, true)));
        // The ports are in the next fragment.
        let mut cut_off = extended(to(81), DESTINATION_OPTIONS, PADDING);
        cut_off.truncate(48);
        cut_off[5] = 8;
        assert!(tun.drops(&fragment(cut_off, 0, true)));
    }

    /// Linux takes the length 0 for a datagram as long as the packet.
    #[test]
    fn a_wrong_length_does_not_hide_an_endpoint() {
        let mut datagram = packet(Protocol::Udp, PEER_V6, (OWN_V6, 80));
        datagram[44..46].fill(0);
        assert!(busy().takes(&datagram));
    }

    #[test]
    fn what_is_not_tcp_or_udp_goes_to_the_kernel() {
        let mut tun = busy();
        assert!(!tun.takes(&udp((OWN, 80))[..22]), "cut off");
        let mut icmp = Vec::new();
        let (src, dst) = ([100, 64, 0, 2], [100, 64, 0, 1]);
        PacketBuilder::ipv4(src, dst, 64)
            .icmpv4_echo_request(1, 80)
            .write(&mut icmp, b"ping")
            .unwrap();
        assert!(!tun.takes(&icmp));
        assert!(!tun.takes(&fragment(icmp, 0, true)));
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

//! Jailed peers (Go `Node.IsJailed`), over real tunnels: a node with two peers, whose packet
//! filter admits everything, so only the jail can refuse a packet.

use std::net::{IpAddr, SocketAddr};

use ts_packet::tsmp::{RejectReason, TailscaleRejectedHeader};

use super::*;

const TCP: u8 = 6;
const UDP: u8 = 17;

/// The node under test and, at the index `peer - 1`, its two peers.
pub(super) struct Net {
    pub(super) node: DataPlane,
    pub(super) peers: [DataPlane; 2],
}

/// The jailed peer and an ordinary one, as the node knows them.
pub(super) const JAILED: PeerId = PeerId(1);
pub(super) const ORDINARY: PeerId = PeerId(2);

/// The IPv4 and the IPv6 address of the node, of each peer, of a host in a subnet that the node
/// routes, and of a host on the internet.
pub(super) fn node_ips() -> [IpAddr; 2] {
    ["100.64.0.10", "fd7a:115c:a1e0::10"].map(|ip| ip.parse().unwrap())
}
pub(super) fn peer_ips(peer: PeerId) -> [IpAddr; 2] {
    [
        format!("100.64.0.{}", peer.0),
        format!("fd7a:115c:a1e0::{}", peer.0),
    ]
    .map(|ip| ip.parse().unwrap())
}
pub(super) fn subnet_ips() -> [IpAddr; 2] {
    ["10.77.0.5", "fd00:77::5"].map(|ip| ip.parse().unwrap())
}
pub(super) fn internet_ips() -> [IpAddr; 2] {
    ["192.0.2.80", "2001:db8::80"].map(|ip| ip.parse().unwrap())
}

fn any() -> [ipnet::IpNet; 2] {
    ["0.0.0.0/0", "::/0"].map(|net| net.parse().unwrap())
}

impl Net {
    /// The node serves as a subnet router and an exit node, and its first peer is jailed.
    pub(super) fn new() -> Self {
        let keys: [_; 3] = std::array::from_fn(|_| NodeKeyPair::new());
        let [mut node, a, b] = keys.clone().map(DataPlane::new);
        let mut peers = [a, b];
        let config = |key: &NodeKeyPair| ts_tunnel::PeerConfig {
            key: key.public,
            psk: [0; 32].into(),
            persistent_keepalive_interval: None,
            hybrid: false,
        };
        for (i, peer) in peers.iter_mut().enumerate() {
            let id = i as u32 + 1;
            node.wireguard
                .upsert_peer(ts_tunnel::PeerId(id), config(&keys[i + 1]));
            node.ur_out.table.insert(PeerId(id), DIRECT);
            peer.wireguard
                .upsert_peer(ts_tunnel::PeerId(1), config(&keys[0]));
            peer.ur_out.table.insert(PeerId(1), DIRECT);
            let mut to_node = ts_bart::Table::default();
            for net in any() {
                to_node.insert(net, or::outbound::RouteAction::Wireguard(PeerId(1)));
            }
            peer.or_out.swap(to_node);
            // The peer takes every address from the node, or it would drop what the node tells it.
            let mut from_node = ts_bart::Table::default();
            for net in any() {
                from_node.insert(net, PeerId(1));
            }
            peer.src_filter_in = from_node.into();
        }
        let mut accept = ts_bart::Table::default();
        for net in any() {
            accept.insert(net, or::inbound::RouteAction::ToOverlay(0.into()));
        }
        node.or_in.swap(accept);
        node.packet_filter = Arc::new(AllowAll);
        node.jailed_peers = [JAILED].into();
        let mut net = Self { node, peers };
        net.route(&[JAILED, ORDINARY], None);
        net
    }

    /// Give the addresses of [`peer_ips`]`(i)` to `owners[i - 1]`, and everything else to `exit`.
    pub(super) fn route(&mut self, owners: &[PeerId], exit: Option<PeerId>) {
        let own = owners
            .iter()
            .zip(1..)
            .flat_map(|(&owner, i)| peer_ips(PeerId(i)).map(|ip| (ipnet::IpNet::from(ip), owner)));
        let exits = exit
            .into_iter()
            .flat_map(|exit| any().map(|net| (net, exit)));
        let (mut out, mut src) = (ts_bart::Table::default(), ts_bart::Table::default());
        for (net, peer) in own.chain(exits) {
            out.insert(net, or::outbound::RouteAction::Wireguard(peer));
            src.insert(net, peer);
        }
        self.node.or_out.swap(out);
        self.node.src_filter_in = src.into();
    }

    /// Send `packet` from `peer`: whether the node lets it in.
    pub(super) fn peer_sends(&mut self, peer: PeerId, packet: PacketMut) -> bool {
        let out = self.peers[peer.0 as usize - 1].process_outbound(vec![packet]);
        self.carry(peer, out.to_peers) == 1
    }

    /// Send `packet` from the node, which reaches `peer`.
    pub(super) fn node_sends(&mut self, peer: PeerId, packet: PacketMut) {
        let out = self.node.process_outbound(vec![packet]).to_peers;
        assert!(out.keys().all(|(_, to)| *to == peer) && !out.is_empty());
        let answer = self.peers[peer.0 as usize - 1].process_inbound(sealed(out));
        self.carry(peer, answer.to_peers);
    }

    /// Carry what `peer` sends to the node, and the answers, until both are quiet. Returns how many
    /// packets the node let in.
    fn carry(&mut self, peer: PeerId, mut to_node: Sealed) -> usize {
        let mut let_in = 0;
        while !to_node.is_empty() {
            let result = self.node.process_inbound_from(derp(peer), sealed(to_node));
            let_in += result.to_local.values().flatten().count();
            let to_peer = sealed(result.to_peers);
            to_node = self.peers[peer.0 as usize - 1]
                .process_inbound(to_peer)
                .to_peers;
        }
        let_in
    }

    /// Whether `peer` can open something to `dst`: TCP, UDP and ping, in this order.
    pub(super) fn opens(&mut self, peer: PeerId, src: IpAddr, dst: IpAddr, port: u16) -> [bool; 3] {
        let (src, dst) = (SocketAddr::new(src, port), SocketAddr::new(dst, 80));
        [tcp(src, dst, TCP_SYN), udp(src, dst), ping(src, dst, false)]
            .map(|packet| self.peer_sends(peer, packet))
    }
}

type Sealed = HashMap<(UnderlayTransportId, PeerId), Vec<PacketMut>>;

fn sealed(out: Sealed) -> Vec<PacketMut> {
    out.into_values().flatten().collect()
}

fn ip_packet(src: IpAddr, dst: IpAddr, proto: u8, payload: &[u8]) -> PacketMut {
    let packet = match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let mut packet = v4_packet(proto, 0, false, payload);
            packet[12..16].copy_from_slice(&src.octets());
            packet[16..20].copy_from_slice(&dst.octets());
            packet
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let mut packet = ipv6_packet(proto, payload);
            packet[8..24].copy_from_slice(&src.octets());
            packet[24..40].copy_from_slice(&dst.octets());
            packet
        }
        _ => panic!("one address family"),
    };
    packet.into()
}

pub(super) fn tcp(src: SocketAddr, dst: SocketAddr, flags: u8) -> PacketMut {
    let header = tcp_header(src.port(), dst.port(), flags);
    ip_packet(src.ip(), dst.ip(), TCP, &header)
}

pub(super) fn udp(src: SocketAddr, dst: SocketAddr) -> PacketMut {
    let mut datagram = vec![0; 8];
    datagram[..2].copy_from_slice(&src.port().to_be_bytes());
    datagram[2..4].copy_from_slice(&dst.port().to_be_bytes());
    datagram[5] = 8;
    ip_packet(src.ip(), dst.ip(), UDP, &datagram)
}

fn ping(src: SocketAddr, dst: SocketAddr, reply: bool) -> PacketMut {
    let (proto, kind) = match (src.is_ipv4(), reply) {
        (true, false) => (1, 8),
        (true, true) => (1, 0),
        (false, false) => (58, 128),
        (false, true) => (58, 129),
    };
    ip_packet(src.ip(), dst.ip(), proto, &icmp_header(kind, 0))
}

/// A jailed peer opens nothing to the node, to a subnet behind it or to the internet through it. An
/// ordinary peer beside it does.
#[test]
fn a_jailed_peer_opens_nothing_to_the_node_or_through_it() {
    let mut net = Net::new();
    let targets = [node_ips(), subnet_ips(), internet_ips()];
    for (port, dst) in (4000..).zip(targets.into_iter().flatten()) {
        for (peer, opens) in [(JAILED, false), (ORDINARY, true)] {
            let src = peer_ips(peer)[usize::from(dst.is_ipv6())];
            let got = net.opens(peer, src, dst, port);
            assert_eq!(got, [opens; 3], "TCP, UDP and ping from {src} to {dst}");
        }
    }
}

/// Send one packet of each kind from the node to `remote`, and return which answers from `peer` it
/// lets in: the SYN-ACK, later TCP data, the datagram and the ping reply.
pub(super) fn answers(net: &mut Net, peer: PeerId, remote: IpAddr, port: u16) -> [bool; 4] {
    let local = SocketAddr::new(node_ips()[usize::from(remote.is_ipv6())], port);
    let remote = SocketAddr::new(remote, 443);
    for packet in [
        tcp(local, remote, TCP_SYN),
        udp(local, remote),
        ping(local, remote, false),
    ] {
        net.node_sends(peer, packet);
    }
    [
        tcp(remote, local, TCP_SYN | TCP_ACK),
        tcp(remote, local, TCP_ACK),
        udp(remote, local),
        ping(remote, local, true),
    ]
    .map(|packet| net.peer_sends(peer, packet))
}

/// What the node opens to a jailed peer gets its answers, also when the peer is its exit node. That
/// gives the exit node no way in.
#[test]
fn answers_from_a_jailed_peer_and_through_a_jailed_exit_node_arrive() {
    let mut net = Net::new();
    net.route(&[JAILED, ORDINARY], Some(JAILED));
    let remotes = [
        (JAILED, peer_ips(JAILED)),
        (JAILED, internet_ips()),
        (ORDINARY, peer_ips(ORDINARY)),
    ];
    for (peer, ips) in remotes {
        for (ip, node) in ips.into_iter().zip(node_ips()) {
            assert_eq!(answers(&mut net, peer, ip, 5000), [true; 4], "{ip}");
            let opens = net.opens(peer, ip, node, 6000);
            assert_eq!(opens, [peer == ORDINARY; 3], "{ip}");
        }
    }
}

/// A change of the mark counts from the next packet. As in Go, open TCP connections go on. A
/// datagram gets in once the node has sent one on that flow since the change: the two filters do
/// not share what they remember.
#[test]
fn a_change_of_the_mark_reaches_open_flows() {
    for family in 0..2 {
        let mut net = Net::new();
        net.node.jailed_peers.clear();
        let at_peer = SocketAddr::new(peer_ips(JAILED)[family], 443);
        let at_node = SocketAddr::new(node_ips()[family], 5000);
        let (ip, node) = (at_peer.ip(), at_node.ip());
        let data = || tcp(at_peer, at_node, TCP_ACK);
        let answer = || udp(at_peer, at_node);

        assert_eq!(net.opens(JAILED, ip, node, 6000), [true; 3]);
        assert_eq!(answers(&mut net, JAILED, ip, 5000), [true; 4]);

        net.node.jailed_peers = [JAILED].into();
        assert_eq!(net.opens(JAILED, ip, node, 6000), [false; 3]);
        assert!(net.peer_sends(JAILED, data()), "an open connection goes on");
        assert!(!net.peer_sends(JAILED, answer()), "sent before the jail");
        net.node_sends(JAILED, udp(at_node, at_peer));
        assert!(net.peer_sends(JAILED, answer()), "sent since the jail");

        // Without the jail the packet filter decides again. One that has no rules shows what the
        // node remembers.
        net.node.jailed_peers.clear();
        assert_eq!(net.opens(JAILED, ip, node, 6000), [true; 3]);
        net.node.packet_filter = Arc::new(DenyAll);
        assert!(net.peer_sends(JAILED, data()));
        let later = SocketAddr::new(node, 5001);
        net.node.jailed_peers = [JAILED].into();
        net.node_sends(JAILED, udp(later, at_peer));
        net.node.jailed_peers.clear();
        assert!(!net.peer_sends(JAILED, udp(at_peer, later)));
        net.node_sends(JAILED, udp(later, at_peer));
        assert!(net.peer_sends(JAILED, udp(at_peer, later)));
    }
}

/// When two peers swap their addresses, the jailed one stays jailed and the other one stays free.
#[test]
fn the_mark_follows_the_peer_and_not_its_address() {
    let mut net = Net::new();
    net.route(&[ORDINARY, JAILED], None);
    for (family, node) in node_ips().into_iter().enumerate() {
        let (old, new) = (peer_ips(JAILED)[family], peer_ips(ORDINARY)[family]);
        assert_eq!(net.opens(JAILED, new, node, 6000), [false; 3]);
        assert_eq!(net.opens(ORDINARY, old, node, 6000), [true; 3]);
        assert_eq!(answers(&mut net, JAILED, new, 5000), [true; 4]);
        assert_eq!(answers(&mut net, ORDINARY, old, 5000), [true; 4]);
    }
}

/// The node tells a jailed peer that shields are up, and says nothing about its PeerAPI port: it
/// treats both as it does with `block_incoming` on.
#[test]
fn a_jailed_peer_is_told_that_shields_are_up() {
    let mut net = Net::new();
    net.node.peerapi_port = Some(8080);
    assert_eq!(refusals(&mut net), [(22, RejectReason::SHIELDS_UP)]);
}

/// What the node tells its first peer about the ports it refuses, of its PeerAPI port 8080 and 22.
pub(super) fn refusals(net: &mut Net) -> Vec<(u16, RejectReason)> {
    let log = record_from_peer(&mut net.peers[0]);
    let src = SocketAddr::new(peer_ips(JAILED)[0], 4000);
    for port in [8080, 22] {
        let dst = SocketAddr::new(node_ips()[0], port);
        assert!(!net.peer_sends(JAILED, tcp(src, dst, TCP_SYN)));
    }
    let log = log.lock().unwrap();
    log.iter()
        .filter_map(|(_, packet)| TailscaleRejectedHeader::parse(packet))
        .map(|reject| (reject.dst.port(), reject.reason))
        .collect()
}

fn sctp(src: SocketAddr, dst: SocketAddr) -> PacketMut {
    let mut hdr = [0u8; 12];
    hdr[..2].copy_from_slice(&src.port().to_be_bytes());
    hdr[2..4].copy_from_slice(&dst.port().to_be_bytes());
    ip_packet(src.ip(), dst.ip(), 132, &hdr)
}

/// A UDP or SCTP flow opened through one jailed exit node must not admit a matching datagram from a
/// different jailed peer after the exit route moves.
#[test]
fn a_jailed_flow_does_not_admit_a_reply_from_another_jailed_peer() {
    for family in 0..2 {
        let mut net = Net::new();
        net.node.jailed_peers = [JAILED, ORDINARY].into();
        net.route(&[JAILED, ORDINARY], Some(JAILED));

        let local = SocketAddr::new(node_ips()[family], 5100);
        let remote = SocketAddr::new(internet_ips()[family], 443);

        net.node_sends(JAILED, udp(local, remote));
        net.node_sends(JAILED, sctp(local, remote));
        assert!(
            net.peer_sends(JAILED, udp(remote, local)),
            "the peer the UDP flow was opened through gets its reply"
        );
        assert!(
            net.peer_sends(JAILED, sctp(remote, local)),
            "the peer the SCTP flow was opened through gets its reply"
        );

        net.route(&[JAILED, ORDINARY], Some(ORDINARY));
        assert!(
            !net.peer_sends(ORDINARY, udp(remote, local)),
            "another jailed peer must not ride a UDP flow opened through the first jailed peer"
        );
        assert!(
            !net.peer_sends(ORDINARY, sctp(remote, local)),
            "another jailed peer must not ride an SCTP flow opened through the first jailed peer"
        );
    }
}

/// Later IPv4 and IPv6 fragments from a jailed peer pass through, matching Go so fragmented
/// replies through a jailed exit node still arrive.
#[test]
fn later_fragments_from_a_jailed_peer_pass_like_go() {
    let mut net = Net::new();
    let v4_frag = |peer: PeerId| -> PacketMut {
        let mut p = v4_packet(UDP, MIN_FRAG_BLKS, false, &[0; 64]);
        let (IpAddr::V4(s), IpAddr::V4(d)) = (peer_ips(peer)[0], node_ips()[0]) else {
            panic!()
        };
        p[12..16].copy_from_slice(&s.octets());
        p[16..20].copy_from_slice(&d.octets());
        p.into()
    };
    let v6_frag = |peer: PeerId| -> PacketMut {
        let mut p = ipv6_fragment_packet(UDP, MIN_FRAG_BLKS, false, &[0; 64]);
        let (IpAddr::V6(s), IpAddr::V6(d)) = (peer_ips(peer)[1], node_ips()[1]) else {
            panic!()
        };
        p[8..24].copy_from_slice(&s.octets());
        p[24..40].copy_from_slice(&d.octets());
        p.into()
    };

    for peer in [JAILED, ORDINARY] {
        assert!(
            net.peer_sends(peer, v4_frag(peer)),
            "later IPv4 fragment from {peer:?} passes"
        );
        assert!(
            net.peer_sends(peer, v6_frag(peer)),
            "later IPv6 fragment from {peer:?} passes"
        );
    }
}

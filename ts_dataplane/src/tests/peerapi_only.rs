//! Peers outside tailnet lock (Go `Node.UnsignedPeerAPIOnly`), over real tunnels. The packet filter
//! admits everything, as one can that is older than the peer, so only the mark can refuse a packet.

use std::net::{IpAddr, SocketAddr};

use ts_packet::tsmp::RejectReason;

use super::{
    jailed::{
        JAILED as UNLOCKED, Net, ORDINARY, answers, internet_ips, node_ips, peer_ips, refusals,
        subnet_ips, tcp, udp,
    },
    *,
};

/// A node whose first peer is outside the lock.
fn net() -> Net {
    let mut net = Net::new();
    net.node.jailed_peers.clear();
    net.node.peerapi_only_peers = [UNLOCKED].into();
    net
}

/// The peer opens nothing to the node, to a subnet behind it or to the internet through it. An
/// ordinary peer beside it does.
#[test]
fn a_peer_outside_the_lock_opens_nothing_whatever_the_filter_says() {
    let mut net = net();
    let targets = [node_ips(), subnet_ips(), internet_ips()];
    for (port, dst) in (4000..).zip(targets.into_iter().flatten()) {
        for (peer, opens) in [(UNLOCKED, false), (ORDINARY, true)] {
            let src = peer_ips(peer)[usize::from(dst.is_ipv6())];
            let got = net.opens(peer, src, dst, port);
            assert_eq!(got, [opens; 3], "TCP, UDP and ping from {src} to {dst}");
        }
    }
}

/// What the node opens to the peer gets its answers. The mark counts from the next packet, in both
/// directions, and does not end a flow that the node opened before.
#[test]
fn the_mark_stops_what_the_peer_opens_and_not_the_answers() {
    for (family, node) in node_ips().into_iter().enumerate() {
        let mut net = net();
        let peer = peer_ips(UNLOCKED)[family];
        let answer = |port| udp(SocketAddr::new(peer, 443), SocketAddr::new(node, port));
        for (marked, port) in [(true, 5000), (false, 5001), (true, 5002)] {
            net.node.peerapi_only_peers.clear();
            if marked {
                net.node.peerapi_only_peers.insert(UNLOCKED);
            }
            assert_eq!(net.opens(UNLOCKED, peer, node, 6000), [!marked; 3]);
            assert_eq!(answers(&mut net, UNLOCKED, peer, port), [true; 4]);
            assert!(net.peer_sends(UNLOCKED, answer(5000)), "opened at first");
        }
    }
}

/// The peer is told why, as an ordinary peer is that the rules refuse. A peer that is jailed too is
/// treated as jailed.
#[test]
fn a_peer_outside_the_lock_is_told_why_it_is_refused() {
    for (shields_up, jailed, reason) in [
        (false, false, RejectReason::ACLS),
        (true, false, RejectReason::SHIELDS_UP),
        (false, true, RejectReason::SHIELDS_UP),
    ] {
        let mut net = net();
        if shields_up {
            net.node.packet_filter = Arc::new(ts_packetfilter::ShieldsUpFilter {
                inner: AllowAll,
                self_addrs: Vec::new(),
            });
        }
        if jailed {
            net.node.jailed_peers = [UNLOCKED].into();
        }
        net.node.peerapi_port = Some(8080);
        assert_eq!(refusals(&mut net), [(22, reason)]);
    }
}

/// A node with a PeerAPI, and the address of that.
fn net_with_peerapi() -> (Net, SocketAddr) {
    let mut net = net();
    net.node.peerapi_port = Some(8080);
    net.node.peerapi_addrs = node_ips().to_vec();
    (net, SocketAddr::new(node_ips()[0], 8080))
}

/// The peer opens this node's PeerAPI and nothing else, also on its port. What the node refuses
/// does not make the address known to the PeerAPI.
#[test]
fn a_peer_outside_the_lock_opens_only_the_peerapi() {
    let (mut net, peerapi) = net_with_peerapi();
    let from = SocketAddr::new(peer_ips(UNLOCKED)[0], 4000);
    let from_v6 = SocketAddr::new(peer_ips(UNLOCKED)[1], 4000);
    for refused in [
        udp(from, peerapi),
        tcp(from, SocketAddr::new(node_ips()[0], 8081), TCP_SYN),
        tcp(from, SocketAddr::new(subnet_ips()[0], 8080), TCP_SYN),
        tcp(from_v6, SocketAddr::new(node_ips()[1], 8080), TCP_SYN),
        // Other addresses of the node, where the PeerAPI does not answer.
        tcp(from, "100.64.0.99:8080".parse().unwrap(), TCP_SYN),
        tcp(
            from_v6,
            "[fd7a:115c:a1e0::99]:8080".parse().unwrap(),
            TCP_SYN,
        ),
    ] {
        assert!(!net.peer_sends(UNLOCKED, refused));
    }
    let syn = || tcp(from, peerapi, TCP_SYN);
    net.node.jailed_peers = [UNLOCKED].into();
    assert!(!net.peer_sends(UNLOCKED, syn()));
    net.node.jailed_peers.clear();
    net.node.packet_filter = Arc::new(ts_packetfilter::ShieldsUpFilter {
        inner: AllowAll,
        self_addrs: Vec::new(),
    });
    assert!(!net.peer_sends(UNLOCKED, syn()));
    net.node.packet_filter = Arc::new(AllowAll);
    assert!(!net.node.peerapi_only_sources.contains(from.ip()));

    assert!(net.peer_sends(UNLOCKED, syn()));
    assert!(net.node.peerapi_only_sources.contains(from.ip()));
}

/// The mark stops only its peer. An ordinary peer opens the PeerAPI port at each address of the node,
/// also at a further IPv4 one and at IPv6 ones, where the marked peer is refused.
#[test]
fn an_ordinary_peer_opens_the_peerapi_at_every_address() {
    let (mut net, peerapi) = net_with_peerapi();
    let further = ["100.64.0.99", "fd7a:115c:a1e0::99"].map(|ip| ip.parse::<IpAddr>().unwrap());
    for (port, ip) in (4000..).zip(node_ips().into_iter().chain(further)) {
        for (peer, opens) in [(UNLOCKED, ip == peerapi.ip()), (ORDINARY, true)] {
            let from = SocketAddr::new(peer_ips(peer)[usize::from(ip.is_ipv6())], port);
            let syn = tcp(from, SocketAddr::new(ip, peerapi.port()), TCP_SYN);
            assert_eq!(net.peer_sends(peer, syn), opens, "from {from} to {ip}");
        }
    }
}

/// Nothing that a peer sends makes the PeerAPI take the address for one of an ordinary peer: not the
/// peer itself, jailed or not, and not a peer that connects from the same address and port later.
#[test]
fn no_packet_clears_the_address_of_a_peer_outside_the_lock() {
    let (mut net, peerapi) = net_with_peerapi();
    let from = SocketAddr::new(peer_ips(UNLOCKED)[0], 4000);
    let known = |net: &Net| net.node.peerapi_only_sources.contains(from.ip());
    let kinds = [TCP_SYN | TCP_ACK, TCP_ACK, TCP_RST];

    assert!(net.peer_sends(UNLOCKED, tcp(from, peerapi, TCP_SYN)));
    for jailed in [false, true] {
        net.node.jailed_peers = jailed.then_some(UNLOCKED).into_iter().collect();
        for flags in kinds {
            assert!(net.peer_sends(UNLOCKED, tcp(from, peerapi, flags)));
            assert!(known(&net), "jailed: {jailed}, flags: {flags:#x}");
        }
    }
    net.route(&[ORDINARY, UNLOCKED], None);
    for flags in kinds.into_iter().chain([TCP_SYN]) {
        assert!(net.peer_sends(ORDINARY, tcp(from, peerapi, flags)));
        assert!(known(&net), "another peer, flags: {flags:#x}");
    }
}

/// Every packet that gets in counts, not only a SYN: the address of an open connection can go to a
/// peer outside the lock, also to one that is jailed too. An ordinary peer does not count.
#[test]
fn a_packet_into_an_open_connection_makes_the_address_known() {
    for jailed in [false, true] {
        let (mut net, peerapi) = net_with_peerapi();
        net.node.jailed_peers = jailed.then_some(UNLOCKED).into_iter().collect();
        net.route(&[ORDINARY, UNLOCKED], None);
        let from = SocketAddr::new(peer_ips(UNLOCKED)[0], 4000);
        for flags in [TCP_SYN, TCP_ACK] {
            assert!(net.peer_sends(ORDINARY, tcp(from, peerapi, flags)));
        }
        assert!(!net.node.peerapi_only_sources.contains(from.ip()));
        net.route(&[UNLOCKED, ORDINARY], None);
        assert!(net.peer_sends(UNLOCKED, tcp(from, peerapi, TCP_ACK)));
        assert!(net.node.peerapi_only_sources.contains(from.ip()));
    }
}

/// Connections take no memory, whether they are completed, reset or left half open.
#[test]
fn many_connections_make_one_address() {
    let (mut net, peerapi) = net_with_peerapi();
    let ip = peer_ips(UNLOCKED)[0];
    for port in 1000..2000 {
        let from = SocketAddr::new(ip, port);
        assert!(net.peer_sends(UNLOCKED, tcp(from, peerapi, TCP_SYN)));
    }
    for _ in 0..3 {
        assert!(net.node.peerapi_only_sources.contains(ip));
        net.node.peerapi_only_sources.forget_oldest();
    }
    assert!(!net.node.peerapi_only_sources.contains(ip));
}

/// The PeerAPI is not opened by a SYN in fragments. Later fragments from a peer outside tailnet
/// lock are dropped, while an ordinary peer's fragmented traffic still passes.
#[test]
fn a_syn_in_fragments_does_not_open_the_peerapi() {
    let (mut net, peerapi) = net_with_peerapi();
    let fragment = |peer, offset_blocks: u16, more: bool, payload: &[u8]| -> PacketMut {
        let mut packet = v4_packet(6, offset_blocks, more, payload);
        for (at, ip) in [(12, peer_ips(peer)[0]), (16, peerapi.ip())] {
            let IpAddr::V4(ip) = ip else { panic!() };
            packet[at..at + 4].copy_from_slice(&ip.octets());
        }
        packet.into()
    };
    let v6_later = |peer| -> PacketMut {
        let mut packet = ipv6_fragment_packet(17, MIN_FRAG_BLKS, false, &[0; 64]);
        let (IpAddr::V6(src), IpAddr::V6(dst)) = (peer_ips(peer)[1], node_ips()[1]) else {
            panic!()
        };
        packet[8..24].copy_from_slice(&src.octets());
        packet[24..40].copy_from_slice(&dst.octets());
        packet.into()
    };
    let syn = tcp_header(4000, 8080, TCP_SYN);
    let first = [&syn[..], &[0; 60]].concat();
    for (peer, allowed) in [(UNLOCKED, false), (ORDINARY, true)] {
        let mut sends = |packet| net.peer_sends(peer, packet);
        assert_eq!(sends(fragment(peer, 0, true, &first)), allowed);
        assert!(
            !sends(fragment(peer, 1, false, &[0; 60])),
            "over the header"
        );
        assert_eq!(sends(fragment(peer, 10, false, &[0; 60])), allowed);
        assert_eq!(sends(v6_later(peer)), allowed);
        assert!(sends(fragment(peer, 0, false, &syn)));
    }

    // A later fragment has no port and reads as port 0. It is refused also when that is the port of
    // the PeerAPI.
    net.node.peerapi_port = Some(0);
    let syn = tcp_header(4000, 0, TCP_SYN);
    assert!(net.peer_sends(UNLOCKED, fragment(UNLOCKED, 0, false, &syn)));
    assert!(!net.peer_sends(UNLOCKED, fragment(UNLOCKED, 1, false, &[0; 60])));
}

/// One peer outside tailnet lock sending from more than 4096 addresses is capped at 64 distinct
/// addresses without making an ordinary peer count as restricted.
#[test]
fn one_peer_over_address_limit_does_not_restrict_other_peers() {
    let (mut net, peerapi) = net_with_peerapi();
    net.route(&[UNLOCKED, ORDINARY], Some(UNLOCKED));

    let mut admitted = 0usize;
    for i in 0..4100u32 {
        let src_ip = IpAddr::V4(std::net::Ipv4Addr::from_bits(0x0a00_0001 + i));
        let pkt = tcp(SocketAddr::new(src_ip, 4000), peerapi, TCP_SYN);
        if net.peer_sends(UNLOCKED, pkt) {
            admitted += 1;
        }
    }

    assert_eq!(admitted, 64, "noisy peer must be capped at 64 addresses");
    assert!(
        !net.node
            .peerapi_only_sources
            .contains(peer_ips(ORDINARY)[0]),
        "ordinary peer must stay unrestricted when one peer exceeds 4096 addresses"
    );
    let ordinary_syn = tcp(
        SocketAddr::new(peer_ips(ORDINARY)[0], 4001),
        peerapi,
        TCP_SYN,
    );
    assert!(net.peer_sends(ORDINARY, ordinary_syn));
    assert!(
        !net.node
            .peerapi_only_sources
            .contains(peer_ips(ORDINARY)[0])
    );
}

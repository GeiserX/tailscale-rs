//! Peers outside tailnet lock (Go `Node.UnsignedPeerAPIOnly`), over real tunnels. The packet filter
//! admits everything, as one can that is older than the peer, so only the mark can refuse a packet.

use std::net::SocketAddr;

use ts_packet::tsmp::RejectReason;

use super::{
    jailed::{
        JAILED as UNLOCKED, Net, ORDINARY, answers, internet_ips, node_ips, peer_ips, refusals,
        subnet_ips, udp,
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

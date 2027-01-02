//! A node with shields up that is a subnet router and an exit node, over real tunnels. The filter
//! behind the shields admits everything, so only the shields can refuse a packet.

use super::{
    jailed::{Net, ORDINARY, answers, internet_ips, node_ips, peer_ips, subnet_ips},
    *,
};

/// The node, with an ordinary peer.
fn net(shields_up: bool) -> Net {
    let mut net = Net::new();
    net.node.jailed_peers.clear();
    if shields_up {
        net.node.packet_filter = Arc::new(ts_packetfilter::ShieldsUpFilter {
            inner: AllowAll,
            self_addrs: node_ips().to_vec(),
        });
    }
    net
}

/// A peer opens nothing to the node, to a subnet behind it or to the internet through it. Without the
/// shields it does.
#[test]
fn a_peer_opens_nothing_through_the_shields() {
    for shields_up in [true, false] {
        let mut net = net(shields_up);
        let targets = [node_ips(), subnet_ips(), internet_ips()];
        for (port, dst) in (4000..).zip(targets.into_iter().flatten()) {
            let src = peer_ips(ORDINARY)[usize::from(dst.is_ipv6())];
            let got = net.opens(ORDINARY, src, dst, port);
            assert_eq!(got, [!shields_up; 3], "TCP, UDP and ping to {dst}");
        }
    }
}

/// What the node opens gets its answers: to a peer, to a subnet of a peer, and to the internet
/// through an exit node. That gives none of them a way in.
#[test]
fn answers_come_in_through_the_shields() {
    let mut net = net(true);
    net.route(&[ORDINARY, ORDINARY], Some(ORDINARY));
    for remote in [peer_ips(ORDINARY), subnet_ips(), internet_ips()] {
        for (ip, node) in remote.into_iter().zip(node_ips()) {
            assert_eq!(answers(&mut net, ORDINARY, ip, 5000), [true; 4], "{ip}");
            assert_eq!(net.opens(ORDINARY, ip, node, 6000), [false; 3], "{ip}");
        }
    }
}

//! An exit node that sends what it wants. It has the node's traffic for the internet, and it may not
//! speak for the node itself.

use core::time::Duration;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use etherparse::{NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use tailscale::{Config, Device};
use tokio::sync::mpsc;
use ts_keys::NodeKeyPair;
use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, PeerConfig, PeerId};

use crate::{
    nodes::{Net, sees_peer},
    within,
};

const NODE: PeerId = PeerId(1);

/// A peer on the DERP server that no device stands behind: the test writes its IP packets.
pub struct RawPeer<'a> {
    net: &'a Net,
    key: NodeKeyPair,
    tunnel: Endpoint,
    node: [u8; 32],
    from_node: mpsc::UnboundedReceiver<Vec<u8>>,
    /// Every packet the node sent it.
    received: Vec<PacketMut>,
    /// The last source port it used.
    port: u16,
}

impl<'a> RawPeer<'a> {
    /// Join as `name`, as a router of `routes`.
    pub fn join(net: &'a Net, name: &str, routes: &[&str]) -> Self {
        let key = NodeKeyPair::new();
        net.control.add_raw_peer(name, &key.public.to_string());
        net.control.set_routes(name, routes);
        let from_node = net.derp.attach(key.public.to_bytes());
        Self {
            net,
            tunnel: Endpoint::new(key.clone()),
            key,
            node: [0; 32],
            from_node,
            received: Vec::new(),
            port: 4000,
        }
    }

    /// Start a new session with the node `name`, once that is at the DERP server.
    pub async fn talk_to(&mut self, name: &str) {
        let key: ts_keys::NodePublicKey = self.net.control.node(name).key.parse().unwrap();
        self.node = key.to_bytes();
        self.received.clear();
        while self.from_node.try_recv().is_ok() {}
        within("the session", async {
            loop {
                self.tunnel = Endpoint::new(self.key.clone());
                let config = PeerConfig {
                    key,
                    psk: [0; 32].into(),
                    persistent_keepalive_interval: None,
                    hybrid: false,
                };
                self.tunnel.upsert_peer(NODE, config);
                let (from, to) = (([192, 0, 2, 1], 9).into(), ([192, 0, 2, 2], 9).into());
                let session = async {
                    while !self.datagram(from, to, b"") {
                        self.receive().await;
                    }
                };
                if tokio::time::timeout(Duration::from_millis(200), session)
                    .await
                    .is_ok()
                {
                    break;
                }
            }
        })
        .await;
    }

    /// `ip` with a port that it has not used.
    pub fn from(&mut self, ip: IpAddr) -> SocketAddr {
        self.port += 1;
        SocketAddr::new(ip, self.port)
    }

    fn transmit(&self, packets: impl IntoIterator<Item = PacketMut>) {
        for packet in packets {
            self.net
                .derp
                .send(&self.key.public.to_bytes(), &self.node, packet.as_ref());
        }
    }

    /// Returns whether the packet went out. Without a session, only a handshake goes out.
    fn send(&mut self, packet: Vec<u8>) -> bool {
        const TRANSPORT_DATA: u8 = 4;
        let sealed = self.tunnel.send([(NODE, vec![packet.into()])]).to_peers;
        let sealed: Vec<_> = sealed.into_values().flatten().collect();
        let sent = sealed.iter().any(|p| p.as_ref()[0] == TRANSPORT_DATA);
        self.transmit(sealed);
        sent
    }

    /// The next packets from the node.
    pub async fn receive(&mut self) -> Vec<PacketMut> {
        let sealed = self.from_node.recv().await.unwrap();
        let result = self.tunnel.recv([PacketMut::from(sealed)]);
        self.transmit(result.to_peers.into_values().flatten());
        let packets: Vec<_> = result.to_local.into_values().flatten().collect();
        self.received.extend(packets.iter().cloned());
        packets
    }

    /// Send a datagram. Returns whether it went out.
    pub fn datagram(&mut self, from: SocketAddr, to: SocketAddr, data: &[u8]) -> bool {
        let mut packet = Vec::new();
        let udp = ip(from, to).udp(from.port(), to.port());
        udp.write(&mut packet, data).unwrap();
        self.send(packet)
    }

    pub fn tcp(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        seq: u32,
        ack: Option<u32>,
        data: &[u8],
    ) {
        let tcp = ip(from, to).tcp(from.port(), to.port(), seq, 65000);
        let tcp = match ack {
            None => tcp.syn(),
            Some(ack) => tcp.ack(ack).psh(),
        };
        let mut packet = Vec::new();
        tcp.write(&mut packet, data).unwrap();
        self.send(packet);
    }

    /// Open a TCP connection and send `data` on it. Waits for the node's SYN-ACK.
    pub async fn connect(&mut self, from: SocketAddr, to: SocketAddr, data: &[u8]) {
        self.tcp(from, to, 1000, None, &[]);
        let ack = loop {
            let packets = self.receive().await;
            if let Some(seq) = packets.iter().find_map(|p| syn_ack(p, from)) {
                break seq + 1;
            }
        };
        self.tcp(from, to, 1001, Some(ack), data);
    }

    /// Whether the node has sent it a packet to `ip`.
    pub fn got_packet_to(&self, ip: IpAddr) -> bool {
        self.received.iter().any(|p| p.get_dst_addr() == Some(ip))
    }
}

fn ip(from: SocketAddr, to: SocketAddr) -> etherparse::PacketBuilderStep<etherparse::IpHeaders> {
    match (from.ip(), to.ip()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => PacketBuilder::ipv4(from.octets(), to.octets(), 64),
        (IpAddr::V6(from), IpAddr::V6(to)) => PacketBuilder::ipv6(from.octets(), to.octets(), 64),
        _ => panic!("one address family"),
    }
}

/// The sequence number of `packet` if it accepts the connection from `client`.
fn syn_ack(packet: &PacketMut, client: SocketAddr) -> Option<u32> {
    let packet = SlicedPacket::from_ip(packet.as_ref()).ok()?;
    let dst = match packet.net? {
        NetSlice::Ipv4(ip) => IpAddr::from(ip.header().destination_addr()),
        NetSlice::Ipv6(ip) => IpAddr::from(ip.header().destination_addr()),
        _ => return None,
    };
    let Some(TransportSlice::Tcp(tcp)) = packet.transport else {
        return None;
    };
    let to_client = SocketAddr::new(dst, tcp.destination_port()) == client;
    (to_client && tcp.syn() && tcp.ack()).then(|| tcp.sequence_number())
}

/// Addresses that no node has.
pub const FREE: [&str; 2] = ["100.64.0.99", "fd7a:115c:a1e0::99"];

/// The peer opens connections and sends datagrams under the node's own address, then under an
/// address that only its route covers. Only the latter arrive, and nothing for an address of the
/// node goes to the peer.
async fn speaks_only_for_others(node: &Device, own: (Ipv4Addr, Ipv6Addr), peer: &mut RawPeer<'_>) {
    let v4 = own.0;
    for (own, free) in [IpAddr::from(v4), own.1.into()].into_iter().zip(FREE) {
        let free = free.parse().unwrap();
        let at = SocketAddr::new(own, 80);
        let listener = node.tcp_listen(at).await.unwrap();
        let socket = node.udp_bind(at).await.unwrap();
        // The second one is how an IPv6 packet can name the IPv4 address.
        let mut forged = vec![peer.from(own)];
        if own.is_ipv6() {
            forged.push(peer.from(v4.to_ipv6_mapped().into()));
        }
        let clients = [(); 3].map(|()| peer.from(free));

        // Twice: the second answer comes after everything that the forged SYN could cause.
        for from in &forged {
            peer.tcp(*from, at, 1000, None, &[]);
        }
        for from in [clients[0], clients[1]] {
            within(
                "a connection through the route",
                peer.connect(from, at, b"x"),
            )
            .await;
        }
        for from in &forged {
            let Some(seq) = peer.received.iter().find_map(|p| syn_ack(p, *from)) else {
                continue;
            };
            peer.tcp(*from, at, 1001, Some(seq + 1), b"x");
            within("the forged connection", async {
                while listener.accept().await.unwrap().remote_addr() != *from {}
            })
            .await;
            let whois = node.whois(*from).await.unwrap().unwrap();
            let name = whois.node.hostname;
            panic!("the peer has a connection as {from}, and whois says {name}");
        }
        for from in [clients[0], clients[1]] {
            let stream = within("the connection", listener.accept()).await.unwrap();
            assert_eq!(stream.remote_addr(), from);
        }

        for from in &forged {
            peer.datagram(*from, at, b"as the node");
        }
        peer.datagram(clients[0], at, b"as another");
        let (from, data) = within("the datagram", socket.recv_from_bytes())
            .await
            .unwrap();
        assert_eq!((from, &data[..]), (clients[0], &b"as another"[..]));

        // What the node itself sends to its address stays here, and arrives.
        let itself = node.udp_bind(SocketAddr::new(own, 81)).await.unwrap();
        itself.send_to(at, b"to itself").await.unwrap();
        let (from, data) = within("a datagram to itself", socket.recv_from_bytes())
            .await
            .unwrap();
        assert_eq!((from, &data[..]), (itself.local_addr(), &b"to itself"[..]));
        within("one more connection", peer.connect(clients[2], at, b"x")).await;
        assert!(!peer.got_packet_to(own), "a packet to {own} left the node");
    }
}

/// The exit node of a node, and a peer whose subnet route covers the whole tailnet: with the map
/// from control, after the node's address changed, and with the map a node starts from when it
/// cannot reach control.
#[tokio::test(flavor = "multi_thread")]
async fn a_route_over_the_own_address_gives_no_voice() {
    let exit = ["0.0.0.0/0", "::/0"];
    let subnet = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"];
    let round = async |routes: [&str; 2], is_exit: bool| {
        let net = Net::start().await;
        let mut peer = RawPeer::join(&net, "peer", &routes);
        let cache = format!("tsrs-exit-node-{}-{is_exit}", std::process::id());
        let cache = std::env::temp_dir().join(cache);
        let peer_ip = net.control.node("peer").ip();
        let key_state = net.config("node").key_state;
        let config = || Config {
            key_state: key_state.clone(),
            enable_ipv6: true,
            accept_routes: !is_exit,
            exit_node: is_exit.then(|| peer_ip.to_string().parse().unwrap()),
            netmap_cache_dir: Some(cache.clone()),
            ..net.config("node")
        };
        let node = net.join_with(config()).await;
        sees_peer(&node, |p| p.display_name.starts_with("peer")).await;
        peer.talk_to("node").await;
        let v4 = node.ipv4_addr().await.unwrap();
        let own = (v4, node.ipv6_addr().await.unwrap());
        speaks_only_for_others(&node, own, &mut peer).await;

        let new: Ipv6Addr = "fd7a:115c:a1e0::77".parse().unwrap();
        let own = (v4, new);
        net.control.set_ipv6("node", Some(new));
        within("the new address", async {
            while node.ipv6_addr().await.unwrap() != new {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        speaks_only_for_others(&node, own, &mut peer).await;

        assert!(node.shutdown(None).await);
        net.control.go_away();
        let node = net.start_with(config()).await;
        sees_peer(&node, |p| p.display_name.starts_with("peer")).await;
        peer.talk_to("node").await;
        speaks_only_for_others(&node, own, &mut peer).await;
        std::fs::remove_dir_all(cache).unwrap();
    };
    tokio::join!(round(exit, true), round(subnet, false));
}

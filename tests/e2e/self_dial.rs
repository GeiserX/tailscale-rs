//! A program that reaches its own listeners by the addresses of its own node.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tailscale::{Config, DialConn};

use crate::{
    nodes::{Net, round_trip},
    within,
};

/// TCP and UDP, IPv4 and IPv6, by address and by name, with shields up: the connection comes from
/// the node's own address, and whois names the node.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_reaches_its_own_listeners() {
    let net = Net::start().await;
    let config = Config {
        enable_ipv6: true,
        block_incoming: true,
        ..net.config("node")
    };
    let node = net.join_with(config).await;
    let v4 = IpAddr::from(node.ipv4_addr().await.unwrap());
    let v6 = IpAddr::from(node.ipv6_addr().await.unwrap());
    let any: [IpAddr; 2] = [Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()];
    let data: Vec<u8> = (0..1_000_000_u32).map(|i| (i % 251) as u8).collect();

    for (own, any, family) in [(v4, any[0], "4"), (v6, any[1], "6")] {
        let listener = node.tcp_listen(SocketAddr::new(any, 80)).await.unwrap();
        let by_address = SocketAddr::new(own, 80).to_string();
        for addr in [by_address.as_str(), "node:80"] {
            let network = format!("tcp{family}");
            let found = node.resolve_dial(&network, addr).await;
            assert_eq!(found, Ok(SocketAddr::new(own, 80)));
            let (client, server) = within("the connection", async {
                tokio::join!(node.dial(&network, addr), listener.accept())
            })
            .await;
            let (Ok(DialConn::Tcp(mut client)), Ok(mut server)) = (client, server) else {
                panic!("no connection to {addr} over {network}");
            };
            assert_eq!(client.local_addr().ip(), own);
            assert_eq!(server.remote_addr(), client.local_addr());
            assert_eq!(server.local_addr(), SocketAddr::new(own, 80));
            let whois = node.whois(server.remote_addr()).await.unwrap().unwrap();
            assert_eq!(whois.node.hostname, "node");
            round_trip(&mut client, &mut server, &data).await;
        }

        let at = SocketAddr::new(own, 53);
        let server = node.udp_bind(at).await.unwrap();
        let client = node.udp_bind(SocketAddr::new(own, 5353)).await.unwrap();
        client.send_to(at, b"ask").await.unwrap();
        let (from, data) = within("the datagram", server.recv_from_bytes())
            .await
            .unwrap();
        assert_eq!((from, &data[..]), (client.local_addr(), &b"ask"[..]));
        server.send_to(from, b"answer").await.unwrap();
        let (from, data) = within("the answer", client.recv_from_bytes())
            .await
            .unwrap();
        assert_eq!((from, &data[..]), (at, &b"answer"[..]));

        // A port without a listener refuses, as on every other host.
        let closed = node.tcp_connect(SocketAddr::new(own, 81));
        assert!(within("the refusal", closed).await.is_err());
    }
}

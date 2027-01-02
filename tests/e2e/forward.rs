//! A subnet router and exit node that carries IPv6 with real sockets of this machine. The test
//! needs root for a network namespace with addresses of its own.

use core::time::Duration;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use tailscale::{Config, Device, netstack};
use tokio::{
    io::AsyncReadExt as _,
    net::{TcpListener, UdpSocket},
    time::timeout,
};
use ts_packet::tsmp::{RejectReason, TailscaleRejectedHeader};
use ts_test_util::{in_new_netns, sh};

use crate::{
    control::Control,
    exit_node::RawPeer,
    nodes::{Net, connect, round_trip, sees_peer},
    tun::{prints, tun_config},
    within,
};

/// On `lan0`, inside the subnet route.
const LAN: &str = "2001:db8:1::2";
/// On `wan0`. No subnet route covers it, so a peer reaches it as exit traffic.
const WAN: &str = "2001:db8:3::2";
/// The 4via6 address of `192.0.2.2` on `lan0`, at site 7.
const VIA: &str = "fd7a:115c:a1e0:b1a:0:7:c000:202";
/// The same at site 8, which nobody advertises. The wide route covers it, but does not mean it.
const OTHER_SITE: &str = "fd7a:115c:a1e0:b1a:0:8:c000:202";
const ROUTES: [&str; 5] = [
    "2001:db8:1::/64",
    "fd00::/8",
    "fd7a:115c:a1e0:b1a:0:7:c000:202/128",
    "0.0.0.0/0",
    "::/0",
];

/// How long a refused connection may take. Without a refusal the client waits far longer.
const FAST: Duration = Duration::from_secs(5);

/// Connect `client` to a TCP service of this machine at `listen`, by way of the address `dial`.
async fn tcp_works(client: &Device, dial: &str, listen: &str) {
    let listener = TcpListener::bind((listen, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    within(&format!("a connection to {dial}"), async {
        let dst = SocketAddr::new(dial.parse().unwrap(), port);
        let (near, far) = tokio::join!(client.tcp_connect(dst), listener.accept());
        round_trip(&mut near.unwrap(), &mut far.unwrap().0, &[6; 64 * 1024]).await;
    })
    .await;
}

/// A UDP socket of `client`, in the address family of `dst`.
async fn udp_socket(client: &Device, dst: IpAddr) -> netstack::UdpSocket {
    let own = match dst {
        IpAddr::V4(_) => IpAddr::from(client.ipv4_addr().await.unwrap()),
        IpAddr::V6(_) => IpAddr::from(client.ipv6_addr().await.unwrap()),
    };
    client.udp_bind((own, 0).into()).await.unwrap()
}

/// The same for UDP. The answer has to come from `dial`.
async fn udp_works(client: &Device, dial: &str, listen: &str) {
    let service = UdpSocket::bind((listen, 0)).await.unwrap();
    let dst = SocketAddr::new(dial.parse().unwrap(), service.local_addr().unwrap().port());
    let socket = udp_socket(client, dst.ip()).await;
    within(&format!("a datagram to {dial} and back"), async {
        let mut buf = [0; 16];
        socket.send_to(dst, b"ping").await.unwrap();
        let (n, relay) = service.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        service.send_to(b"pong", relay).await.unwrap();
        let (from, n) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!((from, &buf[..n]), (dst, &b"pong"[..]));
    })
    .await;
}

/// Nothing reaches the IPv4 address in [`OTHER_SITE`]: not TCP, not UDP and not a ping. A datagram
/// through the advertised site, sent later, is the first to arrive.
async fn only_the_advertised_site_works(client: &Device) {
    let service = UdpSocket::bind("192.0.2.2:0").await.unwrap();
    let port = service.local_addr().unwrap().port();
    let _listener = TcpListener::bind(("192.0.2.2", port)).await.unwrap();
    is_refused_fast(client, &format!("[{OTHER_SITE}]:{port}")).await;
    assert!(
        client
            .ping(OTHER_SITE.parse().unwrap(), FAST)
            .await
            .is_err()
    );
    let own = IpAddr::from(client.ipv6_addr().await.unwrap());
    let socket = client.udp_bind((own, 0).into()).await.unwrap();
    within("a datagram to the advertised site", async {
        for (dial, payload) in [(OTHER_SITE, b"other"), (VIA, b"site7")] {
            let dst = SocketAddr::new(dial.parse().unwrap(), port);
            socket.send_to(dst, payload).await.unwrap();
        }
        let mut buf = [0; 16];
        let (n, _) = service.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"site7");
    })
    .await;
}

/// Without the exit flag, open traffic to the internet at the addresses `exits` ends: TCP with a reset,
/// and UDP in both directions. That over a subnet route goes on.
async fn exit_traffic_ends_with_the_flag(router: &Device, client: &Device, exits: &[&str]) {
    let connect = async |dial: &str, listen: &str| {
        let listener = TcpListener::bind((listen, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dst = SocketAddr::new(dial.parse().unwrap(), port);
        let (near, far) = tokio::join!(client.tcp_connect(dst), listener.accept());
        let (mut near, mut far) = (near.unwrap(), far.unwrap().0);
        round_trip(&mut near, &mut far, b"open").await;

        let service = UdpSocket::bind((listen, port)).await.unwrap();
        let socket = udp_socket(client, dst.ip()).await;
        let mut buf = [0; 16];
        socket.send_to(dst, b"ping").await.unwrap();
        let (_, relay) = service.recv_from(&mut buf).await.unwrap();
        service.send_to(b"pong", relay).await.unwrap();
        assert_eq!(socket.recv_from(&mut buf).await.unwrap().0, dst);
        ((near, far), (socket, dst, service, relay))
    };
    within("the end of the exit traffic", async {
        let mut open = Vec::new();
        for exit in exits {
            open.push(connect(exit, exit).await);
        }
        let (mut tcp, (socket, dst, service, relay)) = connect(VIA, "192.0.2.2").await;
        router.set_advertise_exit_node(false).await.unwrap();

        for ((near, far), _) in &mut open {
            // The end of the data would be `Ok(0)`.
            near.recv(&mut [0]).await.expect_err("a reset");
            let end = far.read_u8().await.expect_err("a reset of the real side");
            assert_eq!(end.kind(), std::io::ErrorKind::ConnectionReset);
        }
        let mut buf = [0; 16];
        for (_, (socket, dst, service, relay)) in &open {
            socket.send_to(*dst, b"late").await.unwrap();
            // Its socket may be closed by now. Then the kernel answers, and the send still succeeds.
            service.send_to(b"late", *relay).await.unwrap();
            let arrives = async {
                tokio::select! {
                    got = service.recv_from(&mut buf) => format!("{got:?}"),
                    got = socket.recv_from_bytes() => format!("{got:?}"),
                }
            };
            let arrived = timeout(Duration::from_millis(500), arrives).await;
            assert!(arrived.is_err(), "to or from {dst}: {arrived:?}");
        }

        round_trip(&mut tcp.0, &mut tcp.1, b"still open").await;
        socket.send_to(dst, b"ping").await.unwrap();
        assert_eq!(service.recv_from(&mut buf).await.unwrap().1, relay);
    })
    .await;
}

async fn is_refused_fast(client: &Device, dst: &str) {
    let connect = client.tcp_connect(dst.parse().unwrap());
    let result = timeout(FAST, connect).await;
    let result = result.unwrap_or_else(|_| panic!("no answer from {dst}"));
    assert!(result.is_err(), "{dst} was reached");
}

/// Peers use this machine as subnet router and exit node, first with IPv6 and then without. The
/// router has a TUN device or its own network stack.
async fn forwards_ipv6(tun: bool) {
    // The kernel removes these when it turns IPv6 off.
    for (address, interface) in [(LAN, "lan0"), (WAN, "wan0")] {
        sh(&format!("ip addr add {address}/64 dev {interface} nodad"));
    }
    let net = Net::start().await;
    let router = if tun {
        Config {
            accept_dns: false,
            ..tun_config(&net)
        }
    } else {
        net.config("router")
    };
    let router = net
        .join_with(Config {
            requested_hostname: Some("router".to_owned()),
            advertise_routes: ROUTES[..3].iter().map(|r| r.parse().unwrap()).collect(),
            advertise_exit_node: true,
            forward_exit_egress: true,
            forward_all_ports: true,
            ..router
        })
        .await;
    // What the node asks control for. This control gives a node only what the test says.
    let asked = |c: &Control| c.node("router").offered == ROUTES;
    within("the request for the routes", net.control.wait_for(asked)).await;
    net.control.set_routes("router", &ROUTES);
    let client = net
        .join_with(Config {
            enable_ipv6: true,
            accept_routes: true,
            exit_node: Some(net.control.node("router").ip().to_string().parse().unwrap()),
            ..net.config("client")
        })
        .await;
    sees_peer(&client, |p| p.display_name.starts_with("router")).await;
    sees_peer(&router, |p| p.display_name.starts_with("client")).await;

    for (dial, listen) in [(LAN, LAN), (WAN, WAN), (VIA, "192.0.2.2")] {
        tcp_works(&client, dial, listen).await;
        udp_works(&client, dial, listen).await;
    }
    for dst in [LAN, VIA] {
        client.ping(dst.parse().unwrap(), FAST).await.unwrap();
    }
    only_the_advertised_site_works(&client).await;
    // Exit traffic does not reach the neighbours of the exit node, nor the node itself.
    let local = TcpListener::bind("[::]:0").await.unwrap();
    let port = local.local_addr().unwrap().port();
    for dst in ["2001:db8:3::9", "fc00::1"] {
        is_refused_fast(&client, &format!("[{dst}]:{port}")).await;
    }
    // The refusal for a loopback address comes from that address, and the client drops it: no peer may
    // send from there. So this dial only ends when it gives up.
    let loopback = client.tcp_connect((Ipv6Addr::LOCALHOST, port).into());
    let result = timeout(FAST, loopback).await;
    assert!(!matches!(result, Ok(Ok(_))), "loopback was reached");
    let accepted = timeout(Duration::from_millis(100), local.accept()).await;
    assert!(accepted.is_err(), "a connection reached the node itself");

    exit_traffic_ends_with_the_flag(&router, &client, &[WAN, "198.51.100.2"]).await;
    router.set_advertise_exit_node(true).await.unwrap();
    tcp_works(&client, WAN, WAN).await;

    // The host loses its IPv6. Clients learn it at once and go on with IPv4.
    sh("sysctl -qw net.ipv6.conf.lan0.disable_ipv6=1 net.ipv6.conf.wan0.disable_ipv6=1");
    prints("ip -br addr show dev wan0", "198.51.100.2").await;
    for dst in [LAN, WAN, "2606:4700::1111"] {
        is_refused_fast(&client, &format!("[{dst}]:{port}")).await;
    }
    tcp_works(&client, "198.51.100.2", "198.51.100.2").await;
    tcp_works(&client, VIA, "192.0.2.2").await;
    // Control does not have to be there for it.
    net.control.go_away();
    exit_traffic_ends_with_the_flag(&router, &client, &["198.51.100.2"]).await;
    sh("sysctl -qw net.ipv6.conf.lan0.disable_ipv6=0 net.ipv6.conf.wan0.disable_ipv6=0");
    assert!(router.shutdown(None).await);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_node_forwards_ipv6_where_the_host_has_it() {
    if !in_new_netns("forward::root_a_node_forwards_ipv6_where_the_host_has_it") {
        return;
    }
    set_up_lan_and_wan();
    forwards_ipv6(false).await;
    forwards_ipv6(true).await;
}

fn set_up_lan_and_wan() {
    for command in [
        "ip link set lo up",
        "ip link add lan0 type dummy",
        "ip link add wan0 type dummy",
        "ip addr add 192.0.2.2/24 dev lan0",
        "ip addr add 198.51.100.2/24 dev wan0",
        "ip link set lan0 up",
        "ip link set wan0 up",
        "ip route add default via 198.51.100.1",
    ] {
        sh(command);
    }
}

/// With shields up, a subnet router and exit node lets nothing of a peer through. It still gets out
/// itself, also to the subnet of another router.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_router_with_shields_up_lets_no_peer_through() {
    if !in_new_netns("forward::root_a_router_with_shields_up_lets_no_peer_through") {
        return;
    }
    set_up_lan_and_wan();
    let net = Net::start().await;
    let config = |name: &str, route: &str| Config {
        advertise_routes: vec![route.parse().unwrap()],
        forward_all_ports: true,
        accept_routes: true,
        ..net.config(name)
    };
    let open = net.join_with(config("open", "192.0.2.0/24")).await;
    net.control.set_routes("open", &["192.0.2.0/24"]);
    let shielded = net
        .join_with(Config {
            advertise_exit_node: true,
            forward_exit_egress: true,
            block_incoming: true,
            ..config("shielded", "198.51.100.0/24")
        })
        .await;
    let routes = ["198.51.100.0/24", "0.0.0.0/0", "::/0"];
    net.control.set_routes("shielded", &routes);
    let exit = net.control.node("shielded").ip().to_string();
    let client = net
        .join_with(Config {
            accept_routes: true,
            exit_node: Some(exit.parse().unwrap()),
            ..net.config("client")
        })
        .await;
    let mut raw = RawPeer::join(&net, "raw", &[]);
    for name in ["open", "shielded"] {
        sees_peer(&client, |p| p.display_name.starts_with(name)).await;
    }
    for name in ["open", "client", "raw"] {
        sees_peer(&shielded, |p| p.display_name.starts_with(name)).await;
    }

    let (lan, wan) = ("192.0.2.2", "198.51.100.2");
    for device in [&client, &shielded] {
        tcp_works(device, lan, lan).await;
        udp_works(device, lan, lan).await;
        device.ping(lan.parse().unwrap(), FAST).await.unwrap();
    }
    // The client and the router have a working tunnel, so only the filter can stop what follows.
    let (mut near, mut far) = connect(&shielded, &client, 80).await;
    round_trip(&mut near, &mut far, b"opened by the router").await;
    raw.talk_to("shielded").await;
    let raw_ip = net.control.node("raw").ip();

    // The second address is in no subnet route, so it is exit traffic.
    sh("ip addr add 203.0.113.2/32 dev wan0");
    for dst in [wan, "203.0.113.2"] {
        let service = UdpSocket::bind((dst, 0)).await.unwrap();
        let to = service.local_addr().unwrap();
        let listener = TcpListener::bind(to).await.unwrap();
        // The client's own stack gets no answer to a refused SYN.
        let connection = async {
            tokio::select! {
                Ok(_) = client.tcp_connect(to) => "the client has",
                _ = listener.accept() => "the service has",
            }
        };
        let opened = timeout(Duration::from_secs(3), connection).await;
        assert!(opened.is_err(), "{} a connection to {dst}", opened.unwrap());
        // A peer that reads the packets itself sees who refused it, and why.
        let from = raw.from(raw_ip.into());
        raw.tcp(from, to, 1000, None, &[]);
        let refusal = within("the refusal", async {
            loop {
                let packets = raw.receive().await;
                let mut refusals = packets
                    .iter()
                    .filter_map(|p| TailscaleRejectedHeader::parse(p.as_ref()));
                if let Some(refusal) = refusals.find(|r| (r.src, r.dst) == (from, to)) {
                    break refusal;
                }
            }
        })
        .await;
        assert_eq!(refusal.reason, RejectReason::SHIELDS_UP);
        let socket = udp_socket(&client, to.ip()).await;
        socket.send_to(to, b"in").await.unwrap();
        let arrived = timeout(Duration::from_secs(1), service.recv_from(&mut [0; 16])).await;
        assert!(arrived.is_err(), "a datagram to {dst}");
        let ping = client.ping(to.ip(), Duration::from_secs(1)).await;
        assert!(ping.is_err(), "a ping to {dst}");
    }
    round_trip(&mut near, &mut far, b"still open").await;
    for device in [open, shielded, client] {
        assert!(device.shutdown(None).await);
    }
}

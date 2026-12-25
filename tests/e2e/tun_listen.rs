//! Listeners of the program itself while its device runs on a real TUN interface. They share the
//! node's addresses with the kernel.

use std::net::{IpAddr, SocketAddr};

use serde_json::json;
use tailscale::{Config, Device, ServeConfig, ServeTarget, ServiceMode};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Duration, sleep, timeout},
};
use ts_control::{FunnelError, FunnelOptions};
use ts_test_util::{in_new_netns, sh};

use crate::{
    nodes::{Net, round_trip, sees_peer},
    tun::{NAME, join_peer, prints, tun_config},
    within,
};

/// A port with a listener of the program and one of the host.
const SHARED: u16 = 8080;
/// A port that only the program listens on.
const ONLY_HERE: u16 = 8081;
/// A port that only the host listens on.
const ONLY_HOST: u16 = 8082;
/// The address of another network of this machine.
const LAN: &str = "192.0.2.2";

/// Whether a connection of `peer` arrives at `host`, a listener of the kernel.
async fn reaches_host(peer: &Device, host: &TcpListener) -> bool {
    let addr = host.local_addr().unwrap();
    let both = async { tokio::join!(peer.tcp_connect(addr), host.accept()) };
    let Ok((client, server)) = timeout(Duration::from_secs(2), both).await else {
        return false;
    };
    round_trip(&mut client.unwrap(), &mut server.unwrap().0, b"to the host").await;
    true
}

/// Try until it does. The first packets can be lost while the tunnel comes up.
async fn until_host_gets(peer: &Device, host: &TcpListener) {
    within("a connection to the host", async {
        while !reaches_host(peer, host).await {}
    })
    .await;
}

/// A listener, a bound UDP socket and a dial of the program work on a TUN device. Peers reach them,
/// and nobody else does. The host keeps every other port, and gets the port back at the end.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root"]
async fn root_a_tun_device_shares_its_ports_with_the_kernel() {
    if !in_new_netns("tun_listen::root_a_tun_device_shares_its_ports_with_the_kernel") {
        return;
    }
    for command in [
        "ip link set lo up",
        "ip link add lan0 type dummy",
        &format!("ip addr add {LAN}/24 dev lan0"),
        "ip link set lan0 up",
    ] {
        sh(command);
    }
    let net = Net::start().await;
    let peer = join_peer(&net).await;
    let config = || Config {
        accept_dns: false,
        ..tun_config(&net)
    };
    let tun = net.join_with(config()).await;
    sees_peer(&peer, |p| p.display_name.starts_with("tun")).await;
    let ips: [IpAddr; 2] = [
        tun.ipv4_addr().await.unwrap().into(),
        tun.ipv6_addr().await.unwrap().into(),
    ];
    let peer_ips: [IpAddr; 2] = [
        peer.ipv4_addr().await.unwrap().into(),
        peer.ipv6_addr().await.unwrap().into(),
    ];
    for (ip, peer_ip) in ips.into_iter().zip(peer_ips) {
        prints("ip -br addr", &ip.to_string()).await;
        prints(&format!("ip route get {peer_ip}"), NAME).await;
    }

    for (ip, peer_ip) in ips.into_iter().zip(peer_ips) {
        tcp(&tun, &peer, ip, peer_ip).await;
        udp(&tun, &peer, ip, peer_ip).await;
        dial(&tun, &peer, peer_ip).await;
    }
    serve(&tun, &peer, ips[0]).await;
    refusals(&tun).await;
    assert!(tun.shutdown(None).await);

    // With shields up no peer gets in, but the program still gets out.
    let mut shielded = config();
    shielded.block_incoming = true;
    let tun = net.join_with(shielded).await;
    let ip = IpAddr::from(tun.ipv4_addr().await.unwrap());
    prints("ip -br addr", &ip.to_string()).await;
    prints(&format!("ip route get {}", peer_ips[0]), NAME).await;
    let listener = tun.tcp_listen((ip, SHARED).into()).await.unwrap();
    dial(&tun, &peer, peer_ips[0]).await;
    let both = async { tokio::join!(peer.tcp_connect((ip, SHARED).into()), listener.accept()) };
    let through = timeout(Duration::from_secs(3), both).await;
    assert!(through.is_err(), "a connection came through the shields");
    assert!(tun.shutdown(None).await);
}

async fn tcp(tun: &Device, peer: &Device, ip: IpAddr, peer_ip: IpAddr) {
    let any: IpAddr = if ip.is_ipv4() {
        "0.0.0.0".parse().unwrap()
    } else {
        "::".parse().unwrap()
    };
    let shared = TcpListener::bind((ip, SHARED)).await.unwrap();
    let only_host = TcpListener::bind((ip, ONLY_HOST)).await.unwrap();
    until_host_gets(peer, &shared).await;

    let here = tun.tcp_listen((any, SHARED).into()).await.unwrap();
    let only_here = tun.tcp_listen((any, ONLY_HERE).into()).await.unwrap();
    let mut open = Vec::new();
    for listener in [&here, &only_here] {
        let addr = SocketAddr::new(ip, listener.local_addr().port());
        let (client, server) = within("a connection to the program", async {
            tokio::join!(peer.tcp_connect(addr), listener.accept())
        })
        .await;
        let (mut client, mut server) = (client.unwrap(), server.unwrap());
        round_trip(&mut client, &mut server, &[7; 64 * 1024]).await;
        // The program sees who really calls.
        assert_eq!(server.remote_addr(), client.local_addr());
        assert_eq!(server.remote_addr().ip(), peer_ip);
        let caller = tun.whois(server.remote_addr()).await.unwrap().unwrap();
        assert!(caller.node.hostname == "peer");
        open.push((client, server));
    }
    assert!(reaches_host(peer, &only_host).await, "the host's own port");

    // The host has no socket for the program's listener, so no network of the host leads to it.
    assert!(!sh("ss -ltnH").contains(&format!(":{ONLY_HERE}")));
    for addr in [ip, LAN.parse().unwrap(), "127.0.0.1".parse().unwrap()] {
        let refused = TcpStream::connect((addr, ONLY_HERE)).await;
        assert!(refused.is_err(), "{addr} leads to the program");
    }
    // A program of the host talks to the host's listener.
    let (client, server) = tokio::join!(TcpStream::connect((ip, SHARED)), shared.accept());
    round_trip(&mut client.unwrap(), &mut server.unwrap().0, b"local").await;

    // Closed listeners give their port back. Open connections go on.
    drop((here, only_here));
    until_host_gets(peer, &shared).await;
    for (client, server) in &mut open {
        round_trip(client, server, b"still here").await;
    }
}

async fn udp(tun: &Device, peer: &Device, ip: IpAddr, peer_ip: IpAddr) {
    let addr = SocketAddr::new(ip, SHARED);
    let host = UdpSocket::bind(addr).await.unwrap();
    let from = peer.udp_bind((peer_ip, 0).into()).await.unwrap();
    let here = tun.udp_bind(addr).await.unwrap();
    within("a datagram to the program and its answer", async {
        from.send_to(addr, b"question").await.unwrap();
        let (caller, question) = here.recv_from_bytes().await.unwrap();
        assert_eq!(
            (caller, &question[..]),
            (from.local_addr(), &b"question"[..])
        );
        here.send_to(caller, b"answer").await.unwrap();
        let (answerer, answer) = from.recv_from_bytes().await.unwrap();
        assert_eq!((answerer, &answer[..]), (addr, &b"answer"[..]));
    })
    .await;
    drop(here);
    let mut got = [0; 16];
    within("a datagram to the host", async {
        loop {
            from.send_to(addr, b"to the host").await.unwrap();
            if let Ok(received) = timeout(Duration::from_millis(100), host.recv(&mut got)).await {
                break assert_eq!(&got[..received.unwrap()], b"to the host");
            }
        }
    })
    .await;
}

/// The answers to a dial of the program come back to it.
async fn dial(tun: &Device, peer: &Device, peer_ip: IpAddr) {
    let listener = peer.tcp_listen((peer_ip, 0).into()).await.unwrap();
    let addr = SocketAddr::new(peer_ip, listener.local_addr().port());
    let (client, server) = within("a dial of the program", async {
        tokio::join!(tun.tcp_connect(addr), listener.accept())
    })
    .await;
    round_trip(&mut client.unwrap(), &mut server.unwrap(), &[9; 64 * 1024]).await;
}

/// Serve gives a peer's connection to a program of the host.
async fn serve(tun: &Device, peer: &Device, ip: IpAddr) {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let forward = backend.local_addr().unwrap().to_string();
    let config = json!({ "TCP": { "8443": { "TCPForward": forward } } });
    let state = serde_json::from_value(config).unwrap();
    let _accepted = tun.set_serve_config(state).await.unwrap();
    let (mut client, server) = within("a connection through Serve", async {
        // Serve opens its port shortly after the call. Until then the kernel refuses the peer.
        let client = loop {
            match peer.tcp_connect((ip, 8443).into()).await {
                Ok(client) => break client,
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        };
        (client, backend.accept().await)
    })
    .await;
    round_trip(&mut client, &mut server.unwrap().0, b"served").await;
}

/// What needs more than a listener fails at once, before control hears of it.
async fn refusals(tun: &Device) {
    let service = tun.listen_service("svc:web", ServiceMode::Tcp { port: 80 });
    let error = within("the refusal", service).await.err().unwrap();
    assert!(error.to_string().contains("TUN"), "{error}");
    let config = ServeConfig {
        name: "tun.example.ts.net".to_owned(),
        port: 443,
        target: ServeTarget::Accept,
    };
    // This device has no PeerAPI, over which public connections come.
    let public = tun.listen_funnel(&config, FunnelOptions { funnel_only: true });
    let refused = within("the refusal", public).await.err();
    assert!(
        matches!(refused, Some(FunnelError::Listen { port: 443, .. })),
        "{refused:?}"
    );
    let fallback = tun.register_fallback_tcp_handler(|_, _| (None, false));
    assert!(fallback.is_err());
}

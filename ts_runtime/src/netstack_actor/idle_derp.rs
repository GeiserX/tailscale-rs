//! Real-time relay regression for the idle-dial failure. No control server or UDP
//! transport is attached. Both endpoints have exactly one peer and one DERP route.

use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use netstack::{
    CreateSocket, HasChannel,
    netcore::{Channel, NetstackControl},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinSet,
    time::{sleep, timeout},
};
use ts_bart::RoutingTable as _;
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_transport::PeerId;

struct Node {
    ip: Ipv4Addr,
    channel: Channel,
    sent: Arc<AtomicUsize>,
    initiations: Arc<AtomicUsize>,
}

async fn node(
    tasks: &mut JoinSet<()>,
    relay: &ts_derp::ServerConnInfo,
    key: NodeKeyPair,
    peer: NodePublicKey,
    ip: Ipv4Addr,
    remote: Ipv4Addr,
) -> Node {
    let client = Arc::new(
        ts_derp::DefaultClient::connect([relay], &key)
            .await
            .unwrap(),
    );
    let dp = ts_dataplane::async_tokio::DataPlane::new(key);
    let (overlay, up, mut down) = dp.new_bounded_overlay_transport().await;
    let (derp, mut outbound, inbound) = dp.new_underlay_transport().await;
    let id = PeerId(1);
    {
        let mut state = dp.inner().await;
        let mut output = ts_bart::Table::default();
        let mut input = ts_bart::Table::default();
        let mut sources = ts_bart::Table::default();
        let dst = format!("{remote}/32").parse().unwrap();
        output.insert(dst, ts_overlay_router::outbound::RouteAction::Wireguard(id));
        sources.insert(dst, id);
        input.insert(
            format!("{ip}/32").parse().unwrap(),
            ts_overlay_router::inbound::RouteAction::ToOverlay(overlay),
        );
        state.or_out.swap(output);
        state.or_in.swap(input);
        state.src_filter_in = Arc::new(sources);
        state.packet_filter = Arc::new(crate::key_handoff::tests::AllowAll);
        state.ur_out.table.insert(id, derp);
        state.derp_routes.insert(id, derp);
        let interval = ts_control::Config::default().persistent_keepalive_interval;
        assert_eq!(interval, None);
        state.wireguard.upsert_peer(
            ts_tunnel::PeerId(id.0),
            ts_tunnel::PeerConfig {
                key: peer,
                psk: [0; 32].into(),
                persistent_keepalive_interval: interval,
                hybrid: false,
            },
        );
    }
    let (mut stack, mut pipe) = super::piped_ingress_bounded(netstack::netcore::Config {
        mtu: 1280,
        ..Default::default()
    });
    let channel = stack.command_channel();
    tasks.spawn(async move { stack.run_tokio().await });
    channel.set_ips([ip.into()]).await.unwrap();
    tasks.spawn(async move {
        dp.run().await;
    });
    tasks.spawn(async move {
        while let Some(buf) = pipe.rx.recv_async().await {
            up.send(vec![super::into_packet(buf)]).await.unwrap();
        }
    });
    tasks.spawn(async move {
        while let Some(batch) = down.recv().await {
            for packet in batch {
                assert!(pipe.tx.try_send(packet.as_ref()));
            }
        }
    });
    let sent = Arc::new(AtomicUsize::new(0));
    let initiations = Arc::new(AtomicUsize::new(0));
    let (count, handshakes) = (sent.clone(), initiations.clone());
    let writer = client.clone();
    tasks.spawn(async move {
        while let Some((target, batch)) = outbound.recv().await {
            assert_eq!(target, id);
            for packet in batch {
                // Classic initiations are 148 bytes. Transport lengths are multiples of 16.
                if packet.len() == 148 {
                    handshakes.fetch_add(1, Ordering::Relaxed);
                }
                count.fetch_add(1, Ordering::Relaxed);
                writer.send_one(peer, packet.as_ref()).await.unwrap();
            }
        }
    });
    tasks.spawn(async move {
        loop {
            let (source, packet) = client.recv_one().await.unwrap();
            if source == peer {
                inbound.send((id, vec![packet])).unwrap();
            }
        }
    });
    Node {
        ip,
        channel,
        sent,
        initiations,
    }
}

// A new TCP connection in each phase. Read and check bytes at both ends.
async fn exchange(a: &Node, b: &Node, port: u16) {
    let start = Instant::now();
    let dst = (b.ip, port).into();
    let listener = b.channel.tcp_listen(dst).await.unwrap();
    let accept = async {
        let mut s = listener.accept().await.unwrap();
        let mut got = [0; 4];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        s.write_all(b"pong").await.unwrap();
        s.shutdown().await.unwrap();
    };
    let dial = async {
        let mut s = a
            .channel
            .tcp_connect((a.ip, port + 1000).into(), dst)
            .await
            .unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut got = [0; 4];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pong");
        s.shutdown().await.unwrap();
    };
    tokio::join!(accept, dial);
    eprintln!("TCP exchange {port} completed in {:?}", start.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a live DERP relay and ten minutes of wall-clock idle time"]
async fn fresh_dials_after_ten_minutes_of_derp_idle() {
    let url = std::env::var("TS_RS_TEST_DERP_URL")
        .expect("set TS_RS_TEST_DERP_URL to an HTTPS relay URL");
    let relay = ts_derp::ServerConnInfo::default_from_url(&url.parse().unwrap()).unwrap();
    let (ka, kb) = (NodeKeyPair::new(), NodeKeyPair::new());
    let (pa, pb) = (ka.public, kb.public);
    let (ia, ib) = (Ipv4Addr::new(100, 64, 0, 1), Ipv4Addr::new(100, 64, 0, 2));
    let mut tasks = JoinSet::new();
    let a = node(&mut tasks, &relay, ka, pb, ia, ib).await;
    let b = node(&mut tasks, &relay, kb, pa, ib, ia).await;
    let run = async {
        timeout(Duration::from_secs(12), exchange(&a, &b, 8000))
            .await
            .unwrap();
        // Let FINs and the last reactive keepalive finish before taking the baseline.
        sleep(Duration::from_secs(20)).await;
        let sent = || {
            [
                a.sent.load(Ordering::Relaxed),
                b.sent.load(Ordering::Relaxed),
            ]
        };
        let starts =
            || a.initiations.load(Ordering::Relaxed) + b.initiations.load(Ordering::Relaxed);
        let before = sent();
        let warm = starts();
        assert!(warm > 0);
        let start = Instant::now();
        eprintln!("DERP-only warm-up complete, sent {before:?}, idle started");
        sleep(Duration::from_secs(600)).await;
        assert_eq!(sent(), before, "unexpected WireGuard traffic while idle");
        eprintln!("idle {:?}, zero WireGuard packets", start.elapsed());
        timeout(Duration::from_secs(5), async {
            tokio::join!(exchange(&a, &b, 8001), exchange(&b, &a, 8002));
        })
        .await
        .expect("first fresh dials must succeed before a handshake retry");
        assert!(starts() > warm);
        eprintln!(
            "after idle: {} new initiation(s), sent {:?}",
            starts() - warm,
            sent()
        );
    };
    tokio::select! {
        () = run => (),
        result = tasks.join_next() => panic!("transport exited: {result:?}"),
    }
    tasks.shutdown().await;
}

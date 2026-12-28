//! What a node holds, and what still works, while something on the way in does not take packets.

use std::{
    net::IpAddr,
    sync::atomic::{AtomicUsize, Ordering},
};

use ts_bart::RoutingTable as _;
use ts_dataplane::async_tokio::{
    BoundedDataplaneToOverlay, DataPlane, OVERLAY_OUTPUT_BYTES, UNDERLAY_INPUT_BYTES,
};
use ts_keys::{DiscoPrivateKey, NodeKeyPair};
use ts_overlay_router as or;
use ts_transport::{BatchRecvIter, BatchSendIter};

use super::{tests::node_with_keys, *};
use crate::dataplane::OverlayFromDataplane;

struct AllowAll;
impl ts_packetfilter::Filter for AllowAll {
    fn match_for(
        &self,
        _: &ts_packetfilter::PacketInfo,
        _: ts_packetfilter::filter::CapIter,
    ) -> Option<&str> {
        Some("all")
    }
}

/// A node with a real socket, a real data plane, and an overlay transport for each address.
struct End {
    dataplane: Arc<DataPlane>,
    sock: Arc<MagicSock>,
    to_peer: BoundedDataplaneToOverlay,
    overlays: Vec<OverlayFromDataplane>,
    _shutdown: tokio::sync::watch::Sender<bool>,
    tasks: JoinSet<()>,
}

struct Identity {
    node: NodeKeyPair,
    disco: DiscoPrivateKey,
    addresses: Vec<IpAddr>,
}

impl Identity {
    fn new(addresses: &[[u8; 4]]) -> Self {
        Self {
            node: NodeKeyPair::new(),
            disco: DiscoPrivateKey::random(),
            addresses: addresses.iter().map(|&a| a.into()).collect(),
        }
    }

    async fn bind(&self) -> Arc<MagicSock> {
        let to = "127.0.0.1:0".parse().unwrap();
        let sock = MagicSock::bind(to, self.disco.clone(), self.node.public);
        Arc::new(
            sock.await
                .unwrap()
                .with_binding_verifier(Arc::new(|_, _| true)),
        )
    }

    /// Two nodes that know each other's address.
    async fn connect(&self, other: &Self) -> [End; 2] {
        let socks = [self.bind().await, other.bind().await];
        socks[0]
            .confirm_direct_path_for_test(other.disco.public_key(), socks[1].local_addr().unwrap());
        socks[1]
            .confirm_direct_path_for_test(self.disco.public_key(), socks[0].local_addr().unwrap());
        let [a, b] = socks;
        [self.start(a, other).await, other.start(b, self).await]
    }

    async fn start(&self, sock: Arc<MagicSock>, peer: &Self) -> End {
        let dataplane = Arc::new(DataPlane::new(self.node.clone()));
        let (transport, up, down) = dataplane.new_underlay_transport().await;
        let mut db = PeerDb::default();
        let id = db.upsert(&node_with_keys(
            peer.disco.public_key(),
            peer.node.public,
            "peer",
        ));

        let (mut inbound, mut outbound) = (ts_bart::Table::default(), ts_bart::Table::default());
        let mut sources = ts_bart::Table::default();
        let mut overlays = vec![];
        let mut to_peer = None;
        for &address in &self.addresses {
            let (overlay, to, from_peer) = dataplane.new_bounded_overlay_transport().await;
            to_peer = Some(to);
            inbound.insert(address.into(), or::inbound::RouteAction::ToOverlay(overlay));
            overlays.push(from_peer);
        }
        for &address in &peer.addresses {
            outbound.insert(address.into(), or::outbound::RouteAction::Wireguard(id));
            sources.insert(address.into(), id);
        }
        {
            let mut dp = dataplane.inner().await;
            dp.wireguard.upsert_peer(
                ts_tunnel::PeerId(id.0),
                ts_tunnel::PeerConfig {
                    key: peer.node.public,
                    psk: [0; 32].into(),
                    persistent_keepalive_interval: None,
                    hybrid: false,
                },
            );
            dp.ur_out.table.insert(id, transport);
            dp.or_in.swap(inbound);
            dp.or_out.swap(outbound);
            dp.src_filter_in = Arc::new(sources);
            dp.packet_filter = Arc::new(AllowAll);
        }

        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let mut tasks = JoinSet::new();
        let db = Arc::new(RwLock::new(Some(Arc::new(db))));
        let (up, down) = crate::dataplane::underlay_for_test(up, down);
        tasks.spawn(run_direct(
            DirectTransport::new(sock.clone())
                .with_receive_batching(receive_batching_enabled())
                .with_key_lookup(DiscoPeerLookup(db)),
            up,
            down,
            Default::default(),
            None,
            shutdown,
        ));
        let pump = dataplane.clone();
        tasks.spawn(async move { match pump.run().await {} });
        End {
            dataplane,
            sock,
            to_peer: to_peer.expect("an address"),
            overlays,
            _shutdown: stop,
            tasks,
        }
    }
}

/// A UDP packet with `payload` bytes that end with `n`.
fn datagram(from: IpAddr, to: IpAddr, n: u32, payload: usize) -> PacketMut {
    let (IpAddr::V4(from), IpAddr::V4(to)) = (from, to) else {
        unreachable!("IPv4 only")
    };
    let mut packet = vec![0u8; 28 + payload];
    let len = packet.len() as u16;
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&from.octets());
    packet[16..20].copy_from_slice(&to.octets());
    packet[20..24].copy_from_slice(&[1, 0, 1, 0]);
    packet[24..26].copy_from_slice(&(len - 20).to_be_bytes());
    let end = packet.len() - 4;
    packet[end..].copy_from_slice(&n.to_be_bytes());
    PacketMut::from(packet)
}

fn number(packet: &PacketMut) -> u32 {
    u32::from_be_bytes(*packet.as_ref().last_chunk().unwrap())
}

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), future)
        .await
        .unwrap_or_else(|_| panic!("{what} took too long"))
}

/// One consumer of a node takes nothing while its peer sends more than fits. The node keeps the limit
/// and meanwhile answers a disco ping, does a new handshake, and delivers to its other consumer.
/// Then the first consumer gets what was kept, and new packets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_consumer_stops_neither_disco_nor_handshakes_nor_other_consumers() {
    let peer = Identity::new(&[[100, 64, 0, 9]]);
    let node = Identity::new(&[[100, 64, 0, 1], [100, 64, 0, 2]]);
    let [mut sender, mut receiver] = peer.connect(&node).await;
    let from = peer.addresses[0];
    let [stalled, live] = [node.addresses[0], node.addresses[1]];

    const PAYLOAD: usize = 1200;
    let most = OVERLAY_OUTPUT_BYTES / PAYLOAD;
    let mut n = 0;
    // Each round waits for the live consumer, so the socket loses little.
    let mut rounds = 0;
    while (n as usize) < 2 * most {
        let mut batch: Vec<_> = (0..32)
            .map(|i| datagram(from, stalled, n + i, PAYLOAD))
            .collect();
        n += 32;
        batch.push(datagram(from, live, rounds, 4));
        sender.to_peer.send(batch).await.unwrap();
        let got = within("the live consumer", receiver.overlays[1].recv()).await;
        assert_eq!(number(&got.unwrap()[0]), rounds);
        rounds += 1;
    }

    // A disco ping: the pong makes the address trusted again.
    let to = node.disco.public_key();
    sender.sock.lapse_direct_trust_for_test(&to);
    within("the pong", async {
        while sender.sock.best_addr(&to).is_none() {
            sender.sock.send_pings_to_peer_now(&to).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;

    // A handshake: the peer comes back without its session.
    sender.tasks.shutdown().await;
    let sender = peer.start(sender.sock.clone(), &node).await;
    let batch = vec![datagram(from, live, u32::MAX, 4)];
    sender.to_peer.send(batch).await.unwrap();
    let got = within("the new session", receiver.overlays[1].recv()).await;
    assert_eq!(number(&got.unwrap()[0]), u32::MAX);

    // The stalled consumer comes back.
    let queue = &mut receiver.overlays[0];
    let (mut bytes, mut kept) = (0, vec![]);
    while let Ok(batch) = queue.try_recv() {
        bytes += batch.iter().map(PacketMut::capacity).sum::<usize>();
        kept.extend(batch.iter().map(number));
    }
    assert!(bytes <= OVERLAY_OUTPUT_BYTES, "{bytes}");
    assert!(bytes > OVERLAY_OUTPUT_BYTES / 2, "{bytes}");
    assert!(kept.is_sorted());
    let batch = vec![datagram(from, stalled, u32::MAX, 4)];
    sender.to_peer.send(batch).await.unwrap();
    let got = within("the stalled consumer", queue.recv()).await;
    assert_eq!(number(&got.unwrap()[0]), u32::MAX);
    drop(receiver.dataplane);
}

/// Always has 10 packets of 1000 bytes for each of two peers, up to `all` receives.
struct Busy {
    received: AtomicUsize,
    all: usize,
    sent: tokio::sync::mpsc::UnboundedSender<()>,
}

const BUSY_PEERS: [PeerId; 2] = [PeerId(1), PeerId(2)];

impl UnderlayTransport for Busy {
    type PeerKey = PeerId;
    type Error = ts_magicsock::Error;

    async fn send(&self, _: impl BatchSendIter<PeerId>) -> Result<(), Self::Error> {
        self.sent.send(()).ok();
        Ok(())
    }

    async fn recv(&self) -> impl BatchRecvIter<PeerId, Error = Self::Error> {
        let n = self.received.load(Ordering::SeqCst);
        if n == self.all {
            std::future::pending::<()>().await;
        }
        self.received.store(n + 1, Ordering::SeqCst);
        let packets = || {
            let packet = |i| {
                let mut packet = vec![0u8; 1000];
                packet[996..].copy_from_slice(&((10 * n + i) as u32).to_be_bytes());
                PacketMut::from(packet)
            };
            (0..10).map(packet).collect::<Vec<_>>()
        };
        BUSY_PEERS.map(|peer| Ok((peer, packets())))
    }
}

/// While the data plane takes nothing, the direct loop stops receiving at the limit and goes on
/// sending. Every packet arrives, in order for each peer, once the data plane is back. And the loop
/// ends at shutdown although packets wait, which then hold nothing.
#[tokio::test(start_paused = true)]
async fn the_direct_loop_waits_for_the_data_plane_and_still_sends() {
    let (sent_tx, mut sent) = tokio::sync::mpsc::unbounded_channel();
    let transport = Arc::new(Busy {
        received: AtomicUsize::new(0),
        all: 1000,
        sent: sent_tx,
    });
    let (from_dataplane, tx) = UnderlayFromDataplane::for_test(PeerActivity::default());
    let (to_dataplane, mut rx) = UnderlayToDataplane::for_test(PeerActivity::default());
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(run_direct(
        transport.clone(),
        from_dataplane,
        to_dataplane,
        Default::default(),
        None,
        shutdown,
    ));
    let settle = async || tokio::time::sleep(Duration::from_secs(1)).await;
    let fits = UNDERLAY_INPUT_BYTES / (20 * 1000) + 1;
    settle().await;
    assert_eq!(transport.received.load(Ordering::SeqCst), fits);
    for _ in 0..3 {
        tx.send((PeerId(1), vec![PacketMut::from(vec![0u8])]))
            .unwrap();
        within("a send", sent.recv()).await.unwrap();
    }

    // Half of it, then the data plane stalls again.
    let mut next = [0u32; 2];
    let mut take = |(peer, _, packets): ts_dataplane::async_tokio::ReceivedFromPeer| {
        let next = &mut next[BUSY_PEERS.iter().position(|p| *p == peer).unwrap()];
        for packet in packets {
            assert_eq!(number(&packet), *next);
            *next += 1;
        }
        *next
    };
    while take(rx.recv().await.unwrap()) < 5000 {}
    settle().await;
    let received = transport.received.load(Ordering::SeqCst);
    assert!((500..=500 + fits + 1).contains(&received), "{received}");
    while take(rx.recv().await.unwrap()) < 10_000 || !rx.is_empty() {}
    assert_eq!(next, [10_000; 2]);

    task.abort();

    // Again, and stop while packets wait.
    transport.received.store(0, Ordering::SeqCst);
    let (from_dataplane, _tx) = UnderlayFromDataplane::for_test(PeerActivity::default());
    let (to_dataplane, mut rx) = UnderlayToDataplane::for_test(PeerActivity::default());
    let task = tokio::spawn(run_direct(
        transport.clone(),
        from_dataplane,
        to_dataplane,
        Default::default(),
        None,
        stop.subscribe(),
    ));
    settle().await;
    assert_eq!(transport.received.load(Ordering::SeqCst), fits);
    stop.send(true).unwrap();
    within("the end of the loop", task).await.unwrap();
    within("the end of what waited", async {
        while rx.recv().await.is_some() {}
    })
    .await;
}

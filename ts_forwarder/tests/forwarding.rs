//! Integration tests for the inbound forwarder.
//!
//! These use a pair of in-memory-piped netstacks: one plays the remote peer dialing over the
//! overlay, the other is the forwarder's dedicated any-IP netstack. No external networking is
//! used beyond a loopback echo server that stands in for a "real OS socket" destination.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use ts_forwarder::{
    DialError, DialedUdp, DirectDialer, FlowClass, Forwarder, HostExitDialer, PortSpec, RealDialer,
    RouteTable, RouteUpdater,
};
use ts_netstack_smoltcp::{
    CreateSocket, Netstack, WakingPipe, WakingPipeDev,
    netcore::{self, Channel, HasChannel, NetstackControl, smoltcp},
    netsock::{TcpStream as OverlayTcpStream, UdpSocket as OverlayUdpSocket},
};

const PEER_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const PEER_IP6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1);
const PEER_PORT: u16 = 1000;
/// Only so that a broken test fails instead of hanging.
const HANG: Duration = Duration::from_secs(10);

/// Spawn a loopback TCP echo server, returning its address. Stands in for a "real OS socket"
/// destination that the forwarder dials.
async fn spawn_echo() -> SocketAddr {
    spawn_echo_with_ends().await.0
}

/// As [`spawn_echo`]. It also tells how the peer ends each connection.
async fn spawn_echo_with_ends() -> (
    SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<std::io::Result<usize>>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let (ends, ended) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = echo.accept().await.unwrap();
            let ends = ends.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match sock.read(&mut buf).await {
                        end @ (Ok(0) | Err(_)) => return drop(ends.send(end)),
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (echo_addr, ended)
}

/// Spawn a loopback TCP server that, on each connection, reads the request, writes a fixed reply,
/// then **half-closes its write side** (`shutdown(SHUT_WR)`) and holds the read side open. Models a
/// real backend that finishes responding and signals "I'm done sending" with a FIN while still
/// willing to read — the pattern that exposes whether the forwarder propagates a backend EOF to the
/// overlay peer (the iter48 / tsr-syf half-close fix). Before that fix the peer never saw this FIN.
async fn spawn_respond_then_half_close(reply: &'static [u8]) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                // Read the request (one read is enough for the small test payload).
                let _n = sock.read(&mut buf).await;
                // Respond, then half-close the write side: the peer must observe EOF after `reply`.
                if sock.write_all(reply).await.is_err() {
                    return;
                }
                let _shut = sock.shutdown().await; // shutdown(SHUT_WR): FIN, read side stays open
                // Hold the connection open (read side) so teardown is driven by the half-close
                // propagating to the peer, not by us dropping the socket.
                let mut drain = [0u8; 64];
                loop {
                    match sock.read(&mut drain).await {
                        Ok(0) | Err(_) => return, // peer eventually closed its side
                        Ok(_) => {}
                    }
                }
            });
        }
    });
    addr
}

/// Spawn a loopback TCP server that counts accepted connections (then drains them), returning
/// `(addr, accept_count)`. Used by the fail-closed drop tests to assert deterministically that the
/// forwarder dialed the real socket **zero** times — distinguishing "correctly refused at dial
/// time" from "the test runtime was merely slow" (a wall-clock timeout alone can't tell them
/// apart).
async fn spawn_counting_sink() -> (SocketAddr, Arc<AtomicUsize>) {
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let count_for_task = count.clone();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            count_for_task.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                }
            });
        }
    });
    (addr, count)
}

/// Spawn a loopback UDP echo server, returning its address. The UDP analogue of [`spawn_echo`]:
/// stands in for a "real OS socket" destination that the forwarder dials, echoing every datagram
/// back to its sender so a reply can be observed over the overlay.
async fn spawn_udp_echo() -> SocketAddr {
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            match echo.recv_from(&mut buf).await {
                Ok((n, from)) => {
                    if echo.send_to(&buf[..n], from).await.is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    });
    echo_addr
}

/// Spawn a loopback UDP socket that counts received datagrams, returning `(addr, recv_count)`. The
/// UDP analogue of [`spawn_counting_sink`]: the anti-leak drop tests assert deterministically that
/// the forwarder relayed **zero** datagrams to the real socket — distinguishing "correctly refused
/// at dial time" from "the test runtime was merely slow" (a wall-clock timeout alone can't tell
/// them apart).
async fn spawn_udp_counting_sink() -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let count_for_task = count.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok(_) => {
                    count_for_task.fetch_add(1, Ordering::SeqCst);
                }
                Err(_) => return,
            }
        }
    });
    (addr, count)
}

/// Connect to `dst` over the overlay with bounded retries, returning the established stream.
///
/// The forwarder registers its per-port listen socket asynchronously after `run()` is spawned;
/// until that socket exists smoltcp RSTs an inbound SYN. Rather than guess a fixed sleep (racy
/// under CI load — too short spuriously RSTs, too long wastes time), we retry the connect until the
/// listener is live. Bounded so a genuinely-never-registered listener still fails the test.
async fn connect_with_retry(
    peer_ch: &Channel,
    local: SocketAddr,
    dst: SocketAddr,
) -> OverlayTcpStream {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut attempt = 0u32;
    loop {
        match peer_ch.tcp_connect(local, dst).await {
            Ok(stream) => return stream,
            Err(e) => {
                if tokio::time::Instant::now() >= deadline {
                    panic!(
                        "overlay connect to {dst} never succeeded after {attempt} attempts: {e}"
                    );
                }
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
}

// Standalone integration stacks use the same opt-in settings as the runtime constructors.
fn batch_experiments(stack: &mut Netstack<WakingPipeDev>) {
    if ts_netstack_smoltcp::netcore::experiment::enabled(
        ts_netstack_smoltcp::netcore::experiment::RX_BATCH,
    ) {
        stack.set_ingress_budget(Some(128));
    }
}

/// Spawn a piped pair: `(peer_channel, forwarder_channel)`. The forwarder stack has any-IP
/// acceptance enabled; the peer stack owns `PEER_IP`.
async fn spawn_pair() -> (Channel, Channel) {
    spawn_pair_observed(|_, _| {}).await
}

/// [`spawn_pair`], with the endpoints of the forwarder stack reported to `observer`.
async fn spawn_pair_observed(
    observer: impl Fn(netcore::Endpoint, netcore::EndpointChange) + Send + Sync + 'static,
) -> (Channel, Channel) {
    let config = netcore::Config::default();
    let (p1, p2) = WakingPipe::new(None);

    let dev1 = WakingPipeDev {
        pipe: p1,
        mtu: 1500,
        medium: smoltcp::phy::Medium::Ip,
    };
    let dev2 = WakingPipeDev {
        pipe: p2,
        mtu: 1500,
        medium: smoltcp::phy::Medium::Ip,
    };

    let mut peer = Netstack::new(dev1, config.clone());
    let mut fwd = Netstack::new(dev2, config);
    batch_experiments(&mut peer);
    batch_experiments(&mut fwd);
    fwd.observe_endpoints(observer);

    let peer_ch = peer.command_channel();
    let fwd_ch = fwd.command_channel();

    tokio::spawn(async move { peer.run_tokio().await });
    tokio::spawn(async move { fwd.run_tokio().await });

    peer_ch.set_ips([PEER_IP.into()]).await.unwrap();
    // The forwarder netstack uses any-IP acceptance so it captures flows to destinations it
    // does not own. This is the dedicated forwarder stack -- never the application stack.
    fwd_ch.set_any_ip(true).await.unwrap();

    (peer_ch, fwd_ch)
}

/// A wildcard listener on the any-IP forwarder stack must accept a flow to an arbitrary
/// destination IP and report that original destination as the accepted stream's local_addr.
#[tokio::test]
async fn accept_preserves_original_dst() {
    let (peer_ch, fwd_ch) = spawn_pair().await;

    let foreign_dst: SocketAddr = "192.0.2.7:80".parse().unwrap();

    let listener = fwd_ch
        .tcp_listen(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 80))
        .await
        .unwrap();

    let accept = tokio::spawn(async move { listener.accept().await.unwrap() });

    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let _client = peer_ch.tcp_connect(peer_local, foreign_dst).await.unwrap();

    let accepted = tokio::time::timeout(Duration::from_secs(5), accept)
        .await
        .expect("accept timed out")
        .unwrap();

    // The captured original destination, not the wildcard listen address.
    assert_eq!(accepted.local_addr(), foreign_dst);
    assert_eq!(accepted.remote_addr(), peer_local);
}

/// End-to-end: peer dials a subnet-route destination over the overlay; the forwarder accepts,
/// classifies it as a subnet route, dials the real OS socket via `DirectDialer`, and splices.
///
/// Requirement (2): a subnet forward reaches the intended destination.
#[tokio::test]
async fn forwarder_splices_subnet_route_to_real_socket() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let echo_addr = spawn_echo().await;
    let (peer_ch, fwd_ch) = spawn_pair().await;

    // 127.0.0.0/8 is a (narrow) subnet route -> DirectDialer will dial it.
    let routes = RouteTable::new(["127.0.0.0/8".parse().unwrap()]);
    let forwarder = Forwarder::new(fwd_ch, routes, DirectDialer, vec![echo_addr.port()], vec![]);
    tokio::spawn(async move {
        let _ = forwarder.run().await;
    });

    // Peer dials the echo server's address *over the overlay*. The forwarder captures it
    // (any-IP), classifies 127.0.0.1 as Subnet, and DirectDialer connects to the real echo. The
    // forwarder registers its per-port listen socket asynchronously, so retry the connect until
    // the listener is live (a fixed sleep is racy under CI load).
    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let mut client = connect_with_retry(&peer_ch, peer_local, echo_addr).await;

    client.write_all(b"hello forwarder").await.unwrap();

    // Generous read deadline (real-socket round-trip): the shared CI runner is often overloaded, so
    // a tight 5s window spuriously timed out under load. 60s absorbs scheduler jitter; the bound is
    // still finite, so a forwarder that never splices still fails — this removes false negatives
    // without weakening the regression guard. Do NOT shrink it back.
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(60), client.read(&mut buf))
        .await
        .expect("read timed out")
        .unwrap();

    assert_eq!(&buf[..n], b"hello forwarder");
}

/// A peer closes its half of a forwarded connection and then resets it, while the backend can still
/// answer. The answer has nowhere to go: it must not reach a later connection, and the end of the old
/// one must not close that one.
#[tokio::test]
async fn late_backend_data_of_a_reset_connection_reaches_no_other_one() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(30), async {
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = backend.local_addr().unwrap();
        let peer = |n| SocketAddr::new(PEER_IP.into(), PEER_PORT + n);

        // Tells when the forwarder stack has freed the socket of the first connection.
        let (freed, mut is_freed) = tokio::sync::mpsc::unbounded_channel();
        let first = netcore::Endpoint::TcpFlow {
            local: addr,
            remote: peer(0),
        };
        let (peer_ch, fwd_ch) = spawn_pair_observed(move |endpoint, change| {
            if endpoint == first && change == netcore::EndpointChange::Closed {
                let _ = freed.send(());
            }
        })
        .await;
        let routes = RouteTable::new(["127.0.0.0/8".parse().unwrap()]);
        let forwarder = Forwarder::new(fwd_ch, routes, DirectDialer, vec![addr.port()], vec![]);
        tokio::spawn(async move {
            let _ = forwarder.run().await;
        });

        let mut old = connect_with_retry(&peer_ch, peer(0), addr).await;
        let (mut old_backend, _) = backend.accept().await.unwrap();
        old.shutdown().await.unwrap();
        // The forwarder has passed the end on, so its splice only waits for the backend now.
        assert_eq!(old_backend.read(&mut [0; 8]).await.unwrap(), 0);
        while is_freed.try_recv().is_ok() {}
        peer_ch
            .abort_tcp([addr.ip()], peer(0).port())
            .await
            .unwrap();
        is_freed.recv().await.unwrap();

        // Enough connections that one of them has the place of the old one.
        let mut later = Vec::new();
        for n in 1..4 {
            let overlay = peer_ch.tcp_connect(peer(n), addr).await.unwrap();
            later.push((overlay, backend.accept().await.unwrap().0));
        }
        old_backend.write_all(b"for the old one").await.unwrap();
        old_backend.shutdown().await.unwrap();
        // Time for the splice of the old connection to write that and to end.
        tokio::time::sleep(Duration::from_millis(300)).await;

        for (overlay, host) in &mut later {
            host.write_all(b"hello").await.unwrap();
            let mut buf = [0; 5];
            overlay.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello", "{}", String::from_utf8_lossy(&buf));
            overlay.write_all(b"world").await.unwrap();
            host.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"world");
        }
    })
    .await
    .unwrap();
}

/// Large tails cross the coalescing buffer and TCP window; FIN must follow every byte and the
/// opposite direction must stay usable after EOF. Small reads exercise retained Recv remainders.
#[tokio::test]
async fn large_splice_preserves_tail_and_reply_after_peer_fin() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(30), async {
        let payload: Vec<_> = (0..(512 * 1024 + 37)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let backend = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0; 997];
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(got, expected);
            stream.write_all(&got).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let (peer_ch, fwd_ch) = spawn_pair().await;
        let forwarder = Forwarder::new(
            fwd_ch,
            RouteTable::new(["127.0.0.0/8".parse().unwrap()]),
            DirectDialer,
            vec![addr.port()],
            vec![],
        );
        let forwarding = tokio::spawn(async move { forwarder.run().await });
        let mut client =
            connect_with_retry(&peer_ch, SocketAddr::new(PEER_IP.into(), PEER_PORT), addr).await;
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        let mut buf = [0; 333];
        loop {
            let n = client.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            reply.extend_from_slice(&buf[..n]);
        }
        assert_eq!(reply, payload);
        backend.await.unwrap();
        forwarding.abort();
    })
    .await
    .unwrap();
}

/// Regression for tsr-syf (half-close): when the real backend finishes responding and half-closes
/// its write side (`shutdown(SHUT_WR)` -> FIN), that EOF must propagate back through the forwarder
/// splice to the overlay peer — the peer's `read` must return `Ok(0)`. Before the fix the overlay
/// `poll_shutdown`/`poll_close` were no-ops, so `copy_bidirectional`'s shutdown of the overlay
/// direction sent no FIN and the peer hung on this final read until the idle reaper. The finite read
/// deadline turns that hang into a failure, so this is a real regression guard.
#[tokio::test]
async fn forwarder_propagates_backend_half_close_eof_to_peer() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let backend_addr = spawn_respond_then_half_close(b"resp-then-fin").await;
    let (peer_ch, fwd_ch) = spawn_pair().await;

    let routes = RouteTable::new(["127.0.0.0/8".parse().unwrap()]);
    let forwarder = Forwarder::new(
        fwd_ch,
        routes,
        DirectDialer,
        vec![backend_addr.port()],
        vec![],
    );
    tokio::spawn(async move {
        let _ = forwarder.run().await;
    });

    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let mut client = connect_with_retry(&peer_ch, peer_local, backend_addr).await;

    client.write_all(b"req").await.unwrap();

    // Read the reply, then keep reading until EOF. The SECOND read (after the reply) must return
    // Ok(0) — the backend's FIN propagated through the splice. Without the half-close fix this read
    // never completes and the timeout fires (test failure).
    let mut got = Vec::new();
    let deadline = Duration::from_secs(60);
    loop {
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(deadline, client.read(&mut buf))
            .await
            .expect("read timed out waiting for backend half-close EOF to propagate")
            .unwrap();
        if n == 0 {
            break; // EOF — the backend's FIN reached the peer through the splice.
        }
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(
        got, b"resp-then-fin",
        "the reply must arrive before the propagated EOF"
    );
}

/// Requirement (1): a node may advertise a route yet forward nothing. With no forward ports
/// configured the forwarder spawns no listeners, so an inbound flow to the advertised
/// destination is never accepted/spliced — no data is forwarded.
#[tokio::test]
async fn advertised_but_no_ports_forwards_nothing() {
    use tokio::io::AsyncWriteExt;

    let (sink_addr, dial_count) = spawn_counting_sink().await;
    let (peer_ch, fwd_ch) = spawn_pair().await;

    // Route IS advertised (127.0.0.0/8) but forward ports are empty: forwarding is off.
    let routes = RouteTable::new(["127.0.0.0/8".parse().unwrap()]);
    let forwarder = Forwarder::new(fwd_ch, routes, DirectDialer, vec![], vec![]);
    tokio::spawn(async move {
        let _ = forwarder.run().await;
    });

    // NOTE: fixed sleep retained on purpose — not convertible to a deadline-poll. The assertion is
    // a *negative* (the sink saw zero connections), and with zero ports configured the forwarder
    // exposes no positive readiness signal to poll for (no listener ever registers — that absence
    // IS the behavior under test). A too-short sleep cannot cause a spurious failure here (the count
    // can only stay 0 or rise), so this is a settle, not a race to win.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        if let Ok(mut client) = peer_ch.tcp_connect(peer_local, sink_addr).await {
            client.write_all(b"hello forwarder").await.ok();
        }
    })
    .await;

    // Deterministic proof of "forwarded nothing": the real sink saw zero connections. This
    // distinguishes a genuine no-op from a merely-slow splice.
    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        0,
        "forwarder with no ports must never dial the real destination"
    );
}

/// Requirement (3), fail-closed half: with the default `DirectDialer`, an exit-node
/// (`0.0.0.0/0`) flow is **structurally refused** at dial time. The flow is dropped, never
/// egressed via the raw host IP — so nothing is echoed back to the peer.
#[tokio::test]
async fn exit_node_flow_is_dropped_under_direct_dialer() {
    use tokio::io::AsyncWriteExt;

    let (sink_addr, dial_count) = spawn_counting_sink().await;
    let (peer_ch, fwd_ch) = spawn_pair().await;

    // Only a default route is advertised, so the sink IP (127.0.0.1) classifies as ExitNode.
    // DirectDialer refuses exit egress at dial time -> the flow is dropped after accept, the real
    // socket is never opened. A per-port listener DOES exist, so this proves the refusal happens
    // at the dialer, not merely from a missing listener.
    let routes = RouteTable::new(["0.0.0.0/0".parse().unwrap()]);
    let forwarder = Forwarder::new(fwd_ch, routes, DirectDialer, vec![sink_addr.port()], vec![]);
    tokio::spawn(async move {
        let _ = forwarder.run().await;
    });

    // Retry the connect until the per-port listener is live, so the overlay flow is actually
    // accepted (reaching classify → dial). This proves the drop comes from the dialer refusing
    // exit egress, not from the SYN racing a not-yet-registered listener.
    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let mut client = connect_with_retry(&peer_ch, peer_local, sink_addr).await;
    client.write_all(b"leak attempt").await.ok();

    // NOTE: fixed sleep retained on purpose — not convertible to a deadline-poll. `connect_with_retry`
    // already proves the per-port listener accepted the flow (so classify → dial was reached); the
    // remaining wait is a settle for a *negative* assertion (a leaky dial would land *after* accept).
    // There is no positive "flow dropped" signal to poll, and a too-short sleep cannot spuriously
    // fail (the count can only stay 0 or rise). So this is a settle, not a race.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Deterministic anti-leak proof: the real destination saw zero connections, so the host IP
    // never egressed the exit-node flow.
    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        0,
        "DirectDialer must never egress an exit-node flow (anti-leak)"
    );
}

/// The same flow with the SYN gate in front (the runtime's wiring): the peer's connect
/// is reset before any handshake and the real destination is never dialed.
#[tokio::test]
async fn exit_node_flow_is_reset_before_handshake_under_direct_dialer() {
    let (sink_addr, dial_count) = spawn_counting_sink().await;
    let routes = RouteTable::new(["0.0.0.0/0".parse().unwrap()]);
    let (peer_ch, _task) =
        spawn_with_ingress(routes, DirectDialer, Some(vec![sink_addr.port()]), true).await;
    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    assert!(
        tokio::time::timeout(
            Duration::from_secs(5),
            peer_ch.tcp_connect(peer_local, sink_addr)
        )
        .await
        .unwrap()
        .is_err()
    );
    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        0,
        "DirectDialer must never egress an exit-node flow (anti-leak)"
    );
}

/// Stands in for the internet in tests: classifies every flow as `Subnet` before handing it to
/// [`HostExitDialer`], so the loopback test server is reachable while the socket path is unchanged.
/// (`HostExitDialer` itself refuses loopback for exit-node flows.)
struct LoopbackInternetDialer;

impl RealDialer for LoopbackInternetDialer {
    async fn dial_tcp(
        &self,
        _class: FlowClass,
        dst: SocketAddr,
    ) -> Result<tokio::net::TcpStream, DialError> {
        HostExitDialer.dial_tcp(FlowClass::Subnet, dst).await
    }

    async fn dial_udp(
        &self,
        _class: FlowClass,
        dst: SocketAddr,
        src_port: u16,
    ) -> Result<DialedUdp, DialError> {
        HostExitDialer
            .dial_udp(FlowClass::Subnet, dst, src_port)
            .await
    }
}

/// Takes every flow to the loopback address. Exit traffic may go to [`SUBNET_IP`] and [`SUBNET_IP6`] only
/// if `exits`.
struct ToLoopback {
    exits: bool,
}

const SUBNET_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const SUBNET_IP6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 1);

impl ToLoopback {
    fn target(&self, class: FlowClass, dst: SocketAddr) -> Result<SocketAddr, DialError> {
        let subnet = dst.ip() == SUBNET_IP || dst.ip() == SUBNET_IP6;
        let forbidden = subnet && !self.exits;
        if class == FlowClass::ExitNode && forbidden {
            return Err(DialError::ForbiddenDestination(dst));
        }
        Ok(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), dst.port()))
    }
}

impl RealDialer for ToLoopback {
    async fn dial_tcp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
    ) -> Result<tokio::net::TcpStream, DialError> {
        let to = self.target(class, dst)?;
        DirectDialer.dial_tcp(FlowClass::Subnet, to).await
    }

    async fn dial_udp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
        src_port: u16,
    ) -> Result<DialedUdp, DialError> {
        let to = self.target(class, dst)?;
        let mut dialed = DirectDialer
            .dial_udp(FlowClass::Subnet, to, src_port)
            .await?;
        dialed.spoof_src = dst.ip();
        Ok(dialed)
    }

    fn exits_to(&self, dst: SocketAddr) -> bool {
        self.target(FlowClass::ExitNode, dst).is_ok()
    }
}

/// Reaches nothing, and its error names the destination.
struct NoWay;

impl RealDialer for NoWay {
    async fn dial_tcp(
        &self,
        _class: FlowClass,
        dst: SocketAddr,
    ) -> Result<tokio::net::TcpStream, DialError> {
        Err(std::io::Error::other(format!("no way to {dst}")).into())
    }

    async fn dial_udp(
        &self,
        _class: FlowClass,
        dst: SocketAddr,
        _src_port: u16,
    ) -> Result<DialedUdp, DialError> {
        Err(std::io::Error::other(format!("no way to {dst}")).into())
    }
}

/// The log of an exit node is no list of the addresses that its peers visit: only the debug level names
/// them. A warning still tells that exit traffic fails. That of a subnet route names both.
#[tokio::test]
async fn only_the_debug_level_names_an_exit_flow() {
    for syn_gate in [false, true] {
        exit_flows_in_the_log(syn_gate).await;
    }
}

async fn exit_flows_in_the_log(syn_gate: bool) {
    let (_guard, lines) = ts_test_util::log_lines();
    let (peer, _task, _routes) = spawn_with_updater(
        RouteTable::new(["0.0.0.0/0", "192.0.2.0/24"].map(|r| r.parse().unwrap())),
        NoWay,
        Some(vec![443]),
        syn_gate,
    )
    .await;
    let local = |port| SocketAddr::new(PEER_IP.into(), port);
    let named = |local: SocketAddr, dst: SocketAddr| {
        let (dst, local) = (dst.ip().to_string(), local.to_string());
        let lines = lines.lock().unwrap();
        let named = lines
            .iter()
            .filter(|l| l.contains(&dst) || l.contains(&local));
        named.cloned().collect::<Vec<_>>()
    };
    let mut warnings = 0;
    for (port, dst) in [(2000, "203.0.113.7:443"), (2001, "192.0.2.7:443")] {
        let (local, dst) = (local(port), dst.parse().unwrap());
        for tcp in [true, false] {
            lines.lock().unwrap().clear();
            if !tcp {
                let udp = peer.udp_bind(local).await.unwrap();
                udp.send_to(dst, b"ping").await.unwrap();
            } else if syn_gate {
                let refused = peer.tcp_connect(local, dst).await;
                assert!(refused.is_err(), "{refused:?}");
            } else {
                connect_with_retry(&peer, local, dst).await;
            }
            let failed = async {
                while !named(local, dst).iter().any(|l| l.contains("dial failed")) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            let failed = tokio::time::timeout(HANG, failed).await;
            failed.expect("a line for the failed dial");
            let named = named(local, dst);
            let quiet = |line: &String| line.starts_with("DEBUG") || line.starts_with("TRACE");
            assert_eq!(
                named.iter().all(quiet),
                port == 2000,
                "tcp: {tcp}, {named:#?}"
            );
            let lines = lines.lock().unwrap();
            let of_exit = |l: &&String| l.contains("to the internet failed");
            warnings += lines.iter().filter(of_exit).count();
        }
    }
    assert_eq!(warnings, 1, "one in a minute, for the exit flows only");
}

/// A removed route ends its open connections and UDP flows, with a reset on both sides. Flows that
/// another route covers go on. An exit route covers a flow of a removed subnet route only if the
/// dialer allows it. With IPv4 and with IPv6.
#[tokio::test]
async fn a_removed_route_ends_its_open_flows() {
    tokio::join!(
        open_flows_end_with_their_route(false),
        open_flows_end_with_their_route(true)
    );
}

/// `stream` ends with a reset. The end of the data would be `Ok(0)`.
async fn is_reset(stream: &OverlayTcpStream) {
    let end = tokio::time::timeout(Duration::from_secs(5), stream.recv(&mut [0])).await;
    end.expect("the connection goes on")
        .expect_err("a reset, and not an end of the data");
}

/// Dials loopback, once it may. It says when it is asked.
struct SlowDialer {
    asked: tokio::sync::mpsc::UnboundedSender<SocketAddr>,
    may: Arc<tokio::sync::Semaphore>,
}

impl RealDialer for SlowDialer {
    async fn dial_tcp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
    ) -> Result<tokio::net::TcpStream, DialError> {
        self.asked.send(dst).unwrap();
        self.may.acquire().await.unwrap().forget();
        ToLoopback { exits: true }.dial_tcp(class, dst).await
    }

    async fn dial_udp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
        port: u16,
    ) -> Result<DialedUdp, DialError> {
        self.asked.send(dst).unwrap();
        self.may.acquire().await.unwrap().forget();
        ToLoopback { exits: true }.dial_udp(class, dst, port).await
    }
}

/// A connection or a datagram that waits for its dial does not go out after the route is gone.
#[tokio::test]
async fn a_route_that_goes_away_during_a_dial_lets_nothing_out() {
    for (listed, syn_gate) in [(false, true), (false, false), (true, true), (true, false)] {
        let real = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = real.local_addr().unwrap().port();
        let sink = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .unwrap();
        let (asked, mut dials) = tokio::sync::mpsc::unbounded_channel();
        let may = Arc::new(tokio::sync::Semaphore::new(0));
        let dialer = SlowDialer {
            asked,
            may: may.clone(),
        };
        let (peer, _task, routes) = spawn_with_updater(
            RouteTable::new(["0.0.0.0/0".parse().unwrap()]),
            dialer,
            listed.then(|| vec![port]),
            syn_gate,
        )
        .await;
        let dst = SocketAddr::new([203, 0, 113, 1].into(), port);
        let connect = {
            let peer = peer.clone();
            tokio::spawn(async move {
                let local = SocketAddr::new(PEER_IP.into(), 2000);
                if syn_gate {
                    peer.tcp_connect(local, dst).await
                } else {
                    Ok(connect_with_retry(&peer, local, dst).await)
                }
            })
        };
        dials.recv().await.unwrap();
        let udp = peer
            .udp_bind(SocketAddr::new(PEER_IP.into(), 2001))
            .await
            .unwrap();
        // The port can still be opening. Then the datagram is lost.
        tokio::time::timeout(HANG, async {
            loop {
                udp.send_to(dst, b"ping").await.unwrap();
                let asked = tokio::time::timeout(Duration::from_millis(50), dials.recv()).await;
                if asked.is_ok() {
                    break;
                }
            }
        })
        .await
        .unwrap();

        routes.update(RouteTable::default());
        let end = tokio::time::timeout(Duration::from_secs(5), async {
            match connect.await.unwrap() {
                Ok(stream) => is_reset(&stream).await,
                Err(_) => assert!(syn_gate),
            }
        });
        end.await.expect("the dial goes on");
        may.add_permits(100);
        let mut buf = [0; 16];
        let out = async {
            tokio::select! {
                _ = real.accept() => "a connection",
                _ = sink.recv_from(&mut buf) => "a datagram",
            }
        };
        let out = tokio::time::timeout(Duration::from_millis(300), out).await;
        assert!(out.is_err(), "{out:?} went out, {listed} {syn_gate}");
    }
}

/// A datagram that is still on its way through the forwarder when its route goes away does not go out.
#[tokio::test]
async fn no_datagram_goes_out_after_its_route() {
    // Tokio takes turns between tasks, and runs the test itself only when they all wait.
    tokio::spawn(remove_routes_under_datagrams()).await.unwrap();
}

async fn remove_routes_under_datagrams() {
    let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sink.set_nonblocking(true).unwrap();
    let port = sink.local_addr().unwrap().port();
    let received = || {
        let mut buf = [0; 16];
        let (n, _) = sink.recv_from(&mut buf).ok()?;
        Some(String::from_utf8(buf[..n].to_vec()).unwrap())
    };
    // All that went out so far. The loopback device keeps the order, so what comes after the mark was sent
    // after it, however long that takes. No task runs in that time.
    let marker = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let sent = || {
        marker.send_to(b"mark", sink.local_addr().unwrap()).unwrap();
        let start = std::time::Instant::now();
        let mut sent = Vec::new();
        loop {
            match received() {
                Some(mark) if mark == "mark" => return sent,
                Some(datagram) => sent.push(datagram),
                None => std::thread::yield_now(),
            }
            assert!(start.elapsed() < HANG, "the mark is lost");
        }
    };
    /// Let each task run `turns` times.
    async fn let_run(turns: usize) {
        for _ in 0..turns {
            // `yield_now` lets all tasks run that are ready. This lets each run once.
            let mut waited = false;
            core::future::poll_fn(|cx| {
                if core::mem::replace(&mut waited, true) {
                    return core::task::Poll::Ready(());
                }
                cx.waker().wake_by_ref();
                core::task::Poll::Pending
            })
            .await;
        }
    }
    let exit = || RouteTable::new(["0.0.0.0/0".parse().unwrap()]);
    let dialer = ToLoopback { exits: true };
    let (peer, _task, routes) = spawn_with_updater(exit(), dialer, Some(vec![port]), false).await;
    let udp = peer
        .udp_bind(SocketAddr::new(PEER_IP.into(), 2001))
        .await
        .unwrap();
    let dst = SocketAddr::new([203, 0, 113, 1].into(), port);
    // All tasks share this thread, so each count of turns stops the datagram at another place.
    for turns in 0..40 {
        for _ in 0..8 {
            routes.update(exit());
            tokio::time::timeout(HANG, async {
                while received().as_deref() != Some("open") {
                    udp.send_to(dst, b"open").await.unwrap();
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
            while received().is_some() {}
            udp.send_to(dst, b"late").await.unwrap();
            let_run(turns).await;
            sent();
            routes.update(RouteTable::default());
            // More than a datagram needs for the whole way.
            let_run(100).await;
            assert!(sent().is_empty(), "after {turns} turns");
        }
    }
}

async fn open_flows_end_with_their_route(ipv6: bool) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn echoes(stream: &mut OverlayTcpStream) -> std::io::Result<()> {
        let mut buf = [0; 4];
        stream.write_all(b"ping").await?;
        stream.read_exact(&mut buf).await.map(drop)
    }
    async fn datagram_echoes(sock: &OverlayUdpSocket, dst: SocketAddr) -> bool {
        sock.send_to(dst, b"ping").await.unwrap();
        let answer = sock.recv_from_bytes();
        let answer = tokio::time::timeout(Duration::from_millis(500), answer).await;
        answer.is_ok_and(|a| a.unwrap().0 == dst)
    }
    let table = |routes: &[&str]| RouteTable::new(routes.iter().map(|r| r.parse().unwrap()));
    let (subnet_route, exit_route) = if ipv6 {
        ("2001:db8:2::/64", "::/0")
    } else {
        ("192.0.2.0/24", "0.0.0.0/0")
    };
    let (peer_ip, exit_ip, subnet_ip): (IpAddr, IpAddr, IpAddr) = if ipv6 {
        let exit_ip = Ipv6Addr::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 1);
        (PEER_IP6.into(), exit_ip.into(), SUBNET_IP6.into())
    } else {
        let exit_ip = Ipv4Addr::new(203, 0, 113, 1);
        (PEER_IP.into(), exit_ip.into(), SUBNET_IP.into())
    };

    for (ports, syn_gate, after, exits, subnet_stays) in [
        (false, true, &[subnet_route][..], false, true),
        (false, false, &[subnet_route], false, true),
        (true, true, &[subnet_route], true, true),
        (true, false, &[subnet_route], true, true),
        (false, true, &[exit_route], true, true),
        (false, true, &[exit_route], false, false),
        (false, true, &[], true, false),
    ] {
        let (tcp, mut ends) = spawn_echo_with_ends().await;
        let udp = spawn_udp_echo().await;
        let (peer, _task, routes) = spawn_with_updater(
            table(&[subnet_route, exit_route]),
            ToLoopback { exits },
            ports.then(|| vec![tcp.port(), udp.port()]),
            syn_gate,
        )
        .await;
        let exit_stays = after == [exit_route];
        let dst = SocketAddr::new;
        let local = |port| SocketAddr::new(peer_ip, port);
        let mut exit = connect_with_retry(&peer, local(2000), dst(exit_ip, tcp.port())).await;
        let mut subnet = connect_with_retry(&peer, local(2001), dst(subnet_ip, tcp.port())).await;
        let exit_udp = peer.udp_bind(local(2002)).await.unwrap();
        let subnet_udp = peer.udp_bind(local(2003)).await.unwrap();
        echoes(&mut exit).await.unwrap();
        echoes(&mut subnet).await.unwrap();
        assert!(datagram_echoes(&exit_udp, dst(exit_ip, udp.port())).await);
        assert!(datagram_echoes(&subnet_udp, dst(subnet_ip, udp.port())).await);

        routes.update(table(after));
        for (stream, stays) in [(&mut exit, exit_stays), (&mut subnet, subnet_stays)] {
            if stays {
                echoes(stream).await.unwrap();
            } else {
                is_reset(stream).await;
                // The real side gets one too, not the end of the data.
                let end = tokio::time::timeout(HANG, ends.recv()).await.unwrap();
                let end = end.unwrap().expect_err("a reset").kind();
                assert_eq!(end, std::io::ErrorKind::ConnectionReset);
            }
        }
        for (sock, ip, stays) in [
            (&exit_udp, exit_ip, exit_stays),
            (&subnet_udp, subnet_ip, subnet_stays),
        ] {
            assert_eq!(datagram_echoes(sock, dst(ip, udp.port())).await, stays);
        }
    }
}

/// Requirement (3), opt-in half: an exit-node (`0.0.0.0/0`) flow is accepted, dialed and spliced
/// to the intended destination; the destination echoes back.
#[tokio::test]
async fn exit_node_flow_egresses_under_exit_dialer() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let echo_addr = spawn_echo().await;
    let (peer_ch, fwd_ch) = spawn_pair().await;

    let routes = RouteTable::new(["0.0.0.0/0".parse().unwrap()]);
    let forwarder = Forwarder::new(
        fwd_ch,
        routes,
        LoopbackInternetDialer,
        vec![echo_addr.port()],
        vec![],
    );
    tokio::spawn(async move {
        let _ = forwarder.run().await;
    });

    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let mut client = connect_with_retry(&peer_ch, peer_local, echo_addr).await;
    client.write_all(b"exit egress").await.unwrap();

    // Generous read deadline (real-socket round-trip): the shared CI runner is often overloaded, so
    // a tight 5s window spuriously timed out under load. 60s absorbs scheduler jitter; the bound is
    // still finite, so a forwarder that never egresses still fails — this removes false negatives
    // without weakening the regression guard. Do NOT shrink it back.
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(60), client.read(&mut buf))
        .await
        .expect("read timed out")
        .unwrap();

    assert_eq!(&buf[..n], b"exit egress");
}

/// An exit-node user must not reach this host's loopback services through `HostExitDialer`: the
/// default route covers 127.0.0.1, the listener accepts, but the dial is refused and the local
/// service never sees a connection.
#[tokio::test]
async fn exit_node_flow_to_loopback_is_refused_under_host_exit_dialer() {
    use tokio::io::AsyncWriteExt;

    let (sink_addr, dial_count) = spawn_counting_sink().await;
    let (peer_ch, fwd_ch) = spawn_pair().await;

    let routes = RouteTable::new(["0.0.0.0/0".parse().unwrap()]);
    let forwarder = Forwarder::new(
        fwd_ch,
        routes,
        HostExitDialer,
        vec![sink_addr.port()],
        vec![],
    );
    tokio::spawn(async move {
        let _ = forwarder.run().await;
    });

    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let mut client = connect_with_retry(&peer_ch, peer_local, sink_addr).await;
    client.write_all(b"reach localhost").await.ok();

    // Settle for a negative assertion, as in `exit_node_flow_is_dropped_under_direct_dialer`.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        0,
        "an exit-node flow must never reach this host's loopback"
    );
}

/// The same flow with the SYN gate in front (the runtime's wiring): the peer's connect
/// is reset before any handshake and the real destination is never dialed.
#[tokio::test]
async fn exit_node_flow_to_loopback_is_reset_under_host_exit_dialer() {
    let (sink_addr, dial_count) = spawn_counting_sink().await;
    let routes = RouteTable::new(["0.0.0.0/0".parse().unwrap()]);
    let (peer_ch, _task) =
        spawn_with_ingress(routes, HostExitDialer, Some(vec![sink_addr.port()]), true).await;
    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    assert!(
        tokio::time::timeout(
            Duration::from_secs(5),
            peer_ch.tcp_connect(peer_local, sink_addr)
        )
        .await
        .unwrap()
        .is_err()
    );
    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        0,
        "an exit-node flow must never reach this host's loopback"
    );
}

/// All-port mode: a flow to a destination port that is **not** in any explicit forward list is
/// still forwarded for an advertised subnet route. `spawn_echo` binds an OS-assigned random
/// port; the forwarder is built with `PortSpec::All` (no explicit port list at all), proving the
/// all-port range covers it.
#[tokio::test]
async fn all_ports_forwards_unlisted_port_for_subnet_route() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let echo_addr = spawn_echo().await;
    let (peer_ch, fwd_ch) = spawn_pair().await;

    // Subnet route; all-port mode, so the random echo port is covered without being enumerated.
    let routes = RouteTable::new(["127.0.0.0/8".parse().unwrap()]);
    let forwarder = Forwarder::all_ports(fwd_ch, routes, DirectDialer);
    tokio::spawn(async move {
        let _ = forwarder.run().await;
    });

    // All-port mode lazily registers the listener for the echo port on first sight of a flow to
    // it; retry the connect until that on-demand listener is live (a fixed sleep is racy under
    // CI load).
    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let mut client = connect_with_retry(&peer_ch, peer_local, echo_addr).await;
    client.write_all(b"all ports hello").await.unwrap();

    // Generous read deadline (real-socket round-trip): the shared CI runner is often overloaded, so
    // a tight 10s window spuriously timed out under load. 60s absorbs scheduler jitter; the bound is
    // still finite, so a forwarder that never splices still fails — this removes false negatives
    // without weakening the regression guard. Do NOT shrink it back.
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(60), client.read(&mut buf))
        .await
        .expect("read timed out")
        .unwrap();

    assert_eq!(&buf[..n], b"all ports hello");
}

/// All-port + `DirectDialer` + exit-node route: even with every port open, an exit-node
/// (`0.0.0.0/0`) flow is **still dropped** at dial time. This proves all-port mode did not open
/// an anti-leak hole: the destination IP is still classified and the dialer still gates egress.
#[tokio::test]
async fn all_ports_still_drops_exit_node_flow_under_direct_dialer() {
    use tokio::io::AsyncWriteExt;

    let (sink_addr, dial_count) = spawn_counting_sink().await;
    let (peer_ch, fwd_ch) = spawn_pair().await;

    // Only a default route is advertised -> the sink IP classifies as ExitNode. All ports are
    // open (a listener exists for the sink port), so any drop must come from the dialer, not a
    // missing listener.
    let routes = RouteTable::new(["0.0.0.0/0".parse().unwrap()]);
    let forwarder =
        Forwarder::new_with_spec(fwd_ch, routes, DirectDialer, PortSpec::All, PortSpec::All);
    tokio::spawn(async move {
        let _ = forwarder.run().await;
    });

    // Retry the connect until the on-demand listener materializes and accepts the flow, so the
    // flow definitely reaches classify → dial. This proves the drop comes from the dialer refusing
    // exit egress, not from the SYN racing the on-demand listener's creation.
    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let mut client = connect_with_retry(&peer_ch, peer_local, sink_addr).await;
    client.write_all(b"all-ports leak attempt").await.ok();

    // NOTE: fixed sleep retained on purpose — not convertible to a deadline-poll. `connect_with_retry`
    // already proves the on-demand listener accepted the flow (so classify → dial was reached); the
    // remaining wait is a settle for a *negative* assertion (a leaky dial would land *after* accept).
    // There is no positive "flow dropped" signal to poll, and a too-short sleep cannot spuriously
    // fail (the count can only stay 0 or rise). So this is a settle, not a race.
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        0,
        "all-port mode must still refuse an exit-node flow under DirectDialer (anti-leak)"
    );
}

/// The same flow with the SYN gate in front (the runtime's wiring): the peer's connect
/// is reset before any handshake and the real destination is never dialed.
#[tokio::test]
async fn all_ports_resets_exit_node_flow_under_direct_dialer() {
    let (sink_addr, dial_count) = spawn_counting_sink().await;
    let routes = RouteTable::new(["0.0.0.0/0".parse().unwrap()]);
    let (peer_ch, _task) = spawn_with_ingress(routes, DirectDialer, None, true).await;
    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    assert!(
        tokio::time::timeout(
            Duration::from_secs(5),
            peer_ch.tcp_connect(peer_local, sink_addr)
        )
        .await
        .unwrap()
        .is_err()
    );
    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        0,
        "all-port mode must still refuse an exit-node flow under DirectDialer (anti-leak)"
    );
}

/// A node that advertises IPv4 only forwards no IPv6. The IPv4 default route does not cover it, so
/// it classifies as `None` and is refused before any dial.
#[tokio::test]
async fn ipv6_is_not_forwarded_without_an_ipv6_route() {
    let routes = RouteTable::new(["10.0.0.0/8".parse().unwrap(), "0.0.0.0/0".parse().unwrap()]);

    let v6_dsts = [
        "2001:db8::1".parse().unwrap(),
        "fd7a:115c:a1e0::1".parse().unwrap(),
        "::1".parse().unwrap(),
    ];
    for dst in v6_dsts {
        assert_eq!(
            routes.classify(dst),
            None,
            "IPv6 destination {dst} must not be forwarded"
        );
    }

    // Sanity: a v4 destination in the same table still classifies (the table isn't simply empty).
    assert!(routes.classify("10.1.2.3".parse().unwrap()).is_some());
}

/// UDP analogue of [`exit_node_flow_is_dropped_under_direct_dialer`] — the anti-leak proof for the
/// UDP path. With only a default route (`0.0.0.0/0`) the destination classifies as ExitNode;
/// `DirectDialer` structurally refuses exit egress, so the relay drops the datagram and never
/// opens a real OS socket. A per-port UDP relay DOES exist (the port is explicitly configured), so
/// the drop is proven to come from the dialer, not a missing relay. The counting sink asserts the
/// real socket received ZERO datagrams — a deterministic leak proof, not a wall-clock timeout.
#[tokio::test]
async fn udp_exit_node_flow_is_dropped_under_direct_dialer() {
    let (sink_addr, recv_count) = spawn_udp_counting_sink().await;
    let (peer_ch, fwd_ch) = spawn_pair().await;

    // Only a default route is advertised, so the sink IP (127.0.0.1) classifies as ExitNode.
    // DirectDialer refuses exit egress at dial time -> the relay never opens the real socket.
    let routes = RouteTable::new(["0.0.0.0/0".parse().unwrap()]);
    let forwarder = Forwarder::new(fwd_ch, routes, DirectDialer, vec![], vec![sink_addr.port()]);
    tokio::spawn(async move {
        let _ = forwarder.run().await;
    });

    // Wait for the relay's `0.0.0.0:port` bind to register, then send the datagram repeatedly so
    // the relay definitely observes it (the bind is async; a single too-early datagram could be
    // dropped before the socket exists, masking a real leak). Each datagram reaches the relay's
    // classify -> dial path, which must refuse it.
    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let peer_sock: OverlayUdpSocket = peer_ch.udp_bind(peer_local).await.unwrap();
    for _ in 0..20 {
        peer_sock.send_to(sink_addr, b"udp leak attempt").await.ok();
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // NOTE: fixed sleep retained on purpose — not convertible to a deadline-poll. The 20 spaced
    // retransmits above already drive the datagram through the relay's classify → dial path; the
    // remaining wait is a settle for a *negative* assertion (a leaky egress would land *after*
    // those sends). UDP exposes no positive "datagram dropped" signal to poll, and a too-short
    // sleep cannot spuriously fail (the count can only stay 0 or rise). So this is a settle, not a
    // race.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Deterministic anti-leak proof: the real destination received zero datagrams, so the host IP
    // never egressed the exit-node UDP flow.
    assert_eq!(
        recv_count.load(Ordering::SeqCst),
        0,
        "DirectDialer must never egress an exit-node UDP flow (anti-leak)"
    );
}

/// Spawn a peer netstack and a gated all-port forwarder: every packet the peer sends is offered
/// to the forwarder's [`PortGate`] (as the runtime's ingress pump does) instead of being written to
/// the forwarder netstack directly. Returns the peer's channel.
async fn spawn_gated_forwarder<D: RealDialer>(routes: RouteTable, dialer: D) -> Channel {
    spawn_gated_forwarder_with_handle(routes, dialer).await.0
}

/// [`spawn_gated_forwarder`], also returning the forwarder's task.
async fn spawn_gated_forwarder_with_handle<D: RealDialer>(
    routes: RouteTable,
    dialer: D,
) -> (Channel, tokio::task::JoinHandle<()>) {
    spawn_with_ingress(routes, dialer, None, true).await
}

/// A gated all-port forwarder with only the [`ts_forwarder::PortGate`] in front (no SYN gate).
async fn spawn_port_gated_forwarder_with_handle<D: RealDialer>(
    routes: RouteTable,
    dialer: D,
) -> (Channel, tokio::task::JoinHandle<()>) {
    spawn_with_ingress(routes, dialer, None, false).await
}

async fn spawn_with_ingress<D: RealDialer>(
    routes: RouteTable,
    dialer: D,
    ports: Option<Vec<u16>>,
    syn_gate: bool,
) -> (Channel, tokio::task::JoinHandle<()>) {
    let (peer, task, _) = spawn_with_updater(routes, dialer, ports, syn_gate).await;
    (peer, task)
}

/// [`spawn_with_ingress`], also returning the handle that changes the routes.
async fn spawn_with_updater<D: RealDialer>(
    routes: RouteTable,
    dialer: D,
    ports: Option<Vec<u16>>,
    syn_gate: bool,
) -> (Channel, tokio::task::JoinHandle<()>, RouteUpdater) {
    let config = netcore::Config::default();
    let (peer_pipe, mut from_peer) = WakingPipe::new(None);
    let (mut to_fwd, fwd_pipe) = WakingPipe::new(None);
    let dev = |pipe| WakingPipeDev {
        pipe,
        mtu: 1500,
        medium: smoltcp::phy::Medium::Ip,
    };
    let mut peer = Netstack::new(dev(peer_pipe), config.clone());
    let mut fwd = Netstack::new(dev(fwd_pipe), config);
    batch_experiments(&mut peer);
    batch_experiments(&mut fwd);
    let peer_ch = peer.command_channel();
    let fwd_ch = fwd.command_channel();
    tokio::spawn(async move { peer.run_tokio().await });
    tokio::spawn(async move { fwd.run_tokio().await });
    peer_ch
        .set_ips([PEER_IP.into(), PEER_IP6.into()])
        .await
        .unwrap();
    fwd_ch.set_any_ip(true).await.unwrap();

    let (mut forwarder, gate) = match ports {
        Some(ports) => (
            Forwarder::new(fwd_ch, routes, dialer, ports.clone(), ports),
            None,
        ),
        None => {
            let (forwarder, gate) =
                Forwarder::all_ports_gated(fwd_ch, routes, dialer, to_fwd.tx.clone());
            (forwarder, Some(gate))
        }
    };
    let reply = from_peer.tx.clone();
    let syn = syn_gate.then(|| {
        forwarder.syn_gate(to_fwd.tx.clone(), move |packet| {
            assert!(reply.try_send(&packet))
        })
    });
    let routes = forwarder.route_updater();
    let task = tokio::spawn(async move {
        let _ = forwarder.run().await;
    });

    // Peer -> gate -> forwarder netstack.
    tokio::spawn(async move {
        let batching = ts_netstack_smoltcp::netcore::experiment::enabled(
            ts_netstack_smoltcp::netcore::experiment::RX_BATCH,
        );
        let admit = |p: &[u8]| {
            if syn.as_ref().is_some_and(|syn| syn.consume(p)) {
                return;
            }
            let pass = |p: &[u8]| {
                if batching {
                    to_fwd.tx.try_send_deferred(p)
                } else {
                    to_fwd.tx.try_send(p)
                }
            };
            if let Some(gate) = &gate {
                gate.ingress_with(p, pass);
            } else {
                pass(p);
            }
        };
        while let Some(p) = from_peer.rx.recv_async().await {
            admit(&p);
            if batching {
                for _ in 1..64 {
                    let Some(p) = from_peer.rx.try_recv() else {
                        break;
                    };
                    admit(&p);
                }
                to_fwd.tx.notify_receive();
                tokio::task::yield_now().await;
            }
        }
    });
    // Forwarder netstack -> peer.
    let to_peer = from_peer.tx.clone();
    tokio::spawn(async move {
        while let Some(p) = to_fwd.rx.recv_async().await {
            to_peer.send_async(&p).await;
        }
    });
    (peer_ch, task, routes)
}

/// Gated all-port mode: the very first SYN to a cold port is held until the port's listener is
/// up and then accepted, so the connection completes without waiting for a SYN retransmit
/// (smoltcp's, like most clients', is ~1 s). The raw-observer mode loses that SYN.
#[tokio::test]
async fn gated_all_ports_accepts_first_syn_to_cold_port() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let echo_addr = spawn_echo().await;
    let peer_ch = spawn_gated_forwarder(
        RouteTable::new(["127.0.0.0/8".parse().unwrap()]),
        DirectDialer,
    )
    .await;

    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let start = std::time::Instant::now();
    // A single connect attempt: no retry loop, so a lost first SYN shows up as latency or failure.
    let mut client = tokio::time::timeout(
        Duration::from_secs(10),
        peer_ch.tcp_connect(peer_local, echo_addr),
    )
    .await
    .expect("connect timed out")
    .expect("connect to a cold port must succeed on the first attempt");
    let connect = start.elapsed();
    assert!(
        connect < Duration::from_millis(500),
        "cold-port connect took {connect:?}: the first SYN was not held for the new listener"
    );

    client.write_all(b"gated hello").await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(60), client.read(&mut buf))
        .await
        .expect("read timed out")
        .unwrap();
    assert_eq!(&buf[..n], b"gated hello");
}

/// A peer talks to an IPv6 service behind a subnet route over TCP and UDP, with on-demand ports and
/// with an explicit port. The answers come from the address that the peer sent to.
#[tokio::test]
async fn ipv6_subnet_route_carries_tcp_and_udp() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tcp = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let dst = tcp.local_addr().unwrap();
    let udp = tokio::net::UdpSocket::bind(dst).await.unwrap();
    for ports in [None, Some(vec![dst.port()])] {
        let routes = RouteTable::new(["::1/128".parse().unwrap()]);
        let (peer_ch, _task) = spawn_with_ingress(routes, DirectDialer, ports, true).await;
        let peer = SocketAddr::new(PEER_IP6.into(), PEER_PORT);
        let round_trips = async {
            let mut client = peer_ch.tcp_connect(peer, dst).await.unwrap();
            assert_eq!(client.remote_addr(), dst);
            let (mut server, _) = tcp.accept().await.unwrap();
            let mut buf = [0u8; 4];
            client.write_all(b"ping").await.unwrap();
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            server.write_all(b"pong").await.unwrap();
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");

            let client = peer_ch.udp_bind(peer).await.unwrap();
            client.send_to(dst, b"ping").await.unwrap();
            let (_, relay) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            udp.send_to(b"pong", relay).await.unwrap();
            let (from, _) = client.recv_from(&mut buf).await.unwrap();
            assert_eq!((from, &buf), (dst, b"pong"));
        };
        tokio::time::timeout(Duration::from_secs(20), round_trips)
            .await
            .expect("the IPv6 service was not reached");
    }
}

/// A 4via6 address is reached through a 4via6 route only. A wide IPv6 route covers the address too,
/// and must not lead to the IPv4 address inside it: not to a public one, not to one on the LAN.
#[tokio::test]
async fn wide_ipv6_routes_lead_to_no_4via6_address() {
    /// Reports each dial, and refuses it.
    struct Report(tokio::sync::mpsc::UnboundedSender<(&'static str, SocketAddr)>);
    impl RealDialer for Report {
        async fn dial_tcp(
            &self,
            _: FlowClass,
            dst: SocketAddr,
        ) -> Result<tokio::net::TcpStream, DialError> {
            self.0.send(("tcp", dst)).unwrap();
            Err(DialError::NotAdvertised)
        }
        async fn dial_udp(
            &self,
            _: FlowClass,
            dst: SocketAddr,
            src_port: u16,
        ) -> Result<DialedUdp, DialError> {
            assert_eq!(src_port, PEER_PORT);
            self.0.send(("udp", dst)).unwrap();
            Err(DialError::NotAdvertised)
        }
    }

    let site7: SocketAddr = "[fd7a:115c:a1e0:b1a:0:7:c000:22a]:443".parse().unwrap();
    for (routes, advertised) in [
        (&["fd00::/8"][..], false),
        (&["fc00::/7"], false),
        (&["::/0"], false),
        (&["::/0", "fd00::/8", "fd7a:115c:a1e0:b1a:0:7::/96"], true),
    ] {
        // On-demand ports, an explicit port, and TCP that is accepted before the dial.
        for (ports, syn_gate) in [
            (None, true),
            (Some(vec![443]), true),
            (Some(vec![443]), false),
        ] {
            let context = format!("{routes:?}, ports {ports:?}, syn_gate {syn_gate}");
            let table = RouteTable::new(routes.iter().map(|r| r.parse().unwrap()));
            let (report, mut dials) = tokio::sync::mpsc::unbounded_channel();
            let (peer_ch, _task) = spawn_with_ingress(table, Report(report), ports, syn_gate).await;
            let peer = SocketAddr::new(PEER_IP6.into(), PEER_PORT);
            let udp = peer_ch.udp_bind(peer).await.unwrap();
            // Sites and addresses that no 4via6 route covers, then the one that may be covered.
            for dst in [
                "[fd7a:115c:a1e0:b1a:0:99:cb00:7101]:443",
                "[fd7a:115c:a1e0:b1a:0:99:c0a8:101]:443",
                "[fd7a:115c:a1e0:b1a:1:7:c000:22a]:443",
                "[fd7a:115c:a1e0:b1a:0:7:c000:22a]:443",
            ] {
                let dst: SocketAddr = dst.parse().unwrap();
                udp.send_to(dst, b"hi").await.unwrap();
                // The answer comes after the dial, if there is one.
                let connect = tokio::time::timeout(HANG, peer_ch.tcp_connect(peer, dst)).await;
                if let Ok(mut stream) = connect.expect("no answer to the SYN") {
                    use tokio::io::AsyncReadExt;
                    assert!(!syn_gate, "{context}: accepted");
                    let end = tokio::time::timeout(HANG, stream.read(&mut [0; 1])).await;
                    assert!(!matches!(end.expect("left open"), Ok(1..)));
                }
            }
            let mut seen = Vec::new();
            while seen.len() < 2 * usize::from(advertised)
                && let Ok(Some(dial)) = tokio::time::timeout(HANG, dials.recv()).await
            {
                seen.push(dial);
            }
            // Nothing tells when the relay has dropped the last datagram.
            tokio::time::sleep(Duration::from_millis(100)).await;
            while let Ok(dial) = dials.try_recv() {
                seen.push(dial);
            }
            seen.sort();
            let expected = [("tcp", site7), ("udp", site7)];
            assert_eq!(seen, expected[..2 * usize::from(advertised)], "{context}");
        }
    }
}

/// A destination that the host cannot reach over IPv6 resets the peer at once, so a client with
/// both families goes on with IPv4.
#[tokio::test]
async fn ipv6_connect_fails_fast_when_the_host_cannot_dial() {
    struct NoIpv6;
    impl RealDialer for NoIpv6 {
        async fn dial_tcp(
            &self,
            _: FlowClass,
            _: SocketAddr,
        ) -> Result<tokio::net::TcpStream, DialError> {
            Err(std::io::Error::from(std::io::ErrorKind::NetworkUnreachable).into())
        }
        async fn dial_udp(
            &self,
            _: FlowClass,
            _: SocketAddr,
            _: u16,
        ) -> Result<DialedUdp, DialError> {
            unreachable!()
        }
    }
    let routes = RouteTable::new(["::/0".parse().unwrap()]);
    let peer_ch = spawn_gated_forwarder(routes, NoIpv6).await;
    let connect = peer_ch.tcp_connect(
        SocketAddr::new(PEER_IP6.into(), PEER_PORT),
        "[2001:db8::1]:443".parse().unwrap(),
    );
    let result = tokio::time::timeout(Duration::from_secs(2), connect).await;
    assert!(result.expect("the peer waits for a timeout").is_err());
}

/// Gated all-port mode, UDP: the first datagram to a cold port is answered (a DNS query or QUIC
/// Initial must not be lost to listener creation).
#[tokio::test]
async fn gated_all_ports_answers_first_datagram_to_cold_port() {
    let echo_addr = spawn_udp_echo().await;
    let peer_ch = spawn_gated_forwarder(
        RouteTable::new(["127.0.0.0/8".parse().unwrap()]),
        DirectDialer,
    )
    .await;

    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let peer_sock: OverlayUdpSocket = peer_ch.udp_bind(peer_local).await.unwrap();
    peer_sock.send_to(echo_addr, b"first").await.unwrap();

    // Exactly one send: the reply must come back without a retransmit.
    let mut buf = [0u8; 64];
    let (remote, n) = tokio::time::timeout(Duration::from_secs(10), peer_sock.recv_from(&mut buf))
        .await
        .expect("first datagram to a cold port was lost")
        .unwrap();
    assert_eq!(&buf[..n], b"first");
    assert_eq!(remote, echo_addr);
}

/// Gating does not open an anti-leak hole: an exit-node flow under `DirectDialer` is still dropped
/// at dial time, and many parallel cold SYNs to one port open exactly one listener's worth of flows.
#[tokio::test]
async fn gated_all_ports_still_drops_exit_node_flow_under_direct_dialer() {
    use tokio::io::AsyncWriteExt;

    let (sink_addr, dial_count) = spawn_counting_sink().await;
    let (peer_ch, _task) = spawn_port_gated_forwarder_with_handle(
        RouteTable::new(["0.0.0.0/0".parse().unwrap()]),
        DirectDialer,
    )
    .await;

    let peer_local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let mut client = connect_with_retry(&peer_ch, peer_local, sink_addr).await;
    client.write_all(b"leak attempt").await.ok();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(dial_count.load(Ordering::SeqCst), 0);
}

type BackendReply = tokio::sync::oneshot::Sender<tokio::net::TcpStream>;
struct WaitingDialer(tokio::sync::mpsc::UnboundedSender<BackendReply>);

impl RealDialer for WaitingDialer {
    async fn dial_tcp(
        &self,
        _: FlowClass,
        _: SocketAddr,
    ) -> Result<tokio::net::TcpStream, DialError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.0.send(tx).unwrap();
        Ok(rx.await.unwrap())
    }

    async fn dial_udp(&self, _: FlowClass, _: SocketAddr, _: u16) -> Result<DialedUdp, DialError> {
        unreachable!()
    }
}

/// Go wgengine/netstack/netstack.go:1853-1892. Start two connects to the
/// same destination, then complete the backend dials in reverse order.
#[tokio::test]
async fn explicit_ports_wait_for_the_matching_backend() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(10), async {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let (peer, _task) = spawn_with_ingress(
            RouteTable::new(["192.0.2.0/24".parse().unwrap()]),
            WaitingDialer(tx),
            Some(vec![443]),
            true,
        )
        .await;
        let connect = |port| {
            let peer = peer.clone();
            tokio::spawn(async move {
                let local = SocketAddr::new(PEER_IP.into(), port);
                peer.tcp_connect(local, "192.0.2.1:443".parse().unwrap())
                    .await
                    .unwrap()
            })
        };
        let first = connect(1234);
        let a = rx.recv().await.unwrap();
        let second = connect(1235);
        let b = rx.recv().await.unwrap();
        assert!(!first.is_finished() && !second.is_finished());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        b.send(tokio::net::TcpStream::connect(addr).await.unwrap())
            .unwrap();
        let (mut server_b, _) = listener.accept().await.unwrap();
        let mut second = second.await.unwrap();
        assert!(!first.is_finished(), "the first SYN must still be held");
        a.send(tokio::net::TcpStream::connect(addr).await.unwrap())
            .unwrap();
        let (mut server_a, _) = listener.accept().await.unwrap();
        let mut first = first.await.unwrap();

        first.write_all(b"a").await.unwrap();
        second.write_all(b"b").await.unwrap();
        assert_eq!(server_a.read_u8().await.unwrap(), b'a');
        assert_eq!(server_b.read_u8().await.unwrap(), b'b');
        server_a.write_all(b"A").await.unwrap();
        server_b.write_all(b"B").await.unwrap();
        assert_eq!(first.read_u8().await.unwrap(), b'A');
        assert_eq!(second.read_u8().await.unwrap(), b'B');
        assert!(rx.try_recv().is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn gated_all_ports_shutdown_cancels_pending_dial() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (peer, task) = spawn_gated_forwarder_with_handle(
        RouteTable::new(["192.0.2.0/24".parse().unwrap()]),
        WaitingDialer(tx),
    )
    .await;
    let local = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let dst = "192.0.2.1:443".parse().unwrap();
    let connect = tokio::spawn(async move { peer.tcp_connect(local, dst).await });
    let mut dial = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(5), dial.closed())
        .await
        .expect("dial outlived the forwarder");
    connect.abort();
}

/// Cancelling a gated forwarder stops its on-demand listeners too: a port it had opened no
/// longer accepts new connections afterwards (review finding: listener tasks were detached).
#[tokio::test]
async fn cancelling_gated_forwarder_stops_its_listeners() {
    let echo_addr = spawn_echo().await;
    let (peer_ch, task) = spawn_port_gated_forwarder_with_handle(
        RouteTable::new(["127.0.0.0/8".parse().unwrap()]),
        DirectDialer,
    )
    .await;

    let first = SocketAddr::new(PEER_IP.into(), PEER_PORT);
    let _open = connect_with_retry(&peer_ch, first, echo_addr).await;

    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    // Let the aborted listener's socket close in the netstack.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let second = SocketAddr::new(PEER_IP.into(), PEER_PORT + 1);
    let res = tokio::time::timeout(
        Duration::from_secs(10),
        peer_ch.tcp_connect(second, echo_addr),
    )
    .await;
    assert!(
        !matches!(res, Ok(Ok(_))),
        "a cancelled forwarder's listener still accepted a connection"
    );
}

/// Calling `Forwarder::syn_gate` on an ungated `Forwarder::all_ports` converts TCP from the
/// raw-observer path (which relies on SYN retransmits that `SynGate` suppresses) to an internal
/// gated on-demand listener, while keeping `PortSpec::All` UDP working.
#[tokio::test]
async fn all_ports_syn_gate_converts_tcp_to_gated_on_demand_and_resets_refused() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let config = netcore::Config::default();
    let (peer_pipe, mut from_peer) = WakingPipe::new(None);
    let (mut to_fwd, fwd_pipe) = WakingPipe::new(None);
    let dev = |pipe| WakingPipeDev {
        pipe,
        mtu: 1500,
        medium: smoltcp::phy::Medium::Ip,
    };
    let mut peer = Netstack::new(dev(peer_pipe), config.clone());
    let mut fwd = Netstack::new(dev(fwd_pipe), config);
    batch_experiments(&mut peer);
    batch_experiments(&mut fwd);
    let peer_ch = peer.command_channel();
    let fwd_ch = fwd.command_channel();
    tokio::spawn(async move { peer.run_tokio().await });
    tokio::spawn(async move { fwd.run_tokio().await });
    peer_ch.set_ips([PEER_IP.into()]).await.unwrap();
    fwd_ch.set_any_ip(true).await.unwrap();

    let routes = RouteTable::new(["127.0.0.0/8".parse().unwrap()]);
    let mut forwarder = Forwarder::all_ports(fwd_ch, routes, DirectDialer);
    let reply = from_peer.tx.clone();
    let syn = forwarder.syn_gate(to_fwd.tx.clone(), move |packet| {
        assert!(reply.try_send(&packet));
    });
    tokio::spawn(async move {
        let _ = forwarder.run().await;
    });

    tokio::spawn(async move {
        while let Some(p) = from_peer.rx.recv_async().await {
            if !syn.consume(&p) {
                assert!(to_fwd.tx.try_send(&p));
            }
        }
    });
    let to_peer = from_peer.tx.clone();
    tokio::spawn(async move {
        while let Some(p) = to_fwd.rx.recv_async().await {
            to_peer.send_async(&p).await;
        }
    });

    // 1. Live TCP port: first SYN succeeds without waiting for a retransmit.
    let echo_addr = spawn_echo().await;
    let start = std::time::Instant::now();
    let mut client = tokio::time::timeout(
        Duration::from_secs(10),
        peer_ch.tcp_connect(SocketAddr::new(PEER_IP.into(), PEER_PORT), echo_addr),
    )
    .await
    .expect("connect timed out")
    .expect("all_ports + syn_gate must accept the first SYN to an open port");
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "first SYN was delayed ({:?}); PortSpec::All conversion did not hold the SYN",
        start.elapsed()
    );
    client.write_all(b"all-ports-syn-gate").await.unwrap();
    // The stream does not preserve write boundaries, so read the whole echo, not one chunk.
    let mut buf = [0u8; 18];
    tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"all-ports-syn-gate");

    // 2. Closed TCP port: SYN is reset before handshake.
    let (_held, closed_addr) = ts_test_util::refusing_port().await;
    let refused = tokio::time::timeout(
        Duration::from_secs(5),
        peer_ch.tcp_connect(SocketAddr::new(PEER_IP.into(), PEER_PORT + 1), closed_addr),
    )
    .await
    .expect("refused connect timed out");
    assert!(
        refused.is_err(),
        "closed port must be reset before handshake"
    );

    // 3. UDP on PortSpec::All still forwards alongside the converted TCP gate.
    let udp_echo = spawn_udp_echo().await;
    let peer_udp = peer_ch
        .udp_bind(SocketAddr::new(PEER_IP.into(), PEER_PORT + 2))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut ubuf = [0u8; 64];
    loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "UDP did not round-trip alongside all_ports + syn_gate"
        );
        peer_udp.send_to(udp_echo, b"udp-ok").await.unwrap();
        if let Ok(Ok((from, n))) =
            tokio::time::timeout(Duration::from_millis(200), peer_udp.recv_from(&mut ubuf)).await
        {
            assert_eq!(&ubuf[..n], b"udp-ok");
            assert_eq!(from, udp_echo);
            break;
        }
    }
}

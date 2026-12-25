//! UDP per-flow relay with source-spoofed replies and idle-flow expiry.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};
use ts_netstack_smoltcp::{CreateSocket, netcore::Channel, netsock::UdpSocket as OverlayUdpSocket};

use crate::{
    class::RouteTable,
    dialer::RealDialer,
    ipv6_reject::{ip_builder, reject_ipv6},
    syn_gate::Reply,
};

/// How long a UDP flow may go without a datagram in either direction before it is reaped. Matches
/// Go's netstack forwarder: 2 minutes, so QUIC/streaming flows survive quiet stretches.
const UDP_IDLE: Duration = Duration::from_secs(120);
/// [`UDP_IDLE`] for port 53: DNS flows are one-shot, so their sockets are released sooner (Go's
/// value too).
const UDP_IDLE_DNS: Duration = Duration::from_secs(30);

/// The idle timeout for flows on `port`.
fn udp_idle(port: u16) -> Duration {
    if port == 53 { UDP_IDLE_DNS } else { UDP_IDLE }
}
/// Max time to wait for the real backend UDP dial to complete before dropping the flow.
///
/// `dial_udp` binds + `connect`s a real socket; a stalled dial must not block the per-port recv
/// loop indefinitely. On timeout the datagram is dropped (fail-closed) — never direct-dialed.
const UDP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Max payload we read from a real reply socket in one go.
const MAX_DATAGRAM: usize = 65_535;
/// Max concurrent UDP flows per port. Each flow holds a real OS socket (an fd) plus a reply-pump
/// task, so without a cap a peer sweeping many distinct `(peer, dst)` pairs on one port would
/// materialize an unbounded number of sockets/tasks between reap cycles — process-wide fd
/// exhaustion. At the cap a datagram that would open a *new* flow is dropped (fail-closed, never
/// dialed), so existing flows keep working and the reaper frees slots as flows idle out. Mirrors
/// the TCP path's `MAX_INFLIGHT_SPLICES`. Go has no such limit: its netstack opens a socket for every
/// forwarded flow (v1.106.0 `wgengine/netstack/netstack.go:2030-2084,2138-2189`).
///
/// `pub(crate)` so the all-port manager's global-cap sizing invariant can be asserted in tests.
pub(crate) const MAX_UDP_FLOWS: usize = 512;

/// State for one active UDP flow, keyed by `(peer, dst)`.
struct FlowState {
    real: Arc<tokio::net::UdpSocket>,
    pump: tokio::task::AbortHandle,
    /// Last datagram in either direction, in milliseconds since the port's epoch. The reply pump
    /// updates it too, so a flow that mostly receives (a stream answering a quiet client) is not
    /// reaped while replies are still flowing.
    last: Arc<AtomicU64>,
    /// Owned permit from the optional process-wide (cross-port) flow semaphore, held for the
    /// flow's lifetime: it is released when this `FlowState` is dropped (i.e. when the flow is
    /// reaped for idleness or removed on a send error), freeing a slot in the global budget.
    /// `None` when no global cap is configured (the explicit-port path).
    _global_permit: Option<OwnedSemaphorePermit>,
    /// The port's live-flow count, decremented when this flow ends.
    live: Option<Arc<AtomicUsize>>,
}

impl Drop for FlowState {
    fn drop(&mut self) {
        self.pump.abort();
        if let Some(live) = &self.live {
            live.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Run a UDP forwarder for a single port.
///
/// Binds the wildcard address on the forwarder's any-IP netstack, capturing inbound datagrams to
/// any IPv4 or IPv6 destination on this port. Maintains a per-`(peer, dst)` flow to
/// a real OS UDP socket; replies are sent back with the source spoofed as the original
/// destination so the peer sees answers from the address it targeted.
///
/// `global_flows` is an optional process-wide flow semaphore shared across *all* port relays of
/// an all-port forwarder. When `Some`, opening a NEW flow must acquire a global permit (in
/// addition to this relay's per-port [`MAX_UDP_FLOWS`] bound); at the global cap the datagram is
/// dropped (fail-closed). The permit is stored in the flow's [`FlowState`] and released when the
/// flow ends, so it bounds the *aggregate* flow count across the up-to-`MAX_PORTS` relays
/// all-port mode can spawn. When `None` (the explicit-port path) only the per-port cap applies.
///
/// `reject` sends a packet back to the peer. An IPv6 datagram that cannot be forwarded is refused
/// through it, see [`refuse_ipv6`].
///
/// `ready` fires once the port is bound. `live`, if given, tracks this port's open flow count,
/// so an owner can tell a quiet port from one that is still relaying replies.
///
/// Loops until the netstack channel closes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_udp_port<D: RealDialer>(
    channel: Channel,
    port: u16,
    routes: tokio::sync::watch::Receiver<RouteTable>,
    dialer: Arc<D>,
    global_flows: Option<Arc<Semaphore>>,
    reject: Option<Reply>,
    ready: Option<tokio::sync::oneshot::Sender<()>>,
    live: Option<Arc<AtomicUsize>>,
) -> Result<(), ts_netstack_smoltcp::netcore::Error> {
    let bind_addr = SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), port);
    let overlay = Arc::new(channel.udp_bind(bind_addr).await?);
    tracing::debug!(%port, "udp forwarder listening");
    if let Some(ready) = ready {
        let _ = ready.send(());
    }

    let idle = udp_idle(port);
    let epoch = Instant::now();
    let now_ms = move || u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut flows: HashMap<(SocketAddr, SocketAddr), FlowState> = HashMap::new();
    // Reap at half the idle window so a flow lives at most ~1.5x `idle` after its last datagram.
    let mut reap = tokio::time::interval(idle / 2);
    reap.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Kept while the timer fires: the netstack may have handed a datagram to this receive already,
    // and dropping it would lose the datagram.
    let recv = overlay.recv_from_with_dst_bytes();
    tokio::pin!(recv);

    loop {
        tokio::select! {
            received = &mut recv => {
                recv.set(overlay.recv_from_with_dst_bytes());
                let (peer, dst, payload) = received?;

                let real = match flows.get_mut(&(peer, dst)) {
                    Some(flow) => {
                        flow.last.store(now_ms(), Ordering::Relaxed);
                        flow.real.clone()
                    }
                    None => {
                        // Bound concurrent flows per port: at the cap, drop a datagram that would
                        // open a NEW flow (fail-closed — no dial, no socket/task) rather than let a
                        // dst-sweep exhaust fds. Existing flows are unaffected; the reaper frees
                        // slots as flows idle out.
                        if flows.len() >= MAX_UDP_FLOWS {
                            tracing::warn!(
                                %dst, %peer, max = MAX_UDP_FLOWS,
                                "drop: at max concurrent udp flows"
                            );
                            continue;
                        }
                        // Then, if a global (cross-port) cap is configured, reserve a global slot
                        // for this new flow. Non-blocking `try_acquire_owned` so the recv loop is
                        // never stalled; at the global cap we DROP the datagram (fail-closed, no
                        // dial/socket), exactly like the per-port drop. The permit is held in the
                        // flow's `FlowState` and released when the flow ends. `None` => no global
                        // gate (behaves as before). Acquired before the dial so an over-cap flow
                        // opens no real socket.
                        let global_permit = match &global_flows {
                            Some(sem) => {
                                let Ok(gp) = sem.clone().try_acquire_owned() else {
                                    tracing::warn!(
                                        %dst, %peer,
                                        "drop: at max GLOBAL udp flows"
                                    );
                                    continue;
                                };
                                Some(gp)
                            }
                            None => None,
                        };
                        let Some(class) = routes.borrow().classify(dst.ip()) else {
                            tracing::warn!(%dst, %peer, "drop: destination not advertised");
                            refuse_ipv6(reject.as_ref(), peer, dst, &payload);
                            continue;
                        };
                        let dialed = match tokio::time::timeout(
                            UDP_DIAL_TIMEOUT,
                            dialer.dial_udp(class, dst, peer.port()),
                        )
                        .await
                        {
                            Ok(Ok(d)) => d,
                            Ok(Err(e)) => {
                                tracing::warn!(%dst, %peer, ?class, error = %e, "udp dial refused or failed");
                                refuse_ipv6(reject.as_ref(), peer, dst, &payload);
                                continue;
                            }
                            Err(_elapsed) => {
                                tracing::warn!(%dst, %peer, ?class, "drop: udp dial timed out");
                                refuse_ipv6(reject.as_ref(), peer, dst, &payload);
                                continue;
                            }
                        };
                        let real = Arc::new(dialed.sock);
                        let last = Arc::new(AtomicU64::new(now_ms()));
                        let pump = spawn_reply_pump(
                            real.clone(),
                            overlay.clone(),
                            peer,
                            dialed.spoof_src,
                            last.clone(),
                            now_ms,
                        );
                        flows.insert(
                            (peer, dst),
                            FlowState {
                                real: real.clone(),
                                pump,
                                last,
                                _global_permit: global_permit,
                                live: live.clone().inspect(|l| {
                                    l.fetch_add(1, Ordering::Relaxed);
                                }),
                            },
                        );
                        real
                    }
                };

                if let Err(e) = real.send(&payload).await {
                    tracing::debug!(%dst, %peer, error = %e, "udp forward send failed");
                    flows.remove(&(peer, dst));
                }
            }
            _ = reap.tick() => {
                let before = flows.len();
                // Age, not a `now - idle` cutoff: near the epoch that cutoff saturates to 0, and a
                // flow created in the port's first millisecond (`last == 0`, e.g. the gate's held
                // first datagram) would be reaped by `interval`'s immediate first tick.
                let (now, idle_ms) = (now_ms(), u64::try_from(idle.as_millis()).unwrap_or(u64::MAX));
                flows.retain(|_, f| now.saturating_sub(f.last.load(Ordering::Relaxed)) < idle_ms);
                let reaped = before - flows.len();
                if reaped > 0 {
                    tracing::trace!(reaped, "reaped idle udp flows");
                }
            }
        }
    }
}

/// Tell the peer that its IPv6 datagram is not forwarded, with ICMPv6 administratively prohibited.
///
/// A client that has both families tries IPv6 first. On a host without IPv6 it would wait for a
/// timeout before it uses IPv4. An IPv4 datagram is dropped without an answer, as Go does for both.
fn refuse_ipv6(reject: Option<&Reply>, peer: SocketAddr, dst: SocketAddr, payload: &[u8]) {
    let Some(reject) = reject.filter(|_| dst.is_ipv6()) else {
        return;
    };
    let builder = ip_builder(peer.ip(), dst.ip()).udp(peer.port(), dst.port());
    let mut datagram = Vec::with_capacity(builder.size(payload.len()));
    if builder.write(&mut datagram, payload).is_ok()
        && let Some(refusal) = reject_ipv6(&datagram)
    {
        reject(refusal);
    }
}

/// Relay replies from a real UDP socket back over the overlay, spoofing the source address as
/// the original destination the peer targeted. Each reply refreshes the flow's `last` activity.
///
/// A reply the overlay socket can't send (e.g. larger than its buffer) is dropped; the pump keeps
/// running, so one oversized datagram doesn't silence the rest of the flow. It also outlives an error
/// of `recv`: that is an ICMP error for a datagram sent before, for example because nothing listened
/// on the port yet. The pump ends with its flow.
fn spawn_reply_pump(
    real: Arc<tokio::net::UdpSocket>,
    overlay: Arc<OverlayUdpSocket>,
    peer: SocketAddr,
    spoof_src: IpAddr,
    last: Arc<AtomicU64>,
    now_ms: impl Fn() -> u64 + Send + 'static,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            match real.recv(&mut buf).await {
                Ok(n) => {
                    last.store(now_ms(), Ordering::Relaxed);
                    if let Err(e) = overlay.send_to_from(peer, spoof_src, &buf[..n]).await {
                        tracing::debug!(%peer, %spoof_src, len = n, error = %e, "udp reply dropped");
                    }
                }
                Err(e) => {
                    tracing::debug!(%peer, error = %e, "udp reply recv failed");
                    // So that an error that stays does not keep a CPU busy.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    })
    .abort_handle()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go's netstack forwarder timeouts: 2 min for UDP flows, 30 s for DNS.
    #[test]
    fn idle_timeouts_match_go() {
        assert_eq!(udp_idle(53), Duration::from_secs(30));
        assert_eq!(udp_idle(443), Duration::from_secs(120));
        assert_eq!(udp_idle(3478), Duration::from_secs(120));
    }

    /// UDP analogue of `forwarder_splices_subnet_route_to_real_socket`: a peer's datagram to a
    /// subnet-route destination reaches a real OS socket, and the reply comes back with the
    /// destination as its source.
    ///
    /// One datagram is enough, because it is sent after the relay reports its port bound. Sent
    /// earlier it would reach a stack with no socket and be lost.
    #[tokio::test]
    async fn udp_forwarder_splices_subnet_route_to_real_socket() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let (peer_ip, peer_ch, fwd_ch) = crate::tcp::tests::linked_stacks().await;
        let routes = RouteTable::new(["127.0.0.0/8".parse().unwrap()]);
        let (_routes_tx, routes) = tokio::sync::watch::channel(routes);
        let (ready, bound) = tokio::sync::oneshot::channel();
        tokio::spawn(run_udp_port(
            fwd_ch,
            echo_addr.port(),
            routes,
            Arc::new(crate::DirectDialer),
            None,
            None,
            Some(ready),
            None,
        ));
        bound.await.unwrap();

        let peer = peer_ch
            .udp_bind(SocketAddr::new(peer_ip.into(), 20000))
            .await
            .unwrap();
        peer.send_to(echo_addr, b"ping").await.unwrap();
        let round_trip = async {
            let mut buf = [0u8; 64];
            let (n, relay) = echo.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping");
            echo.send_to(b"pong", relay).await.unwrap();
            let (from, n) = peer.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"pong");
            assert_eq!(
                from, echo_addr,
                "the source is the address the peer sent to"
            );
        };
        // Only so that a relay that forwards nothing fails instead of hanging.
        tokio::time::timeout(Duration::from_secs(60), round_trip)
            .await
            .expect("the datagram was never relayed");
    }

    /// A datagram to a port on which nothing listens yet comes back as an error of the socket. The
    /// flow still relays the replies of a server that starts later.
    #[tokio::test]
    async fn a_refused_datagram_does_not_silence_the_flow() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        drop(server);

        let real = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        real.connect(addr).await.unwrap();
        let (peer_ip, peer_ch, fwd_ch) = crate::tcp::tests::linked_stacks().await;
        let any = SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), addr.port());
        let overlay = Arc::new(fwd_ch.udp_bind(any).await.unwrap());
        let peer_addr = SocketAddr::new(peer_ip.into(), 20000);
        let peer = peer_ch.udp_bind(peer_addr).await.unwrap();
        let last = Arc::new(AtomicU64::new(0));
        let pump = spawn_reply_pump(real.clone(), overlay, peer_addr, addr.ip(), last, || 0);

        real.send(b"too early").await.unwrap();
        // Long enough for the pump to get the error.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let server = tokio::net::UdpSocket::bind(addr).await.unwrap();
        server
            .send_to(b"pong", real.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let reply = tokio::time::timeout(Duration::from_secs(10), peer.recv_from(&mut buf));
        let (from, n) = reply.await.expect("the flow is silent").unwrap();
        assert_eq!((from, &buf[..n]), (addr, &b"pong"[..]));
        pump.abort();
    }

    /// The timer that reaps idle flows fires while datagrams arrive, for the first time when the port
    /// opens. It must not cost one of them.
    #[test]
    fn the_reap_timer_loses_no_datagram() {
        // Look at the timers between any two tasks, as other threads do in a real runtime.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .event_interval(1)
            .build()
            .unwrap();
        runtime.block_on(send_while_the_reap_timer_fires());
    }

    async fn send_while_the_reap_timer_fires() {
        /// Reports each destination, and refuses it.
        struct Report(tokio::sync::mpsc::UnboundedSender<SocketAddr>);
        impl RealDialer for Report {
            async fn dial_tcp(
                &self,
                _: crate::FlowClass,
                _: SocketAddr,
            ) -> Result<tokio::net::TcpStream, crate::DialError> {
                unreachable!()
            }
            async fn dial_udp(
                &self,
                _: crate::FlowClass,
                dst: SocketAddr,
                _: u16,
            ) -> Result<crate::DialedUdp, crate::DialError> {
                self.0.send(dst).unwrap();
                Err(crate::DialError::NotAdvertised)
            }
        }

        let (peer_ip, peer_ch, fwd_ch) = crate::tcp::tests::linked_stacks().await;
        let routes = RouteTable::new(["198.51.100.0/24".parse().unwrap()]);
        let (_routes_tx, routes) = tokio::sync::watch::channel(routes);
        let (dialed, mut dials) = tokio::sync::mpsc::unbounded_channel();
        let (ready, bound) = tokio::sync::oneshot::channel();
        tokio::spawn(run_udp_port(
            fwd_ch,
            443,
            routes,
            Arc::new(Report(dialed)),
            None,
            None,
            Some(ready),
            None,
        ));
        bound.await.unwrap();
        let peer = peer_ch
            .udp_bind(SocketAddr::new(peer_ip.into(), 20000))
            .await
            .unwrap();
        // The timer fires at each step of the way that a datagram takes through the two stacks.
        for round in 0..=250u8 {
            let dst = SocketAddr::from(([198, 51, 100, round], 443));
            peer.send_to(dst, b"hi").await.unwrap();
            for _ in 0..round % 25 {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(UDP_IDLE / 2).await;
            let arrived = tokio::time::timeout(Duration::from_secs(1), dials.recv()).await;
            let arrived = arrived.unwrap_or_else(|_| panic!("datagram {round} was lost"));
            assert_eq!(arrived, Some(dst));
        }
    }

    const PEER6: std::net::Ipv6Addr =
        std::net::Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1);
    const DST6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);

    /// Send an IPv4 and an IPv6 datagram to a relay with these routes and this dialer. Returns the
    /// first refusal that the peer gets.
    async fn first_refusal<D: RealDialer>(routes: &[&str], dialer: D) -> Vec<u8> {
        use ts_netstack_smoltcp::netcore::NetstackControl;

        let (peer_ip, peer_ch, fwd_ch) = crate::tcp::tests::linked_stacks().await;
        peer_ch
            .set_ips([peer_ip.into(), PEER6.into()])
            .await
            .unwrap();
        let routes = RouteTable::new(routes.iter().map(|r| r.parse().unwrap()));
        let (_routes_tx, routes) = tokio::sync::watch::channel(routes);
        let (refused, mut refusals) = tokio::sync::mpsc::unbounded_channel();
        let (ready, bound) = tokio::sync::oneshot::channel();
        tokio::spawn(run_udp_port(
            fwd_ch,
            443,
            routes,
            Arc::new(dialer),
            None,
            Some(Arc::new(move |packet| drop(refused.send(packet)))),
            Some(ready),
            None,
        ));
        bound.await.unwrap();
        for (peer, dst) in [
            (IpAddr::from(peer_ip), "8.8.8.8:443".parse().unwrap()),
            (PEER6.into(), SocketAddr::new(DST6.into(), 443)),
        ] {
            let sock = peer_ch
                .udp_bind(SocketAddr::new(peer, 20000))
                .await
                .unwrap();
            sock.send_to(dst, b"hi").await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(60), refusals.recv())
            .await
            .expect("the datagram was swallowed")
            .unwrap()
    }

    /// An IPv6 datagram that is not forwarded is answered. An IPv4 one is not, as before.
    #[tokio::test(start_paused = true)]
    async fn an_ipv6_datagram_that_is_not_forwarded_is_answered() {
        use ts_netstack_smoltcp::netcore::smoltcp::wire::{Icmpv6Packet, Ipv6Packet, UdpPacket};

        /// A dial that never ends.
        struct Stuck;
        impl RealDialer for Stuck {
            async fn dial_tcp(
                &self,
                _: crate::FlowClass,
                _: SocketAddr,
            ) -> Result<tokio::net::TcpStream, crate::DialError> {
                unreachable!()
            }
            async fn dial_udp(
                &self,
                _: crate::FlowClass,
                _: SocketAddr,
                _: u16,
            ) -> Result<crate::DialedUdp, crate::DialError> {
                std::future::pending().await
            }
        }

        for refusal in [
            first_refusal(&["0.0.0.0/0", "::/0"], crate::DirectDialer).await,
            first_refusal(&["0.0.0.0/0"], crate::DirectDialer).await,
            first_refusal(&["0.0.0.0/0", "::/0"], Stuck).await,
        ] {
            let ip = Ipv6Packet::new_checked(&refusal[..]).expect("an answer to IPv6 only");
            assert_eq!((ip.src_addr(), ip.dst_addr()), (DST6, PEER6));
            let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
            assert!(icmp.verify_checksum(&DST6, &PEER6));
            assert_eq!((u8::from(icmp.msg_type()), icmp.msg_code()), (1, 1));
            // The peer finds its socket by the datagram that the error quotes.
            let quoted = Ipv6Packet::new_checked(&ip.payload()[8..]).unwrap();
            assert_eq!((quoted.src_addr(), quoted.dst_addr()), (PEER6, DST6));
            let udp = UdpPacket::new_checked(quoted.payload()).unwrap();
            assert_eq!((udp.src_port(), udp.dst_port()), (20000, 443));
            assert_eq!(udp.payload(), b"hi");
        }
    }
}

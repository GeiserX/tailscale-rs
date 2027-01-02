//! Hold a SYN outside smoltcp until the outbound dial succeeds. The listener hands
//! the accepted overlay stream back to the task that owns the matching backend.
//! Go wgengine/netstack/netstack.go:1683-1691,1821-1823,1853-1892.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    sync::{oneshot, watch},
    task::JoinSet,
    time::timeout,
};
use ts_netstack_smoltcp::{
    WakingPipeSender,
    netcore::smoltcp::{
        phy::ChecksumCapabilities,
        wire::{IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, TcpRepr},
    },
    netsock::TcpStream as Overlay,
};

use crate::{
    Admit, DialError, DialedUdp, FlowClass, PortGate, PortSpec, RealDialer, RouteTable,
    class::route_gone,
    flow_log,
    flows::{Flows, Permit},
    ipv6_reject::{ip_builder, reject_ipv6, reset_syn},
    tcp,
};

#[derive(Clone, Copy)]
pub(crate) struct Timeouts {
    dial: Duration,
    handshake: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            dial: tcp::DIAL_TIMEOUT,
            handshake: Duration::from_secs(30),
        }
    }
}

/// How long a failed handshake waits before it offers its reset to a full
/// ingress queue again.
const RESET_RETRY: Duration = Duration::from_millis(10);

type Key = (SocketAddr, SocketAddr);

struct Opened {
    /// The connected backend.
    real: tokio::net::TcpStream,
    /// Gets the socket of the peer.
    rx: oneshot::Receiver<Overlay>,
    /// If the port gate holds the SYN: gets the release of it.
    held: Option<oneshot::Receiver<()>>,
}

struct Handoff {
    expected_seq: u32,
    send: oneshot::Sender<Overlay>,
}

#[derive(Default)]
struct State {
    // Some only between successful dial and accept. Keep the key during the
    // splice too, so a late duplicate SYN cannot start a second backend dial.
    flows: HashMap<Key, Option<Handoff>>,
    // Explicit listeners start asynchronously. An immediate backend success
    // must not race their registration. On-demand ports use PortGate instead.
    ready: Option<HashMap<u16, watch::Sender<bool>>>,
}

type Shared = Arc<Mutex<State>>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Own the reservation across dial, handshake and splice, including cancellation.
struct Flow {
    key: Key,
    state: Shared,
    flows: Flows,
    /// Until the handshake is done. Go v1.106.8 wgengine/netstack/netstack.go:1721-1727.
    attempt: Option<Permit>,
    /// Until the splice has ended.
    _permit: Permit,
}

impl Flow {
    /// Connect the backend, then release the SYN to the stack. Ends when the route is `gone`.
    /// Any failure here happens before release and must reset the original SYN.
    async fn open<D: RealDialer>(
        &self,
        dialer: Arc<D>,
        class: FlowClass,
        mut gone: Pin<&mut impl Future<Output = ()>>,
        ready: Option<watch::Receiver<bool>>,
        timeouts: Timeouts,
        gate: Option<PortGate>,
        ingress: WakingPipeSender,
        syn: Vec<u8>,
        ack: u32,
    ) -> Option<Opened> {
        let (peer, dst) = self.key;
        let dialed = tokio::select! {
            biased;
            () = gone.as_mut() => {
                tracing::debug!(%peer, %dst, "TCP backend dial given up: no route covers it any more");
                return None;
            }
            dialed = timeout(timeouts.dial, dialer.dial_tcp(class, dst)) => dialed,
        };
        let real = match dialed {
            Ok(Ok(real)) => real,
            Ok(Err(e)) => {
                flow_log::not_dialed(&self.flows, class, peer, dst, Some(&e));
                return None;
            }
            Err(_) => {
                flow_log::not_dialed(&self.flows, class, peer, dst, None);
                return None;
            }
        };
        if let Some(mut ready) = ready {
            tokio::select! {
                biased;
                () = gone.as_mut() => {
                    real.set_zero_linger().ok();
                    return None;
                }
                registered = timeout(timeouts.handshake, ready.wait_for(|r| *r)) => {
                    if !matches!(registered, Ok(Ok(_))) {
                        real.set_zero_linger().ok();
                        return None;
                    }
                }
            }
        }
        let (send, rx) = oneshot::channel();
        lock(&self.state).flows.insert(
            self.key,
            Some(Handoff {
                expected_seq: ack,
                send,
            }),
        );
        // Preserve all TCP options.
        let (admit, released) = match &gate {
            Some(gate) => {
                let (released_tx, released) = oneshot::channel();
                (gate.ingress_tracked(&syn, released_tx), Some(released))
            }
            // Outside the ingress pump's batch, so the send must wake the stack itself.
            None if ingress.try_send(&syn) => (Admit::Passed, None),
            None => (Admit::Dropped, None),
        };
        let held = match admit {
            Admit::Passed => None,
            Admit::Held => released,
            Admit::Dropped => {
                real.set_zero_linger().ok();
                return None;
            }
        };
        Some(Opened { real, rx, held })
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        lock(&self.state).flows.remove(&self.key);
    }
}

/// A reset from the peer for the half-open socket that the released SYN
/// created. `seq` is the peer's ISN + 1, which the socket still expects while
/// it waits for the final handshake ACK. smoltcp takes no data from a SYN, so
/// this holds for a SYN that carries data too.
fn reset_half_open(peer: SocketAddr, dst: SocketAddr, seq: u32) -> Vec<u8> {
    let builder = ip_builder(peer.ip(), dst.ip())
        .tcp(peer.port(), dst.port(), seq, 0)
        .rst();
    let mut packet = Vec::with_capacity(builder.size(0));
    builder
        .write(&mut packet, &[])
        .expect("fixed-size TCP reset");
    packet
}

/// `(peer, dst, peer ISN + 1, ack for a reset to the SYN, SYN packet)`.
type AdmitSyn = dyn Fn(SocketAddr, SocketAddr, u32, u32, &[u8]) -> bool + Send + Sync;
pub(crate) type Reply = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

/// TCP and subnet-ICMP admission for a dedicated forwarder stack. Feed it every inbound packet
/// before the port gate or stack. Dropping the forwarder stops new dials and pings.
pub struct SynGate {
    state: Shared,
    admit: Box<AdmitSyn>,
    icmp: crate::icmp_ping::PingRelay,
    reject: Reply,
}

impl SynGate {
    /// Returns true if consumed (held, refused, relayed as a subnet ping, or a retransmission).
    /// Pass all other packets on through the normal ingress path.
    pub fn consume(&self, packet: &[u8]) -> bool {
        if packet.first().is_some_and(|b| b >> 4 == 6) {
            return self.consume_ipv6(packet);
        }
        let Ok(ip) = Ipv4Packet::new_checked(packet) else {
            return false;
        };
        if ip.version() != 4 {
            return false;
        }
        if ip.next_header() == IpProtocol::Icmp {
            return self.icmp.consume(packet);
        }
        if ip.frag_offset() != 0 || ip.next_header() != IpProtocol::Tcp {
            return false;
        }
        if ip.more_frags() {
            // An initial fragment cannot authenticate a complete SYN. Don't
            // allow reassembly to initiate a handshake behind the gate.
            return ip
                .payload()
                .get(13)
                .is_none_or(|flags| flags & 0x12 == 0x02);
        }
        let (src, dst) = (ip.src_addr(), ip.dst_addr());
        let valid = ip.verify_checksum() && !src.is_broadcast() && !dst.is_broadcast();
        self.consume_tcp(
            (src.into(), dst.into()),
            valid,
            ip.payload(),
            &packet[..usize::from(ip.total_len())],
        )
    }

    /// Only plain TCP and UDP reach the stack over IPv6. It does not put fragments together, and
    /// it would answer echo requests for hosts that may not exist. A packet with extension headers
    /// is refused where a refusal is possible, so the peer does not wait for a timeout.
    fn consume_ipv6(&self, packet: &[u8]) -> bool {
        let Ok(ip) = Ipv6Packet::new_checked(packet) else {
            return true;
        };
        match ip.next_header() {
            IpProtocol::Tcp => self.consume_tcp(
                (ip.src_addr().into(), ip.dst_addr().into()),
                true,
                ip.payload(),
                &packet[..ip.total_len()],
            ),
            IpProtocol::Udp => false,
            IpProtocol::Icmpv6 => {
                self.icmp.offer_ipv6(packet);
                true
            }
            _ => {
                if let Some(reply) = reject_ipv6(packet) {
                    (self.reject)(reply);
                }
                true
            }
        }
    }

    /// `segment` is the whole TCP segment of `packet`, and `valid` is what the IP header says.
    fn consume_tcp(
        &self,
        (src, dst): (IpAddr, IpAddr),
        valid: bool,
        segment: &[u8],
        packet: &[u8],
    ) -> bool {
        let Ok(tcp) = TcpPacket::new_checked(segment) else {
            return false;
        };
        if !tcp.rst() && (!tcp.syn() || tcp.ack() || tcp.fin()) {
            return false;
        }
        if !valid
            || src.is_unspecified()
            || src.is_multicast()
            || dst.is_unspecified()
            || dst.is_multicast()
            || TcpRepr::parse(
                &tcp,
                &src.into(),
                &dst.into(),
                &ChecksumCapabilities::default(),
            )
            .is_err()
        {
            return true;
        }
        let key = (
            SocketAddr::new(src, tcp.src_port()),
            SocketAddr::new(dst, tcp.dst_port()),
        );
        if tcp.rst() {
            // If the peer abandoned connect, its stack can reset our
            // SYN-ACK. Also pass the reset on to reclaim the half-open.
            if let Some(slot) = lock(&self.state).flows.get_mut(&key)
                && slot
                    .as_ref()
                    .is_some_and(|h| h.expected_seq == tcp.seq_number().0 as u32)
            {
                drop(slot.take());
            }
            return false;
        }
        let next = (tcp.seq_number().0 as u32).wrapping_add(1);
        let ack = next.wrapping_add(tcp.payload().len() as u32);
        (self.admit)(key.0, key.1, next, ack, packet)
    }
}

/// Owned only by the forwarder. Dropping the JoinSet aborts pending dials and
/// reaps backends for peers that never finished their handshake.
#[derive(Default)]
pub(crate) struct Owner {
    tasks: Arc<Mutex<JoinSet<()>>>,
    state: Shared,
}

impl Owner {
    /// [`Self::gate_with_ping_replies`] with one callback for both resets and echo replies.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn gate<D: RealDialer>(
        &self,
        dialer: Arc<D>,
        routes: watch::Receiver<RouteTable>,
        ports: &PortSpec,
        port_gate: Option<PortGate>,
        ingress: WakingPipeSender,
        reject: Reply,
        flows: Flows,
        timeouts: Timeouts,
    ) -> SynGate {
        let ping_reply = reject.clone();
        self.gate_with_ping_replies(
            dialer, routes, ports, port_gate, ingress, reject, ping_reply, flows, timeouts,
        )
    }

    /// Build the gate. `reject` carries TCP resets for refused SYNs and ICMPv6 refusals; `ping_reply` carries the
    /// ICMP echo replies of relayed subnet pings. They are separate so a caller can rate-limit
    /// and log the two kinds of packet apart.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn gate_with_ping_replies<D: RealDialer>(
        &self,
        dialer: Arc<D>,
        routes: watch::Receiver<RouteTable>,
        ports: &PortSpec,
        port_gate: Option<PortGate>,
        ingress: WakingPipeSender,
        reject: Reply,
        ping_reply: Reply,
        flows: Flows,
        timeouts: Timeouts,
    ) -> SynGate {
        if let PortSpec::Ports(ports) = ports
            && port_gate.is_none()
        {
            // A repeat setup on the same forwarder must keep the senders that
            // flows admitted by an earlier gate already wait on.
            lock(&self.state).ready.get_or_insert_with(|| {
                ports
                    .iter()
                    .map(|&p| (p, watch::channel(false).0))
                    .collect()
            });
        }
        let icmp = crate::icmp_ping::PingRelay::new(
            routes.clone(),
            Arc::downgrade(&self.tasks),
            ping_reply,
            dialer
                .relays_subnet_ping()
                .then(crate::icmp_ping::system_ping_fn),
        );
        let tasks = Arc::downgrade(&self.tasks);
        let state = self.state.clone();
        let gate_reject = reject.clone();
        let admit = move |peer: SocketAddr, dst: SocketAddr, next: u32, ack: u32, bytes: &[u8]| {
            let key: Key = (peer, dst);
            let reject = reject.clone();
            let refuse = move || reject(reset_syn(peer, dst, ack));
            let Some(tasks) = tasks.upgrade() else {
                refuse();
                return true;
            };
            let mut tasks = lock(&tasks);
            while tasks.try_join_next().is_some() {}
            let mut s = lock(&state);
            // Go wgengine/netstack/netstack.go:588-616 checks duplicates before caps.
            if s.flows.contains_key(&key) {
                return true;
            }
            let ready = if let Some(ports) = &s.ready {
                let Some(port) = ports.get(&dst.port()) else {
                    return false;
                };
                Some(port.subscribe())
            } else {
                None
            };
            let class = routes.borrow().classify(dst.ip()).filter(|_| {
                port_gate
                    .as_ref()
                    .is_none_or(|gate| gate.can_open_tcp(peer.ip(), dst.port()))
            });
            let admitted = class
                .and_then(|class| Some((class, flows.attempt(peer.ip())?, flows.tcp(peer.ip())?)));
            let Some((class, attempt, permit)) = admitted else {
                drop(s);
                drop(tasks);
                refuse();
                return true;
            };
            s.flows.insert(key, None);
            drop(s);
            let mut flow = Flow {
                key,
                state: state.clone(),
                flows: flows.clone(),
                attempt: Some(attempt),
                _permit: permit,
            };
            let dialer = dialer.clone();
            let routes = routes.clone();
            let gate = port_gate.clone();
            let ingress = ingress.clone();
            let syn = bytes.to_vec();
            tasks.spawn(async move {
                // From before the dial to the end of the splice.
                let gone = route_gone(routes, dst, class, dialer.clone());
                tokio::pin!(gone);
                let Some(Opened { real, mut rx, held }) = flow
                    .open(
                        dialer,
                        class,
                        gone.as_mut(),
                        ready,
                        timeouts,
                        gate.clone(),
                        ingress.clone(),
                        syn.clone(),
                        ack,
                    )
                    .await
                else {
                    drop(flow);
                    refuse();
                    return;
                };
                let lost = async {
                    let delivered = match held {
                        Some(released) => released.await.is_ok(),
                        None => true,
                    };
                    if delivered {
                        std::future::pending::<()>().await;
                    }
                };
                let handshake = tokio::select! {
                    biased;
                    // The port gate dropped the held SYN: the ingress queue was full, or the
                    // listener never came up. The stack has no socket for it. Give up the entry,
                    // so that the peer's retransmission starts over instead of being swallowed.
                    () = lost => {
                        tracing::debug!(%peer, %dst, "held SYN lost before release");
                        real.set_zero_linger().ok();
                        return;
                    }
                    () = gone.as_mut() => {
                        tracing::debug!(%peer, %dst, "handshake given up: no route covers it any more");
                        rx.close();
                        // The stack can have finished it just now.
                        if let Ok(overlay) = rx.try_recv() {
                            return tcp::reset(overlay, Some(real)).await;
                        }
                        real.set_zero_linger().ok();
                        None
                    }
                    handshake = timeout(timeouts.handshake, &mut rx) => Some(handshake),
                };
                match handshake {
                    Some(Ok(Ok(overlay))) => {
                        drop(refuse);
                        drop(flow.attempt.take());
                        tcp::splice(overlay, real, gone).await;
                    }
                    // The handshake expired, or the peer reset it. The released SYN left a
                    // half-open socket in the stack: the peer's own reset can have passed a
                    // SYN the port gate still held, or met a full ingress queue. If
                    // it outlived this entry, a late ACK would establish it and
                    // `accept` would hand it to the next flow on this four-tuple.
                    // Reset it while the entry still blocks a new SYN. A SYN the
                    // port gate still holds for a cold port is taken back
                    // instead: a reset would pass it, and the SYN would open
                    // the socket once the listener is up. A full ingress queue
                    // refuses the reset: keep the entry and retry, as nothing
                    // else removes the socket.
                    None | Some(Ok(Err(_)) | Err(_)) => {
                        // The real side must not wait for room in the queue.
                        drop(real);
                        let reset = reset_half_open(peer, dst, next);
                        loop {
                            let sent = match &gate {
                                Some(gate) => gate
                                    .withdraw_or_ingress(&syn, &reset)
                                    .is_none_or(|admit| admit != Admit::Dropped),
                                None => ingress.try_send(&reset),
                            };
                            if sent {
                                break;
                            }
                            tracing::debug!(%peer, %dst, "failed handshake: ingress full, retrying the reset");
                            tokio::time::sleep(RESET_RETRY).await;
                        }
                        // For a peer that waits for the SYN-ACK. One that has it ignores this reset, as
                        // the sequence number is wrong. But no socket is left for its ACK, so the stack
                        // answers that, and each later packet, with a reset that counts. If the stack
                        // has taken the ACK just before the half-open reset, no reset goes out then, and
                        // the peer learns it with its next packet.
                        if handshake.is_none() {
                            refuse();
                        }
                    }
                }
            });
            true
        };
        SynGate {
            state: self.state.clone(),
            admit: Box::new(admit),
            icmp,
            reject: gate_reject,
        }
    }
}

// The port manager passes one RealDialer to both TCP and UDP listeners.
// In gated mode only UDP may dial there. TCP can only return a stream to
// the task waiting for this exact four-tuple, never fall back to dialing.
type UdpFuture = Pin<Box<dyn Future<Output = Result<DialedUdp, DialError>> + Send>>;

pub(crate) struct Listeners {
    state: Shared,
    udp: Box<dyn Fn(FlowClass, SocketAddr, u16) -> UdpFuture + Send + Sync>,
    exits_to: Box<dyn Fn(SocketAddr) -> bool + Send + Sync>,
    redirects: Box<dyn Fn(FlowClass, SocketAddr) -> bool + Send + Sync>,
}

impl Owner {
    pub(crate) fn listeners<D: RealDialer>(&self, dialer: Arc<D>) -> Arc<Listeners> {
        let (exits, redirects) = (dialer.clone(), dialer.clone());
        Arc::new(Listeners {
            state: self.state.clone(),
            exits_to: Box::new(move |dst| exits.exits_to(dst)),
            redirects: Box::new(move |class, dst| redirects.redirects(class, dst)),
            udp: Box::new(move |class, dst, src_port| {
                let dialer = dialer.clone();
                Box::pin(async move { dialer.dial_udp(class, dst, src_port).await })
            }),
        })
    }
}

impl Listeners {
    pub(crate) fn registered(&self, port: u16) {
        if let Some(ready) = lock(&self.state).ready.as_ref().and_then(|p| p.get(&port)) {
            ready.send_replace(true);
        }
    }

    /// Hand the stream to the task that waits for it. If that has given up, for example because the route
    /// is gone, the peer gets a reset. The end of the data would look like an empty answer.
    pub(crate) async fn accept(&self, overlay: Overlay) {
        let key = (overlay.remote_addr(), overlay.local_addr());
        let handoff = lock(&self.state).flows.get_mut(&key).and_then(Option::take);
        let left = match handoff {
            Some(handoff) => handoff.send.send(overlay).err(),
            None => Some(overlay),
        };
        if let Some(overlay) = left {
            tcp::reset(overlay, None).await;
        }
    }
}

impl RealDialer for Listeners {
    async fn dial_tcp(
        &self,
        _: FlowClass,
        _: SocketAddr,
    ) -> Result<tokio::net::TcpStream, DialError> {
        Err(DialError::NotAdvertised)
    }

    async fn dial_udp(
        &self,
        class: FlowClass,
        dst: SocketAddr,
        src_port: u16,
    ) -> Result<DialedUdp, DialError> {
        (self.udp)(class, dst, src_port).await
    }

    fn exits_to(&self, dst: SocketAddr) -> bool {
        (self.exits_to)(dst)
    }

    fn redirects(&self, class: FlowClass, dst: SocketAddr) -> bool {
        (self.redirects)(class, dst)
    }
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, sync::Arc, time::Duration};

    use super::{Owner, SynGate, Timeouts, lock};
    use crate::{
        DialError, DialedUdp, FlowClass, FlowLimits, PortSpec, RealDialer, RouteTable, flows::Flows,
    };
    use tokio::{
        net::TcpStream,
        sync::{mpsc, oneshot},
        time::timeout,
    };
    use ts_netstack_smoltcp::{
        WakingPipe,
        netcore::smoltcp::wire::{Ipv4Packet, Ipv6Packet, TcpPacket},
    };

    type Reply = oneshot::Sender<Result<TcpStream, DialError>>;
    struct Script(mpsc::UnboundedSender<Reply>);

    impl RealDialer for Script {
        async fn dial_tcp(&self, _: FlowClass, _: SocketAddr) -> Result<TcpStream, DialError> {
            let (tx, rx) = oneshot::channel();
            self.0.send(tx).unwrap();
            rx.await.unwrap()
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

    fn syn(port: u16) -> Vec<u8> {
        packet([100, 64, 0, 1], port, 443)
    }

    fn packet(src: [u8; 4], port: u16, dst: u16) -> Vec<u8> {
        let mut packet = Vec::new();
        etherparse::PacketBuilder::ipv4(src, [192, 0, 2, 1], 64)
            .tcp(port, dst, u32::MAX, 1000)
            .syn()
            .options(&[etherparse::TcpOptionElement::MaximumSegmentSize(1234)])
            .unwrap()
            .write(&mut packet, &[])
            .unwrap();
        packet
    }

    fn check_reset(packet: &[u8]) {
        let ip = Ipv4Packet::new_checked(packet).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!(ip.src_addr().octets(), [192, 0, 2, 1]);
        assert_eq!(ip.dst_addr().octets(), [100, 64, 0, 1]);
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
        assert!(
            tcp.rst() && tcp.ack() && !tcp.syn() && !tcp.fin(),
            "expected RST|ACK, got {tcp}"
        );
        assert_eq!((tcp.src_port(), tcp.dst_port()), (443, 1234));
        assert_eq!((tcp.seq_number().0, tcp.ack_number().0), (0, 0));
    }

    struct Harness {
        owner: Owner,
        gate: SynGate,
        calls: mpsc::UnboundedReceiver<Reply>,
        wire: WakingPipe,
        flows: Flows,
        routes: tokio::sync::watch::Sender<RouteTable>,
    }

    /// Room for this many TCP connections of all peers.
    fn room_for(connections: usize) -> FlowLimits {
        let mut limits = FlowLimits::default();
        limits.memory = connections * limits.tcp_connection;
        limits
    }

    const EXPIRED: Timeouts = Timeouts {
        dial: crate::tcp::DIAL_TIMEOUT,
        handshake: Duration::ZERO,
    };

    impl Harness {
        fn new(advertised: bool) -> Self {
            Self::with(advertised, FlowLimits::default(), Timeouts::default())
        }

        fn with(advertised: bool, limits: FlowLimits, timeouts: Timeouts) -> Self {
            let flows = Flows::with_limits(limits);
            // Capture both possible outputs (a reset to the peer or the exact SYN
            // released to the stack) on one in-memory pipe to assert their order.
            let (pipe, wire) = WakingPipe::unbounded();
            let routes = if advertised {
                RouteTable::new([
                    "192.0.2.0/24".parse().unwrap(),
                    "2001:db8::/64".parse().unwrap(),
                ])
            } else {
                RouteTable::default()
            };
            let (tx, calls) = mpsc::unbounded_channel();
            let routes = tokio::sync::watch::channel(routes).0;
            let owner = Owner::default();
            let gate = owner.gate(
                Arc::new(Script(tx)),
                routes.subscribe(),
                &PortSpec::Ports(vec![443, 80]),
                None,
                pipe.tx.clone(),
                Arc::new(move |p| assert!(pipe.tx.try_send(&p))),
                flows.clone(),
                timeouts,
            );
            for ready in lock(&owner.state).ready.as_ref().unwrap().values() {
                ready.send_replace(true);
            }
            Self {
                owner,
                gate,
                calls,
                wire,
                flows,
                routes,
            }
        }

        fn first_syn(advertised: bool, capacity: usize) -> Self {
            let h = Self::with(advertised, room_for(capacity), Timeouts::default());
            assert!(h.gate.consume(&syn(1234)));
            h
        }

        fn empty(&self) {
            assert!(lock(&self.owner.state).flows.is_empty());
            assert!(self.flows.is_unused());
        }
    }

    // Go wgengine/netstack/netstack.go:1853-1892 dials before CreateEndpoint can send SYN-ACK.
    #[tokio::test]
    async fn syn_gate_delay_and_cancellation() {
        let Harness {
            mut wire,
            mut calls,
            owner,
            gate,
            flows,
            ..
        } = Harness::first_syn(true, 1);
        assert!(gate.consume(&syn(1234)));
        assert!(gate.consume(&syn(1234)));
        let mut reply = tokio::select! {
            reply = calls.recv() => reply.unwrap(),
            _ = wire.rx.recv_async() => panic!("peer got a reply before dial"),
        };
        assert!(wire.rx.try_recv().is_none());
        assert_eq!(flows.attempts_in_use(), 1);
        drop(owner);
        timeout(Duration::from_secs(5), reply.closed())
            .await
            .unwrap();
        assert!(flows.is_unused(), "a cancelled dial keeps its share");
    }

    // Go wgengine/netstack/netstack.go:1821-1823 calls Complete(true) on dial failure.
    #[tokio::test]
    async fn syn_gate_refusal() {
        let mut h = Harness::first_syn(true, 1);
        h.calls
            .recv()
            .await
            .unwrap()
            .send(Err(std::io::Error::from(
                std::io::ErrorKind::ConnectionRefused,
            )
            .into()))
            .unwrap();
        check_reset(&h.wire.rx.recv_async().await.unwrap());
        h.empty();
    }

    /// Each step between the SYN and the splice ends with the route: the dial, the wait for the listener
    /// and the handshake. Both sides get a reset.
    #[tokio::test]
    async fn a_route_that_goes_away_ends_the_work_for_a_syn() {
        use tokio::io::AsyncReadExt;

        for step in ["dial", "listener", "handshake"] {
            let mut h = Harness::new(true);
            for ready in lock(&h.owner.state).ready.as_ref().unwrap().values() {
                ready.send_replace(step != "listener");
            }
            assert!(h.gate.consume(&syn(1234)));
            let reply = h.calls.recv().await.unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend = TcpStream::connect(listener.local_addr().unwrap()).await;
            let (mut server, _) = listener.accept().await.unwrap();
            let waiting = if step == "dial" {
                Some(reply)
            } else {
                reply.send(Ok(backend.unwrap())).unwrap();
                None
            };
            if step == "handshake" {
                let released = h.wire.rx.recv_async().await.unwrap();
                assert_eq!(released[..], syn(1234));
            }
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            assert!(h.wire.rx.try_recv().is_none(), "{step}");

            h.routes.send_replace(RouteTable::default());
            let end = async {
                if step == "handshake" {
                    check_half_open_reset(&h.wire.rx.recv_async().await.unwrap());
                }
                check_reset(&h.wire.rx.recv_async().await.unwrap());
                if let Some(mut dial) = waiting {
                    dial.closed().await;
                } else {
                    let end = server.read(&mut [0]).await;
                    let end = end.expect_err("a reset of the real side").kind();
                    assert_eq!(end, std::io::ErrorKind::ConnectionReset);
                }
            };
            let end = timeout(Duration::from_secs(5), end).await;
            end.unwrap_or_else(|_| panic!("the {step} goes on"));
            h.empty();
        }
    }

    fn refused_without_dial(advertised: bool, capacity: usize) {
        let mut h = Harness::first_syn(advertised, capacity);
        check_reset(&h.wire.rx.try_recv().unwrap());
        assert!(h.calls.try_recv().is_err());
        h.empty();
    }

    fn syn6(next_header: u8, extension: &[u8]) -> Vec<u8> {
        let mut packet = Vec::new();
        etherparse::PacketBuilder::ipv6(PEER6.octets(), DST6.octets(), 64)
            .tcp(1234, 443, u32::MAX, 1000)
            .syn()
            .write(&mut packet, &[])
            .unwrap();
        if !extension.is_empty() {
            packet.splice(40..40, extension.iter().copied());
            packet[4..6].copy_from_slice(&(20 + extension.len() as u16).to_be_bytes());
            packet[6] = next_header;
        }
        packet
    }

    const PEER6: std::net::Ipv6Addr =
        std::net::Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1);
    const DST6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);

    fn check_reset6(packet: &[u8]) {
        let ip = Ipv6Packet::new_checked(packet).unwrap();
        assert_eq!((ip.src_addr(), ip.dst_addr()), (DST6, PEER6));
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.verify_checksum(&DST6.into(), &PEER6.into()));
        assert!(tcp.rst() && tcp.ack() && !tcp.syn(), "got {tcp}");
        assert_eq!((tcp.src_port(), tcp.dst_port()), (443, 1234));
        assert_eq!((tcp.seq_number().0, tcp.ack_number().0), (0, 0));
    }

    /// An IPv6 SYN waits for the dial like an IPv4 one, and a failed dial resets it.
    #[tokio::test]
    async fn ipv6_syn_is_held_and_reset_when_the_dial_fails() {
        let mut h = Harness::new(true);
        assert!(h.gate.consume(&syn6(0, &[])));
        let dial = h.calls.recv().await.unwrap();
        assert!(h.wire.rx.try_recv().is_none(), "answered before the dial");
        dial.send(Err(DialError::NotAdvertised)).unwrap();
        check_reset6(&h.wire.rx.recv_async().await.unwrap());
        h.empty();
    }

    /// The released SYN is the peer's own packet, and an expired handshake resets the stack's
    /// socket.
    #[tokio::test]
    async fn ipv6_syn_is_released_after_the_dial() {
        let mut h = Harness::with(true, FlowLimits::default(), EXPIRED);
        assert!(h.gate.consume(&syn6(0, &[])));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = TcpStream::connect(listener.local_addr().unwrap()).await;
        let dial = h.calls.recv().await.unwrap();
        dial.send(Ok(backend.unwrap())).unwrap();
        assert_eq!(&h.wire.rx.recv_async().await.unwrap()[..], syn6(0, &[]));
        let reset = h.wire.rx.recv_async().await.unwrap();
        let ip = Ipv6Packet::new_checked(&reset[..]).unwrap();
        assert_eq!((ip.src_addr(), ip.dst_addr()), (PEER6, DST6));
        assert!(TcpPacket::new_checked(ip.payload()).unwrap().rst());
    }

    /// The stack must see plain TCP and UDP only. A SYN behind an extension header or in a first
    /// fragment would start a handshake behind the gate, and the stack answers any echo request.
    #[tokio::test]
    async fn other_ipv6_packets_never_reach_the_stack() {
        let mut h = Harness::new(true);
        // A destination options header, and the first fragment of a longer packet.
        for (next_header, extension) in [
            (60, [6, 0, 1, 4, 0, 0, 0, 0]),
            (44, [6, 0, 0, 1, 0, 0, 0, 7]),
        ] {
            assert!(h.gate.consume(&syn6(next_header, &extension)));
            check_reset6(&h.wire.rx.try_recv().expect("refused at once"));
        }
        let mut echo = Vec::new();
        etherparse::PacketBuilder::ipv6(PEER6.octets(), DST6.octets(), 64)
            .icmpv6_echo_request(1, 1)
            .write(&mut echo, b"ping")
            .unwrap();
        assert!(h.gate.consume(&echo));
        assert!(h.gate.consume(&echo[..30]), "a truncated header");
        assert!(h.wire.rx.try_recv().is_none());
        assert!(h.calls.try_recv().is_err());
        h.empty();
    }

    #[tokio::test]
    async fn syn_gate_unadvertised() {
        refused_without_dial(false, 1);
    }

    #[tokio::test]
    async fn syn_gate_at_capacity() {
        refused_without_dial(true, 0);
    }

    #[tokio::test]
    async fn syn_gate_timeout_cancels_dial() {
        let mut h = Harness::with(
            true,
            FlowLimits::default(),
            Timeouts {
                dial: Duration::ZERO,
                ..Default::default()
            },
        );
        assert!(h.gate.consume(&syn(1234)));
        let reply = h.calls.recv().await.unwrap();
        check_reset(&h.wire.rx.recv_async().await.unwrap());
        assert!(reply.is_closed());
        h.empty();
    }

    #[tokio::test]
    async fn syn_gate_reaps_abandoned_handshake() {
        abandoned_handshake(true).await;
        abandoned_handshake(false).await;
    }

    async fn abandoned_handshake(peer_reset: bool) {
        use tokio::io::AsyncReadExt;
        let timeouts = if peer_reset {
            Timeouts::default()
        } else {
            EXPIRED
        };
        let mut h = Harness::with(true, FlowLimits::default(), timeouts);
        let original = syn(1234);
        assert!(h.gate.consume(&original));
        let reply = h.calls.recv().await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        assert!(h.gate.consume(&original));
        reply.send(Ok(backend)).unwrap();
        assert_eq!(&h.wire.rx.recv_async().await.unwrap()[..], &original);
        if peer_reset {
            assert!(
                !h.gate.consume(&reset_from_peer()),
                "peer reset must also reach the stack"
            );
        }
        assert_eq!(
            timeout(Duration::from_secs(5), server.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        // The failed handshake must not leave its half-open socket behind for a
        // late ACK to establish and hand to the next flow.
        check_half_open_reset(&h.wire.rx.try_recv().expect("half-open reset"));
        assert!(h.calls.try_recv().is_err());
        assert!(h.wire.rx.try_recv().is_none());
        h.empty();
    }

    /// The peer's reset for `syn(1234)`, whose ISN is `u32::MAX`.
    fn reset_from_peer() -> Vec<u8> {
        let mut reset = Vec::new();
        etherparse::PacketBuilder::ipv4([100, 64, 0, 1], [192, 0, 2, 1], 64)
            .tcp(1234, 443, 0, 0)
            .rst()
            .write(&mut reset, &[])
            .unwrap();
        reset
    }

    fn check_half_open_reset(packet: &[u8]) {
        let ip = Ipv4Packet::new_checked(packet).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!(ip.src_addr().octets(), [100, 64, 0, 1]);
        assert_eq!(ip.dst_addr().octets(), [192, 0, 2, 1]);
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
        assert!(
            tcp.rst() && !tcp.ack() && !tcp.syn() && !tcp.fin(),
            "expected RST, got {tcp}"
        );
        assert_eq!((tcp.src_port(), tcp.dst_port()), (1234, 443));
        // syn() uses ISN u32::MAX, so the socket expects sequence number 0.
        assert_eq!(tcp.seq_number().0, 0);
    }

    // smoltcp takes no data from a SYN, so the half-open socket of a SYN that
    // carried data still expects the peer's ISN + 1.
    #[tokio::test]
    async fn syn_gate_resets_a_data_syn_at_isn_plus_one() {
        use tokio::io::AsyncReadExt;
        let mut h = Harness::with(true, FlowLimits::default(), EXPIRED);
        let mut original = Vec::new();
        etherparse::PacketBuilder::ipv4([100, 64, 0, 1], [192, 0, 2, 1], 64)
            .tcp(1234, 443, u32::MAX, 1000)
            .syn()
            .write(&mut original, b"early data")
            .unwrap();
        assert!(h.gate.consume(&original));
        let reply = h.calls.recv().await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        reply.send(Ok(backend)).unwrap();
        assert_eq!(&h.wire.rx.recv_async().await.unwrap()[..], &original);
        assert_eq!(
            timeout(Duration::from_secs(5), server.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        check_half_open_reset(&h.wire.rx.try_recv().expect("half-open reset"));
        h.empty();
    }

    // The reset is the only thing that removes the half-open socket. While a
    // full ingress queue refuses it, the entry must keep the four-tuple, so a
    // new SYN cannot take a handoff that a late ACK would give the old socket.
    #[tokio::test]
    async fn syn_gate_holds_the_tuple_until_the_reset_is_queued() {
        use tokio::io::AsyncReadExt;
        let (pipe, mut wire) = WakingPipe::bounded(1);
        let (tx, mut calls) = mpsc::unbounded_channel();
        let owner = Owner::default();
        let gate = owner.gate(
            Arc::new(Script(tx)),
            tokio::sync::watch::channel(RouteTable::new(["192.0.2.0/24".parse().unwrap()])).1,
            &PortSpec::Ports(vec![443]),
            None,
            pipe.tx.clone(),
            Arc::new(|_| {}),
            Flows::default(),
            EXPIRED,
        );
        owner
            .listeners(Arc::new(Script(mpsc::unbounded_channel().0)))
            .registered(443);
        assert!(gate.consume(&syn(1234)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        calls.recv().await.unwrap().send(Ok(backend)).unwrap();

        // The released SYN fills the queue, so the reset cannot follow it yet.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(lock(&owner.state).flows.len(), 1, "the tuple was released");
        assert!(
            gate.consume(&syn(1234)),
            "a new SYN must wait for the reset"
        );
        assert!(calls.try_recv().is_err());

        // Once the stack takes the SYN, the reset follows and the tuple is free.
        assert_eq!(&wire.rx.recv_async().await.unwrap()[..], &syn(1234));
        check_half_open_reset(
            &timeout(Duration::from_secs(5), wire.rx.recv_async())
                .await
                .unwrap()
                .unwrap(),
        );
        assert_eq!(
            timeout(Duration::from_secs(5), server.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(lock(&owner.state).flows.is_empty());
    }

    // In all-port mode the port gate holds the released SYN until the cold
    // port's listener is up. If the handshake expires first, the gate must not
    // release that SYN later, when no entry is left to own its socket.
    #[tokio::test]
    async fn syn_gate_expired_handshake_withdraws_a_held_syn() {
        use tokio::io::AsyncReadExt;
        let (pipe, mut wire) = WakingPipe::unbounded();
        let (port_gate, mut requests) = crate::PortGate::new(pipe.tx.clone(), Flows::default());
        let (tx, mut calls) = mpsc::unbounded_channel();
        let owner = Owner::default();
        let gate = owner.gate(
            Arc::new(Script(tx)),
            tokio::sync::watch::channel(RouteTable::new(["192.0.2.0/24".parse().unwrap()])).1,
            &PortSpec::All,
            Some(port_gate.clone()),
            pipe.tx.clone(),
            Arc::new(|_| {}),
            Flows::default(),
            Timeouts {
                handshake: Duration::from_millis(100),
                ..Default::default()
            },
        );
        assert!(gate.consume(&syn(1234)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        calls.recv().await.unwrap().send(Ok(backend)).unwrap();

        // The port is cold: the gate holds the SYN and asks for a listener.
        let port = timeout(Duration::from_secs(5), requests.0.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((port.0, port.1), (crate::port_gate::Proto::Tcp, 443));

        // The handshake expires and the backend is closed.
        assert_eq!(
            timeout(Duration::from_secs(5), server.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );

        // Only now is the listener up. Nothing may reach the stack: no SYN to
        // open an unowned socket, and no reset that has no socket to reset.
        assert_eq!(port_gate.mark_open(port), 0);
        assert!(
            wire.rx.try_recv().is_none(),
            "the expired handshake's SYN reached the stack"
        );
        assert!(lock(&owner.state).flows.is_empty());
    }

    // The port gate can lose a held SYN: a full ingress queue refuses it, or its
    // listener fails. Nothing reaches the stack then, so the entry must go at once.
    // Keeping it would swallow every retransmission until the handshake timeout.
    #[tokio::test]
    async fn syn_gate_lost_held_syn_lets_the_retransmission_dial_again() {
        for (listener_fails, peer_resets) in [(false, false), (true, false), (false, true)] {
            let (pipe, mut wire) = WakingPipe::bounded(1);
            let (refused_tx, mut refused) = mpsc::unbounded_channel();
            let (port_gate, mut requests) = crate::PortGate::new(pipe.tx.clone(), Flows::default());
            let (tx, mut calls) = mpsc::unbounded_channel();
            let owner = Owner::default();
            let gate = owner.gate(
                Arc::new(Script(tx)),
                tokio::sync::watch::channel(RouteTable::new(["192.0.2.0/24".parse().unwrap()])).1,
                &PortSpec::All,
                Some(port_gate.clone()),
                pipe.tx.clone(),
                Arc::new(move |_| {
                    refused_tx.send(()).unwrap();
                }),
                Flows::default(),
                Timeouts::default(),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            assert!(gate.consume(&syn(1234)));
            let backend = TcpStream::connect(addr).await.unwrap();
            calls.recv().await.unwrap().send(Ok(backend)).unwrap();
            // The port is cold, so the port gate holds the SYN and asks for a listener.
            let port = timeout(Duration::from_secs(5), requests.0.recv())
                .await
                .unwrap()
                .unwrap();
            if peer_resets {
                assert!(!gate.consume(&reset_from_peer()));
            }
            // No await since the reset, so the flow learns of both at once.
            if listener_fails {
                assert_eq!(port_gate.listener_ended(port), None);
            } else {
                assert!(pipe.tx.try_send(b"filler"));
                assert_eq!(port_gate.mark_open(port), 1);
            }

            timeout(Duration::from_secs(5), async {
                while !lock(&owner.state).flows.is_empty() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("the lost SYN's entry stayed");
            if !listener_fails {
                // The queue stayed full until now.
                assert_eq!(&wire.rx.try_recv().unwrap()[..], b"filler");
            }
            assert!(
                refused.try_recv().is_err(),
                "the peer must retry, not be reset"
            );
            assert!(gate.consume(&syn(1234)));
            let backend = TcpStream::connect(addr).await.unwrap();
            timeout(Duration::from_secs(5), calls.recv())
                .await
                .expect("the retransmission did not dial")
                .unwrap()
                .send(Ok(backend))
                .unwrap();
            if !listener_fails {
                // The port is open by now, so this SYN goes straight to the stack.
                let released = timeout(Duration::from_secs(5), wire.rx.recv_async()).await;
                assert_eq!(&released.unwrap().unwrap()[..], &syn(1234));
            }
        }
    }

    /// Same as [`syn_gate_lost_held_syn_lets_the_retransmission_dial_again`] for IPv6: a lost held
    /// IPv6 SYN lets the peer retry without a reset, and a failed dial on the retry still resets at
    /// once.
    #[tokio::test]
    async fn syn_gate_lost_held_ipv6_syn_retries_and_failed_dial_resets() {
        for listener_fails in [false, true] {
            let (pipe, mut wire) = WakingPipe::bounded(1);
            let (refused_tx, mut refused) = mpsc::unbounded_channel();
            let (port_gate, mut requests) = crate::PortGate::new(pipe.tx.clone(), Flows::default());
            let (tx, mut calls) = mpsc::unbounded_channel();
            let owner = Owner::default();
            let gate = owner.gate(
                Arc::new(Script(tx)),
                tokio::sync::watch::channel(RouteTable::new(["2001:db8::/64".parse().unwrap()])).1,
                &PortSpec::All,
                Some(port_gate.clone()),
                pipe.tx.clone(),
                Arc::new(move |pkt| {
                    refused_tx.send(pkt).unwrap();
                }),
                Flows::default(),
                Timeouts::default(),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let syn = syn6(0, &[]);

            assert!(gate.consume(&syn));
            let backend = TcpStream::connect(addr).await.unwrap();
            calls.recv().await.unwrap().send(Ok(backend)).unwrap();
            let port = timeout(Duration::from_secs(5), requests.0.recv())
                .await
                .unwrap()
                .unwrap();
            if listener_fails {
                assert_eq!(port_gate.listener_ended(port), None);
            } else {
                assert!(pipe.tx.try_send(b"filler"));
                assert_eq!(port_gate.mark_open(port), 1);
            }

            timeout(Duration::from_secs(5), async {
                while !lock(&owner.state).flows.is_empty() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("the lost IPv6 SYN's entry stayed");
            if !listener_fails {
                assert_eq!(&wire.rx.try_recv().unwrap()[..], b"filler");
            }
            assert!(
                refused.try_recv().is_err(),
                "the IPv6 peer must retry, not be reset"
            );

            // Retransmission starts a fresh dial; if the dial fails, the peer gets an IPv6 RST at
            // once.
            assert!(gate.consume(&syn));
            timeout(Duration::from_secs(5), calls.recv())
                .await
                .expect("the IPv6 retransmission did not dial")
                .unwrap()
                .send(Err(std::io::Error::from(
                    std::io::ErrorKind::NetworkUnreachable,
                )
                .into()))
                .unwrap();
            check_reset6(
                &timeout(Duration::from_secs(5), refused.recv())
                    .await
                    .unwrap()
                    .unwrap(),
            );
            assert!(lock(&owner.state).flows.is_empty());
        }
    }

    // A peer can reset a connection whose SYN the port gate still holds. Its reset passes the SYN, so
    // the SYN must be withdrawn, or followed by a reset if the listener came up in between.
    #[tokio::test]
    async fn syn_gate_peer_reset_leaves_no_socket_for_a_held_syn() {
        for released_first in [false, true] {
            let (pipe, mut wire) = WakingPipe::unbounded();
            let (port_gate, mut requests) = crate::PortGate::new(pipe.tx.clone(), Flows::default());
            let (tx, mut calls) = mpsc::unbounded_channel();
            let owner = Owner::default();
            let gate = owner.gate(
                Arc::new(Script(tx)),
                tokio::sync::watch::channel(RouteTable::new(["192.0.2.0/24".parse().unwrap()])).1,
                &PortSpec::All,
                Some(port_gate.clone()),
                pipe.tx.clone(),
                Arc::new(|_| {}),
                Flows::default(),
                Timeouts::default(),
            );
            assert!(gate.consume(&syn(1234)));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backend = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            calls.recv().await.unwrap().send(Ok(backend)).unwrap();
            let port = timeout(Duration::from_secs(5), requests.0.recv())
                .await
                .unwrap()
                .unwrap();

            assert!(!gate.consume(&reset_from_peer()));
            if released_first {
                // No await since the reset, so the flow has not seen it yet.
                assert_eq!(port_gate.mark_open(port), 0);
            }
            timeout(Duration::from_secs(5), async {
                while !lock(&owner.state).flows.is_empty() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
            if released_first {
                assert_eq!(&wire.rx.try_recv().unwrap()[..], &syn(1234));
                check_half_open_reset(&wire.rx.try_recv().expect("half-open reset"));
            } else {
                assert_eq!(port_gate.mark_open(port), 0);
            }
            assert!(
                wire.rx.try_recv().is_none(),
                "the reset connection's SYN reached the stack"
            );
        }
    }

    // A late final ACK must not establish the half-open socket of a handshake
    // whose gate entry expired: `accept` would hand it to the next flow on the
    // same four-tuple.
    #[tokio::test]
    async fn syn_gate_expired_handshake_leaves_nothing_to_accept() {
        late_ack(false).await;
    }

    /// A peer that got the SYN-ACK just before the route went away learns it from its own ACK.
    #[tokio::test]
    async fn a_late_ack_after_the_route_gets_a_reset_that_counts() {
        late_ack(true).await;
    }

    /// The ACK of the peer comes after its handshake was given up: after the time for it, or because the
    /// `route` went away.
    async fn late_ack(route: bool) {
        use tokio::io::AsyncReadExt;
        use ts_netstack_smoltcp::{
            CreateSocket, Netstack, WakingPipeDev,
            netcore::{self, HasChannel, NetstackControl, smoltcp::phy::Medium},
        };

        let (mut wire, stack_pipe) = WakingPipe::new(None);
        let mut stack = Netstack::new(
            WakingPipeDev {
                pipe: stack_pipe,
                mtu: 1500,
                medium: Medium::Ip,
            },
            netcore::Config::default(),
        );
        let channel = stack.command_channel();
        tokio::spawn(async move { stack.run_tokio().await });
        channel.set_any_ip(true).await.unwrap();
        let listener = channel
            .tcp_listen("0.0.0.0:443".parse().unwrap())
            .await
            .unwrap();

        let (tx, mut calls) = mpsc::unbounded_channel();
        let owner = Owner::default();
        let advertised = RouteTable::new(["192.0.2.0/24".parse().unwrap()]);
        let routes = tokio::sync::watch::channel(advertised).0;
        let gate = owner.gate(
            Arc::new(Script(tx)),
            routes.subscribe(),
            &PortSpec::Ports(vec![443]),
            None,
            wire.tx.clone(),
            Arc::new(|_| {}),
            Flows::default(),
            Timeouts {
                handshake: Duration::from_millis(if route { 60_000 } else { 300 }),
                ..Default::default()
            },
        );
        owner
            .listeners(Arc::new(Script(mpsc::unbounded_channel().0)))
            .registered(443);

        assert!(gate.consume(&syn(1234)));
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let real = TcpStream::connect(backend.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = backend.accept().await.unwrap();
        calls.recv().await.unwrap().send(Ok(real)).unwrap();

        // The released SYN reaches the stack, which answers with a SYN-ACK.
        let synack = timeout(Duration::from_secs(5), wire.rx.recv_async())
            .await
            .unwrap()
            .unwrap();
        let ip = Ipv4Packet::new_checked(&synack[..]).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.syn() && tcp.ack(), "expected SYN-ACK, got {tcp}");
        let server_isn = tcp.seq_number().0 as u32;

        // The handshake is given up and the backend is closed.
        if route {
            routes.send_replace(RouteTable::default());
        }
        let end = timeout(Duration::from_secs(5), server.read(&mut [0]))
            .await
            .unwrap();
        if route {
            let end = end.unwrap_err().kind();
            assert_eq!(end, std::io::ErrorKind::ConnectionReset);
        } else {
            assert_eq!(end.unwrap(), 0);
        }

        // Only now does the peer's final ACK arrive.
        let mut ack = Vec::new();
        etherparse::PacketBuilder::ipv4([100, 64, 0, 1], [192, 0, 2, 1], 64)
            .tcp(1234, 443, 0, 1000)
            .ack(server_isn.wrapping_add(1))
            .write(&mut ack, &[])
            .unwrap();
        assert!(!gate.consume(&ack));
        assert!(wire.tx.try_send(&ack));
        // It is the answer to that ACK: only then its sequence number is right.
        let reset = timeout(Duration::from_secs(5), wire.rx.recv_async())
            .await
            .unwrap()
            .unwrap();
        let ip = Ipv4Packet::new_checked(&reset[..]).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.rst(), "expected a reset, got {tcp}");
        assert_eq!(tcp.seq_number().0 as u32, server_isn.wrapping_add(1));
        assert!(
            timeout(Duration::from_secs(1), listener.accept())
                .await
                .is_err(),
            "the socket of a handshake that was given up is established"
        );
    }

    /// A handshake that is given up ends its real connection at once, also while a full ingress queue
    /// refuses the half-open reset. Its entry stays until then, so a repeated SYN opens no other one.
    #[tokio::test]
    async fn a_full_ingress_keeps_no_real_connection_open() {
        use tokio::io::AsyncReadExt;

        for route in [true, false] {
            let (pipe, mut wire) = WakingPipe::bounded(1);
            let (refused_tx, mut refused) = mpsc::unbounded_channel();
            let (tx, mut calls) = mpsc::unbounded_channel();
            let owner = Owner::default();
            let advertised = RouteTable::new(["192.0.2.0/24".parse().unwrap()]);
            let routes = tokio::sync::watch::channel(advertised.clone()).0;
            let gate = owner.gate(
                Arc::new(Script(tx)),
                routes.subscribe(),
                &PortSpec::Ports(vec![443]),
                None,
                pipe.tx.clone(),
                Arc::new(move |packet| refused_tx.send(packet).unwrap()),
                Flows::default(),
                Timeouts {
                    handshake: Duration::from_millis(if route { 60_000 } else { 300 }),
                    ..Default::default()
                },
            );
            owner
                .listeners(Arc::new(Script(mpsc::unbounded_channel().0)))
                .registered(443);

            assert!(gate.consume(&syn(1234)));
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let real = TcpStream::connect(backend.local_addr().unwrap())
                .await
                .unwrap();
            let (mut server, _) = backend.accept().await.unwrap();
            calls.recv().await.unwrap().send(Ok(real)).unwrap();
            let released = timeout(Duration::from_secs(5), wire.rx.recv_async()).await;
            assert_eq!(&released.unwrap().unwrap()[..], &syn(1234));
            assert!(pipe.tx.try_send(b"filler"));

            if route {
                routes.send_replace(RouteTable::default());
            }
            let end = timeout(Duration::from_secs(5), server.read(&mut [0]))
                .await
                .expect("the real connection waits for the ingress queue");
            if route {
                let end = end.unwrap_err().kind();
                assert_eq!(end, std::io::ErrorKind::ConnectionReset);
            } else {
                assert_eq!(end.unwrap(), 0);
            }

            // With the route back, only the entry keeps this SYN from a dial.
            routes.send_replace(advertised);
            assert!(gate.consume(&syn(1234)));
            let dial = timeout(Duration::from_millis(100), calls.recv()).await;
            assert!(dial.is_err(), "a second connection to the real side");
            assert!(refused.try_recv().is_err());

            assert_eq!(&wire.rx.try_recv().unwrap()[..], b"filler");
            let reset = timeout(Duration::from_secs(5), wire.rx.recv_async()).await;
            check_half_open_reset(&reset.expect("no half-open reset").unwrap());
            if route {
                let reset = timeout(Duration::from_secs(5), refused.recv()).await;
                check_reset(&reset.expect("no reset for the peer").unwrap());
            }
        }
    }

    /// The stack finished a handshake that nobody waits for any more. The end of the data would tell the
    /// peer that the real side closed.
    #[tokio::test]
    async fn a_stream_that_nobody_waits_for_is_reset() {
        use ts_netstack_smoltcp::CreateSocket;

        let (peer_ip, peer_ch, fwd_ch) = crate::tcp::tests::linked_stacks().await;
        let dst: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let listener = fwd_ch
            .tcp_listen("0.0.0.0:443".parse().unwrap())
            .await
            .unwrap();
        let owner = Owner::default();
        let listeners = owner.listeners(Arc::new(Script(mpsc::unbounded_channel().0)));
        for (port, gave_up) in [(1234, true), (1235, false)] {
            let local = SocketAddr::new(peer_ip.into(), port);
            let end = async {
                let stream = peer_ch.tcp_connect(local, dst).await.unwrap();
                let overlay = listener.accept().await.unwrap();
                if gave_up {
                    let handoff = super::Handoff {
                        expected_seq: 0,
                        send: oneshot::channel().0,
                    };
                    let mut state = lock(&owner.state);
                    state.flows.insert((local, dst), Some(handoff));
                }
                listeners.accept(overlay).await;
                stream.recv(&mut [0]).await
            };
            let end = timeout(Duration::from_secs(5), end).await.unwrap();
            assert!(end.is_err(), "{end:?}, {gave_up}");
        }
    }

    /// The attempts of one client leave some for others, and a failed dial gives its share back.
    #[tokio::test]
    async fn syn_gate_shares_the_attempts_between_clients() {
        let limits = FlowLimits {
            attempts: 3,
            ..Default::default()
        };
        let mut h = Harness::with(true, limits, Timeouts::default());
        let mut dials = Vec::new();
        for (client, port, admitted) in [
            (1, 1, true),
            (1, 2, true),
            (1, 3, false),
            (2, 1, true),
            (3, 1, false),
        ] {
            assert!(h.gate.consume(&packet([100, 64, 0, client], port, 443)));
            if admitted {
                dials.push(h.calls.recv().await.unwrap());
            } else {
                assert!(h.wire.rx.try_recv().is_some(), "client {client}: no reset");
            }
            assert!(h.wire.rx.try_recv().is_none());
        }
        assert_eq!(h.flows.attempts_in_use(), 3);
        for dial in dials {
            dial.send(Err(DialError::ExitEgressRefused)).unwrap();
            h.wire.rx.recv_async().await.unwrap();
        }
        h.empty();
    }

    /// A busy exit node has far more than 512 connections to port 443. One client gets them, and
    /// another one still gets its own.
    #[tokio::test]
    async fn syn_gate_has_no_limit_for_one_port() {
        // More attempts than connections, on every platform.
        let limits = FlowLimits {
            attempts: 3000,
            ..room_for(1500)
        };
        let mut h = Harness::with(true, limits, Timeouts::default());
        let mut dials = Vec::new();
        for port in 1..=1000 {
            assert!(h.gate.consume(&syn(port)));
            dials.push(h.calls.recv().await.unwrap());
        }
        assert!(h.gate.consume(&syn(1234)));
        check_reset(&h.wire.rx.try_recv().expect("over the share of one client"));
        assert!(h.gate.consume(&packet([100, 64, 0, 2], 1, 443)));
        dials.push(h.calls.recv().await.unwrap());
        assert!(h.wire.rx.try_recv().is_none());
        drop(h.owner);
        timeout(Duration::from_secs(5), async {
            while !h.flows.is_unused() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the end of the forwarder keeps shares");
    }

    #[tokio::test]
    async fn syn_gate_only_dials_valid_initial_syn_to_configured_port() {
        let mut h = Harness::new(true);
        assert!(!h.gate.consume(&packet([100, 64, 0, 1], 1234, 53)));
        let mut bytes = syn(1234);
        bytes[36] ^= 1;
        assert!(h.gate.consume(&bytes)); // corrupt TCP checksum
        let mut tcp = TcpPacket::new_checked(&mut bytes[20..]).unwrap();
        tcp.set_ack(true);
        assert!(!h.gate.consume(&bytes)); // SYN-ACK
        TcpPacket::new_checked(&mut bytes[20..])
            .unwrap()
            .set_syn(false);
        assert!(!h.gate.consume(&bytes)); // ACK
        assert!(h.calls.try_recv().is_err());
        assert!(h.wire.rx.try_recv().is_none());
        h.empty();
    }

    // A second setup on the same forwarder must not orphan readiness waiters
    // from the first gate, or their SYN is refused once the listener registers.
    #[tokio::test]
    async fn syn_gate_repeat_setup_keeps_readiness() {
        let owner = Owner::default();
        let routes = tokio::sync::watch::channel(RouteTable::default()).1;
        let setup = || {
            let (pipe, _wire) = WakingPipe::unbounded();
            owner.gate(
                Arc::new(Script(mpsc::unbounded_channel().0)),
                routes.clone(),
                &PortSpec::Ports(vec![443]),
                None,
                pipe.tx.clone(),
                Arc::new(|_| {}),
                Flows::default(),
                Timeouts::default(),
            )
        };
        let _first = setup();
        let mut waiter = lock(&owner.state).ready.as_ref().unwrap()[&443].subscribe();
        let _second = setup();
        let (tx, _) = mpsc::unbounded_channel();
        owner.listeners(Arc::new(Script(tx))).registered(443);
        assert!(
            timeout(Duration::from_secs(5), waiter.wait_for(|r| *r))
                .await
                .unwrap()
                .is_ok(),
            "the first gate's waiter must see the listener register"
        );
    }

    #[tokio::test]
    async fn syn_gate_consumes_subnet_icmp_echo_request() {
        let mut echo = Vec::new();
        etherparse::PacketBuilder::ipv4([100, 64, 0, 1], [192, 0, 2, 1], 64)
            .icmpv4_echo_request(0x1234, 7)
            .write(&mut echo, b"ping-payload")
            .unwrap();
        let h = Harness::new(true);
        assert!(
            h.gate.consume(&echo),
            "subnet ICMP echo request must be consumed by the ping relay, not passed to smoltcp"
        );
        // The test dialer keeps `RealDialer::relays_subnet_ping`'s fail-closed default, so the
        // host ping must not even start.
        assert!(
            lock(&h.owner.tasks).is_empty(),
            "ping started for a dialer that forbids it"
        );
    }

    #[tokio::test]
    async fn syn_gate_consumes_fragmented_subnet_icmp_echo_fragments() {
        let mut full = Vec::new();
        etherparse::PacketBuilder::ipv4([100, 64, 0, 1], [192, 0, 2, 1], 64)
            .icmpv4_echo_request(0x1234, 7)
            .write(&mut full, &[0xaa; 80])
            .unwrap();
        let icmp = &full[20..];

        let make_frag = |offset: u16, more_frags: bool, payload: &[u8]| -> Vec<u8> {
            let total = 20 + payload.len();
            let mut buf = vec![0u8; total];
            let mut ip = Ipv4Packet::new_unchecked(&mut buf);
            ip.set_version(4);
            ip.set_header_len(20);
            ip.set_total_len(total as u16);
            ip.set_ident(0x5555);
            ip.set_more_frags(more_frags);
            ip.set_frag_offset(offset);
            ip.set_hop_limit(64);
            ip.set_next_header(ts_netstack_smoltcp::netcore::smoltcp::wire::IpProtocol::Icmp);
            ip.set_src_addr(std::net::Ipv4Addr::new(100, 64, 0, 1));
            ip.set_dst_addr(std::net::Ipv4Addr::new(192, 0, 2, 1));
            ip.payload_mut().copy_from_slice(payload);
            ip.fill_checksum();
            buf
        };

        let frag1 = make_frag(0, true, &icmp[..80]);
        let frag2 = make_frag(80, false, &icmp[80..]);
        let h = Harness::new(true);
        assert!(
            h.gate.consume(&frag1),
            "first fragment of subnet ICMP echo must be consumed by SynGate"
        );
        assert!(
            h.gate.consume(&frag2),
            "later fragment of subnet ICMP echo must be consumed by SynGate"
        );
    }
}

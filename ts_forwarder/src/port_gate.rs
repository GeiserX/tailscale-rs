//! Ingress port gate for all-port forwarding: hold the first packets to a cold port until its
//! listener exists, instead of losing them.
//!
//! smoltcp answers a SYN to a port with no listener with an RST (and an unmatched UDP datagram
//! with ICMP port-unreachable) inside its ingress loop, so a per-port listener must exist
//! *before* the netstack sees the flow's first packet. The raw-socket observer in `all_port`
//! learns the port only after the netstack has swallowed that packet, so every new destination
//! port costs the client a SYN retransmit (~1 s) or a lost DNS query / QUIC Initial, and the
//! observer copies every inbound packet to do it.
//!
//! [`PortGate`] sits in front of the forwarder netstack's ingress queue instead. Packets to an
//! open port pass straight through; a connection-initiating packet (TCP SYN, or any UDP datagram)
//! to a closed port is held and the manager is asked to open the port. Once the listener is
//! registered the held packets are released in order, ahead of anything that arrives later, and
//! the port is open. Nothing is copied on the hot path and no raw socket is needed.
//!
//! A port has one listener for IPv4 and IPv6, so the gate counts both families as one port.
//!
//! Everything else passes unchanged: IPv6 packets with extension headers (the SYN gate consumes
//! them first), IPv4 fragments (smoltcp reassembles them; a fragmented *first* datagram to a cold
//! UDP port is the one case still answered with port-unreachable), and non-SYN TCP to a closed port (smoltcp RSTs it, which is correct for a
//! flow this netstack doesn't know).
//!
//! The gate never dials anything and does not classify routes; every flow still goes through the
//! [`RealDialer`](crate::RealDialer), upstream for SYN-gated TCP and in the listener otherwise.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use tokio::sync::oneshot;
use ts_netstack_smoltcp::{
    WakingPipeSender,
    netcore::smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket},
};

use crate::flows::{Flows, Permit};

/// Transport protocol of a gated port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Proto {
    Tcp,
    Udp,
}

/// Max packets held for one port while its listener is being opened. A browser opening a page
/// sends a handful of parallel SYNs to the same cold port; far more than this is a flood.
const MAX_HELD_PER_PORT: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Closed,
    /// A listener is being started; initiating packets are held.
    Opening,
    /// The listener is registered; everything passes.
    Open,
    /// The listener is being torn down (idle reap or open timeout); initiating packets are held
    /// and re-open the port once teardown completes.
    Closing,
}

#[derive(Clone, Copy)]
struct Slot {
    state: State,
    /// Listener generation this slot's state refers to. Every open bumps it, so events from an
    /// earlier listener on the same port are recognized as stale and ignored.
    generation: u32,
    /// Last packet seen for this port (or when it started opening), in seconds since the epoch.
    last: u32,
}

/// A packet waiting for its port's listener.
struct Held {
    packet: Vec<u8>,
    /// Told when the ingress queue accepts the packet, and dropped with it otherwise.
    released: Option<oneshot::Sender<()>>,
    /// Bounds what a port sweep can pin in the gate.
    permit: Permit,
}

/// One port's listener generation: what the manager is asked to open and reports back about.
pub(crate) type PortRef = (Proto, u16, u32);

struct Inner {
    ingress: WakingPipeSender,
    batch_ingress: bool,
    epoch: Instant,
    tcp: Vec<Slot>,
    udp: Vec<Slot>,
    held: HashMap<(Proto, u16), Vec<Held>>,
    next_generation: u32,
    /// Ports that are opening, open or closing, each charged to the peer that opened it.
    active: HashMap<(Proto, u16), Permit>,
    flows: Flows,
    open_requests: tokio::sync::mpsc::UnboundedSender<PortRef>,
}

/// What the gate did with a packet.
#[derive(Debug, PartialEq, Eq)]
pub enum Admit {
    /// Handed to the netstack's ingress queue.
    Passed,
    /// Held until its port's listener is up.
    Held,
    /// Dropped: the ingress queue was full, or there is no room for another port or held packet.
    Dropped,
}

type AdmissionCallback<'a> = &'a dyn Fn(&[u8]) -> bool;

/// Ingress gate in front of an all-port forwarder netstack. See the module docs.
///
/// Cheap to clone; all clones share one state.
#[derive(Clone)]
pub struct PortGate {
    inner: Arc<Mutex<Inner>>,
}

/// The manager side of a [`PortGate`]: open requests to serve.
pub(crate) struct OpenRequests(pub(crate) tokio::sync::mpsc::UnboundedReceiver<PortRef>);

impl PortGate {
    /// A gate feeding `ingress` (the forwarder netstack's ingress queue). `flows` limits the ports
    /// that are opening, open or closing at once.
    pub(crate) fn new(ingress: WakingPipeSender, flows: Flows) -> (Self, OpenRequests) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let closed = Slot {
            state: State::Closed,
            generation: 0,
            last: 0,
        };
        let inner = Inner {
            ingress,
            batch_ingress: ts_netstack_smoltcp::netcore::experiment::enabled(
                ts_netstack_smoltcp::netcore::experiment::RX_BATCH,
            ),
            epoch: Instant::now(),
            tcp: vec![closed; 1 << 16],
            udp: vec![closed; 1 << 16],
            held: HashMap::new(),
            next_generation: 1,
            active: HashMap::new(),
            flows,
            open_requests: tx,
        };
        (
            Self {
                inner: Arc::new(Mutex::new(inner)),
            },
            OpenRequests(rx),
        )
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Avoid dialing a new TCP port we already know cannot get a listener.
    /// Ingress rechecks under the lock after the asynchronous dial.
    pub(crate) fn can_open_tcp(&self, peer: IpAddr, port: u16) -> bool {
        let inner = self.lock();
        inner.tcp[port as usize].state != State::Closed || inner.flows.has_tcp_port(peer)
    }

    /// Offer one inbound packet to the forwarder netstack.
    pub fn ingress(&self, packet: &[u8]) -> Admit {
        self.ingress_impl(packet, None, None)
    }

    /// [`Self::ingress`] for a caller that has to know what becomes of a held packet: `released`
    /// is told when the ingress queue takes it, and dropped if the gate loses or withdraws it. It
    /// means nothing unless this returns [`Admit::Held`].
    pub(crate) fn ingress_tracked(&self, packet: &[u8], released: oneshot::Sender<()>) -> Admit {
        self.ingress_impl(packet, None, Some(released))
    }

    /// Apply the port gate, admitting passed packets through a nonblocking callback.
    /// Held packets retain their original release path and ordering under the gate lock.
    pub fn ingress_with(&self, packet: &[u8], admit: impl Fn(&[u8]) -> bool) -> Admit {
        self.ingress_impl(packet, Some(&admit), None)
    }

    fn ingress_impl(
        &self,
        packet: &[u8],
        admit: Option<AdmissionCallback<'_>>,
        released: Option<oneshot::Sender<()>>,
    ) -> Admit {
        let mut inner = self.lock();

        let Some((peer, proto, port, initiating)) = classify(packet) else {
            return inner.pass(packet, admit);
        };
        let now = inner.now();
        let slot = &mut inner.slots(proto)[port as usize];
        match slot.state {
            State::Open => {
                slot.last = now;
                inner.pass(packet, admit)
            }
            State::Opening | State::Closing if initiating => {
                inner.hold(peer, proto, port, packet, released)
            }
            State::Opening | State::Closing | State::Closed if !initiating => {
                inner.pass(packet, admit)
            }
            _ => {
                let Some(permit) = inner.port_permit(proto, peer) else {
                    return Admit::Dropped;
                };
                let Some(generation) = inner.request_open(proto, port, now) else {
                    return Admit::Dropped;
                };
                inner.active.insert((proto, port), permit);
                tracing::trace!(?proto, %port, generation, "port gate: opening");
                inner.hold(peer, proto, port, packet, released)
            }
        }
    }

    /// Take `held` back if it still waits for its port's listener, so the
    /// netstack never sees it, and return `None`. Otherwise offer `instead`
    /// (a reset for the state `held` already created) and return what
    /// happened to it. One lock covers both, so `mark_open` cannot release
    /// `held` in between.
    pub(crate) fn withdraw_or_ingress(&self, held: &[u8], instead: &[u8]) -> Option<Admit> {
        let mut inner = self.lock();
        if let Some((_, proto, port, _)) = classify(held)
            && let Some(queue) = inner.held.get_mut(&(proto, port))
            && let Some(i) = queue.iter().position(|h| h.packet[..] == *held)
        {
            queue.remove(i);
            return None;
        }
        Some(inner.pass(instead, None))
    }

    /// Listener `port_ref` is registered: release its held packets, then open the port. Ignored
    /// unless that exact generation is still opening.
    ///
    /// Releasing under the lock keeps ordering: anything arriving meanwhile waits and is passed
    /// after the held packets. Returns how many held packets the ingress queue refused.
    pub(crate) fn mark_open(&self, (proto, port, generation): PortRef) -> usize {
        let mut inner = self.lock();
        let slot = inner.slots(proto)[port as usize];
        if slot.state != State::Opening || slot.generation != generation {
            return 0;
        }
        let held = inner.take_held(proto, port);
        let total = held.len();
        let mut refused = 0;
        for Held {
            packet, released, ..
        } in held
        {
            // A stack that has stopped takes no packet, although sending to it succeeds.
            let sent = !inner.ingress.is_closed()
                && if inner.batch_ingress {
                    inner.ingress.try_send_deferred(&packet)
                } else {
                    inner.ingress.try_send(&packet)
                };
            if !sent {
                refused += 1;
            } else if let Some(released) = released {
                // The waiting task can be gone.
                let _ = released.send(());
            }
        }
        let now = inner.now();
        let slot = &mut inner.slots(proto)[port as usize];
        slot.state = State::Open;
        slot.last = now;
        if inner.batch_ingress && total > 0 {
            inner.ingress.notify_receive();
        }
        tracing::debug!(?proto, %port, generation, released = total, refused, "port gate: open");
        refused
    }

    /// Listener `port_ref` has ended (exited, failed, panicked or was aborted). Ignored unless it
    /// is the port's current generation. If the port was closing and packets arrived meanwhile, it
    /// re-opens right away with a new generation, returned for the manager to start. The port is then
    /// charged to the first peer with a held packet that has room for it. If there is none, the port
    /// closes and anything still held for it is dropped.
    pub(crate) fn listener_ended(&self, (proto, port, generation): PortRef) -> Option<PortRef> {
        let mut inner = self.lock();
        let slot = inner.slots(proto)[port as usize];
        if slot.state == State::Closed || slot.generation != generation {
            return None;
        }
        // The old listener is gone, and with it the share of the peer that opened it.
        inner.active.remove(&(proto, port));
        let permit = match inner.held.get(&(proto, port)) {
            Some(held) if slot.state == State::Closing => held
                .iter()
                .find_map(|h| inner.port_permit(proto, h.permit.source())),
            _ => None,
        };
        if let Some(permit) = permit {
            inner.active.insert((proto, port), permit);
            let now = inner.now();
            let new_generation = inner.bump_generation();
            let slot = &mut inner.slots(proto)[port as usize];
            slot.state = State::Opening;
            slot.generation = new_generation;
            slot.last = now;
            return Some((proto, port, new_generation));
        }
        inner.take_held(proto, port);
        inner.slots(proto)[port as usize].state = State::Closed;
        None
    }

    /// Claim the listeners to tear down, moving each to `Closing` atomically with the check: open
    /// ports idle for at least `idle` (and not `busy`), and ports stuck opening for at least
    /// `open_timeout`, whose held packets are dropped. The manager aborts each returned
    /// generation and reports it back through [`listener_ended`](Self::listener_ended).
    pub(crate) fn claim_for_teardown(
        &self,
        idle: Duration,
        open_timeout: Duration,
        busy: impl Fn(Proto, u16) -> bool,
    ) -> Vec<PortRef> {
        let mut inner = self.lock();
        let now = inner.now();
        let secs = |d: Duration| u32::try_from(d.as_secs()).unwrap_or(u32::MAX);
        let (idle, open_timeout) = (secs(idle), secs(open_timeout));
        let mut claimed = Vec::new();
        let mut stale_opening = Vec::new();
        for proto in [Proto::Tcp, Proto::Udp] {
            for (port, slot) in inner.slots(proto).iter_mut().enumerate() {
                let port = port as u16;
                let age = now.saturating_sub(slot.last);
                match slot.state {
                    State::Open if age >= idle && !busy(proto, port) => {}
                    State::Opening if age >= open_timeout => stale_opening.push((proto, port)),
                    _ => continue,
                }
                slot.state = State::Closing;
                claimed.push((proto, port, slot.generation));
            }
        }
        for (proto, port) in stale_opening {
            tracing::warn!(?proto, %port, "port gate: listener never came up; dropping held packets");
            inner.take_held(proto, port);
        }
        claimed
    }
}

impl Inner {
    fn now(&self) -> u32 {
        u32::try_from(self.epoch.elapsed().as_secs()).unwrap_or(u32::MAX)
    }

    fn slots(&mut self, proto: Proto) -> &mut [Slot] {
        match proto {
            Proto::Tcp => &mut self.tcp,
            Proto::Udp => &mut self.udp,
        }
    }

    fn port_permit(&self, proto: Proto, peer: IpAddr) -> Option<Permit> {
        match proto {
            Proto::Tcp => self.flows.tcp_port(peer),
            Proto::Udp => self.flows.udp_port(peer),
        }
    }

    fn bump_generation(&mut self) -> u32 {
        let g = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        g
    }

    /// Move a closed port to `Opening` under a new generation and ask the manager to open it.
    fn request_open(&mut self, proto: Proto, port: u16, now: u32) -> Option<u32> {
        let generation = self.bump_generation();
        // Manager gone: nothing will ever open the port.
        self.open_requests.send((proto, port, generation)).ok()?;
        let slot = &mut self.slots(proto)[port as usize];
        slot.state = State::Opening;
        slot.generation = generation;
        slot.last = now;
        Some(generation)
    }

    fn take_held(&mut self, proto: Proto, port: u16) -> Vec<Held> {
        self.held.remove(&(proto, port)).unwrap_or_default()
    }

    fn pass(&self, packet: &[u8], admit: Option<AdmissionCallback<'_>>) -> Admit {
        let sent = match admit {
            Some(admit) => admit(packet),
            None => self.ingress.try_send(packet),
        };
        if sent { Admit::Passed } else { Admit::Dropped }
    }

    fn hold(
        &mut self,
        peer: IpAddr,
        proto: Proto,
        port: u16,
        packet: &[u8],
        released: Option<oneshot::Sender<()>>,
    ) -> Admit {
        let held = self.held.entry((proto, port)).or_default();
        if held.len() >= MAX_HELD_PER_PORT {
            return Admit::Dropped;
        }
        let Some(permit) = self.flows.held_packet(peer, packet.len()) else {
            return Admit::Dropped;
        };
        held.push(Held {
            packet: packet.to_vec(),
            released,
            permit,
        });
        Admit::Held
    }
}

/// `(peer, protocol, destination port, opens a flow)` for an unfragmented TCP/UDP packet; `None`
/// for anything the gate passes through untouched.
fn classify(packet: &[u8]) -> Option<(IpAddr, Proto, u16, bool)> {
    let (peer, protocol, payload) = if packet.first()? >> 4 == 6 {
        let ip = Ipv6Packet::new_checked(packet).ok()?;
        (ip.src_addr().into(), ip.next_header(), ip.payload())
    } else {
        let ip = Ipv4Packet::new_checked(packet).ok()?;
        if ip.more_frags() || ip.frag_offset() != 0 {
            return None;
        }
        (ip.src_addr().into(), ip.next_header(), ip.payload())
    };
    match protocol {
        IpProtocol::Tcp => {
            let tcp = TcpPacket::new_checked(payload).ok()?;
            Some((peer, Proto::Tcp, tcp.dst_port(), tcp.syn() && !tcp.ack()))
        }
        IpProtocol::Udp => {
            let udp = UdpPacket::new_checked(payload).ok()?;
            Some((peer, Proto::Udp, udp.dst_port(), true))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use ts_netstack_smoltcp::{WakingPipe, netcore::smoltcp::wire::Ipv4Address};

    use super::*;

    fn ipv4(proto: IpProtocol, payload: &[u8], frag_offset: u16) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut buf = vec![0u8; total];
        let mut ip = Ipv4Packet::new_unchecked(&mut buf);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(total as u16);
        ip.set_hop_limit(64);
        ip.set_next_header(proto);
        ip.set_frag_offset(frag_offset);
        ip.set_src_addr(Ipv4Address::new(100, 64, 0, 1));
        ip.set_dst_addr(Ipv4Address::new(1, 1, 1, 1));
        ip.payload_mut().copy_from_slice(payload);
        buf
    }

    fn tcp(dst_port: u16, syn: bool, ack: bool) -> Vec<u8> {
        let mut seg = vec![0u8; 20];
        let mut tcp = TcpPacket::new_unchecked(&mut seg);
        tcp.set_src_port(40000);
        tcp.set_dst_port(dst_port);
        tcp.set_header_len(20);
        tcp.set_syn(syn);
        tcp.set_ack(ack);
        ipv4(IpProtocol::Tcp, &seg, 0)
    }

    fn udp(dst_port: u16) -> Vec<u8> {
        let mut dg = vec![0u8; 8];
        let mut udp = UdpPacket::new_unchecked(&mut dg);
        udp.set_src_port(40000);
        udp.set_dst_port(dst_port);
        udp.set_len(8);
        ipv4(IpProtocol::Udp, &dg, 0)
    }

    fn gate() -> (PortGate, OpenRequests, WakingPipe) {
        gate_with(Flows::default())
    }

    fn gate_with(flows: Flows) -> (PortGate, OpenRequests, WakingPipe) {
        let (ours, netstack_side) = WakingPipe::unbounded();
        let (g, reqs) = PortGate::new(ours.tx, flows);
        (g, reqs, netstack_side)
    }

    /// `packet` from another peer.
    fn from_peer(n: u8, mut packet: Vec<u8>) -> Vec<u8> {
        let peer = Ipv4Address::new(100, 64, 0, n);
        Ipv4Packet::new_unchecked(&mut packet).set_src_addr(peer);
        packet
    }

    fn drain(rx: &mut WakingPipe) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| rx.rx.try_recv().map(|b| b.to_vec())).collect()
    }

    fn never_busy(_: Proto, _: u16) -> bool {
        false
    }

    /// One listener serves a port for both families, so an IPv6 packet waits for it too and does not
    /// ask for a second one.
    #[test]
    fn ipv6_packets_share_the_port_with_ipv4() {
        let (g, mut reqs, mut ns) = gate();
        let ipv6 = |next: IpProtocol, transport: &[u8]| {
            let mut buf = vec![0u8; 40 + transport.len()];
            let mut ip = Ipv6Packet::new_unchecked(&mut buf);
            ip.set_version(6);
            ip.set_payload_len(transport.len() as u16);
            ip.set_next_header(next);
            ip.payload_mut().copy_from_slice(transport);
            buf
        };
        let syn6 = ipv6(IpProtocol::Tcp, &tcp(443, true, false)[20..]);
        let udp6 = ipv6(IpProtocol::Udp, &udp(443)[20..]);

        assert_eq!(g.ingress(&syn6), Admit::Held);
        assert_eq!(g.ingress(&tcp(443, true, false)), Admit::Held);
        let r = reqs.0.try_recv().unwrap();
        assert_eq!((r.0, r.1), (Proto::Tcp, 443));
        assert!(reqs.0.try_recv().is_err());
        assert_eq!(g.ingress(&udp6), Admit::Held);
        assert_eq!(reqs.0.try_recv().unwrap().0, Proto::Udp);

        assert_eq!(g.mark_open(r), 0);
        assert_eq!(drain(&mut ns), vec![syn6, tcp(443, true, false)]);
        let data = ipv6(IpProtocol::Tcp, &tcp(443, false, true)[20..]);
        assert_eq!(g.ingress(&data), Admit::Passed);
    }

    #[test]
    fn cold_syn_is_held_then_released_in_order() {
        let (g, mut reqs, mut ns) = gate();
        let syn1 = tcp(443, true, false);
        let syn2 = tcp(443, true, false);

        assert_eq!(g.ingress(&syn1), Admit::Held);
        assert_eq!(g.ingress(&syn2), Admit::Held);
        // Exactly one open request for the port, however many SYNs raced it.
        let r = reqs.0.try_recv().unwrap();
        assert_eq!((r.0, r.1), (Proto::Tcp, 443));
        assert!(reqs.0.try_recv().is_err());
        assert!(drain(&mut ns).is_empty());

        assert_eq!(g.mark_open(r), 0);
        assert_eq!(drain(&mut ns), vec![syn1, syn2]);

        let data = tcp(443, false, true);
        assert_eq!(g.ingress(&data), Admit::Passed);
        assert_eq!(drain(&mut ns), vec![data]);
    }

    /// Whoever waits for a held packet must hear that it is lost if the stack stops first.
    #[test]
    fn a_held_packet_is_not_released_to_a_stopped_stack() {
        for stopped in [false, true] {
            let (g, mut reqs, ns) = gate();
            let (released, mut told) = oneshot::channel();
            assert_eq!(
                g.ingress_tracked(&tcp(443, true, false), released),
                Admit::Held
            );
            let port = reqs.0.try_recv().unwrap();
            let ns = (!stopped).then_some(ns);
            assert_eq!(g.mark_open(port), usize::from(stopped));
            assert_eq!(told.try_recv().is_ok(), !stopped);
            drop(ns);
        }
    }

    #[test]
    fn cold_udp_is_held_then_released() {
        let (g, mut reqs, mut ns) = gate();
        let q = udp(53);
        assert_eq!(g.ingress(&q), Admit::Held);
        let r = reqs.0.try_recv().unwrap();
        assert_eq!((r.0, r.1), (Proto::Udp, 53));
        g.mark_open(r);
        assert_eq!(drain(&mut ns), vec![q]);
    }

    #[test]
    fn non_syn_and_non_ipv4_pass_through_closed_ports() {
        let (g, mut reqs, mut ns) = gate();
        let ack = tcp(443, false, true);
        assert_eq!(g.ingress(&ack), Admit::Passed);
        let v6 = {
            let mut p = vec![0u8; 40];
            p[0] = 0x60;
            p
        };
        assert_eq!(g.ingress(&v6), Admit::Passed);
        let mut frag = udp(53);
        Ipv4Packet::new_unchecked(&mut frag).set_frag_offset(8);
        assert_eq!(g.ingress(&frag), Admit::Passed);
        assert!(reqs.0.try_recv().is_err());
        assert_eq!(drain(&mut ns).len(), 3);
    }

    #[test]
    fn listener_failure_drops_held_and_next_syn_reopens() {
        let (g, mut reqs, mut ns) = gate();
        assert_eq!(g.ingress(&tcp(8080, true, false)), Admit::Held);
        let r = reqs.0.try_recv().unwrap();
        assert_eq!(g.listener_ended(r), None);
        // A late Ready for the failed listener releases nothing.
        g.mark_open(r);
        assert!(drain(&mut ns).is_empty());
        assert_eq!(g.ingress(&tcp(8080, true, false)), Admit::Held);
        let r2 = reqs.0.try_recv().unwrap();
        assert_ne!(r2.2, r.2, "a re-open is a new generation");
    }

    /// Review finding: a delayed Ready from an old listener must not release packets held for a
    /// newer one that isn't registered yet.
    #[test]
    fn stale_ready_does_not_release_new_generation() {
        let (g, mut reqs, mut ns) = gate();
        g.ingress(&tcp(443, true, false));
        let old = reqs.0.try_recv().unwrap();
        g.listener_ended(old);
        let new_syn = tcp(443, true, false);
        assert_eq!(g.ingress(&new_syn), Admit::Held);
        let new = reqs.0.try_recv().unwrap();
        g.mark_open(old);
        assert!(
            drain(&mut ns).is_empty(),
            "released SYN before the new listener registered"
        );
        g.mark_open(new);
        assert_eq!(drain(&mut ns), vec![new_syn]);
    }

    /// Review finding: a delayed exit of an old listener must not close the port's newer listener
    /// or drop what it holds.
    #[test]
    fn stale_exit_does_not_close_new_generation() {
        let (g, mut reqs, mut ns) = gate();
        g.ingress(&tcp(443, true, false));
        let old = reqs.0.try_recv().unwrap();
        g.mark_open(old);
        drain(&mut ns);
        // Reaped idle, then torn down; a new SYN arrives after teardown.
        assert_eq!(
            g.claim_for_teardown(Duration::ZERO, Duration::MAX, never_busy),
            vec![old]
        );
        assert_eq!(g.listener_ended(old), None);
        let new_syn = tcp(443, true, false);
        g.ingress(&new_syn);
        let new = reqs.0.try_recv().unwrap();
        // A second, stale report for the old generation changes nothing.
        assert_eq!(g.listener_ended(old), None);
        g.mark_open(new);
        assert_eq!(drain(&mut ns), vec![new_syn]);
    }

    /// Review finding: a SYN that arrives while an idle port is being torn down is held and
    /// re-opens the port once teardown completes, instead of racing the old listener's removal.
    #[test]
    fn syn_during_teardown_is_held_and_reopens() {
        let (g, mut reqs, mut ns) = gate();
        g.ingress(&tcp(443, true, false));
        let old = reqs.0.try_recv().unwrap();
        g.mark_open(old);
        drain(&mut ns);
        assert_eq!(
            g.claim_for_teardown(Duration::ZERO, Duration::MAX, never_busy),
            vec![old]
        );
        let syn = tcp(443, true, false);
        assert_eq!(g.ingress(&syn), Admit::Held);
        // Non-initiating traffic for flows that outlive the listener still passes.
        assert_eq!(g.ingress(&tcp(443, false, true)), Admit::Passed);
        drain(&mut ns);
        let new = g.listener_ended(old).expect("held SYN re-opens the port");
        assert_eq!((new.0, new.1), (Proto::Tcp, 443));
        assert_ne!(new.2, old.2);
        g.mark_open(new);
        assert_eq!(drain(&mut ns), vec![syn]);
    }

    /// A port that re-opens is charged to the peer whose packet re-opens it, not to the one that
    /// opened it first. A peer without room does not re-open it, but does not stop another one.
    #[test]
    fn a_reopened_port_is_charged_to_the_peer_that_reopens_it() {
        let flows = Flows::default();
        let (g, mut reqs, _ns) = gate_with(flows.clone());
        let addr = |n: u8| IpAddr::from([100, 64, 0, n]);
        let syn = |peer| from_peer(peer, tcp(443, true, false));
        let close = |r| {
            g.mark_open(r);
            let claimed = g.claim_for_teardown(Duration::ZERO, Duration::MAX, never_busy);
            assert_eq!(claimed, vec![r]);
        };
        let payers = || [1, 2, 3].map(|n| flows.ports_of(addr(n)));

        assert_eq!(g.ingress(&syn(1)), Admit::Held);
        let first = reqs.0.try_recv().unwrap();
        close(first);
        assert_eq!(g.ingress(&syn(2)), Admit::Held);
        let second = g.listener_ended(first).expect("peer 2 has room");
        assert_eq!(payers(), [0, 1, 0]);

        // Peer 1 has its whole share in other ports. Peer 3 re-opens the port for both.
        let _share: Vec<_> = std::iter::from_fn(|| flows.udp_port(addr(1))).collect();
        close(second);
        assert_eq!(g.ingress(&syn(1)), Admit::Held);
        assert_eq!(g.ingress(&syn(3)), Admit::Held);
        let third = g.listener_ended(second).expect("peer 3 has room");
        assert_eq!(payers(), [682, 0, 1]);

        // Alone it is refused, and learns that its packet is lost.
        close(third);
        let (released, mut lost) = oneshot::channel();
        assert_eq!(g.ingress_tracked(&syn(1), released), Admit::Held);
        assert_eq!(g.listener_ended(third), None);
        assert_eq!(lost.try_recv(), Err(oneshot::error::TryRecvError::Closed));
        assert_eq!(payers(), [682, 0, 0]);
        assert_eq!(g.lock().tcp[443].state, State::Closed);
    }

    #[test]
    fn teardown_claims_only_idle_open_ports_not_busy_or_opening() {
        let (g, mut reqs, _ns) = gate();
        g.ingress(&tcp(443, true, false));
        g.ingress(&udp(443));
        g.ingress(&tcp(80, true, false));
        let a = reqs.0.try_recv().unwrap();
        let b = reqs.0.try_recv().unwrap();
        let _opening = reqs.0.try_recv().unwrap();
        g.mark_open(a);
        g.mark_open(b);
        // UDP 443 is busy (live flows); TCP 80 is still opening and within its open timeout.
        let claimed = g.claim_for_teardown(Duration::ZERO, Duration::MAX, |p, _| p == Proto::Udp);
        assert_eq!(claimed, vec![a]);
        // Claimed ports aren't claimed twice.
        assert!(
            g.claim_for_teardown(Duration::ZERO, Duration::MAX, |p, _| p == Proto::Udp)
                .is_empty()
        );
        // Nothing is idle for an hour.
        assert!(
            g.claim_for_teardown(Duration::from_secs(3600), Duration::MAX, never_busy)
                .is_empty()
        );
    }

    #[test]
    fn stuck_opening_is_claimed_and_its_held_packets_dropped() {
        let (g, mut reqs, mut ns) = gate();
        g.ingress(&tcp(9000, true, false));
        let r = reqs.0.try_recv().unwrap();
        assert_eq!(
            g.claim_for_teardown(Duration::MAX, Duration::ZERO, never_busy),
            vec![r]
        );
        assert_eq!(
            g.listener_ended(r),
            None,
            "dropped packets don't re-open the port"
        );
        g.mark_open(r);
        assert!(drain(&mut ns).is_empty());
    }

    /// A peer that sweeps ports leaves room for the ports of others, and a port gives its share back
    /// when its listener ends.
    #[test]
    fn a_port_sweep_leaves_ports_for_other_peers() {
        let mut limits = crate::FlowLimits::default();
        limits.memory = 9 * limits.tcp_connection;
        let flows = Flows::with_limits(limits);
        let (g, mut reqs, _ns) = gate_with(flows.clone());
        let sweep = |peer: u8, ports: std::ops::Range<u16>| {
            ports
                .filter(|&port| g.ingress(&from_peer(peer, tcp(port, true, false))) == Admit::Held)
                .count()
        };
        assert_eq!(sweep(1, 1..100), 6);
        assert!(!g.can_open_tcp([100, 64, 0, 1].into(), 200));
        assert!(
            g.can_open_tcp([100, 64, 0, 1].into(), 1),
            "it is open already"
        );
        assert!(g.can_open_tcp([100, 64, 0, 2].into(), 200));
        assert_eq!(sweep(2, 200..300), 2);
        assert_eq!(sweep(3, 300..400), 1);

        let ports: Vec<_> = std::iter::from_fn(|| reqs.0.try_recv().ok()).collect();
        assert_eq!(ports.len(), 9);
        for port in ports {
            g.mark_open(port);
            assert_eq!(g.listener_ended(port), None);
        }
        assert!(flows.is_unused());
    }

    /// Every open port slows down every packet. A datagram to each UDP port opens only the share of
    /// one peer, although their memory is small, and another peer can still open ports.
    #[test]
    fn a_udp_sweep_of_all_ports_is_stopped() {
        let flows = Flows::default();
        let (g, mut reqs, _ns) = gate_with(flows.clone());
        let mut opened = 0;
        for port in 1..=u16::MAX {
            g.ingress(&udp(port));
            // The listener comes up, so the packet does not wait.
            while let Ok(r) = reqs.0.try_recv() {
                g.mark_open(r);
                opened += 1;
            }
        }
        assert_eq!(opened, 682);
        assert_eq!(g.ingress(&from_peer(2, udp(60_000))), Admit::Held);
        assert_eq!(
            g.ingress(&from_peer(2, tcp(60_000, true, false))),
            Admit::Held
        );
    }

    #[test]
    fn held_packets_are_bounded_and_give_their_share_back() {
        let flows = Flows::default();
        let (g, mut reqs, _ns) = gate_with(flows.clone());
        for _ in 0..MAX_HELD_PER_PORT {
            assert_eq!(g.ingress(&tcp(1, true, false)), Admit::Held);
        }
        assert_eq!(g.ingress(&tcp(1, true, false)), Admit::Dropped);
        g.listener_ended(reqs.0.try_recv().unwrap());
        assert!(flows.is_unused());

        // One peer with large datagrams to many ports does not use up the bytes for all.
        let mut dg = vec![0u8; 60_000];
        let mut packet = UdpPacket::new_unchecked(&mut dg);
        packet.set_len(60_000);
        let mut large = |port| {
            UdpPacket::new_unchecked(&mut dg).set_dst_port(port);
            ipv4(IpProtocol::Udp, &dg, 0)
        };
        assert_eq!(g.ingress(&large(1)), Admit::Held);
        assert!((2..100).any(|port| g.ingress(&large(port)) == Admit::Dropped));
        assert_eq!(g.ingress(&from_peer(2, large(200))), Admit::Held);
    }
}

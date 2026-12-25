//! What the flows of all peers may use together, and how the peers share it.
//!
//! Go v1.106.8 limits only the TCP connection attempts in progress
//! (`wgengine/netstack/netstack.go:86-122`). Its sockets grow with their traffic, ours reserve their
//! buffers when they open. So there is no limit on the number of flows here either, but one on the
//! memory and the OS sockets that they take together.
//!
//! A peer may hold up to twice what is still free. Alone it gets two thirds, the share that Go gives
//! one client of the attempts. The more is in use, the less a peer may add, so no peer can take what
//! is left. That also holds for a peer that uses both of its addresses, which count as two peers.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, LazyLock, Mutex, MutexGuard},
};

use ts_metrics::Metric;

/// What a UDP flow takes: the buffer for the replies of the server.
pub(crate) const UDP_FLOW_BYTES: usize = 64 << 10;

/// What an open UDP port takes in the netstack: two packet buffers and the task that reads them.
const UDP_PORT_BYTES: usize = 16 << 10;

/// Most ports opened on demand, TCP and UDP together. Each has a socket in the netstack, which looks
/// at all of them for each packet. So this does not grow with the memory.
const PORTS: usize = 1024;

/// Most bytes of packets that wait for the listener of their port.
const HELD_BYTES: usize = 1 << 20;

/// How many TCP connections fit by default. The netstack looks at every socket for each packet, so
/// thousands of idle ones slow down all flows, however small their buffers are.
const CONNECTIONS: usize = 3072;

/// Go v1.106.8 `wgengine/netstack/netstack.go:86-107`.
const ATTEMPTS: usize = if cfg!(any(target_os = "ios", target_os = "android")) {
    1024
} else if cfg!(target_os = "linux") {
    8192
} else {
    2048
};

/// What the flows of all peers may use together. No peer can take all of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FlowLimits {
    /// Most bytes for the buffers of TCP connections, UDP flows and ports opened on demand. A
    /// connection counts until both directions have ended or it failed.
    pub memory: usize,
    /// The bytes that one TCP connection counts for: its receive and its send buffer in the netstack.
    pub tcp_connection: usize,
    /// Most OS sockets. Each TCP connection and each UDP flow has one.
    pub sockets: usize,
    /// Most TCP connections that are not established yet.
    pub attempts: usize,
}

impl FlowLimits {
    /// Memory for 3072 TCP connections that take `bytes` each. A connection counts for at least 64
    /// KiB, like a UDP flow, so that small buffers do not allow more connections and still leave
    /// enough for UDP. As many sockets as the OS allows.
    pub fn for_tcp_connection(bytes: usize) -> Self {
        let tcp_connection = bytes.max(UDP_FLOW_BYTES);
        Self {
            memory: CONNECTIONS.saturating_mul(tcp_connection),
            tcp_connection,
            sockets: usize::MAX,
            attempts: ATTEMPTS,
        }
    }
}

impl Default for FlowLimits {
    /// For netstack buffers of the default size: 1.5 GiB.
    fn default() -> Self {
        Self::for_tcp_connection(512 << 10)
    }
}

/// An amount of each limited resource.
#[derive(Clone, Copy, Debug, Default)]
struct Amounts {
    memory: usize,
    sockets: usize,
    attempts: usize,
    held: usize,
    ports: usize,
}

impl Amounts {
    fn each(self) -> [usize; 5] {
        [
            self.memory,
            self.sockets,
            self.attempts,
            self.held,
            self.ports,
        ]
    }
}

/// How much of one resource is in use, and by whom.
#[derive(Default)]
struct Usage {
    total: usize,
    peers: HashMap<IpAddr, usize>,
}

enum Refusal {
    Full,
    PeerShare,
}

impl Usage {
    fn check(&self, limit: usize, peer: IpAddr, amount: usize) -> Result<(), Refusal> {
        if amount == 0 {
            return Ok(());
        }
        let free = limit
            .checked_sub(self.total)
            .and_then(|free| free.checked_sub(amount))
            .ok_or(Refusal::Full)?;
        match self.peers.get(&peer) {
            Some(held) if held.saturating_add(amount) > free.saturating_mul(2) => {
                Err(Refusal::PeerShare)
            }
            _ => Ok(()),
        }
    }

    fn add(&mut self, peer: IpAddr, amount: usize) {
        if amount > 0 {
            self.total += amount;
            *self.peers.entry(peer).or_default() += amount;
        }
    }

    fn remove(&mut self, peer: IpAddr, amount: usize) {
        if let Some(held) = self.peers.get_mut(&peer) {
            self.total -= amount;
            *held -= amount;
            if *held == 0 {
                self.peers.remove(&peer);
            }
        }
    }
}

#[derive(Default)]
struct Inner {
    limits: FlowLimits,
    usage: [Usage; 5],
}

impl Inner {
    fn check(&self, peer: IpAddr, amounts: Amounts) -> Result<(), Refusal> {
        let limits = Amounts {
            memory: self.limits.memory,
            sockets: self.limits.sockets,
            attempts: self.limits.attempts,
            held: HELD_BYTES,
            ports: PORTS,
        };
        for ((usage, limit), amount) in self.usage.iter().zip(limits.each()).zip(amounts.each()) {
            usage.check(limit, peer, amount)?;
        }
        Ok(())
    }
}

/// The use of one forwarder. Clones share it.
#[derive(Clone, Default)]
pub(crate) struct Flows(Arc<Mutex<Inner>>);

/// A share of the resources, given back on drop.
#[must_use]
pub(crate) struct Permit {
    flows: Flows,
    peer: IpAddr,
    amounts: Amounts,
}

impl Permit {
    pub(crate) fn peer(&self) -> IpAddr {
        self.peer
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut inner = self.flows.lock();
        for (usage, amount) in inner.usage.iter_mut().zip(self.amounts.each()) {
            usage.remove(self.peer, amount);
        }
    }
}

impl Flows {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Flows that are open keep what they have.
    pub(crate) fn set_limits(&self, limits: FlowLimits) {
        self.lock().limits = limits;
    }

    /// All or nothing.
    fn take(&self, peer: IpAddr, amounts: impl FnOnce(&FlowLimits) -> Amounts) -> Option<Permit> {
        let mut inner = self.lock();
        let amounts = amounts(&inner.limits);
        if let Err(refusal) = inner.check(peer, amounts) {
            drop(inner);
            let (full, share) = if amounts.attempts > 0 {
                &*ATTEMPTS_DROPPED
            } else {
                &*FLOWS_DROPPED
            };
            match refusal {
                Refusal::Full => full.add(1),
                Refusal::PeerShare => share.add(1),
            }
            tracing::debug!(%peer, ?amounts, "forwarder at its limit");
            return None;
        }
        for (usage, amount) in inner.usage.iter_mut().zip(amounts.each()) {
            usage.add(peer, amount);
        }
        Some(Permit {
            flows: self.clone(),
            peer,
            amounts,
        })
    }

    /// For a TCP connection, from the dial to the end of both directions.
    pub(crate) fn tcp(&self, peer: IpAddr) -> Option<Permit> {
        self.take(peer, |limits| Amounts {
            memory: limits.tcp_connection,
            sockets: 1,
            ..Default::default()
        })
    }

    /// For a TCP connection until it is established, in addition to [`Self::tcp`].
    pub(crate) fn attempt(&self, peer: IpAddr) -> Option<Permit> {
        self.take(peer, |_| Amounts {
            attempts: 1,
            ..Default::default()
        })
    }

    pub(crate) fn udp(&self, peer: IpAddr) -> Option<Permit> {
        self.take(peer, |_| Amounts {
            memory: UDP_FLOW_BYTES,
            sockets: 1,
            ..Default::default()
        })
    }

    /// For the listener of a TCP port that `peer` was the first to use. It holds a socket of the
    /// netstack, with its buffers, ready for the next connection.
    pub(crate) fn tcp_port(&self, peer: IpAddr) -> Option<Permit> {
        self.take(peer, Self::tcp_port_amounts)
    }

    /// Whether [`Self::tcp_port`] would succeed now.
    pub(crate) fn has_tcp_port(&self, peer: IpAddr) -> bool {
        let inner = self.lock();
        inner
            .check(peer, Self::tcp_port_amounts(&inner.limits))
            .is_ok()
    }

    fn tcp_port_amounts(limits: &FlowLimits) -> Amounts {
        Amounts {
            memory: limits.tcp_connection,
            ports: 1,
            ..Default::default()
        }
    }

    pub(crate) fn udp_port(&self, peer: IpAddr) -> Option<Permit> {
        self.take(peer, |_| Amounts {
            memory: UDP_PORT_BYTES,
            ports: 1,
            ..Default::default()
        })
    }

    /// For a packet that waits for the listener of its port.
    pub(crate) fn held_packet(&self, peer: IpAddr, len: usize) -> Option<Permit> {
        self.take(peer, |_| Amounts {
            held: len,
            ..Default::default()
        })
    }

    #[cfg(test)]
    pub(crate) fn with_limits(limits: FlowLimits) -> Self {
        let flows = Self::default();
        flows.set_limits(limits);
        flows
    }

    /// Whether nobody holds anything.
    #[cfg(test)]
    pub(crate) fn is_unused(&self) -> bool {
        let inner = self.lock();
        inner
            .usage
            .iter()
            .all(|usage| usage.total == 0 && usage.peers.is_empty())
    }

    #[cfg(test)]
    pub(crate) fn ports_of(&self, peer: IpAddr) -> usize {
        self.lock().usage[4].peers.get(&peer).copied().unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn attempts_in_use(&self) -> usize {
        self.lock().usage[2].total
    }
}

type Counters = LazyLock<(&'static Metric, &'static Metric)>;

/// Attempts refused at the total limit, and at the share of a peer (Go v1.106.8
/// `wgengine/netstack/netstack.go:519`, `:556`).
static ATTEMPTS_DROPPED: Counters = LazyLock::new(|| {
    (
        Metric::new_counter("netstack_tcp_forward_dropped_attempts"),
        Metric::new_counter("netstack_tcp_forward_dropped_attempts_per_client"),
    )
});

/// The same for everything else that a peer is refused. Go has no such limits.
static FLOWS_DROPPED: Counters = LazyLock::new(|| {
    (
        Metric::new_counter("forwarder_flows_dropped"),
        Metric::new_counter("forwarder_flows_dropped_per_client"),
    )
});

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(n: u8) -> IpAddr {
        [100, 64, 0, n].into()
    }

    /// Limits for `n` TCP connections, by memory or by sockets.
    fn room_for(n: usize, by_memory: bool) -> FlowLimits {
        let mut limits = FlowLimits::default();
        if by_memory {
            limits.memory = n * limits.tcp_connection;
        } else {
            limits.sockets = n;
        }
        limits
    }

    fn take_all(flows: &Flows, peer: IpAddr) -> Vec<Permit> {
        std::iter::from_fn(|| flows.tcp(peer)).collect()
    }

    #[test]
    fn default_memory_follows_the_buffer_size() {
        let memory = |bytes| FlowLimits::for_tcp_connection(bytes).memory;
        assert_eq!(FlowLimits::default().memory, 3 << 29);
        assert_eq!(memory(128 << 10), 3 << 27);
        assert_eq!(memory(1), 3 << 26);
        assert_eq!(memory(usize::MAX), usize::MAX);
        // Smaller buffers do not mean more connections: the netstack looks at each one.
        for bytes in [1, 8 << 10, 128 << 10] {
            let flows = Flows::with_limits(FlowLimits::for_tcp_connection(bytes));
            assert_eq!(take_all(&flows, peer(1)).len(), 2048);
        }
        // One peer, with nobody else there: not less than the 2048 connections of all peers before.
        let flows = Flows::default();
        assert_eq!(take_all(&flows, peer(1)).len(), 2048);
    }

    /// Peers that take all they can leave room for one more peer each time, also if one of them comes
    /// back under a second address.
    #[test]
    fn greedy_peers_leave_room_for_others() {
        for by_memory in [true, false] {
            let flows = Flows::with_limits(room_for(900, by_memory));
            let first = take_all(&flows, peer(1));
            assert_eq!(first.len(), 600);
            let second = take_all(&flows, peer(2));
            assert_eq!(second.len(), 200);
            let third = take_all(&flows, "fd7a:115c:a1e0::1".parse().unwrap());
            assert!(third.len() > 60, "{}", third.len());
            assert!(flows.tcp(peer(3)).is_some());
            // What the first peer gives back is for the others too.
            drop(first);
            assert!(take_all(&flows, peer(3)).len() > 300);
            drop((second, third));
            assert!(flows.is_unused());
        }
    }

    /// Peers with one flow each can use everything.
    #[test]
    fn many_modest_peers_use_all_of_it() {
        let flows = Flows::with_limits(room_for(100, true));
        let permits: Vec<_> = (0..=255).map_while(|n| flows.tcp(peer(n))).collect();
        assert_eq!(permits.len(), 100);
        assert!(!flows.has_tcp_port(peer(255)));
        drop(permits);
        assert!(flows.is_unused());
    }

    /// A peer gets two thirds of the ports, TCP and UDP together, however much memory there is. The
    /// others can still open some, and all of them come back.
    #[test]
    fn ports_are_limited_whatever_the_memory() {
        for memory in [3 << 29, usize::MAX] {
            let flows = Flows::with_limits(FlowLimits {
                memory,
                ..Default::default()
            });
            let mut ports: Vec<_> = (0..100).map(|_| flows.tcp_port(peer(1)).unwrap()).collect();
            ports.extend(std::iter::from_fn(|| flows.udp_port(peer(1))));
            assert_eq!(ports.len(), PORTS * 2 / 3);
            assert!(!flows.has_tcp_port(peer(1)));
            assert!(flows.has_tcp_port(peer(2)));
            for n in 2..=255 {
                ports.extend(std::iter::from_fn(|| flows.udp_port(peer(n))));
            }
            assert_eq!(ports.len(), PORTS);
            drop(ports);
            assert!(flows.is_unused());
        }
    }

    /// A refusal takes nothing, although the memory was there and only the socket was missing.
    #[test]
    fn a_refusal_takes_nothing() {
        let flows = Flows::with_limits(room_for(0, false));
        assert!(flows.tcp(peer(1)).is_none());
        assert!(flows.udp(peer(1)).is_none());
        assert!(flows.is_unused());
        assert!(flows.udp_port(peer(1)).is_some(), "a port has no OS socket");
    }

    /// One client alone gets the attempts that Go gives it: two thirds of the total.
    #[test]
    fn one_client_gets_the_attempts_of_go() {
        for total in [1024, 2048, 8192] {
            let flows = Flows::with_limits(FlowLimits {
                attempts: total,
                ..Default::default()
            });
            let attempts: Vec<_> = std::iter::from_fn(|| flows.attempt(peer(1))).collect();
            assert_eq!(attempts.len(), total * 2 / 3);
        }
    }

    /// Lower limits stop new flows, and the open ones still give back what they took.
    #[test]
    fn limits_can_change_while_flows_are_open() {
        let flows = Flows::with_limits(room_for(9, true));
        let open = take_all(&flows, peer(1));
        let mut limits = room_for(3, true);
        limits.tcp_connection *= 2;
        flows.set_limits(limits);
        assert!(flows.tcp(peer(2)).is_none());
        drop(open);
        assert!(flows.is_unused());
        assert!(flows.tcp(peer(2)).is_some());
    }

    #[test]
    fn refusals_are_counted() {
        let flows = Flows::with_limits(room_for(3, true));
        let (full, share) = *FLOWS_DROPPED;
        let before = (full.value(), share.value());
        let _open = take_all(&flows, peer(1));
        let _last = flows.tcp(peer(2)).unwrap();
        assert!(flows.tcp(peer(3)).is_none());
        // Other tests count in the same process.
        assert!(full.value() > before.0 && share.value() > before.1);
    }
}

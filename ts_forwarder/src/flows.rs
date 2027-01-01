//! What the flows of all peers may use together, and how the peers share it.
//!
//! Go v1.106.8 limits only the TCP connection attempts in progress
//! (`wgengine/netstack/netstack.go:86-122`). Its sockets grow with their traffic, ours reserve their
//! buffers when they open. So there is no limit on the number of flows here either, but one on the
//! memory and the OS sockets that they take together.
//!
//! A peer may hold up to twice what is still free. Alone it gets two thirds, the share that Go gives
//! one client of the attempts. The more is in use, the less a peer may add, so no peer can take what
//! is left.
//!
//! A peer may send from many addresses: its own IPv4 and IPv6 address, and every address of a subnet
//! that it routes. A [`PeerLookup`] tells which peer an address belongs to, and all of its addresses
//! count together. The lookup runs once for each new flow, port or held packet. What is open stays
//! with the peer it was counted for, also when the address moves to another peer or the peer leaves.
//! Without a lookup, each address counts as a peer.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, LazyLock, Mutex, MutexGuard},
    time::Instant,
};

use ts_metrics::Metric;

use crate::flow_log::is_due;

/// What a UDP flow takes: the buffer for the replies of the server.
pub(crate) const UDP_FLOW_BYTES: usize = 64 << 10;

/// What an open UDP port takes in the netstack: two packet buffers and the task that reads them.
const UDP_PORT_BYTES: usize = 16 << 10;

/// Most ports opened on demand, TCP and UDP together. Each has a socket in the netstack, which looks
/// at all of them for each packet. So this does not grow with the memory.
const PORTS: usize = 1024;

/// Most bytes of packets that wait for the listener of their port.
const HELD_BYTES: usize = 1 << 20;

/// How many flows fit by default. The netstack looks at every socket for each packet, so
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
    /// enough for UDP. All flows together get 3072 OS sockets. This does not look at the limit of the
    /// process for open files: set [`Self::sockets`] to what the process can spare.
    pub fn for_tcp_connection(bytes: usize) -> Self {
        let tcp_connection = bytes.max(UDP_FLOW_BYTES);
        Self {
            memory: CONNECTIONS.saturating_mul(tcp_connection),
            tcp_connection,
            sockets: CONNECTIONS,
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

/// Tells which peer may send from an address, as a number that no other peer has. `None` if nobody may:
/// all such addresses count as one peer. It is called with a lock held, so it must not block.
pub(crate) type PeerLookup = Arc<dyn Fn(IpAddr) -> Option<u64> + Send + Sync>;

/// Who a share is counted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Holder {
    Peer(u64),
    /// All addresses that belong to no peer.
    Unknown,
    /// Without a [`PeerLookup`].
    Address(IpAddr),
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
    holders: HashMap<Holder, usize>,
}

enum Refusal {
    Full,
    PeerShare,
}

impl Usage {
    fn check(&self, limit: usize, holder: Holder, amount: usize) -> Result<(), Refusal> {
        if amount == 0 {
            return Ok(());
        }
        let free = limit
            .checked_sub(self.total)
            .and_then(|free| free.checked_sub(amount))
            .ok_or(Refusal::Full)?;
        match self.holders.get(&holder) {
            Some(held) if held.saturating_add(amount) > free.saturating_mul(2) => {
                Err(Refusal::PeerShare)
            }
            _ => Ok(()),
        }
    }

    fn add(&mut self, holder: Holder, amount: usize) {
        if amount > 0 {
            self.total += amount;
            *self.holders.entry(holder).or_default() += amount;
        }
    }

    fn remove(&mut self, holder: Holder, amount: usize) {
        if let Some(held) = self.holders.get_mut(&holder) {
            self.total -= amount;
            *held -= amount;
            if *held == 0 {
                self.holders.remove(&holder);
            }
        }
    }
}

#[derive(Default)]
struct Inner {
    limits: FlowLimits,
    lookup: Option<PeerLookup>,
    usage: [Usage; 5],
    /// The time of the last warning about exit flows.
    last_warning: Option<Instant>,
}

impl Inner {
    fn check(&self, holder: Holder, amounts: Amounts) -> Result<(), Refusal> {
        let limits = Amounts {
            memory: self.limits.memory,
            sockets: self.limits.sockets,
            attempts: self.limits.attempts,
            held: HELD_BYTES,
            ports: PORTS,
        };
        for ((usage, limit), amount) in self.usage.iter().zip(limits.each()).zip(amounts.each()) {
            usage.check(limit, holder, amount)?;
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
    /// It goes back to the same one, whoever has the address by then.
    holder: Holder,
    source: IpAddr,
    amounts: Amounts,
}

impl Permit {
    /// The address that it was taken for.
    pub(crate) fn source(&self) -> IpAddr {
        self.source
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut inner = self.flows.lock();
        for (usage, amount) in inner.usage.iter_mut().zip(self.amounts.each()) {
            usage.remove(self.holder, amount);
        }
    }
}

impl Flows {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether a warning about exit flows is due, which then counts as written.
    pub(crate) fn may_warn(&self, now: Instant) -> bool {
        is_due(&mut self.lock().last_warning, now)
    }

    /// Flows that are open keep what they have.
    pub(crate) fn set_limits(&self, limits: FlowLimits) {
        self.lock().limits = limits;
    }

    /// Count by peer from now on. What is open stays with its address.
    pub(crate) fn set_peer_lookup(&self, lookup: PeerLookup) {
        self.lock().lookup = Some(lookup);
    }

    /// Not under the lock of these flows, because the lookup is not ours. The gates hold their own one.
    fn holder(&self, source: IpAddr) -> Holder {
        let lookup = self.lock().lookup.clone();
        match lookup {
            Some(lookup) => lookup(source).map_or(Holder::Unknown, Holder::Peer),
            None => Holder::Address(source),
        }
    }

    /// All or nothing.
    fn take(&self, source: IpAddr, amounts: impl FnOnce(&FlowLimits) -> Amounts) -> Option<Permit> {
        let holder = self.holder(source);
        let mut inner = self.lock();
        let amounts = amounts(&inner.limits);
        if let Err(refusal) = inner.check(holder, amounts) {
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
            tracing::debug!(%source, ?holder, ?amounts, "forwarder at its limit");
            return None;
        }
        for (usage, amount) in inner.usage.iter_mut().zip(amounts.each()) {
            usage.add(holder, amount);
        }
        Some(Permit {
            flows: self.clone(),
            holder,
            source,
            amounts,
        })
    }

    /// For a TCP connection, from the dial to the end of both directions.
    pub(crate) fn tcp(&self, source: IpAddr) -> Option<Permit> {
        self.take(source, |limits| Amounts {
            memory: limits.tcp_connection,
            sockets: 1,
            ..Default::default()
        })
    }

    /// For a TCP connection until it is established, in addition to [`Self::tcp`].
    pub(crate) fn attempt(&self, source: IpAddr) -> Option<Permit> {
        self.take(source, |_| Amounts {
            attempts: 1,
            ..Default::default()
        })
    }

    pub(crate) fn udp(&self, source: IpAddr) -> Option<Permit> {
        self.take(source, |_| Amounts {
            memory: UDP_FLOW_BYTES,
            sockets: 1,
            ..Default::default()
        })
    }

    /// For the listener of a TCP port that `source` was the first to use. It holds a socket of the
    /// netstack, with its buffers, ready for the next connection.
    pub(crate) fn tcp_port(&self, source: IpAddr) -> Option<Permit> {
        self.take(source, Self::tcp_port_amounts)
    }

    /// Whether [`Self::tcp_port`] would succeed now.
    pub(crate) fn has_tcp_port(&self, source: IpAddr) -> bool {
        let holder = self.holder(source);
        let inner = self.lock();
        inner
            .check(holder, Self::tcp_port_amounts(&inner.limits))
            .is_ok()
    }

    fn tcp_port_amounts(limits: &FlowLimits) -> Amounts {
        Amounts {
            memory: limits.tcp_connection,
            ports: 1,
            ..Default::default()
        }
    }

    pub(crate) fn udp_port(&self, source: IpAddr) -> Option<Permit> {
        self.take(source, |_| Amounts {
            memory: UDP_PORT_BYTES,
            ports: 1,
            ..Default::default()
        })
    }

    /// For a packet that waits for the listener of its port.
    pub(crate) fn held_packet(&self, source: IpAddr, len: usize) -> Option<Permit> {
        self.take(source, |_| Amounts {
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
            .all(|usage| usage.total == 0 && usage.holders.is_empty())
    }

    #[cfg(test)]
    pub(crate) fn ports_of(&self, source: IpAddr) -> usize {
        let holder = self.holder(source);
        self.lock().usage[4]
            .holders
            .get(&holder)
            .copied()
            .unwrap_or(0)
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

    /// A caller that sets no limits gets one for the OS sockets too. The memory has room for many more
    /// UDP flows.
    #[test]
    fn default_sockets_are_limited() {
        for limits in [FlowLimits::default(), FlowLimits::for_tcp_connection(1)] {
            let flows = Flows::with_limits(FlowLimits {
                memory: usize::MAX,
                ..limits
            });
            let mut open: Vec<_> = (0..5000).map_while(|_| flows.udp(peer(1))).collect();
            assert_eq!(open.len(), 2048);
            // The others get the rest, for TCP and UDP together.
            open.extend(
                (0..5000).map_while(|n| flows.udp(IpAddr::from([10, 0, (n >> 8) as u8, n as u8]))),
            );
            assert_eq!(open.len(), 3072);
            assert!(flows.tcp(peer(2)).is_none());
            drop(open);
            assert!(flows.is_unused());
        }
    }

    /// The first connection to a port takes room for itself, then for the listener of the port. That
    /// needs a budget of three connections, as the docs of `forward_memory` say.
    #[test]
    fn the_first_connection_to_a_port_needs_room_for_three() {
        for (room, opens) in [(1, false), (2, false), (3, true)] {
            let flows = Flows::with_limits(room_for(room, true));
            let connection = flows.tcp(peer(1));
            assert!(connection.is_some());
            assert_eq!(flows.tcp_port(peer(1)).is_some(), opens, "room for {room}");
        }
    }

    /// Peers that take all they can leave room for one more peer each time.
    #[test]
    fn greedy_peers_leave_room_for_others() {
        for by_memory in [true, false] {
            let flows = Flows::with_limits(room_for(900, by_memory));
            let first = take_all(&flows, peer(1));
            assert_eq!(first.len(), 600);
            let second = take_all(&flows, peer(2));
            assert_eq!(second.len(), 200);
            let third = take_all(&flows, peer(4));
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

    /// Both addresses of a peer and all addresses behind it count together. So do all addresses that
    /// belong to nobody.
    #[test]
    fn all_addresses_of_a_peer_count_together() {
        let routed = |n| IpAddr::from([10, 0, 0, n]);
        let unknown = |n| IpAddr::from([192, 0, 2, n]);
        let v6: IpAddr = "fd7a:115c:a1e0::1".parse().unwrap();
        let flows = Flows::with_limits(room_for(900, true));
        flows.set_peer_lookup(Arc::new(move |ip| match ip {
            IpAddr::V4(v4) if v4.octets()[0] == 10 => Some(1),
            IpAddr::V4(v4) if v4.octets()[0] == 100 => Some(v4.octets()[3].into()),
            _ if ip == v6 => Some(1),
            _ => None,
        }));
        let sources = [peer(1), v6].into_iter().chain((0..=255).map(routed));
        let one: Vec<_> = (sources.cycle().take(5000))
            .filter_map(|source| flows.tcp(source))
            .collect();
        assert_eq!(one.len(), 600);
        let nobody: Vec<_> = ((0..=255).cycle().take(5000))
            .filter_map(|n| flows.tcp(unknown(n)))
            .collect();
        assert_eq!(nobody.len(), 200);
        assert!(flows.tcp(peer(2)).is_some());
        drop((one, nobody));
        assert!(flows.is_unused());
    }

    /// The network map changes while flows are open: an address moves to another peer, and a peer
    /// leaves. The shares go back to where they came from.
    #[test]
    fn a_share_goes_back_to_the_peer_that_had_it() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let owner = Arc::new(AtomicU64::new(1));
        let flows = Flows::with_limits(room_for(9, true));
        let before = flows.tcp(peer(1)).unwrap();
        let now = owner.clone();
        // 0 stands for nobody.
        flows.set_peer_lookup(Arc::new(move |_| {
            Some(now.load(Ordering::Relaxed)).filter(|&id| id != 0)
        }));
        let of = |holder| {
            let inner = flows.lock();
            let bytes = inner.usage[0].holders.get(&holder).copied();
            bytes.unwrap_or(0) / inner.limits.tcp_connection
        };
        let first = flows.tcp(peer(1)).unwrap();
        owner.store(2, Ordering::Relaxed);
        let second = flows.tcp(peer(1)).unwrap();
        owner.store(0, Ordering::Relaxed);
        let third = flows.tcp(peer(1)).unwrap();
        let holders = [
            Holder::Address(peer(1)),
            Holder::Peer(1),
            Holder::Peer(2),
            Holder::Unknown,
        ];
        assert_eq!(holders.map(of), [1, 1, 1, 1]);
        drop(first);
        assert_eq!(holders.map(of), [1, 0, 1, 1]);
        drop(before);
        assert_eq!(holders.map(of), [0, 0, 1, 1]);
        drop(second);
        assert_eq!(holders.map(of), [0, 0, 0, 1]);
        drop(third);
        assert!(flows.is_unused());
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

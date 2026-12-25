//! What the PeerAPI has to know about the peers outside tailnet lock.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use ts_transport::PeerId;

/// How many addresses one part of [`PeerApiOnlySources`] holds across all peers.
const MAX_ADDRESSES: usize = 4096;

/// How many distinct source addresses one peer may record in a single interval.
const MAX_ADDRESSES_PER_PEER: usize = 64;

/// The addresses from which peers outside tailnet lock have sent to the PeerAPI lately.
///
/// The PeerAPI refuses such a peer most of what it offers. Its own list of peers can be older or
/// newer than the one of the dataplane, and give the address to another peer. So the dataplane adds
/// the source address of each packet that it lets in from such a peer to the PeerAPI port, before
/// the packet goes on.
///
/// Differs from Go: Go has no separate dataplane-to-PeerAPI source record. To keep memory bounded
/// without letting one peer restrict unrelated peers, the dataplane caps each peer at 64 distinct
/// addresses per interval within 4096 total and drops packets from unrecorded addresses past the
/// cap instead of flipping the global overflow flag. Direct callers of [`add`](Self::add) keep
/// fail-closed overflow behaviour when the interval fills past 4096 addresses.
///
/// No packet takes an address out, neither one of that peer nor one of a peer that has the address
/// later. Only [`forget_oldest`](Self::forget_oldest) does.
#[derive(Clone, Default)]
pub struct PeerApiOnlySources(Arc<Mutex<[Part; 3]>>);

/// The addresses of one stretch of time.
#[derive(Default)]
struct Part {
    addresses: HashSet<IpAddr>,
    per_peer: HashMap<PeerId, usize>,
    is_full: bool,
}

impl PeerApiOnlySources {
    /// Add `address`. When the current interval overflows 4096 addresses, every address counts as
    /// present until that interval is forgotten.
    pub fn add(&self, address: IpAddr) {
        let [newest, ..] = &mut *self.lock();
        let address = address.to_canonical();
        if newest.addresses.len() < MAX_ADDRESSES {
            newest.addresses.insert(address);
        } else if !newest.addresses.contains(&address) {
            newest.is_full = true;
        }
    }

    /// Record `address` for `peer`, returning `false` when `address` is not yet recorded in the
    /// current interval and either `peer` reached [`MAX_ADDRESSES_PER_PEER`] or the interval
    /// reached [`MAX_ADDRESSES`]. Callers must drop the packet when this returns `false` so no
    /// unrecorded packet reaches the PeerAPI and `is_full` is never tripped.
    pub(crate) fn try_add(&self, peer: PeerId, address: IpAddr) -> bool {
        let [newest, ..] = &mut *self.lock();
        let address = address.to_canonical();
        if newest.addresses.contains(&address) {
            return true;
        }
        let count = newest.per_peer.get(&peer).copied().unwrap_or(0);
        if count >= MAX_ADDRESSES_PER_PEER || newest.addresses.len() >= MAX_ADDRESSES {
            return false;
        }
        newest.addresses.insert(address);
        *newest.per_peer.entry(peer).or_default() = count + 1;
        true
    }

    /// Whether a peer outside tailnet lock can have sent from `address`.
    pub fn contains(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        let parts = self.lock();
        parts
            .iter()
            .any(|part| part.is_full || part.addresses.contains(&address))
    }

    /// Forget the addresses that were last added before the call before the previous one. Call it at
    /// an interval that is longer than the PeerAPI needs for a request. If the program stands still
    /// for a while, the call that is late has to count once.
    pub fn forget_oldest(&self) {
        let mut parts = self.lock();
        parts.rotate_right(1);
        parts[0] = Part::default();
    }

    fn lock(&self) -> MutexGuard<'_, [Part; 3]> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(i: u32) -> IpAddr {
        std::net::Ipv4Addr::from_bits(0x6440_0000 + i).into()
    }

    /// An address stays for two whole intervals after it was last added, and no longer.
    #[test]
    fn an_address_is_forgotten_only_after_two_intervals() {
        let sources = PeerApiOnlySources::default();
        let IpAddr::V4(first) = ip(1) else { panic!() };
        sources.add(first.to_ipv6_mapped().into());
        sources.add(ip(2));
        sources.forget_oldest();
        sources.add(ip(2));
        sources.forget_oldest();
        assert!(sources.contains(ip(1)) && sources.contains(ip(2)));
        assert!(sources.contains(first.to_ipv6_mapped().into()));
        sources.forget_oldest();
        assert!(!sources.contains(ip(1)) && sources.contains(ip(2)));
        sources.forget_oldest();
        assert!(!sources.contains(ip(2)));
    }

    /// Too many addresses via `add` take no more memory. Until they are forgotten, every address
    /// counts as one of them.
    #[test]
    fn with_too_many_addresses_every_address_counts() {
        let sources = PeerApiOnlySources::default();
        let max = MAX_ADDRESSES as u32;
        for i in (0..max).chain(0..max) {
            sources.add(ip(i));
        }
        assert!(sources.contains(ip(0)) && !sources.contains(ip(max)));
        for i in max..3 * max {
            sources.add(ip(i));
        }
        assert_eq!(sources.lock()[0].addresses.len(), MAX_ADDRESSES);
        for _ in 0..3 {
            assert!(sources.contains(ip(max)) && sources.contains(ip(5 * max)));
            sources.forget_oldest();
        }
        assert!(!sources.contains(ip(0)) && !sources.contains(ip(max)));
    }

    /// One peer sending from more than its limit (or more than 4096 addresses) is capped without
    /// growing memory or marking any other peer's address as restricted.
    #[test]
    fn one_peer_over_limit_is_capped_without_affecting_other_peers() {
        let sources = PeerApiOnlySources::default();
        let noisy = PeerId(1);
        let other = PeerId(2);
        let per_peer = MAX_ADDRESSES_PER_PEER as u32;

        for i in 0..per_peer {
            assert!(sources.try_add(noisy, ip(i)));
        }
        // Already-recorded addresses remain accepted.
        assert!(sources.try_add(noisy, ip(0)));
        // Further distinct addresses from the same peer are refused.
        for i in per_peer..(MAX_ADDRESSES as u32 + 100) {
            assert!(!sources.try_add(noisy, ip(i)));
        }
        assert_eq!(sources.lock()[0].addresses.len(), MAX_ADDRESSES_PER_PEER);

        // Another restricted peer can still record its own addresses.
        let other_ip = ip(100_000);
        assert!(sources.try_add(other, other_ip));
        assert!(sources.contains(other_ip));

        // Normal peer addresses stay unrestricted.
        let normal_ip = ip(200_000);
        assert!(!sources.contains(normal_ip));
        assert!(!sources.contains(ip(per_peer)));

        // After three rotations, all recorded addresses are forgotten.
        for _ in 0..3 {
            sources.forget_oldest();
        }
        assert!(!sources.contains(ip(0)) && !sources.contains(other_ip));
    }

    /// Filling the 4096 total cap across many peers stops further new addresses without setting
    /// `is_full` or marking normal peers restricted.
    #[test]
    fn total_cap_stops_further_peers_without_marking_normal_peers() {
        let sources = PeerApiOnlySources::default();
        let peers_to_fill = (MAX_ADDRESSES / MAX_ADDRESSES_PER_PEER) as u32;
        let per_peer = MAX_ADDRESSES_PER_PEER as u32;

        for p in 0..peers_to_fill {
            for j in 0..per_peer {
                assert!(sources.try_add(PeerId(p + 1), ip(p * per_peer + j)));
            }
        }
        assert_eq!(sources.lock()[0].addresses.len(), MAX_ADDRESSES);

        // One more peer with a fresh address is refused because the 4096 total cap is reached.
        let overflow_ip = ip(MAX_ADDRESSES as u32 + 1);
        assert!(!sources.try_add(PeerId(peers_to_fill + 1), overflow_ip));
        assert_eq!(sources.lock()[0].addresses.len(), MAX_ADDRESSES);
        assert!(!sources.lock()[0].is_full);
        assert!(!sources.contains(overflow_ip));
        assert!(!sources.contains(ip(MAX_ADDRESSES as u32 + 999)));
    }
}

//! What the PeerAPI has to know about the peers outside tailnet lock.

use std::{
    collections::HashSet,
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

/// How many addresses one part of [`PeerApiOnlySources`] holds.
const MAX_ADDRESSES: usize = 4096;

/// The addresses from which peers outside tailnet lock have sent to the PeerAPI lately.
///
/// The PeerAPI refuses such a peer most of what it offers. Its own list of peers can be older or
/// newer than the one of the dataplane, and give the address to another peer. So the dataplane adds
/// the source address of each packet that it lets in from such a peer to the PeerAPI port, before
/// the packet goes on.
///
/// No packet takes an address out, neither one of that peer nor one of a peer that has the address
/// later. Only [`forget_oldest`](Self::forget_oldest) does. The number of addresses is bounded: when
/// there are too many, every address counts as one of them.
#[derive(Clone, Default)]
pub struct PeerApiOnlySources(Arc<Mutex<[Part; 3]>>);

/// The addresses of one stretch of time.
#[derive(Default)]
struct Part {
    addresses: HashSet<IpAddr>,
    is_full: bool,
}

impl PeerApiOnlySources {
    /// Add `address`.
    pub fn add(&self, address: IpAddr) {
        let [newest, ..] = &mut *self.lock();
        let address = address.to_canonical();
        if newest.addresses.len() < MAX_ADDRESSES {
            newest.addresses.insert(address);
        } else if !newest.addresses.contains(&address) {
            newest.is_full = true;
        }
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

    /// Too many addresses take no more memory. Until they are forgotten, every address counts as one
    /// of them.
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
}

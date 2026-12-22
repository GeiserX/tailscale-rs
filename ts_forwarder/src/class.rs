//! Flow classification against the set of advertised routes.

use std::net::{IpAddr, Ipv6Addr};

use ipnet::IpNet;

/// How an inbound overlay flow's destination relates to our advertised routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowClass {
    /// The destination is covered by a narrower advertised prefix (a real subnet route).
    Subnet,
    /// The destination matched only a default route (`0.0.0.0/0` or `::/0`): exit-node egress.
    ExitNode,
}

/// The set of prefixes this node forwards inbound traffic for.
///
/// Owned by the forwarder. A `0.0.0.0/0` or `::/0` entry means this node advertises itself as an exit
/// node; any narrower prefix is a subnet route. Destinations matching no prefix are not
/// forwarded (fail-closed).
#[derive(Clone, Default, Debug)]
pub struct RouteTable {
    /// Advertised prefixes, sorted longest-prefix-first so [`classify`](Self::classify) can
    /// return the most specific match.
    prefixes: Vec<IpNet>,
}

impl RouteTable {
    /// Build a route table from a set of advertised prefixes.
    pub fn new(prefixes: impl IntoIterator<Item = IpNet>) -> Self {
        let mut prefixes: Vec<IpNet> = prefixes.into_iter().collect();
        // Longest-prefix-first: a narrower subnet route wins over a 0.0.0.0/0 exit route.
        prefixes.sort_by_key(|net| core::cmp::Reverse(net.prefix_len()));
        Self { prefixes }
    }

    /// Classify a destination IP.
    ///
    /// Returns `None` when the destination matches no advertised prefix; such flows MUST NOT
    /// be forwarded.
    ///
    /// The IPv6 loopback address matches only a route to itself. No wider route means it, and it
    /// would open the services of this host to every peer.
    pub fn classify(&self, dst: IpAddr) -> Option<FlowClass> {
        for net in &self.prefixes {
            let for_loopback = net.prefix_len() == net.max_prefix_len();
            if net.contains(&dst) && (for_loopback || dst != Ipv6Addr::LOCALHOST) {
                return Some(if net.prefix_len() == 0 {
                    FlowClass::ExitNode
                } else {
                    FlowClass::Subnet
                });
            }
        }
        None
    }

    /// The advertised prefixes, longest first.
    pub fn prefixes(&self) -> &[IpNet] {
        &self.prefixes
    }

    /// Whether any routes are advertised at all.
    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn empty_table_classifies_nothing() {
        let t = RouteTable::default();
        assert!(t.is_empty());
        assert_eq!(t.classify(ip("10.0.0.1")), None);
    }

    #[test]
    fn subnet_prefix_classifies_as_subnet() {
        let t = RouteTable::new([net("10.0.0.0/8")]);
        assert_eq!(t.classify(ip("10.1.2.3")), Some(FlowClass::Subnet));
        assert_eq!(t.classify(ip("11.0.0.1")), None);
    }

    #[test]
    fn default_route_classifies_as_exit_node() {
        let t = RouteTable::new([net("0.0.0.0/0")]);
        assert_eq!(t.classify(ip("1.2.3.4")), Some(FlowClass::ExitNode));
    }

    #[test]
    fn narrower_subnet_wins_over_default_route() {
        // Both an exit route and a subnet route are advertised; a dst inside the subnet must
        // classify as Subnet (the more specific, dialable-without-leak class), not ExitNode.
        let t = RouteTable::new([net("0.0.0.0/0"), net("192.168.0.0/16")]);
        assert_eq!(t.classify(ip("192.168.1.1")), Some(FlowClass::Subnet));
        assert_eq!(t.classify(ip("8.8.8.8")), Some(FlowClass::ExitNode));
    }

    #[test]
    fn ipv6_routes_classify_like_ipv4_ones() {
        let t = RouteTable::new([net("0.0.0.0/0"), net("::/0"), net("2001:db8:1::/48")]);
        assert_eq!(t.classify(ip("2001:db8:1::9")), Some(FlowClass::Subnet));
        assert_eq!(t.classify(ip("2001:db8:2::9")), Some(FlowClass::ExitNode));
        // A default route of the other family does not cover it.
        assert_eq!(
            RouteTable::new([net("0.0.0.0/0")]).classify(ip("2001:db8::1")),
            None
        );
    }

    #[test]
    fn ipv6_loopback_needs_a_route_of_its_own() {
        for wide in ["::/0", "::/1", "::/127"] {
            assert_eq!(RouteTable::new([net(wide)]).classify(ip("::1")), None);
        }
        let own = RouteTable::new([net("::/0"), net("::1/128")]);
        assert_eq!(own.classify(ip("::1")), Some(FlowClass::Subnet));
    }
}

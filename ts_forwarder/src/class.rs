//! Flow classification against the set of advertised routes.

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use ipnet::IpNet;
use tokio::sync::watch;

use crate::dialer::{RealDialer, unmap_via};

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
    /// See [`Self::offer_exit_node`].
    no_exit_node: bool,
}

/// Wait until `routes` no longer allow a flow to `dst`, which is or was dialed as `class`. See
/// [`RouteTable::still_covers`]. Only the newest routes count: a route that is back before this looks was
/// never gone.
pub(crate) async fn route_gone<D: RealDialer>(
    mut routes: watch::Receiver<RouteTable>,
    dst: SocketAddr,
    class: FlowClass,
    dialer: Arc<D>,
) {
    while routes
        .borrow_and_update()
        .still_covers(dst, class, &*dialer)
    {
        if routes.changed().await.is_err() {
            return core::future::pending().await;
        }
    }
}

impl RouteTable {
    /// Build a route table from a set of advertised prefixes.
    pub fn new(prefixes: impl IntoIterator<Item = IpNet>) -> Self {
        let mut prefixes: Vec<IpNet> = prefixes.into_iter().collect();
        // Longest-prefix-first: a narrower subnet route wins over a 0.0.0.0/0 exit route.
        prefixes.sort_by_key(|net| core::cmp::Reverse(net.prefix_len()));
        Self {
            prefixes,
            no_exit_node: false,
        }
    }

    /// Say whether this node offers to be an exit node. Without it, a default route in the table counts
    /// for nothing. A new table offers it.
    #[must_use]
    pub fn offer_exit_node(mut self, offer: bool) -> Self {
        self.no_exit_node = !offer;
        self
    }

    /// Whether this node offers to be an exit node now: it has a default route and did not say no.
    pub fn offers_exit_node(&self) -> bool {
        !self.no_exit_node && self.prefixes.iter().any(|net| net.prefix_len() == 0)
    }

    /// Classify a destination IP.
    ///
    /// Returns `None` when the destination matches no advertised prefix; such flows MUST NOT
    /// be forwarded.
    ///
    /// Two kinds of IPv6 address are not what a wide route means, so they need a route of their own:
    /// - `::1` matches only a route to itself. It would open the services of this host to every peer.
    /// - A 4via6 address matches only a 4via6 route. It is dialed as the IPv4 address inside it, so
    ///   `fd00::/8` would open every IPv4 address that this host reaches. Go compares it with the
    ///   advertised 4via6 prefixes too (`ShouldHandleViaIP`, `ipn/ipnlocal/local.go:4935`, `:7473`).
    pub fn classify(&self, dst: IpAddr) -> Option<FlowClass> {
        for net in &self.prefixes {
            let is_meant = match dst {
                IpAddr::V6(Ipv6Addr::LOCALHOST) => net.prefix_len() == 128,
                IpAddr::V6(dst) if unmap_via(dst).is_some() => is_4via6_route(net),
                _ => true,
            };
            if is_meant && net.contains(&dst) {
                // The default routes come last.
                return if net.prefix_len() != 0 {
                    Some(FlowClass::Subnet)
                } else {
                    self.offers_exit_node().then_some(FlowClass::ExitNode)
                };
            }
        }
        None
    }

    /// Whether a flow to `dst` that is or was dialed as `class` may go on. A route of the same class
    /// covers it, and so does a subnet route. An exit route that is left over covers the flow of a subnet
    /// route only if `dialer` takes exit traffic there, since other rules hold for that traffic. A flow
    /// that `dialer` sent to an address of the operator's choice ends with the exit node.
    pub(crate) fn still_covers(
        &self,
        dst: SocketAddr,
        class: FlowClass,
        dialer: &impl RealDialer,
    ) -> bool {
        match self.classify(dst.ip()) {
            Some(FlowClass::Subnet) => self.offers_exit_node() || !dialer.redirects(class, dst),
            Some(FlowClass::ExitNode) => class == FlowClass::ExitNode || dialer.exits_to(dst),
            None => false,
        }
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

/// Whether `net` is a valid 4via6 route (Go `netutil.ValidateViaPrefix`,
/// `net/netutil/routes.go:20-39`): it names one site, by an ID of at most 16 bits, and an IPv4 network
/// behind it.
fn is_4via6_route(net: &IpNet) -> bool {
    matches!(net, IpNet::V6(net) if net.prefix_len() >= 96
        && unmap_via(net.addr()).is_some()
        && net.addr().segments()[4] == 0)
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

    /// A DNS flow that went to the operator's server instead of the address of the peer ends with the exit
    /// node, also if a subnet route covers that address now. Other flows of that class go on.
    #[test]
    fn a_redirected_flow_ends_with_the_exit_node() {
        let upstream = "192.0.2.53:53".parse().unwrap();
        let dialer = crate::ExitDnsDialer::new(crate::HostExitDialer, upstream);
        let (dns, web) = ("192.168.1.1:53", "192.168.1.1:443");
        for (routes, covers) in [
            (&["0.0.0.0/0"][..], [true, true]),
            (&["0.0.0.0/0", "192.168.1.0/24"], [true, true]),
            (&["192.168.1.0/24"], [false, true]),
            (&[], [false, false]),
        ] {
            let table = RouteTable::new(routes.iter().map(|r| r.parse().unwrap()));
            let still = [dns, web]
                .map(|dst| table.still_covers(dst.parse().unwrap(), FlowClass::ExitNode, &dialer));
            assert_eq!(still, covers, "{routes:?}");
        }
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
    fn a_default_route_needs_the_offer() {
        let t = RouteTable::new([net("0.0.0.0/0"), net("::/0"), net("192.168.0.0/16")]);
        assert!(t.offers_exit_node());
        let t = t.offer_exit_node(false);
        assert!(!t.offers_exit_node());
        assert_eq!(t.classify(ip("1.2.3.4")), None);
        assert_eq!(t.classify(ip("2001:db8::1")), None);
        assert_eq!(t.classify(ip("192.168.1.1")), Some(FlowClass::Subnet));
        assert!(!RouteTable::new([net("192.168.0.0/16")]).offers_exit_node());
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

    /// 192.0.2.42 at site 7.
    const VIA: &str = "fd7a:115c:a1e0:b1a:0:7:c000:22a";

    #[test]
    fn a_4via6_address_needs_a_4via6_route() {
        for no_4via6_route in [
            "::/0",
            "fc00::/7",
            "fd00::/8",
            "fd7a:115c:a1e0::/48",
            "fd7a:115c:a1e0:b1a::/64",
            "fd7a:115c:a1e0:b1a::/95",
        ] {
            let t = RouteTable::new([net(no_4via6_route)]);
            assert_eq!(t.classify(ip(VIA)), None, "{no_4via6_route}");
        }
        for route in [
            "fd7a:115c:a1e0:b1a:0:7::/96",
            "fd7a:115c:a1e0:b1a:0:7:c000:200/120",
            "fd7a:115c:a1e0:b1a:0:7:c000:22a/128",
        ] {
            let t = RouteTable::new([net(route)]);
            assert_eq!(t.classify(ip(VIA)), Some(FlowClass::Subnet), "{route}");
        }
        // The site ID has 16 bits.
        let t = RouteTable::new([net("fd7a:115c:a1e0:b1a:1:7::/96")]);
        assert_eq!(t.classify(ip("fd7a:115c:a1e0:b1a:1:7:c000:22a")), None);
    }

    /// A wide route next to a 4via6 route opens no other site and no other address of the site.
    #[test]
    fn a_wide_route_adds_nothing_to_a_4via6_route() {
        let t = RouteTable::new([
            net("::/0"),
            net("fc00::/7"),
            net("fd00::/8"),
            net("fd7a:115c:a1e0:b1a:0:7:c000:200/120"),
        ]);
        assert_eq!(t.classify(ip(VIA)), Some(FlowClass::Subnet));
        for other in [
            "fd7a:115c:a1e0:b1a:0:7:c000:32a",
            "fd7a:115c:a1e0:b1a:0:8:c000:22a",
            "fd7a:115c:a1e0:b1a:1:7:c000:22a",
        ] {
            assert_eq!(t.classify(ip(other)), None, "{other}");
        }
        assert_eq!(t.classify(ip("fd00::1")), Some(FlowClass::Subnet));
    }
}

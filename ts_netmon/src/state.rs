//! Compare snapshots, never individual routing notifications. See Go v1.106.0
//! net/netmon/state.go:375-403,591-623 and net/netmon/netmon.go:157-212,275-372,651-688.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    time::Duration,
};

use crate::LinkAction;

/// One OS snapshot. Keep metadata for equality but compare only usable prefixes, interface
/// names and administrative up/down transitions when deciding whether to replace sockets.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NetworkState {
    /// The default route's interface name, if there is a default route.
    default_route: Option<String>,
    interfaces: BTreeMap<String, Interface>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Interface {
    up: bool,
    running: bool,
    prefixes: BTreeSet<(IpAddr, u8)>,
}

// Go net/netmon/state.go:562-582. A utun need not belong to Tailscale.
fn overlay(name: &str, iface: &Interface) -> bool {
    name.starts_with("tailscale")
        || name == "Tailscale"
        || (name.starts_with("utun")
            && iface.prefixes.iter().any(|(ip, _)| match ip {
                IpAddr::V4(ip) => {
                    let [a, b, c, _] = ip.octets();
                    a == 100 && b & 0xc0 == 64 && !(b == 115 && c & 0xfe == 92)
                }
                IpAddr::V6(ip) => ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
            }))
}

// Go net/netmon/state.go:768-795, excluding cloud-specific link-local exceptions.
fn usable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() && !ip.is_multicast()
        }
        IpAddr::V6(ip) => {
            ip.octets()[0] & 0xe0 == 0x20
                || (ip.is_unique_local() && ip.segments()[..3] != [0xfd7a, 0x115c, 0xa1e0])
        }
    }
}

impl NetworkState {
    /// Start a snapshot with the name of its default interface, if known.
    pub fn new(default_route: Option<String>) -> Self {
        Self {
            default_route,
            ..Self::default()
        }
    }

    /// Record a row from the interface list, including interfaces with no IP address.
    /// Duplicate addresses and enumeration order do not affect equality.
    pub fn record(&mut self, name: &str, up: bool, running: bool, prefix: Option<(IpAddr, u8)>) {
        let iface = self.interfaces.entry(name.to_owned()).or_default();
        iface.up = up;
        iface.running = running;
        iface.prefixes.extend(prefix);
    }

    /// IP addresses assigned to the current default-route interface, if known
    /// (Go v1.106.0 `st.InterfaceIPs[st.DefaultRouteInterface]`,
    /// wgengine/magicsock/magicsock.go:4082-4083).
    pub fn default_route_ips(&self) -> Vec<IpAddr> {
        let Some(name) = self.default_route.as_deref() else {
            return Vec::new();
        };
        let Some(iface) = self.interfaces.get(name) else {
            return Vec::new();
        };
        iface.prefixes.iter().map(|(ip, _)| *ip).collect()
    }

    fn paths(&self) -> impl Iterator<Item = (&str, bool, IpAddr, u8)> {
        self.interfaces
            .iter()
            .filter(|(name, iface)| !overlay(name, iface))
            .flat_map(|(name, iface)| {
                iface
                    .prefixes
                    .iter()
                    .filter(|(ip, _)| usable(*ip))
                    .map(move |&(ip, len)| (name.as_str(), iface.up, ip, len))
            })
    }

    pub(crate) fn change(&self, old: &Self, elapsed: Duration) -> Option<LinkAction> {
        // Go net/netmon/netmon.go:28-42,736-749. A brief wake warrants only a STUN refresh.
        if self == old && elapsed <= Duration::from_millis(22_500) {
            return None;
        }
        if !self.paths().any(|(_, up, _, _)| up) {
            return Some(LinkAction::Offline);
        }
        let viable = self.default_route.as_ref().is_some_and(|name| {
            self.interfaces
                .get(name)
                .is_some_and(|iface| iface.up && !overlay(name, iface))
        });
        // The usable address set already includes the available address families.
        if viable
            && (elapsed >= Duration::from_secs(600)
                || self.default_route != old.default_route
                || !self.paths().eq(old.paths()))
        {
            Some(LinkAction::Major)
        } else {
            Some(LinkAction::Minor { viable })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use LinkAction::*;

    fn online() -> NetworkState {
        let mut s = NetworkState::new(Some("en0".into()));
        s.record("en0", true, true, Some(("192.0.2.1".parse().unwrap(), 24)));
        s.record(
            "en1",
            true,
            true,
            Some(("2001:db8::1".parse().unwrap(), 64)),
        );
        s
    }

    #[test]
    fn route_prefix_and_address_family_changes() {
        let old = online();
        let mut new = online();
        new.default_route = Some("en1".into());
        assert_eq!(new.change(&old, Duration::ZERO), Some(Major));
        new.default_route = None;
        assert_eq!(
            new.change(&old, Duration::ZERO),
            Some(Minor { viable: false })
        );
        new = online();
        new.record("en1", false, false, None);
        assert_eq!(new.change(&old, Duration::ZERO), Some(Major));
        new = online();
        new.record("en0", true, true, Some(("192.0.2.1".parse().unwrap(), 25)));
        assert_eq!(new.change(&old, Duration::ZERO), Some(Major));
        new = online();
        new.record("en0", true, false, None);
        assert_eq!(
            new.change(&old, Duration::ZERO),
            Some(Minor { viable: true })
        );
    }

    #[test]
    fn offline_and_recovery_exclude_overlay_and_local_addresses() {
        let mut down = NetworkState::default();
        for (name, ip) in [
            ("lo", "127.0.0.1"),
            ("en0", "169.254.1.1"),
            ("en1", "fe80::1"),
            ("tailscale0", "100.64.1.1"),
            ("utun2", "fd7a:115c:a1e0::2"),
        ] {
            down.record(name, true, true, Some((ip.parse().unwrap(), 32)));
        }
        down.record(
            "en2",
            false,
            false,
            Some(("192.0.2.1".parse().unwrap(), 24)),
        );
        assert_eq!(down.change(&online(), Duration::ZERO), Some(Offline));
        let mut up = NetworkState::new(Some("en1".into()));
        up.record("en1", true, true, Some(("fc00::1".parse().unwrap(), 64)));
        assert_eq!(up.change(&down, Duration::ZERO), Some(Major));
    }

    #[test]
    fn equal_snapshot_is_quiet_except_on_wake() {
        let old = online();
        let mut new = online();
        new.record("en0", true, true, Some(("192.0.2.1".parse().unwrap(), 24)));
        assert_eq!(new.change(&old, Duration::from_secs(15)), None);
        assert_eq!(
            new.change(&old, Duration::from_secs(55)),
            Some(Minor { viable: true })
        );
        assert_eq!(new.change(&old, Duration::from_secs(600)), Some(Major));
    }

    #[test]
    fn default_route_ips_returns_only_default_interface_addresses() {
        let state = online();
        assert_eq!(
            state.default_route_ips(),
            vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        let none = NetworkState::default();
        assert!(none.default_route_ips().is_empty());
    }
}

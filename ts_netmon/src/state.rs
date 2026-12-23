//! Compare snapshots, never individual routing notifications. See Go v1.106.0
//! net/netmon/state.go:375-403,591-623 and net/netmon/netmon.go:157-212,275-372,651-688.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::RwLock,
    time::Duration,
};

/// Optional process-wide custom TUN interface name registered by the TUN backend so a
/// non-default interface name (other than `tailscale*` or `Tailscale`) is still ignored as an
/// overlay interface and never keeps the node from reporting offline.
static EXCLUDED_IFACE_NAME: RwLock<Option<String>> = RwLock::new(None);

/// Record (or clear with `None`) a custom TUN interface name to treat as an overlay interface.
pub fn set_excluded_interface_name(name: Option<&str>) {
    let mut guard = EXCLUDED_IFACE_NAME
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *guard = name.map(str::to_owned);
}

use crate::LinkAction;

/// One OS snapshot. Keep metadata for equality but compare only usable prefixes, interface
/// names and administrative up/down transitions when deciding whether to replace sockets.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NetworkState {
    /// The default route's interface name, if there is a default route.
    default_route: Option<String>,
    /// The IPv6 default route's interface name, where the platform reads it on its own.
    default_route_v6: Option<String>,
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
    let excluded = EXCLUDED_IFACE_NAME
        .read()
        .unwrap_or_else(|e| e.into_inner());
    if excluded.as_deref() == Some(name) {
        return true;
    }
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

// Go v1.106.0 hostinfo/hostinfo.go:362-371 (`inAWSLambda`) and :381-387 (`inAzureAppService`).
// Both platforms use 169.254.x.x link-local IPv4 addresses behind NAT for WAN connectivity.
fn allow_link_local_v4_from(get_env: impl Fn(&str) -> Option<String>) -> bool {
    let nonempty = |k: &str| get_env(k).is_some_and(|v| !v.is_empty());
    let in_aws_lambda = nonempty("AWS_LAMBDA_FUNCTION_NAME")
        && nonempty("AWS_LAMBDA_FUNCTION_VERSION")
        && nonempty("AWS_LAMBDA_INITIALIZATION_TYPE")
        && nonempty("AWS_LAMBDA_RUNTIME_API");
    let in_azure_app_service = nonempty("APPSVC_RUN_ZIP")
        && nonempty("WEBSITE_STACK")
        && nonempty("WEBSITE_AUTH_AUTO_AAD");
    in_aws_lambda || in_azure_app_service
}

fn allow_link_local_v4() -> bool {
    static ALLOW: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALLOW.get_or_init(|| allow_link_local_v4_from(|k| std::env::var(k).ok()))
}

// Go v1.106.0 net/netmon/state.go:768-795 (`isUsableV4` / `isUsableV6`).
fn usable_with(ip: IpAddr, allow_link_local_v4: bool) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_loopback()
                && (!ip.is_link_local() || allow_link_local_v4)
                && !ip.is_unspecified()
                && !ip.is_multicast()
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

    /// Add the name of the IPv6 default interface. It is also the default interface when there is
    /// no other, and a change of it alone counts as a change of the default route.
    pub fn with_v6_default_route(mut self, name: Option<String>) -> Self {
        if self.default_route.is_none() {
            self.default_route.clone_from(&name);
        }
        self.default_route_v6 = name;
        self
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

    fn paths_with(
        &self,
        allow_link_local_v4: bool,
    ) -> impl Iterator<Item = (&str, bool, IpAddr, u8)> {
        self.interfaces
            .iter()
            .filter(|(name, iface)| !overlay(name, iface))
            .flat_map(move |(name, iface)| {
                iface
                    .prefixes
                    .iter()
                    .filter(move |(ip, _)| usable_with(*ip, allow_link_local_v4))
                    .map(move |&(ip, len)| (name.as_str(), iface.up, ip, len))
            })
    }

    pub(crate) fn change(&self, old: &Self, elapsed: Duration) -> Option<LinkAction> {
        self.change_with(old, elapsed, allow_link_local_v4())
    }

    fn change_with(
        &self,
        old: &Self,
        elapsed: Duration,
        allow_link_local_v4: bool,
    ) -> Option<LinkAction> {
        // Go net/netmon/netmon.go:28-42,736-749. A brief wake warrants only a STUN refresh.
        if self == old && elapsed <= Duration::from_millis(22_500) {
            return None;
        }
        if !self.paths_with(allow_link_local_v4).any(|(_, up, _, _)| up) {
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
                || self.default_route_v6 != old.default_route_v6
                || !self
                    .paths_with(allow_link_local_v4)
                    .eq(old.paths_with(allow_link_local_v4)))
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

    /// Sockets bind to the default interface of each address family, so a move of the IPv6 default
    /// route alone needs new sockets, too.
    #[test]
    fn the_ipv6_default_route_counts_on_its_own() {
        let state = |v4: Option<&str>, v6: Option<&str>| {
            let mut s =
                NetworkState::new(v4.map(Into::into)).with_v6_default_route(v6.map(Into::into));
            s.record("en0", true, true, Some(("192.0.2.1".parse().unwrap(), 24)));
            s.record(
                "en1",
                true,
                true,
                Some(("2001:db8::1".parse().unwrap(), 64)),
            );
            s
        };
        let change = |new: &NetworkState, old: &NetworkState| new.change(old, Duration::ZERO);
        let both = state(Some("en0"), Some("en0"));
        assert_eq!(change(&state(Some("en0"), Some("en0")), &both), None);
        assert_eq!(change(&state(Some("en0"), Some("en1")), &both), Some(Major));
        assert_eq!(change(&state(Some("en0"), None), &both), Some(Major));

        // An IPv6-only host has a default interface.
        let v6_only = state(None, Some("en1"));
        assert_eq!(
            v6_only.default_route_ips(),
            ["2001:db8::1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(change(&v6_only, &state(None, None)), Some(Major));
        assert_eq!(
            change(&state(None, None), &v6_only),
            Some(Minor { viable: false })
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
        // Not `change`, which counts link-local IPv4 as a network on some hosts.
        assert_eq!(
            down.change_with(&online(), Duration::ZERO, false),
            Some(Offline)
        );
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

    fn link_local_only() -> NetworkState {
        let mut s = NetworkState::new(Some("en0".into()));
        s.record(
            "en0",
            true,
            true,
            Some(("169.254.1.1".parse().unwrap(), 16)),
        );
        s
    }

    /// Go v1.106.0 `isUsableV4` (`net/netmon/state.go:772-775`) + `inAWSLambda`
    /// (`hostinfo/hostinfo.go:362-371`): 169.254.x.x is usable on AWS Lambda so a long wake does
    /// not falsely report `Offline`.
    #[test]
    fn aws_lambda_treats_ipv4_link_local_as_usable() {
        let env = |k: &str| match k {
            "AWS_LAMBDA_FUNCTION_NAME" => Some("fn".to_owned()),
            "AWS_LAMBDA_FUNCTION_VERSION" => Some("$LATEST".to_owned()),
            "AWS_LAMBDA_INITIALIZATION_TYPE" => Some("on-demand".to_owned()),
            "AWS_LAMBDA_RUNTIME_API" => Some("127.0.0.1:9001".to_owned()),
            _ => None,
        };
        let allow = allow_link_local_v4_from(env);
        assert!(allow);
        assert!(usable_with("169.254.1.1".parse().unwrap(), allow));
        assert!(!usable_with("fe80::1".parse().unwrap(), allow));

        let s = link_local_only();
        assert_eq!(
            s.change_with(&s, Duration::from_secs(600), allow),
            Some(Major)
        );

        // Missing any one of the four required Lambda variables disables the exception.
        assert!(!allow_link_local_v4_from(|k| match k {
            "AWS_LAMBDA_FUNCTION_NAME" => Some("fn".to_owned()),
            "AWS_LAMBDA_FUNCTION_VERSION" => Some("$LATEST".to_owned()),
            "AWS_LAMBDA_INITIALIZATION_TYPE" => Some("on-demand".to_owned()),
            _ => None,
        }));
    }

    /// Go v1.106.0 `isUsableV4` (`net/netmon/state.go:772-777`) + `inAzureAppService`
    /// (`hostinfo/hostinfo.go:381-387`): 169.254.x.x is usable on Azure App Service so a long wake
    /// does not falsely report `Offline`.
    #[test]
    fn azure_app_service_treats_ipv4_link_local_as_usable() {
        let env = |k: &str| match k {
            "APPSVC_RUN_ZIP" => Some("1".to_owned()),
            "WEBSITE_STACK" => Some("NODE".to_owned()),
            "WEBSITE_AUTH_AUTO_AAD" => Some("False".to_owned()),
            _ => None,
        };
        let allow = allow_link_local_v4_from(env);
        assert!(allow);
        assert!(usable_with("169.254.1.1".parse().unwrap(), allow));
        assert!(!usable_with("fe80::1".parse().unwrap(), allow));

        let s = link_local_only();
        assert_eq!(
            s.change_with(&s, Duration::from_secs(600), allow),
            Some(Major)
        );

        // Missing any one of the three required Azure App Service variables disables the exception.
        assert!(!allow_link_local_v4_from(|k| match k {
            "APPSVC_RUN_ZIP" => Some("1".to_owned()),
            "WEBSITE_STACK" => Some("NODE".to_owned()),
            _ => None,
        }));
    }

    /// On a plain host (neither AWS Lambda nor Azure App Service), link-local addresses stay
    /// unusable and a link-local-only snapshot reports `Offline`
    /// (`net/netmon/state.go:772-780`).
    #[test]
    fn plain_host_treats_link_local_as_unusable() {
        let allow = allow_link_local_v4_from(|_| None);
        assert!(!allow);
        assert!(!usable_with("169.254.1.1".parse().unwrap(), allow));
        assert!(!usable_with("fe80::1".parse().unwrap(), allow));

        let s = link_local_only();
        assert_eq!(
            s.change_with(&s, Duration::from_secs(600), allow),
            Some(Offline)
        );
    }
}

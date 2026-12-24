use core::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use super::*;

const ADAPTER: &str = "{0A000000-0000-0000-0000-00000000000A}";
const OTHER_ADAPTER: &str = "{0B000000-0000-0000-0000-00000000000B}";
const ADMIN_RULE: &str = "{0C000000-0000-0000-0000-00000000000C}";
const BOTH: Families = Families { v4: true, v6: true };

fn plan_routes(
    routes: &HostRoutes,
    have: Families,
) -> Result<(Vec<IpNet>, HostRoutes, Option<String>), HostNetError> {
    super::plan_routes(routes, have, false)
}

fn apply_routes(
    interface: &impl Interface,
    have: Families,
    routes: &HostRoutes,
    own: &mut OwnRoutes,
) -> Result<(), HostNetError> {
    super::apply_routes(interface, have, false, routes, own)
}

/// A registry in memory. Like Windows it ignores case, and keys are created with their parents.
#[derive(Clone, Default)]
struct Fake {
    keys: BTreeMap<String, BTreeMap<String, Value>>,
    /// The key whose writes fail.
    broken: Option<String>,
}

impl Fake {
    fn create(&mut self, key: &str) {
        for (i, _) in key.match_indices('\\') {
            self.keys.entry(key[..i].to_ascii_lowercase()).or_default();
        }
        self.keys.entry(key.to_ascii_lowercase()).or_default();
    }

    /// With the interface keys Windows makes for an adapter.
    fn with_adapter(guid: &str) -> Self {
        let mut fake = Self::default();
        for interfaces in [TCPIP4_INTERFACES, TCPIP6_INTERFACES, NETBT_INTERFACES] {
            fake.create(&format!("{interfaces}{guid}"));
        }
        fake
    }

    fn get(&self, key: &str, name: &str) -> Option<&Value> {
        self.keys
            .get(&key.to_ascii_lowercase())?
            .get(&name.to_ascii_lowercase())
    }

    /// The rules of a table: servers and domains, sorted by rule.
    fn rules(&self, table: &str) -> Vec<(String, Vec<String>)> {
        self.subkeys(table)
            .unwrap()
            .iter()
            .map(|rule| {
                let key = format!(r"{table}\{rule}");
                assert_eq!(self.get(&key, "Version"), Some(&Value::Dword(1)));
                assert_eq!(self.get(&key, "ConfigOptions"), Some(&Value::Dword(8)));
                match (self.get(&key, "GenericDNSServers"), self.get(&key, "Name")) {
                    (Some(Value::String(servers)), Some(Value::Strings(names))) => {
                        (servers.clone(), names.clone())
                    }
                    other => panic!("rule {rule}: {other:?}"),
                }
            })
            .collect()
    }
}

impl Registry for Fake {
    fn set(&mut self, key: &str, create: bool, name: &str, value: &Value) -> io::Result<()> {
        if self.broken.as_deref() == Some(key) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if create {
            self.create(key);
        }
        self.keys
            .get_mut(&key.to_ascii_lowercase())
            .ok_or(io::ErrorKind::NotFound)?
            .insert(name.to_ascii_lowercase(), value.clone());
        Ok(())
    }

    fn delete_value(&mut self, key: &str, name: &str) -> io::Result<()> {
        if let Some(values) = self.keys.get_mut(&key.to_ascii_lowercase()) {
            values.remove(&name.to_ascii_lowercase());
        }
        Ok(())
    }

    fn delete_key(&mut self, key: &str) -> io::Result<bool> {
        if !self.subkeys(key)?.is_empty() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(self.keys.remove(&key.to_ascii_lowercase()).is_some())
    }

    fn subkeys(&self, key: &str) -> io::Result<Vec<String>> {
        let parent = format!(r"{}\", key.to_ascii_lowercase());
        Ok(self
            .keys
            .keys()
            .filter_map(|k| k.strip_prefix(&parent))
            .filter(|rest| !rest.contains('\\'))
            .map(str::to_owned)
            .collect())
    }

    fn is_empty(&self, key: &str) -> io::Result<bool> {
        let values = self.keys.get(&key.to_ascii_lowercase());
        Ok(values.is_some_and(BTreeMap::is_empty) && self.subkeys(key)?.is_empty())
    }

    fn string_lists(&self, key: &str) -> io::Result<Vec<(String, Vec<String>)>> {
        let values = self.keys.get(&key.to_ascii_lowercase());
        Ok(values
            .into_iter()
            .flatten()
            .filter_map(|(name, value)| match value {
                Value::Strings(list) => Some((name.clone(), list.clone())),
                _ => None,
            })
            .collect())
    }
}

fn adapter(guid: &str) -> Adapter {
    Adapter {
        guid: guid.to_owned(),
        have: BOTH,
    }
}

fn dns(search_domains: &[&str], match_domains: &[&str]) -> HostDns {
    let owned = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect();
    HostDns {
        if_name: "Tailscale".to_owned(),
        nameservers: vec![Ipv4Addr::new(100, 100, 100, 100).into()],
        search_domains: owned(search_domains),
        match_domains: owned(match_domains),
    }
}

/// GUIDs in ascending order.
fn guids() -> impl FnMut() -> io::Result<String> {
    let mut n = 0;
    move || {
        n += 1;
        Ok(format!("{{{n:08X}-0000-0000-0000-000000000000}}"))
    }
}

fn settings(registry: Fake) -> DnsSettings<Fake> {
    DnsSettings::new(registry)
}

fn string(s: &str) -> Option<Value> {
    Some(Value::String(s.to_owned()))
}

/// A value of the adapter's IPv4 and IPv6 settings.
fn interface_value(fake: &Fake, name: &str) -> [Option<Value>; 2] {
    [TCPIP4_INTERFACES, TCPIP6_INTERFACES]
        .map(|interfaces| fake.get(&format!("{interfaces}{ADAPTER}"), name).cloned())
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn host_routes(routed: &[&str], routed_v6: &[&str]) -> HostRoutes {
    HostRoutes {
        if_name: "Tailscale".to_owned(),
        self_v4: "100.64.0.1/32".parse().unwrap(),
        self_v6: Some("fd7a:115c:a1e0::1/128".parse().unwrap()),
        routed: routed.iter().map(|n| n.parse().unwrap()).collect(),
        routed_v6: routed_v6.iter().map(|n| n.parse().unwrap()).collect(),
        ..Default::default()
    }
}

// Go ifconfig_windows.go:290-307,370-388.
#[test]
fn only_single_tailnet_addresses_are_on_link() {
    for (route, hop) in [
        ("100.64.0.9/32", "0.0.0.0"),
        ("100.100.100.100/32", "0.0.0.0"),
        ("100.64.0.0/10", "100.100.100.100"),
        ("192.168.1.0/24", "100.100.100.100"),
        ("192.168.1.7/32", "100.100.100.100"),
        ("fd7a:115c:a1e0::9/128", "::"),
        ("fd7a:115c:a1e0::/48", "fd7a:115c:a1e0::53"),
        ("2001:db8::/64", "fd7a:115c:a1e0::53"),
    ] {
        assert_eq!(next_hop(&net(route)).to_string(), hop, "{route}");
    }
}

#[test]
fn the_nodes_own_addresses_are_set_and_not_routed() {
    let routes = host_routes(
        &["100.64.0.1/32", "100.64.0.9/32"],
        &["fd7a:115c:a1e0::1/128", "fd7a:115c:a1e0::9/128"],
    );
    let (addresses, plan, warning) = plan_routes(&routes, BOTH).unwrap();
    assert!(warning.is_none());
    assert_eq!(
        addresses,
        [net("100.64.0.1/32"), net("fd7a:115c:a1e0::1/128")]
    );
    assert_eq!(
        plan,
        host_routes(&["100.64.0.9/32"], &["fd7a:115c:a1e0::9/128"])
    );
}

#[test]
fn an_ip_version_the_adapter_does_not_have_is_left_out() {
    let routes = host_routes(&["100.64.0.9/32"], &["fd7a:115c:a1e0::9/128"]);
    let only = |v4, v6| plan_routes(&routes, Families { v4, v6 });
    let (addresses, plan, warning) = only(true, false).unwrap();
    assert!(warning.is_none());
    assert_eq!(addresses, [net("100.64.0.1/32")]);
    assert_eq!(plan, host_routes(&["100.64.0.9/32"], &[]));
    let (addresses, plan, warning) = only(false, true).unwrap();
    assert!(warning.is_none());
    assert_eq!(addresses, [net("fd7a:115c:a1e0::1/128")]);
    assert_eq!(plan, host_routes(&[], &["fd7a:115c:a1e0::9/128"]));
}

// An IPv6-only node has no IPv4 address.
#[test]
fn a_node_without_a_usable_address_is_refused() {
    let v6_only = HostRoutes {
        self_v4: "0.0.0.0/32".parse().unwrap(),
        ..host_routes(&["100.64.0.9/32"], &["fd7a:115c:a1e0::9/128"])
    };
    let v4_only = HostRoutes {
        self_v6: None,
        ..host_routes(&["100.64.0.9/32"], &["fd7a:115c:a1e0::9/128"])
    };
    let none = HostRoutes {
        self_v6: Some("::/128".parse().unwrap()),
        ..v6_only.clone()
    };
    let (v4, v6) = (
        Families {
            v4: true,
            v6: false,
        },
        Families {
            v4: false,
            v6: true,
        },
    );
    let neither = Families {
        v4: false,
        v6: false,
    };
    for (routes, have) in [
        (&v6_only, v4),
        (&v4_only, v6),
        (&none, BOTH),
        (&host_routes(&[], &[]), neither),
    ] {
        let interface = FakeInterface::default();
        let result = apply_routes(&interface, have, routes, &mut OwnRoutes::default());
        assert!(matches!(result, Err(HostNetError::Route(_))), "{routes:?}");
        assert!(interface.addresses.borrow().is_empty());
        assert!(interface.routed().is_empty());
    }
    let (addresses, plan, warning) = plan_routes(&v6_only, BOTH).unwrap();
    assert!(warning.is_none());
    assert_eq!(addresses, [net("fd7a:115c:a1e0::1/128")]);
    assert!(plan.routed.is_empty());
}

// The nameserver is IPv4 only. As the primary resolver it would take DNS away from the machine.
#[test]
fn dns_without_a_route_to_the_nameserver_is_refused() {
    let service = net("100.100.100.100/32");
    let config = dns(&["corp.example"], &[crate::PRIMARY_RESOLVER_DOMAIN]);
    let without_v4 = Adapter {
        have: Families {
            v4: false,
            v6: true,
        },
        ..adapter(ADAPTER)
    };
    let routed = |nets: &[&str]| {
        let interface = FakeInterface::default();
        for route in nets {
            interface.set_route(&net(route), true).unwrap();
        }
        interface
    };
    for (adapter, interface) in [
        (&without_v4, routed(&["fd7a:115c:a1e0::/48"])),
        (&without_v4, routed(&["100.100.100.100/32"])),
        (
            &adapter(ADAPTER),
            routed(&["fd7a:115c:a1e0::/48", "100.64.0.9/32"]),
        ),
    ] {
        let fake = Fake::with_adapter(ADAPTER);
        let before = fake.keys.clone();
        let mut dns_settings = settings(fake);
        let result = apply_dns(
            &mut dns_settings,
            &interface,
            adapter,
            &config,
            false,
            guids(),
        );
        assert!(matches!(result, Err(HostNetError::Dns(_))));
        assert_eq!(dns_settings.registry.keys, before);
    }

    // The settings that are there go with the route, and withdrawing them needs none.
    let adapter = adapter(ADAPTER);
    let interface = routed(&["100.100.100.100/32"]);
    let mut dns_settings = settings(Fake::with_adapter(ADAPTER));
    apply_dns(
        &mut dns_settings,
        &interface,
        &adapter,
        &config,
        false,
        guids(),
    )
    .unwrap();
    assert_eq!(dns_settings.registry.rules(NRPT_LOCAL).len(), 1);
    interface.set_route(&service, false).unwrap();
    apply_dns(
        &mut dns_settings,
        &interface,
        &adapter,
        &config,
        false,
        guids(),
    )
    .unwrap_err();
    assert!(dns_settings.registry.rules(NRPT_LOCAL).is_empty());
    assert_eq!(
        interface_value(&dns_settings.registry, "NameServer"),
        [None, None]
    );
    let withdrawal = HostDns::default();
    apply_dns(
        &mut dns_settings,
        &interface,
        &adapter,
        &withdrawal,
        false,
        guids(),
    )
    .unwrap();

    // The route for all tailnet addresses covers it too.
    let interface = routed(&["100.64.0.0/10"]);
    apply_dns(
        &mut dns_settings,
        &interface,
        &adapter,
        &config,
        false,
        guids(),
    )
    .unwrap();
}

// Underlay sockets bind to the default interface via `ts_netns` (IP_UNICAST_IF / IPV6_UNICAST_IF),
// so exit-node default routes, subnet routes, and LAN routes are planned on Windows.
#[test]
fn exit_node_and_subnet_routes_are_planned() {
    for routes in [
        host_routes(&["0.0.0.0/0"], &[]),
        host_routes(&["0.0.0.0/1", "128.0.0.0/1"], &[]),
        host_routes(&["100.64.0.9/32"], &["::/0"]),
        host_routes(&["100.64.0.9/32", "203.0.113.0/24"], &[]),
        host_routes(&["100.0.0.0/8"], &[]),
        host_routes(&[], &["2001:db8::/64"]),
        HostRoutes {
            lan_routes: vec!["192.168.1.0/24".parse().unwrap()],
            ..host_routes(&[], &[])
        },
        host_routes(&["100.64.0.0/10"], &["fd7a:115c:a1e0::/48"]),
    ] {
        let (addresses, plan, warning) = plan_routes(&routes, BOTH).unwrap();
        assert!(warning.is_none());
        assert_eq!(
            addresses,
            [net("100.64.0.1/32"), net("fd7a:115c:a1e0::1/128")]
        );
        assert_eq!(plan, routes);
    }

    // Go ifconfig_windows.go:366-376: an exit node on an IPv4-only tailnet (self_v6: None) must
    // keep ::/0 and install Tailscale4To6Placeholder so IPv6 never leaks outside the tunnel,
    // without marking has_v6_address true for IPv6 MagicDNS.
    let v4_only_exit = HostRoutes {
        self_v6: None,
        ..host_routes(&["0.0.0.0/0"], &["::/0"])
    };
    let (addresses, plan, warning) = plan_routes(&v4_only_exit, BOTH).unwrap();
    assert!(warning.is_none());
    let placeholder = net("fd7a:115c:a1e0:ab12:4843:cd96:6200::/128");
    assert_eq!(addresses, [net("100.64.0.1/32"), placeholder]);
    assert_eq!(plan.routed_v6, ["::/0".parse::<ipnet::Ipv6Net>().unwrap()]);

    let interface = FakeInterface::default();
    let mut own = OwnRoutes::default();
    apply_routes(&interface, BOTH, &v4_only_exit, &mut own).unwrap();
    assert!(!own.has_v6_address());
    assert!(interface.routed().contains(&"::/1".to_owned()));
    assert!(interface.routed().contains(&"8000::/1".to_owned()));

    // When IPv6 is disabled on the TUN adapter and NO other adapter routes public IPv6,
    // IPv4 exit routes install cleanly with no warning.
    let no_v6 = Families {
        v4: true,
        v6: false,
    };
    let (addresses, plan, warning) = plan_routes(&v4_only_exit, no_v6).unwrap();
    assert_eq!(addresses, [net("100.64.0.1/32")]);
    assert_eq!(
        plan.routed,
        ["0.0.0.0/0".parse::<ipnet::Ipv4Net>().unwrap()]
    );
    assert!(plan.routed_v6.is_empty());
    assert!(warning.is_none());

    let interface_no_v6 = FakeInterface::default();
    let mut own_no_v6 = OwnRoutes::default();
    super::apply_routes(
        &interface_no_v6,
        no_v6,
        false,
        &v4_only_exit,
        &mut own_no_v6,
    )
    .unwrap();
    assert_eq!(interface_no_v6.routed(), ["0.0.0.0/1", "128.0.0.0/1"]);

    // When IPv6 is disabled on the TUN adapter while another adapter routes public IPv6,
    // starting or selecting an exit node fails with instructions to enable IPv6. Accepted subnets
    // that cover all of IPv4 are no exit node.
    let new_exit = HostRoutes {
        new_exit_node: true,
        ..v4_only_exit.clone()
    };
    let interface_pub_v6 = FakeInterface::default();
    let mut own_pub_v6 = OwnRoutes::default();
    let subnets = HostRoutes {
        self_v6: None,
        ..host_routes(&["0.0.0.0/1", "128.0.0.0/1"], &[])
    };
    super::apply_routes(&interface_pub_v6, no_v6, true, &subnets, &mut own_pub_v6).unwrap();
    let err = super::apply_routes(&interface_pub_v6, no_v6, true, &new_exit, &mut own_pub_v6)
        .unwrap_err();
    assert!(
        matches!(err, HostNetError::Route(ref msg) if msg.contains("TCP/IPv6")),
        "{err:?}"
    );

    // When IPv6 is disabled while an exit node is already active (and another adapter routes
    // public IPv6), IPv4 exit routes stay installed and apply_routes returns PartialFamily
    // (routes_in_place() == true, should_retry() == false).
    let interface_lost_v6 = FakeInterface::default();
    let mut own_lost_v6 = OwnRoutes::default();
    super::apply_routes(
        &interface_lost_v6,
        BOTH,
        true,
        &v4_only_exit,
        &mut own_lost_v6,
    )
    .unwrap();
    let err = super::apply_routes(
        &interface_lost_v6,
        no_v6,
        true,
        &v4_only_exit,
        &mut own_lost_v6,
    )
    .unwrap_err();
    assert!(
        matches!(err, HostNetError::PartialFamily { ipv4: false, .. }),
        "{err:?}"
    );
    assert!(err.routes_in_place());
    assert!(!err.should_retry());
    assert!(err.to_string().contains("TCP/IPv6"), "{err}");
    assert_eq!(interface_lost_v6.routed(), ["0.0.0.0/1", "128.0.0.0/1"]);
    assert!(own_lost_v6.has_exit_routes(&interface_lost_v6, no_v6));

    // A refused subnet, an address that cannot be deleted, or refused options leave the exit routes in use, so the
    // error must still name the IPv6 bypass.
    let with_subnet = HostRoutes {
        self_v6: None,
        ..host_routes(&["0.0.0.0/0", "192.0.2.0/24"], &["::/0"])
    };
    let subnet = net("192.0.2.0/24");
    let stray = net("198.51.100.5/32");
    interface_lost_v6.set_address(&stray, true).unwrap();
    for (broken, failed) in [
        (Some((stray, false)), "interface address"),
        (Some((subnet, true)), "192.0.2.0/24"),
        (None, "interface options"),
    ] {
        interface_lost_v6.broken.set(broken);
        interface_lost_v6.broken_options.set(broken.is_none());
        let err = super::apply_routes(
            &interface_lost_v6,
            no_v6,
            true,
            &with_subnet,
            &mut own_lost_v6,
        )
        .unwrap_err();
        interface_lost_v6.broken.set(None);
        interface_lost_v6.broken_options.set(false);
        assert!(matches!(err, HostNetError::Route(_)), "{err:?}");
        assert!(err.should_retry() && !err.routes_in_place());
        for part in [failed, "TCP/IPv6"] {
            assert!(err.to_string().contains(part), "{part}: {err}");
        }
        assert!(own_lost_v6.has_exit_routes(&interface_lost_v6, no_v6));
    }

    // Also when the adapter has the other family again, but the failed apply took its routes back.
    let no_v4 = Families {
        v4: false,
        v6: true,
    };
    let exit = host_routes(&["0.0.0.0/0"], &["::/0"]);
    let wider = host_routes(&["0.0.0.0/0", "192.0.2.0/24"], &["::/0"]);
    for (lost, around) in [(no_v6, "IPv6 traffic"), (no_v4, "IPv4 traffic")] {
        let interface = FakeInterface::default();
        let mut own = OwnRoutes::default();
        let _partial = super::apply_routes(&interface, lost, false, &exit, &mut own);
        assert_eq!(interface.routed().len(), 2);
        interface.broken.set(Some((subnet, true)));
        let err = super::apply_routes(&interface, BOTH, false, &wider, &mut own).unwrap_err();
        assert!(!err.routes_in_place() && err.should_retry(), "{err:?}");
        for part in ["192.0.2.0/24", around] {
            assert!(err.to_string().contains(part), "{part}: {err}");
        }
        interface.broken.set(None);
        super::apply_routes(&interface, BOTH, false, &wider, &mut own).unwrap();
        // With both families in place there is nothing to add.
        interface.broken.set(Some((net("198.51.100.0/24"), true)));
        let more = host_routes(&["0.0.0.0/0", "198.51.100.0/24"], &["::/0"]);
        let err = super::apply_routes(&interface, BOTH, false, &more, &mut own).unwrap_err();
        assert!(!err.to_string().contains("traffic"), "{err}");
        // Nor when another program changed one of the routes: it is not ours any more, but in use.
        let changed = |row: &&mut RouteRow| row.net == net("::/1");
        interface
            .routes
            .borrow_mut()
            .iter_mut()
            .find(changed)
            .expect("the route is there")
            .metric += 5;
        let err = super::apply_routes(&interface, BOTH, false, &more, &mut own).unwrap_err();
        assert!(!err.to_string().contains("traffic"), "{err}");
        assert!(own.has_exit_routes(&interface, BOTH));
        // Without the route table nobody knows, and that is all the error says.
        interface.broken_table.set(true);
        let err = super::apply_routes(&interface, BOTH, false, &more, &mut own).unwrap_err();
        assert!(!err.to_string().contains("goes around"), "{err}");
        assert!(err.to_string().contains("cannot be read"), "{err}");
    }
    // The same for a lookup that fails before the apply, but only with an exit node in use.
    let first = HostRoutes {
        new_exit_node: true,
        ..exit.clone()
    };
    for (routes, unsure) in [
        (&exit, true),
        (&first, false),
        (&host_routes(&[], &[]), false),
    ] {
        let err = super::not_sure(routes, HostNetError::Route("no memory".into()));
        assert!(!err.routes_in_place() && err.to_string().contains("no memory"));
        assert_eq!(err.to_string().contains("cannot be read"), unsure, "{err}");
    }

    // Accepted subnets that cover all of IPv4 are no exit node, so nothing goes around a first one
    // that is refused.
    let interface = FakeInterface::default();
    let mut own = OwnRoutes::default();
    let halves = host_routes(&["0.0.0.0/1", "128.0.0.0/1"], &[]);
    super::apply_routes(&interface, BOTH, false, &halves, &mut own).unwrap();
    interface.broken.set(Some((net("8000::/1"), true)));
    let err = super::apply_routes(&interface, BOTH, false, &first, &mut own).unwrap_err();
    assert!(!err.to_string().contains("traffic"), "{err}");

    // Key expiry withdraws all routes temporarily; renewing the key while IPv6 is still disabled
    // on the TUN adapter and another adapter has public IPv6 must restore IPv4/tailnet routes
    // with PartialFamily rather than dropping the whole tailnet.
    let withdrawal = HostRoutes {
        self_v6: None,
        ..host_routes(&[], &[])
    };
    super::apply_routes(
        &interface_lost_v6,
        no_v6,
        true,
        &withdrawal,
        &mut own_lost_v6,
    )
    .unwrap();
    assert!(interface_lost_v6.routed().is_empty());
    // A renewal that a refused subnet stops leaves no route, and the error does not claim one.
    interface_lost_v6.broken.set(Some((subnet, true)));
    let err = super::apply_routes(
        &interface_lost_v6,
        no_v6,
        true,
        &with_subnet,
        &mut own_lost_v6,
    )
    .unwrap_err();
    interface_lost_v6.broken.set(None);
    assert!(interface_lost_v6.routed().is_empty());
    assert!(!err.to_string().contains("installed"), "{err}");
    let renewed = super::apply_routes(
        &interface_lost_v6,
        no_v6,
        true,
        &v4_only_exit,
        &mut own_lost_v6,
    )
    .unwrap_err();
    assert!(
        matches!(renewed, HostNetError::PartialFamily { .. }),
        "{renewed:?}"
    );
    assert_eq!(interface_lost_v6.routed(), ["0.0.0.0/1", "128.0.0.0/1"]);

    // A clear that the caller gave up on: the exit node is still in use, so its IPv4 routes go back.
    // After a clear that went through, the same exit node is new and refused.
    let cleared_tailnet = HostRoutes {
        self_v6: None,
        ..host_routes(&["100.64.0.9/32"], &[])
    };
    for (routes, back) in [(&v4_only_exit, true), (&new_exit, false)] {
        let mut apply =
            |routes| super::apply_routes(&interface_lost_v6, no_v6, true, routes, &mut own_lost_v6);
        apply(&cleared_tailnet).unwrap();
        assert_eq!(interface_lost_v6.routed(), ["100.64.0.9/32"]);
        let error = apply(routes).unwrap_err();
        assert_eq!(error.routes_in_place(), back, "{error:?}");
        let exit = interface_lost_v6.routed().contains(&"0.0.0.0/1".to_owned());
        assert_eq!(exit, back);
    }

    // If Windows drops the IPv4 /1 routes (e.g. IPv4 turned off on the TUN adapter), the live
    // route-table check returns false even before reconcile runs.
    let interface_dropped = FakeInterface::default();
    let mut own_dropped = OwnRoutes::default();
    super::apply_routes(
        &interface_dropped,
        BOTH,
        false,
        &v4_only_exit,
        &mut own_dropped,
    )
    .unwrap();
    assert!(own_dropped.has_exit_routes(&interface_dropped, BOTH));
    // IPv4 alone is enough only for an adapter without IPv6.
    interface_dropped.set_route(&net("::/1"), false).unwrap();
    assert!(!own_dropped.has_exit_routes(&interface_dropped, BOTH));
    assert!(own_dropped.has_exit_routes(&interface_dropped, no_v6));
    interface_dropped
        .set_route(&net("0.0.0.0/1"), false)
        .unwrap();
    interface_dropped
        .set_route(&net("128.0.0.0/1"), false)
        .unwrap();
    assert!(!own_dropped.has_exit_routes(&interface_dropped, no_v6));
}

#[test]
fn is_public_ipv6_route_distinguishes_routable_v6_from_local_and_v4() {
    for public in [
        "::/0",
        "::/1",
        "8000::/1",
        "f000::/4",
        "2000::/3",
        "2001:db8::/32",
        "2606:4700:4700::/48",
    ] {
        assert!(is_public_ipv6_route(net(public)), "{public}");
    }
    for non_public in [
        "0.0.0.0/0",
        "192.168.1.0/24",
        "::1/128",
        "::/128",
        "fe80::/64",
        "fd00::/8",
        "fd7a:115c:a1e0::/48",
        "ff00::/8",
    ] {
        assert!(!is_public_ipv6_route(net(non_public)), "{non_public}");
    }
}

#[test]
fn exit_node_is_refused_when_ipv4_is_disabled_on_the_tun_adapter() {
    let interface = FakeInterface::default();
    let mut own = OwnRoutes::default();
    let no_v4 = Families {
        v4: false,
        v6: true,
    };
    let exit = host_routes(&["0.0.0.0/0"], &["::/0"]);
    let new_exit = HostRoutes {
        new_exit_node: true,
        ..exit.clone()
    };
    let result = apply_routes(&interface, no_v4, &new_exit, &mut own);
    assert!(
        matches!(result, Err(HostNetError::Route(_))),
        "expected Route error, got {result:?}, routes now {:?}",
        interface.routed()
    );
    assert!(interface.routed().is_empty());

    // An exit node that was in use: the key expired, IPv4 went off, and the key is renewed. IPv6 must
    // not stay outside the exit node because IPv4 does.
    apply_routes(&interface, BOTH, &exit, &mut own).unwrap();
    apply_routes(&interface, BOTH, &host_routes(&[], &[]), &mut own).unwrap();
    assert!(interface.routed().is_empty());
    // A route that cannot be deleted does not hide the warning, and is tried again.
    let peer = host_routes(&["0.0.0.0/0"], &["::/0", "fd7a:115c:a1e0::9/128"]);
    for (routes, broken, retry) in [
        (&peer, None, false),
        (&exit, Some((net("fd7a:115c:a1e0::9/128"), false)), true),
        (&exit, None, false),
    ] {
        interface.broken.set(broken);
        let error = apply_routes(&interface, no_v4, routes, &mut own).unwrap_err();
        assert!(
            matches!(error, HostNetError::PartialFamily { ipv4: true, .. }),
            "{error:?}"
        );
        assert!(error.to_string().contains("TCP/IPv4"), "{error}");
        assert_eq!(error.should_retry(), retry, "{error}");
        let routed = interface.routed();
        assert!(routed.contains(&"::/1".to_owned()) && routed.contains(&"8000::/1".to_owned()));
        assert!(!routed.contains(&"0.0.0.0/1".to_owned()));
    }
    assert_eq!(interface.routed(), ["8000::/1", "::/1"]);

    // Without IPv6 there is nothing to keep.
    let v4_only = HostRoutes {
        self_v6: None,
        ..exit
    };
    // The error says so for an exit node in use only, not for a first one.
    for new_exit_node in [false, true] {
        let routes = HostRoutes {
            new_exit_node,
            ..v4_only.clone()
        };
        let error = apply_routes(&interface, no_v4, &routes, &mut own).unwrap_err();
        assert!(matches!(error, HostNetError::Route(_)), "{error:?}");
        let warns = error.to_string().contains("IPv4 traffic goes around");
        assert_eq!(warns, !new_exit_node, "{error}");
    }
}

/// Another program deleted the exit routes of both families, and they cannot go back.
#[test]
fn an_exit_node_in_use_without_any_route_is_named() {
    let interface = FakeInterface::default();
    let mut own = OwnRoutes::default();
    let exit = host_routes(&["0.0.0.0/0"], &["::/0"]);
    apply_routes(&interface, BOTH, &exit, &mut own).unwrap();
    interface.routes.borrow_mut().clear();
    interface.broken.set(Some((net("0.0.0.0/1"), true)));
    let error = apply_routes(&interface, BOTH, &exit, &mut own).unwrap_err();
    assert!(interface.routed().is_empty() && error.should_retry());
    assert!(
        error.to_string().contains("; also, traffic goes around"),
        "{error}"
    );
}

/// IPv6 is off on the adapter, and the IPv4 routes that another program deleted cannot go back.
#[test]
fn a_disabled_ipv6_does_not_hide_that_ipv4_goes_around_too() {
    let interface = FakeInterface::default();
    let mut own = OwnRoutes::default();
    let exit = host_routes(&["0.0.0.0/0"], &["::/0"]);
    let no_v6 = Families {
        v4: true,
        v6: false,
    };
    apply_routes(&interface, BOTH, &exit, &mut own).unwrap();
    interface.routes.borrow_mut().clear();
    interface.broken.set(Some((net("0.0.0.0/1"), true)));
    let error = super::apply_routes(&interface, no_v6, true, &exit, &mut own).unwrap_err();
    assert!(interface.routed().is_empty());
    assert!(error.should_retry() && !error.routes_in_place(), "{error}");
    let error = error.to_string();
    for part in ["IPv4 traffic goes around", "IPv6 traffic goes around"] {
        assert_eq!(error.matches(part).count(), 1, "{part}: {error}");
    }

    // With the IPv4 routes in place, only IPv6 is named.
    interface.broken.set(None);
    let error = super::apply_routes(&interface, no_v6, true, &exit, &mut own).unwrap_err();
    assert!(error.routes_in_place(), "{error}");
    let error = error.to_string();
    assert!(!error.contains("IPv4 traffic") && error.contains("IPv6 traffic"));
}

#[test]
fn losing_ipv4_address_at_runtime_keeps_existing_exit_routes() {
    let interface = FakeInterface::default();
    let mut own = OwnRoutes::default();
    let exit = host_routes(&["0.0.0.0/0"], &["::/0"]);
    apply_routes(&interface, BOTH, &exit, &mut own).unwrap();
    let before = interface.routed();
    assert_eq!(before, ["0.0.0.0/1", "128.0.0.0/1", "8000::/1", "::/1"]);

    let lost_v4 = HostRoutes {
        self_v4: "0.0.0.0/32".parse().unwrap(),
        ..exit.clone()
    };
    let result = apply_routes(&interface, BOTH, &lost_v4, &mut own);
    assert!(
        matches!(result, Err(HostNetError::Route(_))),
        "expected Route error, got {result:?}, routes now {:?}",
        interface.routed()
    );
    assert_eq!(interface.routed(), before);
    // The routes from before are no reason to accept another exit node.
    assert!(!own.has_exit_routes(&interface, BOTH));
    apply_routes(&interface, BOTH, &exit, &mut own).unwrap();
    assert!(own.has_exit_routes(&interface, BOTH));
    let no_v4 = Families {
        v4: false,
        v6: true,
    };
    assert!(!own.has_exit_routes(&interface, no_v4));

    // Windows refuses a new address, so the old one stays with the routes.
    let new_v4 = HostRoutes {
        self_v4: "100.64.0.99/32".parse().unwrap(),
        ..exit
    };
    interface.broken.set(Some((net("100.64.0.99/32"), true)));
    let result = apply_routes(&interface, BOTH, &new_v4, &mut own);
    assert!(matches!(result, Err(HostNetError::Route(_))), "{result:?}");
    assert_eq!(interface.routed(), before);
    assert!(!own.has_exit_routes(&interface, BOTH));
    interface.broken.set(None);
    apply_routes(&interface, BOTH, &new_v4, &mut own).unwrap();
    assert!(own.has_exit_routes(&interface, BOTH));
}

#[test]
fn clearing_exit_node_or_withdrawing_removes_routes_even_without_usable_address() {
    // IPv4-only node with an exit node installed (including ::/1 and 8000::/1 via placeholder).
    let interface = FakeInterface::default();
    let mut own = OwnRoutes::default();
    let v4_only_exit = HostRoutes {
        self_v6: None,
        ..host_routes(&["0.0.0.0/0"], &["::/0"])
    };
    apply_routes(&interface, BOTH, &v4_only_exit, &mut own).unwrap();
    assert_eq!(
        interface.routed(),
        ["0.0.0.0/1", "128.0.0.0/1", "8000::/1", "::/1"]
    );

    // IPv4 is turned off on the adapter, then the user clears the exit node (leaving only
    // tailnet peer routes): old exit routes must be deleted instead of staying stuck.
    let no_v4 = Families {
        v4: false,
        v6: true,
    };
    let cleared = HostRoutes {
        self_v6: None,
        ..host_routes(&["100.64.0.9/32"], &[])
    };
    let result = apply_routes(&interface, no_v4, &cleared, &mut own);
    assert!(matches!(result, Err(HostNetError::Route(_))));
    assert!(
        interface.routed().is_empty(),
        "exit routes must be deleted on clear even without a usable address: {:?}",
        interface.routed()
    );

    // Same setup, but withdrawing the tunnel entirely returns Ok(()) and leaves no routes.
    apply_routes(&interface, BOTH, &v4_only_exit, &mut own).unwrap();
    let withdrawal = HostRoutes {
        self_v6: None,
        ..host_routes(&[], &[])
    };
    apply_routes(&interface, no_v4, &withdrawal, &mut own).unwrap();
    assert!(interface.routed().is_empty());

    // Cleanup without a usable address must clear has_v6_address and propagate delete errors.
    let dual_exit = host_routes(&["0.0.0.0/0"], &["::/0"]);
    apply_routes(&interface, BOTH, &dual_exit, &mut own).unwrap();
    assert!(own.has_v6_address());
    let neither = Families {
        v4: false,
        v6: false,
    };
    interface.broken.set(Some((net("::/1"), false)));
    let err = apply_routes(&interface, neither, &withdrawal, &mut own).unwrap_err();
    assert!(matches!(err, HostNetError::RouteCleanup(_)), "{err:?}");
    assert!(
        !own.has_v6_address(),
        "has_v6_address must be cleared during cleanup without a usable address"
    );
    interface.broken.set(None);
    apply_routes(&interface, neither, &withdrawal, &mut own).unwrap();
    assert!(interface.routed().is_empty());
}

#[test]
fn lan_routes_for_disabled_family_are_cleared_and_placeholder_is_never_sole_address() {
    let with_lan = HostRoutes {
        lan_routes: vec!["192.168.1.0/24".parse().unwrap()],
        lan_routes_v6: vec!["2001:db8:1::/64".parse().unwrap()],
        ..host_routes(&["100.64.0.9/32"], &["fd7a:115c:a1e0::9/128"])
    };
    let (_, plan_v6_only, _) = plan_routes(
        &with_lan,
        Families {
            v4: false,
            v6: true,
        },
    )
    .unwrap();
    assert!(plan_v6_only.lan_routes.is_empty());
    assert_eq!(plan_v6_only.lan_routes_v6, with_lan.lan_routes_v6);

    let (_, plan_v4_only, _) = plan_routes(
        &with_lan,
        Families {
            v4: true,
            v6: false,
        },
    )
    .unwrap();
    assert!(plan_v4_only.lan_routes_v6.is_empty());
    assert_eq!(plan_v4_only.lan_routes, with_lan.lan_routes);

    // A node with no usable IPv4 and no self_v6 must never invent PLACEHOLDER_V6 as its sole
    // address, even when ::/0 is requested without 0.0.0.0/0.
    let v6_default_only = HostRoutes {
        self_v6: None,
        ..host_routes(&[], &["::/0"])
    };
    let result = plan_routes(
        &v6_default_only,
        Families {
            v4: false,
            v6: true,
        },
    );
    assert!(matches!(result, Err(HostNetError::Route(_))));
}

// Go ifconfig_windows.go:603-657.
#[test]
fn address_changes_keep_link_local_addresses() {
    let have = [
        net("100.64.0.1/32"),
        net("100.64.0.2/32"),
        net("fe80::1/64"),
        net("2001:db8::1/64"),
    ];
    let want = [net("100.64.0.1/32"), net("fd7a:115c:a1e0::1/128")];
    assert_eq!(
        address_changes(&have, &want),
        AddressChanges {
            steps: vec![
                (net("fd7a:115c:a1e0::1/128"), true),
                (net("100.64.0.2/32"), false),
                (net("2001:db8::1/64"), false),
            ],
            skip_as_source: vec![net("fe80::1/64")],
        }
    );
    assert_eq!(address_changes(&want, &want), AddressChanges::default());
    // The same address with another prefix length.
    assert_eq!(
        address_changes(&[net("100.64.0.1/24")], &[net("100.64.0.1/32")]).steps,
        [(net("100.64.0.1/24"), false), (net("100.64.0.1/32"), true)]
    );
}

fn route_row(net: &IpNet) -> RouteRow {
    RouteRow {
        net: *net,
        next_hop: next_hop(net),
        metric: 0,
        protocol: 3,
        origin: 0,
        site_prefix_length: 0,
        publish: false,
        immortal: true,
        loopback: false,
        autoconfigured: false,
    }
}

/// An interface in memory. Like Windows it refuses what is there already.
#[derive(Default)]
struct FakeInterface {
    addresses: RefCell<Vec<IpNet>>,
    routes: RefCell<Vec<RouteRow>>,
    /// Whether single routes cannot be read.
    unreadable: Cell<bool>,
    /// The address or route that cannot be added (`true`) or deleted.
    broken: Cell<Option<(IpNet, bool)>>,
    /// Whether the options cannot be set.
    broken_options: Cell<bool>,
    /// Whether the route table cannot be read.
    broken_table: Cell<bool>,
}

impl FakeInterface {
    fn set<T: PartialEq>(
        &self,
        list: &RefCell<Vec<T>>,
        item: T,
        net: &IpNet,
        present: bool,
    ) -> io::Result<()> {
        if self.broken.get() == Some((*net, present)) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut list = list.borrow_mut();
        match (list.iter().position(|have| *have == item), present) {
            (Some(_), true) => return Err(io::ErrorKind::AlreadyExists.into()),
            (None, true) => list.push(item),
            (Some(i), false) => drop(list.remove(i)),
            (None, false) => {}
        }
        Ok(())
    }

    fn routed(&self) -> Vec<String> {
        let mut nets: Vec<String> = self
            .routes
            .borrow()
            .iter()
            .map(|row| row.net.to_string())
            .collect();
        nets.sort();
        nets
    }

    /// As another program that deletes the route for `net` and adds its own.
    fn replace_route(&self, net: &str, metric: u32) {
        let net = net.parse().unwrap();
        let mut routes = self.routes.borrow_mut();
        let row = routes.iter_mut().find(|row| row.net == net).unwrap();
        *row = RouteRow {
            metric,
            ..route_row(&net)
        };
    }
}

impl Interface for FakeInterface {
    fn set_options(&self, _: Families, _: bool, _: bool) -> io::Result<()> {
        if self.broken_options.get() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn addresses(&self) -> io::Result<Vec<IpNet>> {
        Ok(self.addresses.borrow().clone())
    }

    fn set_address(&self, net: &IpNet, present: bool) -> io::Result<()> {
        self.set(&self.addresses, *net, net, present)?;
        assert!(!self.addresses.borrow().is_empty(), "no address is left");
        Ok(())
    }

    fn skip_as_source(&self, _net: &IpNet) -> io::Result<()> {
        Ok(())
    }

    fn routes(&self) -> io::Result<Vec<RouteRow>> {
        if self.broken_table.get() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(self.routes.borrow().clone())
    }

    fn route(&self, net: &IpNet) -> io::Result<Option<RouteRow>> {
        if self.unreadable.get() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let key = (*net, next_hop(net));
        let routes = self.routes.borrow();
        Ok(routes
            .iter()
            .find(|row| (row.net, row.next_hop) == key)
            .cloned())
    }

    fn set_route(&self, net: &IpNet, present: bool) -> io::Result<()> {
        // As Windows, by destination and next hop only.
        let row = self
            .routes
            .borrow()
            .iter()
            .find(|row| row.net == *net)
            .cloned();
        let row = row.unwrap_or_else(|| route_row(net));
        self.set(&self.routes, row, net, present)
    }
}

// An IPv4-only tailnet.
#[test]
fn no_ipv6_route_without_an_ipv6_address() {
    let interface = FakeInterface::default();
    let routes = HostRoutes {
        self_v6: None,
        ..host_routes(&["100.64.0.9/32"], &["fd7a:115c:a1e0::9/128"])
    };
    apply_routes(&interface, BOTH, &routes, &mut OwnRoutes::default()).unwrap();
    assert_eq!(*interface.addresses.borrow(), [net("100.64.0.1/32")]);
    assert_eq!(interface.routed(), ["100.64.0.9/32"]);
}

#[test]
fn a_failed_change_leaves_addresses_and_routes_as_they_were() {
    let interface = FakeInterface::default();
    let mut installed = OwnRoutes::default();
    let old = host_routes(&["100.64.0.8/32"], &[]);
    apply_routes(&interface, BOTH, &old, &mut installed).unwrap();
    let new = HostRoutes {
        self_v4: "100.64.0.2/32".parse().unwrap(),
        self_v6: Some("fd7a:115c:a1e0::2/128".parse().unwrap()),
        ..host_routes(&["100.64.0.9/32"], &[])
    };
    let sorted = || {
        let mut addresses = interface.addresses.borrow().clone();
        addresses.sort();
        addresses
    };
    let before = sorted();
    for broken in [
        ("100.64.0.2/32", true),
        ("fd7a:115c:a1e0::2/128", true),
        ("100.64.0.1/32", false),
        ("fd7a:115c:a1e0::1/128", false),
        ("100.64.0.9/32", true),
    ] {
        interface.broken.set(Some((net(broken.0), broken.1)));
        let result = apply_routes(&interface, BOTH, &new, &mut installed);
        assert!(matches!(result, Err(HostNetError::Route(_))), "{broken:?}");
        assert_eq!(sorted(), before, "{broken:?}");
        assert_eq!(interface.routed(), ["100.64.0.8/32"], "{broken:?}");
    }

    // Only an old route stays: the new addresses do too.
    interface.broken.set(Some((net("100.64.0.8/32"), false)));
    let result = apply_routes(&interface, BOTH, &new, &mut installed);
    assert!(matches!(result, Err(HostNetError::RouteCleanup(_))));
    let want = [net("100.64.0.2/32"), net("fd7a:115c:a1e0::2/128")];
    assert_eq!(sorted(), want);
    interface.broken.set(None);
    apply_routes(&interface, BOTH, &new, &mut installed).unwrap();
    assert_eq!(sorted(), want);
    assert_eq!(interface.routed(), ["100.64.0.9/32"]);
}

// Go ifconfig_windows.go:798-837.
#[test]
fn routes_follow_what_the_interface_really_has() {
    let interface = FakeInterface::default();
    let mut installed = OwnRoutes::default();
    let foreign = net("100.64.0.7/32");
    interface.set_route(&foreign, true).unwrap();
    let routes = host_routes(&["100.64.0.7/32", "100.64.0.9/32"], &[]);
    apply_routes(&interface, BOTH, &routes, &mut installed).unwrap();
    let both = ["100.64.0.7/32", "100.64.0.9/32"];
    assert_eq!(interface.routed(), both);

    // Someone else removes ours, and the next apply brings it back.
    interface.set_route(&net("100.64.0.9/32"), false).unwrap();
    apply_routes(&interface, BOTH, &routes, &mut installed).unwrap();
    assert_eq!(interface.routed(), both);

    // The one that was there before is not ours to delete.
    apply_routes(&interface, BOTH, &host_routes(&[], &[]), &mut installed).unwrap();
    assert_eq!(interface.routed(), ["100.64.0.7/32"]);
    apply_routes(&interface, BOTH, &routes, &mut installed).unwrap();
    installed.teardown(&interface);
    assert_eq!(interface.routed(), ["100.64.0.7/32"]);
}

// Another program deleted our route and added its own for the same destination and next hop.
#[test]
fn a_route_someone_else_replaced_is_left_alone() {
    let routes = host_routes(&["100.64.0.7/32", "100.64.0.9/32"], &[]);
    let start = || {
        let interface = FakeInterface::default();
        let mut own = OwnRoutes::default();
        apply_routes(&interface, BOTH, &routes, &mut own).unwrap();
        (interface, own)
    };

    // Before the teardown.
    let (interface, mut own) = start();
    interface.replace_route("100.64.0.7/32", 5);
    own.teardown(&interface);
    assert_eq!(interface.routed(), ["100.64.0.7/32"]);

    // Before the change that removes it.
    let (interface, mut own) = start();
    interface.replace_route("100.64.0.7/32", 5);
    apply_routes(&interface, BOTH, &host_routes(&[], &[]), &mut own).unwrap();
    assert_eq!(interface.routed(), ["100.64.0.7/32"]);

    // While it stays wanted, and also after that.
    let (interface, mut own) = start();
    interface.replace_route("100.64.0.7/32", 5);
    apply_routes(&interface, BOTH, &routes, &mut own).unwrap();
    assert_eq!(own.installed.installed(), [net("100.64.0.9/32")]);
    assert_eq!(
        interface
            .route(&net("100.64.0.7/32"))
            .unwrap()
            .unwrap()
            .metric,
        5
    );
    own.teardown(&interface);
    assert_eq!(interface.routed(), ["100.64.0.7/32"]);

    // An equal route cannot be told apart.
    let (interface, mut own) = start();
    interface.replace_route("100.64.0.7/32", 0);
    own.teardown(&interface);
    assert!(interface.routed().is_empty());
}

// Between the look at the table and the delete.
#[test]
fn the_row_is_checked_again_before_a_delete() {
    let interface = FakeInterface::default();
    let route = net("100.64.0.7/32");
    let mut rows = BTreeMap::new();
    add_route(&interface, &mut rows, &mut BTreeSet::new(), &route).unwrap();
    interface.replace_route("100.64.0.7/32", 5);
    delete_route(&interface, &mut rows, &route).unwrap();
    assert_eq!(interface.routed(), ["100.64.0.7/32"]);
    assert!(rows.is_empty());
}

#[test]
fn a_route_that_cannot_be_read_back_is_not_kept() {
    let interface = FakeInterface::default();
    let mut own = OwnRoutes::default();
    let old = host_routes(&["100.64.0.7/32"], &[]);
    apply_routes(&interface, BOTH, &old, &mut own).unwrap();
    interface.unreadable.set(true);
    let new = host_routes(&["100.64.0.7/32", "100.64.0.9/32"], &[]);
    let result = apply_routes(&interface, BOTH, &new, &mut own);
    assert!(matches!(result, Err(HostNetError::Route(_))));
    assert_eq!(interface.routed(), ["100.64.0.7/32"]);
    assert_eq!(own.rows.len(), 1);
}

/// It cannot be deleted either. Half an exit route must not outlive the exit node.
#[test]
fn a_route_that_can_be_neither_read_nor_deleted_goes_later() {
    let half = net("0.0.0.0/1");
    let start = || {
        let interface = FakeInterface::default();
        let mut own = OwnRoutes::default();
        let old = host_routes(&["100.64.0.7/32"], &[]);
        apply_routes(&interface, BOTH, &old, &mut own).unwrap();
        interface.unreadable.set(true);
        interface.broken.set(Some((half, false)));
        let exit = host_routes(&["100.64.0.7/32", "0.0.0.0/0"], &[]);
        apply_routes(&interface, BOTH, &exit, &mut own).unwrap_err();
        assert_eq!(interface.routed(), ["0.0.0.0/1", "100.64.0.7/32"]);
        interface.broken.set(None);
        (interface, own, old, exit)
    };

    let (interface, mut own, old, _) = start();
    interface.unreadable.set(false);
    apply_routes(&interface, BOTH, &old, &mut own).unwrap();
    assert_eq!(interface.routed(), ["100.64.0.7/32"]);

    let (interface, mut own, _, exit) = start();
    interface.unreadable.set(false);
    apply_routes(&interface, BOTH, &exit, &mut own).unwrap();
    let all = ["0.0.0.0/1", "100.64.0.7/32", "128.0.0.0/1"];
    assert_eq!(interface.routed(), all);
    own.teardown(&interface);
    assert!(interface.routed().is_empty());

    // The teardown tries again when the read or the delete fails.
    let (interface, mut own, ..) = start();
    own.teardown(&interface);
    interface.unreadable.set(false);
    interface.broken.set(Some((half, false)));
    own.teardown(&interface);
    assert!(interface.routed().contains(&"0.0.0.0/1".to_owned()));
    interface.broken.set(None);
    own.teardown(&interface);
    assert!(interface.routed().is_empty());

    // Another program put its own route there in the meantime.
    for teardown in [false, true] {
        let (interface, mut own, old, _) = start();
        interface.unreadable.set(false);
        interface.replace_route("0.0.0.0/1", 77);
        if !teardown {
            apply_routes(&interface, BOTH, &old, &mut own).unwrap();
        }
        own.teardown(&interface);
        assert_eq!(interface.routed(), ["0.0.0.0/1"]);
    }
}

/// The default route of another program into the adapter can lose against the one of a physical
/// adapter. The halves of an exit route win against both.
#[test]
fn a_default_route_of_another_program_is_no_exit_route() {
    let interface = FakeInterface::default();
    let mut own = OwnRoutes::default();
    let defaults = ["0.0.0.0/0", "::/0"];
    for default in defaults {
        interface.set_route(&net(default), true).unwrap();
    }
    assert!(!own.has_exit_routes(&interface, BOTH));
    let exit = host_routes(&["0.0.0.0/0"], &["::/0"]);
    apply_routes(&interface, BOTH, &exit, &mut own).unwrap();
    for half in ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"] {
        assert!(interface.routed().contains(&half.to_owned()), "{half}");
    }
    assert!(own.has_exit_routes(&interface, BOTH));
    apply_routes(&interface, BOTH, &host_routes(&[], &[]), &mut own).unwrap();
    assert_eq!(interface.routed(), defaults, "not ours, so it stays");
}

#[test]
fn split_dns_is_a_rule_and_no_interface_resolver() {
    let mut dns_settings = settings(Fake::with_adapter(ADAPTER));
    let config = dns(
        &["tail1.ts.net", "corp.example"],
        &["ts.net", "corp.example"],
    );
    dns_settings
        .apply(&adapter(ADAPTER), &config, guids())
        .unwrap();
    let fake = &dns_settings.registry;
    assert_eq!(
        fake.rules(NRPT_LOCAL),
        [(
            "100.100.100.100".to_owned(),
            vec![".ts.net".to_owned(), ".corp.example".to_owned()]
        )]
    );
    assert!(fake.rules(NRPT_GROUP_POLICY).is_empty());
    assert!(!dns_settings.group_policy_changed);
    assert_eq!(interface_value(fake, "NameServer"), [None, None]);
    let search = string("tail1.ts.net,corp.example");
    assert_eq!(
        interface_value(fake, "SearchList"),
        [search.clone(), search]
    );
    for (name, value) in [
        ("EnableMulticast", 0),
        ("RegistrationEnabled", 0),
        ("DisableDynamicUpdate", 1),
        ("MaxNumberOfAddressesToRegister", 0),
    ] {
        let value = Some(Value::Dword(value));
        assert_eq!(
            interface_value(fake, name),
            [value.clone(), value],
            "{name}"
        );
    }
    assert_eq!(
        fake.get(&format!("{NETBT_INTERFACES}{ADAPTER}"), "NetbiosOptions"),
        Some(&Value::Dword(2))
    );
}

#[test]
fn a_primary_resolver_is_a_root_rule_and_the_interface_resolver() {
    let mut dns_settings = settings(Fake::with_adapter(ADAPTER));
    let mut guids = guids();
    let adapter = adapter(ADAPTER);
    let split = dns(&["corp.example"], &["ts.net"]);
    let primary = dns(&["corp.example"], &[crate::PRIMARY_RESOLVER_DOMAIN]);
    for _ in 0..2 {
        dns_settings.apply(&adapter, &primary, &mut guids).unwrap();
        let fake = &dns_settings.registry;
        assert_eq!(
            fake.rules(NRPT_LOCAL),
            [("100.100.100.100".to_owned(), vec![".".to_owned()])]
        );
        // The nameserver is IPv4 only.
        assert_eq!(
            interface_value(fake, "NameServer"),
            [string("100.100.100.100"), None]
        );

        dns_settings.apply(&adapter, &split, &mut guids).unwrap();
        let fake = &dns_settings.registry;
        assert_eq!(fake.rules(NRPT_LOCAL)[0].1, [".ts.net"]);
        assert_eq!(interface_value(fake, "NameServer"), [None, None]);
    }
}

// Go nrpt_windows.go:254-321: 50 domains per rule at most, and surplus rules go.
#[test]
fn many_domains_are_split_over_rules() {
    let mut dns_settings = settings(Fake::with_adapter(ADAPTER));
    let mut guids = guids();
    let adapter = adapter(ADAPTER);
    for (count, rules) in [(120, vec![50, 50, 20]), (50, vec![50]), (51, vec![50, 1])] {
        let mut config = dns(&[], &[]);
        config.match_domains = (0..count).map(|n| format!("d{n}.example")).collect();
        dns_settings.apply(&adapter, &config, &mut guids).unwrap();
        let written = dns_settings.registry.rules(NRPT_LOCAL);
        let sizes: Vec<usize> = written.iter().map(|(_, names)| names.len()).collect();
        assert_eq!(sizes, rules);
        let names: Vec<String> = written.into_iter().flat_map(|(_, names)| names).collect();
        let want: Vec<String> = config
            .match_domains
            .iter()
            .map(|d| format!(".{d}"))
            .collect();
        assert_eq!(names, want);
    }
}

#[test]
fn withdrawal_removes_the_rules_and_the_interface_settings() {
    let mut dns_settings = settings(Fake::with_adapter(ADAPTER));
    let adapter = adapter(ADAPTER);
    for config in [
        dns(&["corp.example"], &["ts.net"]),
        dns(&["corp.example"], &[crate::PRIMARY_RESOLVER_DOMAIN]),
    ] {
        dns_settings.apply(&adapter, &config, guids()).unwrap();
        dns_settings
            .apply(&adapter, &HostDns::default(), guids())
            .unwrap();
        let fake = &dns_settings.registry;
        assert!(fake.rules(NRPT_LOCAL).is_empty());
        assert!(fake.string_lists(NRPT_RULES_KEY).unwrap().is_empty());
        assert_eq!(interface_value(fake, "NameServer"), [None, None]);
        assert_eq!(interface_value(fake, "SearchList"), [None, None]);
    }
    // Also when the adapter, and so its keys, are gone.
    settings(Fake::default()).remove(&adapter).unwrap();
}

// Go nrpt_windows.go:81-150,191-234: with rules of someone else in the group policy table, Windows
// does not read the local one.
#[test]
fn rules_also_go_to_the_group_policy_table_while_others_use_it() {
    let mut fake = Fake::with_adapter(ADAPTER);
    let admin = format!(r"{NRPT_GROUP_POLICY}\{ADMIN_RULE}");
    fake.create(&admin);
    let mut dns_settings = settings(fake);
    let mut guids = guids();
    let adapter = adapter(ADAPTER);
    let config = dns(&[], &["ts.net"]);
    let count = |s: &DnsSettings<Fake>| s.registry.subkeys(NRPT_GROUP_POLICY).unwrap().len();

    // Twice: our own rule there is not someone else's.
    for _ in 0..2 {
        dns_settings.apply(&adapter, &config, &mut guids).unwrap();
        assert_eq!(count(&dns_settings), 2);
        assert_eq!(dns_settings.registry.rules(NRPT_LOCAL).len(), 1);
        assert!(core::mem::take(&mut dns_settings.group_policy_changed));
    }

    // A withdrawal leaves the administrator's rule.
    dns_settings.remove(&adapter).unwrap();
    assert_eq!(count(&dns_settings), 1);
    assert!(core::mem::take(&mut dns_settings.group_policy_changed));

    // When the administrator's rule goes, so does ours, and the empty table with it: it would
    // switch the local one off.
    dns_settings.apply(&adapter, &config, &mut guids).unwrap();
    assert!(dns_settings.registry.delete_key(&admin).unwrap());
    dns_settings.group_policy_changed = false;
    dns_settings.apply(&adapter, &config, &mut guids).unwrap();
    assert!(dns_settings.group_policy_changed);
    assert!(
        !dns_settings
            .registry
            .keys
            .contains_key(&NRPT_GROUP_POLICY.to_ascii_lowercase())
    );
    assert_eq!(dns_settings.registry.rules(NRPT_LOCAL).len(), 1);
}

// The next start after a crash. That the adapter is still there must not keep a rule: one for the
// root would block the name of the control server.
#[test]
fn clean_up_removes_every_rule_of_ours() {
    let mut fake = Fake::with_adapter(ADAPTER);
    for interfaces in [TCPIP4_INTERFACES, TCPIP6_INTERFACES, NETBT_INTERFACES] {
        fake.create(&format!("{interfaces}{OTHER_ADAPTER}"));
    }
    fake.create(&format!(r"{NRPT_LOCAL}\{ADMIN_RULE}"));
    let mut dns_settings = settings(fake);
    let mut guids = guids();
    for (guid, domain) in [
        (ADAPTER, crate::PRIMARY_RESOLVER_DOMAIN),
        (OTHER_ADAPTER, "five.example"),
    ] {
        dns_settings
            .apply(&adapter(guid), &dns(&[], &[domain]), &mut guids)
            .unwrap();
    }
    assert_eq!(dns_settings.registry.subkeys(NRPT_LOCAL).unwrap().len(), 3);

    assert!(dns_settings.clean_up().unwrap());
    assert_eq!(
        dns_settings.registry.subkeys(NRPT_LOCAL).unwrap(),
        [ADMIN_RULE.to_ascii_lowercase()]
    );
    assert!(!dns_settings.clean_up().unwrap(), "nothing is left");
}

// Go manager_windows.go:486-493.
#[test]
fn the_interface_is_quiet_even_when_dns_starts_withdrawn() {
    let mut dns_settings = settings(Fake::with_adapter(ADAPTER));
    dns_settings
        .apply(&adapter(ADAPTER), &HostDns::default(), guids())
        .unwrap();
    let fake = &dns_settings.registry;
    for (name, value) in [
        ("RegistrationEnabled", 0),
        ("DisableDynamicUpdate", 1),
        ("MaxNumberOfAddressesToRegister", 0),
    ] {
        let value = Some(Value::Dword(value));
        assert_eq!(interface_value(fake, name), [value.clone(), value]);
    }
    assert_eq!(
        fake.get(&format!("{NETBT_INTERFACES}{ADAPTER}"), "NetbiosOptions"),
        Some(&Value::Dword(2))
    );
}

// The list names keys to delete, so an entry that is not a GUID is ignored.
#[test]
fn a_rule_name_that_is_not_a_guid_is_never_deleted() {
    let evil = [
        r"..\Parameters",
        "",
        "x",
        r"{0C000000-0000-0000-0000-0000000000\C}",
    ];
    assert!(valid_guid(ADMIN_RULE));
    assert!(evil.iter().all(|name| !valid_guid(name)));
    let mut fake = Fake::with_adapter(ADAPTER);
    for name in evil {
        fake.create(&format!(r"{NRPT_LOCAL}\{name}"));
    }
    let list = Value::Strings(evil.map(str::to_owned).to_vec());
    fake.set(NRPT_RULES_KEY, true, ADAPTER, &list).unwrap();
    let keys = fake.keys.len();
    let mut dns_settings = settings(fake);
    dns_settings.remove(&adapter(ADAPTER)).unwrap();
    assert_eq!(dns_settings.registry.keys.len(), keys);
}

#[test]
fn a_hostile_domain_changes_nothing() {
    for evil in ["", ".", "a..b", "a,b", "a b", "x\0y", "x;y"] {
        for config in [dns(&[evil], &["ts.net"]), dns(&[], &["ts.net", evil])] {
            if evil == "." && config.search_domains.is_empty() {
                continue; // An explicit root is a primary resolver.
            }
            let fake = Fake::with_adapter(ADAPTER);
            let before = fake.keys.clone();
            let mut dns_settings = settings(fake);
            let result = dns_settings.apply(&adapter(ADAPTER), &config, guids());
            assert!(matches!(result, Err(HostNetError::Dns(_))), "{evil:?}");
            assert_eq!(dns_settings.registry.keys, before, "{evil:?}");
        }
    }
}

#[test]
fn a_failed_apply_leaves_no_rule() {
    let mut fake = Fake::with_adapter(ADAPTER);
    fake.broken = Some(format!("{TCPIP4_INTERFACES}{ADAPTER}"));
    let mut dns_settings = settings(fake);
    let result = dns_settings.apply(&adapter(ADAPTER), &dns(&[], &["ts.net"]), guids());
    assert!(matches!(result, Err(HostNetError::Dns(_))));
    assert!(dns_settings.registry.rules(NRPT_LOCAL).is_empty());
    assert!(
        dns_settings
            .registry
            .string_lists(NRPT_RULES_KEY)
            .unwrap()
            .is_empty()
    );
}

/// The caller applies the DNS settings again when this answer changes, so it must change with the
/// route of an IPv6 nameserver, too.
#[test]
fn the_reachable_dns_follows_the_routes() {
    let v4 = "100.100.100.100".parse().unwrap();
    let v6 = "fd7a:115c:a1e0::53".parse().unwrap();
    let mut config = dns(&["corp.example"], &[crate::PRIMARY_RESOLVER_DOMAIN]);
    config.nameservers = vec![v4, v6];
    let interface = FakeInterface::default();
    let now = |have, has_v6| reachable_dns(&interface, have, &config, has_v6).nameservers;

    interface
        .set_route(&net("100.100.100.100/32"), true)
        .unwrap();
    assert_eq!(now(BOTH, true), [v4], "no IPv6 route yet");
    interface
        .set_route(&net("fd7a:115c:a1e0::53/128"), true)
        .unwrap();
    assert_eq!(now(BOTH, true), [v4, v6]);
    assert_eq!(now(BOTH, false), [v4], "no IPv6 address");
    let v4_only = Families {
        v4: true,
        v6: false,
    };
    assert_eq!(now(v4_only, true), [v4], "IPv6 is off on the adapter");

    // The apply refuses this config, so it must not look like the one in place.
    interface
        .set_route(&net("100.100.100.100/32"), false)
        .unwrap();
    assert!(now(BOTH, true).is_empty());
}

// Go net/dns/manager_windows.go:371-455: IPv6 nameservers go to the IPv6 adapter key and NRPT
// when the adapter has a tailnet IPv6 address, and are dropped otherwise.
#[test]
fn ipv6_nameservers_go_to_the_ipv6_interface_and_nrpt() {
    let mut config = dns(&["corp.example"], &[crate::PRIMARY_RESOLVER_DOMAIN]);
    config
        .nameservers
        .push("fd7a:115c:a1e0::53".parse().unwrap());
    let adapter = adapter(ADAPTER);

    // Without a tailnet IPv6 address, fd7a:115c:a1e0::53 is dropped.
    let interface = FakeInterface::default();
    interface
        .set_route(&net("100.100.100.100/32"), true)
        .unwrap();
    let mut dns_settings = settings(Fake::with_adapter(ADAPTER));
    apply_dns(
        &mut dns_settings,
        &interface,
        &adapter,
        &config,
        false,
        guids(),
    )
    .unwrap();
    assert_eq!(
        dns_settings.registry.rules(NRPT_LOCAL),
        [("100.100.100.100".to_owned(), vec![".".to_owned()])]
    );
    assert_eq!(
        interface_value(&dns_settings.registry, "NameServer"),
        [string("100.100.100.100"), None]
    );

    // With a tailnet IPv6 address but no IPv6 route to the nameserver, the unreachable IPv6
    // nameserver is dropped while working IPv4 DNS stays in place.
    apply_dns(
        &mut dns_settings,
        &interface,
        &adapter,
        &config,
        true,
        guids(),
    )
    .unwrap();
    assert_eq!(
        dns_settings.registry.rules(NRPT_LOCAL),
        [("100.100.100.100".to_owned(), vec![".".to_owned()])]
    );
    assert_eq!(
        interface_value(&dns_settings.registry, "NameServer"),
        [string("100.100.100.100"), None]
    );

    // An IPv6-only nameserver config with no IPv6 route is refused and cleans up.
    let v6_only_dns = HostDns {
        nameservers: vec!["fd7a:115c:a1e0::53".parse().unwrap()],
        ..config.clone()
    };
    apply_dns(
        &mut dns_settings,
        &interface,
        &adapter,
        &v6_only_dns,
        true,
        guids(),
    )
    .unwrap_err();
    assert!(dns_settings.registry.rules(NRPT_LOCAL).is_empty());
    assert_eq!(
        interface_value(&dns_settings.registry, "NameServer"),
        [None, None]
    );

    // With both routes and a tailnet IPv6 address, v4 goes to Tcpip and v6 goes to Tcpip6.
    interface
        .set_route(&net("fd7a:115c:a1e0::53/128"), true)
        .unwrap();
    apply_dns(
        &mut dns_settings,
        &interface,
        &adapter,
        &config,
        true,
        guids(),
    )
    .unwrap();
    assert_eq!(
        dns_settings.registry.rules(NRPT_LOCAL),
        [(
            "100.100.100.100;fd7a:115c:a1e0::53".to_owned(),
            vec![".".to_owned()]
        )]
    );
    assert_eq!(
        interface_value(&dns_settings.registry, "NameServer"),
        [string("100.100.100.100"), string("fd7a:115c:a1e0::53")]
    );

    // Split DNS clears both interface NameServer values while keeping both in NRPT.
    let mut split = dns(&["corp.example"], &["ts.net"]);
    split
        .nameservers
        .push("fd7a:115c:a1e0::53".parse().unwrap());
    apply_dns(
        &mut dns_settings,
        &interface,
        &adapter,
        &split,
        true,
        guids(),
    )
    .unwrap();
    assert_eq!(
        dns_settings.registry.rules(NRPT_LOCAL),
        [(
            "100.100.100.100;fd7a:115c:a1e0::53".to_owned(),
            vec![".ts.net".to_owned()]
        )]
    );
    assert_eq!(
        interface_value(&dns_settings.registry, "NameServer"),
        [None, None]
    );
}

#[test]
fn apply_routes_tracks_whether_an_ipv6_address_is_installed() {
    let interface = FakeInterface::default();
    let mut own = OwnRoutes::default();
    assert!(!own.has_v6_address());

    apply_routes(
        &interface,
        BOTH,
        &host_routes(&["100.64.0.9/32"], &["fd7a:115c:a1e0::9/128"]),
        &mut own,
    )
    .unwrap();
    assert!(own.has_v6_address());

    let v4_only = HostRoutes {
        self_v6: None,
        ..host_routes(&["100.64.0.9/32"], &[])
    };
    apply_routes(&interface, BOTH, &v4_only, &mut own).unwrap();
    assert!(!own.has_v6_address());

    apply_routes(
        &interface,
        BOTH,
        &host_routes(&["100.64.0.9/32"], &["fd7a:115c:a1e0::9/128"]),
        &mut own,
    )
    .unwrap();
    assert!(own.has_v6_address());
    own.teardown(&interface);
    assert!(!own.has_v6_address());
}

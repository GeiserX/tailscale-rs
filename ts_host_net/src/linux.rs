//! Linux implementation of [`HostNet`].
//!
//! Shells out to the `ip(8)` (iproute2) binary for routing and
//! `resolvectl(1)` (systemd-resolved) for DNS. No new crate dependencies: pure
//! `std`. All argv construction is factored into pure free functions
//! ([`route_replace_argv`], [`route_del_argv`], [`resolvectl_dns_argv`],
//! [`resolvectl_domain_argv`], [`resolvectl_revert_argv`]) so they can be
//! unit-tested without root and on any platform. `/0` split-default expansion lives in
//! the crate root ([`crate::expand_routes`], [`crate::expand_routes_v6`]) so macOS
//! and Linux cannot drift.
//!
//! Routes support both IPv4 (`-4`) and IPv6 (`-6`, skipped when IPv6 is disabled on the
//! TUN interface, matching Go v1.106.0 `wgengine/router/osrouter/router_linux.go:972-996,1198`).
//! DNS remains IPv4-only.

// The pure argv builders below are consumed by the Linux-gated `imp` module
// and by the (unconditional) unit tests. On non-Linux targets only the tests
// use them, so suppress the spurious dead-code lint there.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use core::net::Ipv4Addr;

use ipnet::IpNet;

#[cfg(any(target_os = "linux", target_os = "macos", test))]
use crate::{HostNetError, HostRoutes, expand_all_routes, valid_if_name};

/// Family flag for `ip(8)` (Go v1.106.0 `wgengine/router/osrouter/router_linux.go:1344-1349`).
fn dash_fam(net: &IpNet) -> &'static str {
    match net {
        IpNet::V4(_) => "-4",
        IpNet::V6(_) => "-6",
    }
}

/// Build the argv for `ip` to idempotently install `net` via `if_name`.
///
/// `route replace` converges: re-applying an existing route succeeds rather
/// than erroring on a duplicate, so apply is naturally idempotent.
pub(crate) fn route_replace_argv(if_name: &str, net: &IpNet) -> Vec<String> {
    vec![
        dash_fam(net).to_owned(),
        "route".to_owned(),
        "replace".to_owned(),
        net.to_string(),
        "dev".to_owned(),
        if_name.to_owned(),
    ]
}

/// Build the argv for `ip` to delete the `net` route via `if_name`.
pub(crate) fn route_del_argv(if_name: &str, net: &IpNet) -> Vec<String> {
    vec![
        dash_fam(net).to_owned(),
        "route".to_owned(),
        "del".to_owned(),
        net.to_string(),
        "dev".to_owned(),
        if_name.to_owned(),
    ]
}

/// Like Go v1.106.0 wgengine/router/osrouter/router_linux.go:1321-1361,
/// verify the exact route after a failed delete. Only a successful empty
/// lookup proves it is already gone. Preserve the delete error otherwise.
#[cfg(any(target_os = "linux", test))]
fn delete_route(
    if_name: &str,
    net: &IpNet,
    run: impl FnOnce(&[String]) -> Result<(), HostNetError>,
    show: impl FnOnce(&[String]) -> Result<Vec<u8>, HostNetError>,
) -> Result<(), HostNetError> {
    let mut argv = route_del_argv(if_name, net);
    if let Err(error) = run(&argv) {
        argv[2] = "show".to_owned();
        if !matches!(show(&argv), Ok(output) if output.is_empty()) {
            return Err(error);
        }
    }
    Ok(())
}

/// Whether the Linux kernel has IPv6 enabled on `if_name`.
///
/// Ports Go v1.106.0 `wgengine/router/osrouter/router_linux.go:972-996` (`interfaceV6UsableForTun`).
/// `if_name` has already passed [`valid_if_name`] (ASCII alphanumeric only, no path separators).
#[cfg(target_os = "linux")]
fn interface_v6_usable(if_name: &str) -> bool {
    if !valid_if_name(if_name) {
        return false;
    }
    let path = format!("/proc/sys/net/ipv6/conf/{if_name}/disable_ipv6");
    match std::fs::read_to_string(&path) {
        Ok(contents) => !matches!(contents.trim(), "1" | "true" | "TRUE" | "True"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

/// Build the argv for `resolvectl dns <if_name> <ns...>`.
pub(crate) fn resolvectl_dns_argv(if_name: &str, ns: &[Ipv4Addr]) -> Vec<String> {
    let mut argv = vec!["dns".to_owned(), if_name.to_owned()];
    argv.extend(ns.iter().map(Ipv4Addr::to_string));
    argv
}

/// Build the argv for `resolvectl domain <if_name> <dom...>`.
///
/// Each domain is installed without a `~`, so it is both a search domain and a
/// routing domain. Bare names such as `myhost` keep expanding to the tailnet
/// suffix. [`HostDns::match_domains`](crate::HostDns::match_domains) merges
/// search domains and split-DNS suffixes, so this layer cannot mark only the
/// split-DNS suffixes routing-only (Go `net/dns/resolved.go:298-321`).
pub(crate) fn resolvectl_domain_argv(if_name: &str, domains: &[String]) -> Vec<String> {
    let mut argv = vec!["domain".to_owned(), if_name.to_owned()];
    argv.extend(domains.iter().cloned());
    argv
}

/// Build the argv for `resolvectl revert <if_name>` (DNS teardown).
pub(crate) fn resolvectl_revert_argv(if_name: &str) -> Vec<String> {
    vec!["revert".to_owned(), if_name.to_owned()]
}

/// Route state shared by Linux and macOS. Only the command runners differ.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
#[derive(Default)]
pub(crate) struct InstalledRoutes {
    if_name: String,
    prefixes: Vec<IpNet>,
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
impl InstalledRoutes {
    /// As in Go wgengine/router/osrouter/router_linux.go:1869-1920, add
    /// before deleting and forget a prefix only after a successful delete.
    pub(crate) fn apply(
        &mut self,
        routes: &HostRoutes,
        include_v6: bool,
        mut add: impl FnMut(&str, &IpNet) -> Result<(), HostNetError>,
        delete: impl FnMut(&str, &IpNet) -> Result<(), HostNetError>,
    ) -> Result<(), HostNetError> {
        if !valid_if_name(&routes.if_name) {
            return Err(HostNetError::Route(format!(
                "invalid interface name: {:?}",
                routes.if_name
            )));
        }
        // The actor owns one device. Never retry cleanup on a different one.
        if !self.prefixes.is_empty() && self.if_name != routes.if_name {
            return Err(HostNetError::Route(format!(
                "route interface changed from {} to {}",
                self.if_name, routes.if_name
            )));
        }
        self.if_name.clone_from(&routes.if_name);
        let desired = expand_all_routes(routes, include_v6);
        let mut added = Vec::new();
        for net in &desired {
            if self.prefixes.contains(net) || added.contains(net) {
                continue;
            }
            if let Err(e) = add(&self.if_name, net) {
                // HostNet requires rollback of this call's additions. Keep
                // failed rollbacks alongside the untouched old routes.
                Self::remove_except(&self.if_name, &mut added, &[], delete);
                self.prefixes.extend(added);
                return Err(e);
            }
            added.push(*net);
        }

        Self::remove_except(&self.if_name, &mut self.prefixes, &desired, delete);
        self.prefixes.extend(added);
        Ok(())
    }

    fn remove_except(
        if_name: &str,
        installed: &mut Vec<IpNet>,
        desired: &[IpNet],
        mut delete: impl FnMut(&str, &IpNet) -> Result<(), HostNetError>,
    ) {
        // Keep cleanup best-effort. Returning an apply error would drop the
        // TUN actor's guard, preventing retries on subsequent updates.
        installed.retain(|net| {
            if desired.contains(net) {
                return true;
            }
            if let Err(e) = delete(if_name, net) {
                tracing::warn!(%if_name, %net, error = %e, "failed to delete host route");
                return true;
            }
            false
        });
    }

    pub(crate) fn teardown(
        &mut self,
        delete: impl FnMut(&str, &IpNet) -> Result<(), HostNetError>,
    ) {
        Self::remove_except(&self.if_name, &mut self.prefixes, &[], delete);
    }
}

#[cfg(any(target_os = "linux", test))]
mod imp {
    use std::process::Command;

    use super::{
        InstalledRoutes, delete_route, resolvectl_dns_argv, resolvectl_domain_argv,
        resolvectl_revert_argv, route_replace_argv,
    };
    use crate::{HostDns, HostNet, HostNetError, HostRoutes, valid_dns_name, valid_if_name};

    /// `ip(8)` binary (iproute2).
    const IP_BIN: &str = "ip";
    /// `resolvectl(1)` binary (systemd-resolved).
    const RESOLVECTL_BIN: &str = "resolvectl";

    /// Linux host-networking implementation.
    ///
    /// Tracks exactly what it installed so [`HostNet::teardown`] (and
    /// rollback-on-partial-failure) reverses precisely that and nothing else.
    pub(crate) struct LinuxHostNet {
        /// Expanded route prefixes currently installed in the host FIB.
        installed_routes: InstalledRoutes,
        /// Interface a `resolvectl` DNS config was applied to, if any.
        dns_if: Option<String>,
    }

    impl LinuxHostNet {
        /// Construct an empty instance that has installed nothing yet.
        pub(crate) fn new() -> Self {
            Self {
                installed_routes: InstalledRoutes::default(),
                dns_if: None,
            }
        }

        pub(super) fn apply_dns_with(
            &mut self,
            dns: &HostDns,
            mut run: impl FnMut(&[String]) -> Result<(), HostNetError>,
        ) -> Result<(), HostNetError> {
            // Go net/dns/manager.go:375-379. This backend only supports split DNS.
            if dns.nameservers.is_empty() || dns.match_domains.is_empty() {
                return self.clear_dns(run);
            }
            if let Some(iface) = &self.dns_if
                && iface != &dns.if_name
            {
                return Err(HostNetError::Dns("DNS interface changed".into()));
            }
            if !valid_if_name(&dns.if_name) {
                return Err(HostNetError::Dns(format!(
                    "invalid interface name: {:?}",
                    dns.if_name
                )));
            }
            // Validate every control-supplied domain before it reaches the
            // resolvectl argv: reject `~.` (the "route all DNS here" wildcard),
            // leading `-` (option injection), and any non-DNS-name character.
            for d in &dns.match_domains {
                if !valid_dns_name(d) {
                    return Err(HostNetError::Dns(format!("invalid match domain: {d:?}")));
                }
            }
            // Go net/dns/resolved.go:298-321,347. Restrict the link before
            // installing a server so it cannot briefly become a default.
            let iface = &dns.if_name;
            match run(&["default-route".into(), iface.clone(), "false".into()]) {
                Ok(()) => {}
                // systemd before 240 has no DefaultRoute setting, so there is
                // nothing to restrict. Go ignores only that case too
                // (net/dns/resolved.go:347-356, "unknown method").
                Err(HostNetError::Dns(msg)) if is_unknown_verb(&msg) => {
                    tracing::debug!("resolvectl has no default-route verb; skipping");
                }
                Err(e) => return Err(e),
            }
            self.dns_if = Some(iface.clone());
            if let Err(error) = run(&resolvectl_domain_argv(iface, &dns.match_domains))
                .and_then(|()| run(&resolvectl_dns_argv(iface, &dns.nameservers)))
            {
                if let Err(e) = self.clear_dns(run) {
                    tracing::warn!(error = %e, "failed to roll back link DNS");
                }
                return Err(error);
            }
            Ok(())
        }

        fn clear_dns(
            &mut self,
            mut run: impl FnMut(&[String]) -> Result<(), HostNetError>,
        ) -> Result<(), HostNetError> {
            if let Some(iface) = &self.dns_if {
                run(&resolvectl_revert_argv(iface))?;
                self.dns_if = None;
            }
            Ok(())
        }
    }

    /// Run `ip` with `argv`, returning `Err(Route)` on non-zero exit.
    fn run_ip(argv: &[String]) -> Result<(), HostNetError> {
        let status = Command::new(IP_BIN).args(argv).status()?;
        if status.success() {
            Ok(())
        } else {
            Err(HostNetError::Route(format!(
                "{IP_BIN} {} exited with {status}",
                argv.join(" ")
            )))
        }
    }

    fn delete_ip_route(if_name: &str, net: &ipnet::IpNet) -> Result<(), HostNetError> {
        delete_route(if_name, net, run_ip, |argv| {
            let output = Command::new(IP_BIN).args(argv).output()?;
            if !output.status.success() {
                return Err(HostNetError::Route(format!(
                    "{IP_BIN} {} exited with {}",
                    argv.join(" "),
                    output.status
                )));
            }
            Ok(output.stdout)
        })
    }

    fn run_resolvectl(argv: &[String]) -> Result<(), HostNetError> {
        let output = Command::new(RESOLVECTL_BIN).args(argv).output()?;
        if output.status.success() {
            Ok(())
        } else {
            Err(HostNetError::Dns(format!(
                "{RESOLVECTL_BIN} {} exited with {}: {}",
                argv.join(" "),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    }

    /// Whether a failed resolvectl call means the verb itself is unknown, as
    /// on systemd releases older than 240 for `default-route`.
    fn is_unknown_verb(msg: &str) -> bool {
        msg.contains("Unknown operation") || msg.contains("Unknown command verb")
    }

    impl HostNet for LinuxHostNet {
        fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError> {
            #[cfg(target_os = "linux")]
            let include_v6 = super::interface_v6_usable(&routes.if_name);
            #[cfg(not(target_os = "linux"))]
            let include_v6 = true;
            self.installed_routes.apply(
                routes,
                include_v6,
                |iface, net| run_ip(&route_replace_argv(iface, net)),
                delete_ip_route,
            )
        }

        fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
            self.apply_dns_with(dns, run_resolvectl)
        }

        fn teardown(&mut self) {
            self.installed_routes.teardown(delete_ip_route);

            if let Err(e) = self.clear_dns(run_resolvectl) {
                tracing::debug!(error = %e, "ignoring resolvectl revert failure");
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) use imp::LinuxHostNet;

#[cfg(test)]
mod tests {
    use super::*;

    use crate::HostDns;
    use imp::LinuxHostNet;

    fn scoped_dns() -> HostDns {
        HostDns {
            if_name: "tun0".into(),
            nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
            match_domains: vec!["corp.example".into()],
        }
    }

    // Go net/dns/resolved.go:298-330,347. Scope the link before making
    // its resolver available, so even a partial install cannot be global.
    // The domain stays a search domain: no `~`, so bare names still expand.
    #[test]
    fn split_dns_is_never_the_default() {
        let mut host = LinuxHostNet::new();
        let mut calls = Vec::new();
        host.apply_dns_with(&scoped_dns(), |args| {
            calls.push(args.join(" "));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            calls,
            [
                "default-route tun0 false",
                "domain tun0 corp.example",
                "dns tun0 100.100.100.100"
            ]
        );
    }

    // Go net/dns/manager.go:375-379. The empty config itself need not name a link.
    #[test]
    fn empty_dns_reverts_only_the_owned_link_once() {
        check_withdrawal(HostDns::default());
    }

    #[test]
    fn empty_scope_with_nameservers_withdraws_dns() {
        check_withdrawal(HostDns {
            match_domains: vec![],
            ..scoped_dns()
        });
    }

    fn check_withdrawal(empty: HostDns) {
        let mut host = LinuxHostNet::new();
        host.apply_dns_with(&scoped_dns(), |_| Ok(())).unwrap();
        let mut calls = Vec::new();
        for _ in 0..2 {
            host.apply_dns_with(&empty, |args| {
                calls.push(args.join(" "));
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(calls, ["revert tun0"]);
    }

    #[test]
    fn cannot_lose_track_of_the_installed_link() {
        let mut host = LinuxHostNet::new();
        host.apply_dns_with(&scoped_dns(), |_| Ok(())).unwrap();
        let other = HostDns {
            if_name: "tun1".into(),
            ..scoped_dns()
        };
        let mut calls = Vec::new();
        let result = host.apply_dns_with(&other, |args| {
            calls.push(args.join(" "));
            Ok(())
        });
        assert!(result.is_err());
        assert!(calls.is_empty());
        host.apply_dns_with(&HostDns::default(), |args| {
            calls.push(args.join(" "));
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, ["revert tun0"]);
    }

    #[test]
    fn invalid_scope_cannot_change_link_settings() {
        let mut host = LinuxHostNet::new();
        let mut dns = scoped_dns();
        dns.match_domains.push("~.".into());
        let result = host.apply_dns_with(&dns, |_| panic!("invalid domain reached resolvectl"));
        assert!(matches!(result, Err(HostNetError::Dns(_))));
    }

    #[test]
    fn missing_resolvectl_is_an_error() {
        let mut host = LinuxHostNet::new();
        let result = host.apply_dns_with(&scoped_dns(), |_| {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound).into())
        });
        assert!(
            matches!(result, Err(HostNetError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound)
        );
        host.apply_dns_with(&HostDns::default(), |_| panic!("nothing installed"))
            .unwrap();
    }

    #[test]
    fn missing_default_route_verb_still_installs_split_dns() {
        // systemd < 240 lacks DefaultRoute; Go ignores only that failure
        // (net/dns/resolved.go:347-356).
        let mut host = LinuxHostNet::new();
        let mut calls = Vec::new();
        host.apply_dns_with(&scoped_dns(), |args| {
            calls.push(args[0].clone());
            if args[0] == "default-route" {
                return Err(HostNetError::Dns(
                    "resolvectl default-route tun0 false exited with 1: Unknown operation default-route".into(),
                ));
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, ["default-route", "domain", "dns"]);
        let mut reverted = Vec::new();
        host.apply_dns_with(&HostDns::default(), |args| {
            reverted.push(args[0].clone());
            Ok(())
        })
        .unwrap();
        assert_eq!(reverted, ["revert"]);
    }

    #[test]
    fn other_default_route_failure_installs_nothing() {
        let mut host = LinuxHostNet::new();
        let mut calls = Vec::new();
        let result = host.apply_dns_with(&scoped_dns(), |args| {
            calls.push(args[0].clone());
            Err(HostNetError::Dns(
                "Failed to set default route: Access denied".into(),
            ))
        });
        assert!(result.is_err());
        assert_eq!(calls, ["default-route"]);
        host.apply_dns_with(&HostDns::default(), |_| panic!("nothing installed"))
            .unwrap();
    }

    #[test]
    fn failed_nameserver_install_reverts_scope_once() {
        let mut host = LinuxHostNet::new();
        let mut calls = Vec::new();
        let result = host.apply_dns_with(&scoped_dns(), |args| {
            calls.push(args[0].clone());
            if args[0] == "dns" {
                return Err(HostNetError::Dns("failed".into()));
            }
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(calls, ["default-route", "domain", "dns", "revert"]);
        host.apply_dns_with(&HostDns::default(), |_| panic!("already reverted"))
            .unwrap();
    }

    #[test]
    fn failed_dns_step_rolls_back_and_retries_failed_revert() {
        let mut host = LinuxHostNet::new();
        let mut calls = Vec::new();
        let result = host.apply_dns_with(&scoped_dns(), |args| {
            calls.push(args.join(" "));
            match args[0].as_str() {
                "domain" | "revert" => Err(HostNetError::Dns(args[0].clone())),
                _ => Ok(()),
            }
        });
        assert!(matches!(result, Err(HostNetError::Dns(msg)) if msg == "domain"));
        assert_eq!(calls.last().unwrap(), "revert tun0");
        calls.clear();
        host.apply_dns_with(&HostDns::default(), |args| {
            calls.push(args.join(" "));
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, ["revert tun0"]);
    }

    fn routes(routed: Vec<ipnet::Ipv4Net>) -> HostRoutes {
        HostRoutes {
            if_name: "tun0".to_owned(),
            routed,
            ..HostRoutes::default()
        }
    }

    #[test]
    fn adds_before_deleting_and_retries_only_failed_deletes() {
        use std::cell::RefCell;

        let old: IpNet = "192.0.2.1/32".parse().unwrap();
        let other: IpNet = "192.0.2.2/32".parse().unwrap();
        let new_v4: ipnet::Ipv4Net = "192.0.2.0/24".parse().unwrap();
        let new: IpNet = IpNet::V4(new_v4);
        let mut installed = InstalledRoutes {
            if_name: "tun0".to_owned(),
            prefixes: vec![old, other],
        };
        let desired = routes(vec![new_v4, new_v4]);
        let calls = RefCell::new(Vec::new());
        installed
            .apply(
                &desired,
                true,
                |_, net| {
                    calls.borrow_mut().push(("add", *net));
                    Ok(())
                },
                |_, net| {
                    calls.borrow_mut().push(("del", *net));
                    if *net == old {
                        return Err(HostNetError::Route("busy".into()));
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(
            calls.into_inner(),
            [("add", new), ("del", old), ("del", other)]
        );

        let mut retried = Vec::new();
        installed
            .apply(
                &desired,
                true,
                |_, _| panic!("replacement already installed"),
                |iface, net| {
                    assert_eq!(iface, "tun0");
                    retried.push(*net);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(retried, [old]);
        assert_eq!(installed.prefixes, [new]);
    }

    #[test]
    fn failed_add_preserves_old_routes_and_failed_rollback_for_teardown() {
        let old: IpNet = "192.0.2.1/32".parse().unwrap();
        let low: IpNet = "0.0.0.0/1".parse().unwrap();
        let high: IpNet = "128.0.0.0/1".parse().unwrap();
        let mut installed = InstalledRoutes {
            if_name: "tun0".to_owned(),
            prefixes: vec![old],
        };
        let mut removed = Vec::new();
        let result = installed.apply(
            &routes(vec!["0.0.0.0/0".parse().unwrap()]),
            true,
            |_, net| {
                if *net == high {
                    return Err(HostNetError::Route("add failed".into()));
                }
                Ok(())
            },
            |_, net| {
                removed.push(*net);
                Err(HostNetError::Route("rollback failed".into()))
            },
        );
        assert!(matches!(result, Err(HostNetError::Route(e)) if e == "add failed"));
        assert_eq!(removed, [low]);

        installed.teardown(|iface, net| {
            assert_eq!(iface, "tun0");
            if *net == low {
                return Err(HostNetError::Route("still busy".into()));
            }
            removed.push(*net);
            Ok(())
        });
        assert_eq!(removed, [low, old]);
        assert_eq!(installed.prefixes, [low]);
        installed.teardown(|_, net| {
            removed.push(*net);
            Ok(())
        });
        assert_eq!(removed, [low, old, low]);
        assert!(installed.prefixes.is_empty());
    }

    #[test]
    fn externally_removed_route_can_be_installed_again() {
        let net_v4: ipnet::Ipv4Net = "192.0.2.0/24".parse().unwrap();
        let net: IpNet = IpNet::V4(net_v4);
        let mut installed = InstalledRoutes {
            if_name: "tun0".into(),
            prefixes: vec![net],
        };
        installed
            .apply(
                &routes(vec![]),
                true,
                |_, _| unreachable!(),
                |iface, prefix| {
                    delete_route(
                        iface,
                        prefix,
                        |args| {
                            assert_eq!(args, route_del_argv("tun0", &net));
                            Err(HostNetError::Route("gone".into()))
                        },
                        |args| {
                            assert_eq!(
                                args,
                                ["-4", "route", "show", "192.0.2.0/24", "dev", "tun0"]
                            );
                            Ok(vec![])
                        },
                    )
                },
            )
            .unwrap();
        assert!(installed.prefixes.is_empty());
        let mut added = Vec::new();
        installed
            .apply(
                &routes(vec![net_v4]),
                true,
                |_, prefix| {
                    added.push(*prefix);
                    Ok(())
                },
                |_, _| unreachable!(),
            )
            .unwrap();
        assert_eq!(added, [net]);
    }

    #[test]
    fn only_confirmed_absence_overrides_a_delete_failure() {
        let net: IpNet = "192.0.2.0/24".parse().unwrap();
        for result in [
            Ok(b"192.0.2.0/24 dev tun0".to_vec()),
            Err(HostNetError::Route("lookup failed".into())),
        ] {
            let error = delete_route(
                "tun0",
                &net,
                |_| Err(HostNetError::Route("busy".into())),
                |_| result,
            )
            .unwrap_err();
            assert!(matches!(error, HostNetError::Route(msg) if msg == "busy"));
        }
        delete_route(
            "tun0",
            &net,
            |_| Ok(()),
            |_| panic!("successful deletion needs no query"),
        )
        .unwrap();
    }

    #[test]
    fn route_replace_argv_exact() {
        let net: IpNet = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_replace_argv("tailscale0", &net),
            vec![
                "-4",
                "route",
                "replace",
                "100.64.0.0/10",
                "dev",
                "tailscale0"
            ]
        );
        let net6: IpNet = "::/1".parse().unwrap();
        assert_eq!(
            route_replace_argv("tailscale0", &net6),
            vec!["-6", "route", "replace", "::/1", "dev", "tailscale0"]
        );
    }

    #[test]
    fn route_del_argv_exact() {
        let net: IpNet = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_del_argv("tailscale0", &net),
            vec!["-4", "route", "del", "100.64.0.0/10", "dev", "tailscale0"]
        );
        let net6: IpNet = "8000::/1".parse().unwrap();
        assert_eq!(
            route_del_argv("tailscale0", &net6),
            vec!["-6", "route", "del", "8000::/1", "dev", "tailscale0"]
        );
    }

    #[test]
    fn installed_routes_applies_and_tears_down_v6_and_skips_when_unavailable() {
        let desired = HostRoutes {
            if_name: "tun0".to_owned(),
            routed: vec!["0.0.0.0/0".parse().unwrap()],
            routed_v6: vec!["::/0".parse().unwrap()],
            ..HostRoutes::default()
        };

        // When IPv6 is unavailable (e.g. disable_ipv6=1 on Linux), only v4 routes are installed.
        let mut no_v6 = InstalledRoutes::default();
        let mut added = Vec::new();
        no_v6
            .apply(
                &desired,
                false,
                |_, net| {
                    added.push(*net);
                    Ok(())
                },
                |_, _| Ok(()),
            )
            .unwrap();
        assert_eq!(
            added,
            vec![
                "0.0.0.0/1".parse::<IpNet>().unwrap(),
                "128.0.0.0/1".parse::<IpNet>().unwrap(),
            ]
        );

        // When IPv6 is available, both v4 and v6 split-default pairs are installed and unchanged
        // re-applies produce zero churn.
        let mut with_v6 = InstalledRoutes::default();
        let mut added = Vec::new();
        with_v6
            .apply(
                &desired,
                true,
                |_, net| {
                    added.push(*net);
                    Ok(())
                },
                |_, _| Ok(()),
            )
            .unwrap();
        assert_eq!(
            added,
            vec![
                "0.0.0.0/1".parse::<IpNet>().unwrap(),
                "128.0.0.0/1".parse::<IpNet>().unwrap(),
                "::/1".parse::<IpNet>().unwrap(),
                "8000::/1".parse::<IpNet>().unwrap(),
            ]
        );

        with_v6
            .apply(
                &desired,
                true,
                |_, _| panic!("unchanged apply must not add routes"),
                |_, _| panic!("unchanged apply must not delete routes"),
            )
            .unwrap();
    }

    #[test]
    fn resolvectl_dns_argv_exact() {
        let ns = [Ipv4Addr::new(100, 100, 100, 100), Ipv4Addr::new(8, 8, 8, 8)];
        assert_eq!(
            resolvectl_dns_argv("tailscale0", &ns),
            vec!["dns", "tailscale0", "100.100.100.100", "8.8.8.8"]
        );
    }

    #[test]
    fn resolvectl_domain_argv_exact() {
        let domains = ["ts.net".to_owned(), "example.com".to_owned()];
        assert_eq!(
            resolvectl_domain_argv("tailscale0", &domains),
            vec!["domain", "tailscale0", "ts.net", "example.com"]
        );
    }

    #[test]
    fn resolvectl_revert_argv_exact() {
        assert_eq!(
            resolvectl_revert_argv("tailscale0"),
            vec!["revert", "tailscale0"]
        );
    }
}

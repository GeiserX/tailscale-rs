//! Linux implementation of [`HostNet`].
//!
//! Shells out to the `ip(8)` (iproute2) binary for routing and, when present,
//! `resolvectl(1)` (systemd-resolved) for DNS. No new crate dependencies: pure
//! `std`. All argv construction is factored into pure free functions
//! ([`route_replace_argv`], [`route_del_argv`], [`resolvectl_dns_argv`],
//! [`resolvectl_domain_argv`], [`resolvectl_revert_argv`]) so they can be
//! unit-tested without root and on any platform (they carry no `cfg` gate); only
//! the `Command`-using glue is Linux-gated. `/0` split-default expansion lives in
//! the crate root ([`crate::expand_routes`]) so macOS and Linux cannot drift.
//!
//! IPv4-only by construction: every `ip` invocation forces `-4` and the types
//! carry no IPv6 fields, so a v6 route can never be emitted.

// The pure argv builders below are consumed by the Linux-gated `imp` module
// and by the (unconditional) unit tests. On non-Linux targets only the tests
// use them, so suppress the spurious dead-code lint there.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use core::net::Ipv4Addr;

use ipnet::Ipv4Net;

#[cfg(any(target_os = "linux", target_os = "macos", test))]
use crate::{HostNetError, HostRoutes, expand_routes, valid_if_name};

/// Build the argv for `ip` to idempotently install `net` via `if_name`.
///
/// `route replace` converges: re-applying an existing route succeeds rather
/// than erroring on a duplicate, so apply is naturally idempotent.
pub(crate) fn route_replace_argv(if_name: &str, net: &Ipv4Net) -> Vec<String> {
    vec![
        "-4".to_owned(),
        "route".to_owned(),
        "replace".to_owned(),
        net.to_string(),
        "dev".to_owned(),
        if_name.to_owned(),
    ]
}

/// Build the argv for `ip` to delete the `net` route via `if_name`.
pub(crate) fn route_del_argv(if_name: &str, net: &Ipv4Net) -> Vec<String> {
    vec![
        "-4".to_owned(),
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
    net: &Ipv4Net,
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

/// Build the argv for `resolvectl dns <if_name> <ns...>`.
pub(crate) fn resolvectl_dns_argv(if_name: &str, ns: &[Ipv4Addr]) -> Vec<String> {
    let mut argv = vec!["dns".to_owned(), if_name.to_owned()];
    argv.extend(ns.iter().map(Ipv4Addr::to_string));
    argv
}

/// Build the argv for `resolvectl domain <if_name> <dom...>`.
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
    prefixes: Vec<Ipv4Net>,
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
impl InstalledRoutes {
    /// As in Go wgengine/router/osrouter/router_linux.go:1869-1920, add
    /// before deleting and forget a prefix only after a successful delete.
    pub(crate) fn apply(
        &mut self,
        routes: &HostRoutes,
        mut add: impl FnMut(&str, &Ipv4Net) -> Result<(), HostNetError>,
        delete: impl FnMut(&str, &Ipv4Net) -> Result<(), HostNetError>,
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
        let desired = expand_routes(&routes.routed);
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
        installed: &mut Vec<Ipv4Net>,
        desired: &[Ipv4Net],
        mut delete: impl FnMut(&str, &Ipv4Net) -> Result<(), HostNetError>,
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
        delete: impl FnMut(&str, &Ipv4Net) -> Result<(), HostNetError>,
    ) {
        Self::remove_except(&self.if_name, &mut self.prefixes, &[], delete);
    }
}

#[cfg(target_os = "linux")]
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

    fn delete_ip_route(if_name: &str, net: &ipnet::Ipv4Net) -> Result<(), HostNetError> {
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

    /// Run `resolvectl` with `argv`. Returns `Ok(false)` (graceful skip) if the
    /// binary is absent (`ENOENT`); maps any other failure to `Err(Dns)`.
    fn run_resolvectl(argv: &[String]) -> Result<bool, HostNetError> {
        match Command::new(RESOLVECTL_BIN).args(argv).status() {
            Ok(status) if status.success() => Ok(true),
            Ok(status) => Err(HostNetError::Dns(format!(
                "{RESOLVECTL_BIN} {} exited with {status}",
                argv.join(" ")
            ))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(HostNetError::Io(e)),
        }
    }

    impl HostNet for LinuxHostNet {
        fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError> {
            self.installed_routes.apply(
                routes,
                |iface, net| run_ip(&route_replace_argv(iface, net)),
                delete_ip_route,
            )
        }

        fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
            // Fail-closed MVP: never point the resolver at a dead server.
            if dns.nameservers.is_empty() {
                return Ok(());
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
            // Program nameservers. A missing resolvectl is a graceful no-op +
            // warn: we never scribble /etc/resolv.conf (too easy to brick).
            if !run_resolvectl(&resolvectl_dns_argv(&dns.if_name, &dns.nameservers))? {
                tracing::warn!(
                    if_name = %dns.if_name,
                    "resolvectl not found; skipping DNS programming (resolv.conf write deferred)"
                );
                return Ok(());
            }
            // Record the interface NOW (before the domain step): the `dns` step
            // already installed state, so teardown must revert it even if the
            // following `domain` step fails. Otherwise DNS programming leaks on
            // partial failure (a fail-open the trait contract forbids).
            self.dns_if = Some(dns.if_name.clone());
            if !dns.match_domains.is_empty() {
                run_resolvectl(&resolvectl_domain_argv(&dns.if_name, &dns.match_domains))?;
            }
            Ok(())
        }

        fn teardown(&mut self) {
            self.installed_routes.teardown(delete_ip_route);

            if let Some(if_name) = self.dns_if.take()
                && let Err(e) = run_resolvectl(&resolvectl_revert_argv(&if_name))
            {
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

    fn routes(routed: Vec<Ipv4Net>) -> HostRoutes {
        HostRoutes {
            if_name: "tun0".to_owned(),
            routed,
            ..HostRoutes::default()
        }
    }

    #[test]
    fn adds_before_deleting_and_retries_only_failed_deletes() {
        use std::cell::RefCell;

        let old = "192.0.2.1/32".parse().unwrap();
        let other = "192.0.2.2/32".parse().unwrap();
        let new = "192.0.2.0/24".parse().unwrap();
        let mut installed = InstalledRoutes {
            if_name: "tun0".to_owned(),
            prefixes: vec![old, other],
        };
        let desired = routes(vec![new, new]);
        let calls = RefCell::new(Vec::new());
        installed
            .apply(
                &desired,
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
        let old = "192.0.2.1/32".parse().unwrap();
        let low = "0.0.0.0/1".parse().unwrap();
        let high = "128.0.0.0/1".parse().unwrap();
        let mut installed = InstalledRoutes {
            if_name: "tun0".to_owned(),
            prefixes: vec![old],
        };
        let mut removed = Vec::new();
        let result = installed.apply(
            &routes(vec!["0.0.0.0/0".parse().unwrap()]),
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
        let net = "192.0.2.0/24".parse().unwrap();
        let mut installed = InstalledRoutes {
            if_name: "tun0".into(),
            prefixes: vec![net],
        };
        installed
            .apply(
                &routes(vec![]),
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
                &routes(vec![net]),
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
        let net = "192.0.2.0/24".parse().unwrap();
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
        let net: Ipv4Net = "100.64.0.0/10".parse().unwrap();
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
    }

    #[test]
    fn route_del_argv_exact() {
        let net: Ipv4Net = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_del_argv("tailscale0", &net),
            vec!["-4", "route", "del", "100.64.0.0/10", "dev", "tailscale0"]
        );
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

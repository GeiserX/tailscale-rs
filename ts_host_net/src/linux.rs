//! Linux implementation of [`HostNet`].
//!
//! Shells out to the `ip(8)` (iproute2) binary for routing and
//! `resolvectl(1)` (systemd-resolved) for DNS. No new crate dependencies: pure
//! `std`. All argv construction is factored into pure free functions
//! ([`route_replace_argv`], [`route_del_argv`], [`resolvectl_dns_argv`],
//! [`resolvectl_domain_argv`], [`resolvectl_revert_argv`]) so they can be
//! unit-tested without root and on any platform. `/0` split-default expansion lives in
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

/// Tailscale Linux routing table number (Go v1.106.0
/// `wgengine/router/osrouter/router_linux.go:1581`).
const TAILSCALE_ROUTE_TABLE: &str = "52";

/// Bypass firewall mark and mask for underlay sockets (Go v1.106.0
/// `tsconst/linuxfw.go:31,41`, `wgengine/router/osrouter/router_linux.go:1601-1623,1712`).
const LINUX_BYPASS_FWMARK: &str = "0x80000/0xff0000";

/// Build the argv for `ip` to idempotently install `net` via `if_name` in table 52.
///
/// `route replace` converges: re-applying an existing route succeeds rather
/// than erroring on a duplicate, so apply is naturally idempotent. Putting TUN
/// routes in table 52 keeps `main` clean so marked underlay sockets bypass the
/// tunnel via policy rule `pref 5210` (Go `wgengine/router/osrouter/router_linux.go:1581-1635`).
pub(crate) fn route_replace_argv(if_name: &str, net: &Ipv4Net) -> Vec<String> {
    vec![
        "-4".to_owned(),
        "route".to_owned(),
        "replace".to_owned(),
        net.to_string(),
        "dev".to_owned(),
        if_name.to_owned(),
        "table".to_owned(),
        TAILSCALE_ROUTE_TABLE.to_owned(),
    ]
}

/// Build the argv for `ip` to delete the `net` route via `if_name` from table 52.
pub(crate) fn route_del_argv(if_name: &str, net: &Ipv4Net) -> Vec<String> {
    vec![
        "-4".to_owned(),
        "route".to_owned(),
        "del".to_owned(),
        net.to_string(),
        "dev".to_owned(),
        if_name.to_owned(),
        "table".to_owned(),
        TAILSCALE_ROUTE_TABLE.to_owned(),
    ]
}

/// Build the four IPv4 `ip rule add` argvs that route marked underlay packets
/// (`SO_MARK = 0x80000`) through `main`/`default`/`unreachable` and unmarked host
/// packets through Tailscale's table 52.
///
/// Port of Go v1.106.0 `wgengine/router/osrouter/router_linux.go:1601-1635,1700-1728`
/// (`baseIPRules` with `ipPolicyPrefBase = 5200`).
pub(crate) fn policy_rules_add_argvs() -> [Vec<String>; 4] {
    [
        vec![
            "-4".to_owned(),
            "rule".to_owned(),
            "add".to_owned(),
            "pref".to_owned(),
            "5210".to_owned(),
            "fwmark".to_owned(),
            LINUX_BYPASS_FWMARK.to_owned(),
            "table".to_owned(),
            "main".to_owned(),
        ],
        vec![
            "-4".to_owned(),
            "rule".to_owned(),
            "add".to_owned(),
            "pref".to_owned(),
            "5230".to_owned(),
            "fwmark".to_owned(),
            LINUX_BYPASS_FWMARK.to_owned(),
            "table".to_owned(),
            "default".to_owned(),
        ],
        vec![
            "-4".to_owned(),
            "rule".to_owned(),
            "add".to_owned(),
            "pref".to_owned(),
            "5250".to_owned(),
            "fwmark".to_owned(),
            LINUX_BYPASS_FWMARK.to_owned(),
            "type".to_owned(),
            "unreachable".to_owned(),
        ],
        vec![
            "-4".to_owned(),
            "rule".to_owned(),
            "add".to_owned(),
            "pref".to_owned(),
            "5270".to_owned(),
            "table".to_owned(),
            TAILSCALE_ROUTE_TABLE.to_owned(),
        ],
    ]
}

/// Build the four IPv4 `ip rule del` argvs matching [`policy_rules_add_argvs`].
///
/// Omits `fwmark` on delete, matching Go v1.106.0
/// `wgengine/router/osrouter/router_linux.go:1780-1811` (`delIPRulesWithIPCommand`).
pub(crate) fn policy_rules_del_argvs() -> [Vec<String>; 4] {
    [
        vec![
            "-4".to_owned(),
            "rule".to_owned(),
            "del".to_owned(),
            "pref".to_owned(),
            "5210".to_owned(),
            "table".to_owned(),
            "main".to_owned(),
        ],
        vec![
            "-4".to_owned(),
            "rule".to_owned(),
            "del".to_owned(),
            "pref".to_owned(),
            "5230".to_owned(),
            "table".to_owned(),
            "default".to_owned(),
        ],
        vec![
            "-4".to_owned(),
            "rule".to_owned(),
            "del".to_owned(),
            "pref".to_owned(),
            "5250".to_owned(),
            "type".to_owned(),
            "unreachable".to_owned(),
        ],
        vec![
            "-4".to_owned(),
            "rule".to_owned(),
            "del".to_owned(),
            "pref".to_owned(),
            "5270".to_owned(),
            "table".to_owned(),
            TAILSCALE_ROUTE_TABLE.to_owned(),
        ],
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

#[cfg(any(target_os = "linux", test))]
mod imp {
    use std::process::Command;

    use super::{
        InstalledRoutes, delete_route, policy_rules_add_argvs, policy_rules_del_argvs,
        resolvectl_dns_argv, resolvectl_domain_argv, resolvectl_revert_argv, route_replace_argv,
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
        /// Expanded route prefixes currently installed in table 52.
        installed_routes: InstalledRoutes,
        /// Whether the four IPv4 policy routing rules (prefs 5210/5230/5250/5270)
        /// are currently installed.
        rules_installed: bool,
        /// Interface a `resolvectl` DNS config was applied to, if any.
        dns_if: Option<String>,
    }

    impl LinuxHostNet {
        /// Construct an empty instance that has installed nothing yet.
        pub(crate) fn new() -> Self {
            Self {
                installed_routes: InstalledRoutes::default(),
                rules_installed: false,
                dns_if: None,
            }
        }

        pub(super) fn apply_routes_with(
            &mut self,
            routes: &HostRoutes,
            mut run_route_add: impl FnMut(&str, &ipnet::Ipv4Net) -> Result<(), HostNetError>,
            mut run_route_del: impl FnMut(&str, &ipnet::Ipv4Net) -> Result<(), HostNetError>,
            mut run_rule_add: impl FnMut(&[String]) -> Result<(), HostNetError>,
            mut run_rule_del: impl FnMut(&[String]) -> Result<(), HostNetError>,
        ) -> Result<(), HostNetError> {
            self.installed_routes
                .apply(routes, &mut run_route_add, &mut run_route_del)?;

            if !self.rules_installed && !self.installed_routes.prefixes.is_empty() {
                let add_argvs = policy_rules_add_argvs();
                let del_argvs = policy_rules_del_argvs();
                for (idx, argv) in add_argvs.iter().enumerate() {
                    if let Err(e) = run_rule_add(argv) {
                        for del_argv in del_argvs[..idx].iter().rev() {
                            if let Err(re) = run_rule_del(del_argv) {
                                tracing::warn!(error = %re, "failed to roll back ip policy rule");
                            }
                        }
                        self.installed_routes.teardown(&mut run_route_del);
                        return Err(e);
                    }
                }
                self.rules_installed = true;
            }
            Ok(())
        }

        pub(super) fn teardown_routes_with(
            &mut self,
            mut run_route_del: impl FnMut(&str, &ipnet::Ipv4Net) -> Result<(), HostNetError>,
            mut run_rule_del: impl FnMut(&[String]) -> Result<(), HostNetError>,
        ) {
            if self.rules_installed {
                for argv in policy_rules_del_argvs().iter().rev() {
                    if let Err(e) = run_rule_del(argv) {
                        tracing::warn!(error = %e, "failed to delete ip policy rule");
                    }
                }
                self.rules_installed = false;
            }
            self.installed_routes.teardown(&mut run_route_del);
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

    /// Run `ip rule add`, ignoring a duplicate rule (`File exists`, Go
    /// `wgengine/router/osrouter/router_linux.go:1688`).
    fn run_ip_rule_add(argv: &[String]) -> Result<(), HostNetError> {
        let output = Command::new(IP_BIN).args(argv).output()?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("File exists") {
            return Ok(());
        }
        Err(HostNetError::Route(format!(
            "{IP_BIN} {} exited with {}: {}",
            argv.join(" "),
            output.status,
            stderr.trim()
        )))
    }

    /// Run `ip rule del`, ignoring exit codes 2 and 254 (rule not found, Go
    /// `wgengine/router/osrouter/router_linux.go:1781-1787`).
    fn run_ip_rule_del(argv: &[String]) -> Result<(), HostNetError> {
        let output = Command::new(IP_BIN).args(argv).output()?;
        if output.status.success() || matches!(output.status.code(), Some(2 | 254)) {
            return Ok(());
        }
        Err(HostNetError::Route(format!(
            "{IP_BIN} {} exited with {}: {}",
            argv.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }

    impl HostNet for LinuxHostNet {
        fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError> {
            self.apply_routes_with(
                routes,
                |iface, net| run_ip(&route_replace_argv(iface, net)),
                delete_ip_route,
                run_ip_rule_add,
                run_ip_rule_del,
            )
        }

        fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
            self.apply_dns_with(dns, run_resolvectl)
        }

        fn teardown(&mut self) {
            self.teardown_routes_with(delete_ip_route, run_ip_rule_del);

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
                                [
                                    "-4",
                                    "route",
                                    "show",
                                    "192.0.2.0/24",
                                    "dev",
                                    "tun0",
                                    "table",
                                    "52"
                                ]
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
                "tailscale0",
                "table",
                "52"
            ]
        );
    }

    #[test]
    fn route_del_argv_exact() {
        let net: Ipv4Net = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_del_argv("tailscale0", &net),
            vec![
                "-4",
                "route",
                "del",
                "100.64.0.0/10",
                "dev",
                "tailscale0",
                "table",
                "52"
            ]
        );
    }

    // Go v1.106.0 wgengine/router/osrouter/router_linux_test.go:43-46.
    #[test]
    fn policy_rules_argvs_match_go() {
        let adds: Vec<String> = policy_rules_add_argvs()
            .into_iter()
            .map(|a| a.join(" "))
            .collect();
        assert_eq!(
            adds,
            [
                "-4 rule add pref 5210 fwmark 0x80000/0xff0000 table main",
                "-4 rule add pref 5230 fwmark 0x80000/0xff0000 table default",
                "-4 rule add pref 5250 fwmark 0x80000/0xff0000 type unreachable",
                "-4 rule add pref 5270 table 52",
            ]
        );
        let dels: Vec<String> = policy_rules_del_argvs()
            .into_iter()
            .map(|a| a.join(" "))
            .collect();
        assert_eq!(
            dels,
            [
                "-4 rule del pref 5210 table main",
                "-4 rule del pref 5230 table default",
                "-4 rule del pref 5250 type unreachable",
                "-4 rule del pref 5270 table 52",
            ]
        );
    }

    #[test]
    fn policy_rules_installed_once_and_removed_before_routes_on_teardown() {
        use std::cell::RefCell;

        let mut host = LinuxHostNet::new();
        let log = RefCell::new(Vec::new());
        let exit = routes(vec!["0.0.0.0/0".parse().unwrap()]);
        host.apply_routes_with(
            &exit,
            |iface, net| {
                log.borrow_mut().push(format!("route-add {iface} {net}"));
                Ok(())
            },
            |iface, net| {
                log.borrow_mut().push(format!("route-del {iface} {net}"));
                Ok(())
            },
            |argv| {
                log.borrow_mut()
                    .push(format!("rule-add {}", argv.join(" ")));
                Ok(())
            },
            |argv| {
                log.borrow_mut()
                    .push(format!("rule-del {}", argv.join(" ")));
                Ok(())
            },
        )
        .unwrap();

        // A second apply_routes must NOT re-add the policy rules.
        let updated = routes(vec!["100.64.0.0/10".parse().unwrap()]);
        host.apply_routes_with(
            &updated,
            |iface, net| {
                log.borrow_mut().push(format!("route-add {iface} {net}"));
                Ok(())
            },
            |iface, net| {
                log.borrow_mut().push(format!("route-del {iface} {net}"));
                Ok(())
            },
            |_| panic!("policy rules must not be re-added when already installed"),
            |_| panic!("policy rules must not be deleted on route update"),
        )
        .unwrap();

        host.teardown_routes_with(
            |iface, net| {
                log.borrow_mut().push(format!("route-del {iface} {net}"));
                Ok(())
            },
            |argv| {
                log.borrow_mut()
                    .push(format!("rule-del {}", argv.join(" ")));
                Ok(())
            },
        );

        let log = log.into_inner();
        assert_eq!(
            log,
            [
                "route-add tun0 0.0.0.0/1",
                "route-add tun0 128.0.0.0/1",
                "rule-add -4 rule add pref 5210 fwmark 0x80000/0xff0000 table main",
                "rule-add -4 rule add pref 5230 fwmark 0x80000/0xff0000 table default",
                "rule-add -4 rule add pref 5250 fwmark 0x80000/0xff0000 type unreachable",
                "rule-add -4 rule add pref 5270 table 52",
                "route-add tun0 100.64.0.0/10",
                "route-del tun0 0.0.0.0/1",
                "route-del tun0 128.0.0.0/1",
                "rule-del -4 rule del pref 5270 table 52",
                "rule-del -4 rule del pref 5250 type unreachable",
                "rule-del -4 rule del pref 5230 table default",
                "rule-del -4 rule del pref 5210 table main",
                "route-del tun0 100.64.0.0/10",
            ]
        );
    }

    #[test]
    fn failed_policy_rule_rolls_back_prior_rules_and_routes() {
        use std::cell::RefCell;

        let mut host = LinuxHostNet::new();
        let log = RefCell::new(Vec::new());
        let exit = routes(vec!["0.0.0.0/0".parse().unwrap()]);
        let err = host.apply_routes_with(
            &exit,
            |iface, net| {
                log.borrow_mut().push(format!("route-add {iface} {net}"));
                Ok(())
            },
            |iface, net| {
                log.borrow_mut().push(format!("route-del {iface} {net}"));
                Ok(())
            },
            |argv| {
                log.borrow_mut()
                    .push(format!("rule-add {}", argv.join(" ")));
                if argv.iter().any(|a| a == "5250") {
                    return Err(HostNetError::Route("permission denied".into()));
                }
                Ok(())
            },
            |argv| {
                log.borrow_mut()
                    .push(format!("rule-del {}", argv.join(" ")));
                Ok(())
            },
        );
        assert!(matches!(err, Err(HostNetError::Route(msg)) if msg == "permission denied"));
        assert_eq!(
            log.into_inner(),
            [
                "route-add tun0 0.0.0.0/1",
                "route-add tun0 128.0.0.0/1",
                "rule-add -4 rule add pref 5210 fwmark 0x80000/0xff0000 table main",
                "rule-add -4 rule add pref 5230 fwmark 0x80000/0xff0000 table default",
                "rule-add -4 rule add pref 5250 fwmark 0x80000/0xff0000 type unreachable",
                "rule-del -4 rule del pref 5230 table default",
                "rule-del -4 rule del pref 5210 table main",
                "route-del tun0 0.0.0.0/1",
                "route-del tun0 128.0.0.0/1",
            ]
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

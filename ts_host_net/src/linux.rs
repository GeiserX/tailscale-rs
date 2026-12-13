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
//! When the kernel has policy routing, TUN routes go in table 52 and four
//! `ip rule`s send underlay sockets marked `0x80000` (see the `ts_netns` crate)
//! to `main`, so an exit node's routes cannot capture the node's own WireGuard
//! and DERP traffic (Go `wgengine/router/osrouter/router_linux.go:1581-1635`).
//! Without policy routing the routes stay in `main`, as Go does.
//!
//! Only one TUN router can manage these rules per network namespace. We
//! serialize Rust owners and refuse an occupied table 52 before changing
//! rules. Go tailscaled does not take our lock, so run a second router in
//! a separate network namespace, even with a different interface name.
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

/// Tailscale Linux routing table number (Go v1.106.0
/// `wgengine/router/osrouter/router_linux.go:1581`).
const TAILSCALE_ROUTE_TABLE: &str = "52";

/// Bypass firewall mark and mask for underlay sockets (Go v1.106.0
/// `tsconst/linuxfw.go:31,41`, `wgengine/router/osrouter/router_linux.go:1601-1623,1712`).
const LINUX_BYPASS_FWMARK: &str = "0x80000/0xff0000";

/// Table that holds the TUN routes when the kernel has no policy routing
/// (Go v1.106.0 `wgengine/router/osrouter/router_linux.go:1382-1387`, table 0
/// meaning `main`).
const MAIN_ROUTE_TABLE: &str = "main";

/// Build the argv for `ip` to idempotently install `net` via `if_name` in `table`.
///
/// `route replace` converges: re-applying an existing route succeeds rather
/// than erroring on a duplicate, so apply is naturally idempotent. With policy
/// routing the table is 52, which keeps `main` clean so marked underlay sockets
/// bypass the tunnel via rule `pref 5210` (Go
/// `wgengine/router/osrouter/router_linux.go:1197-1215,1581-1635`).
pub(crate) fn route_replace_argv(if_name: &str, net: &IpNet, table: &str) -> Vec<String> {
    vec![
        dash_fam(net).to_owned(),
        "route".to_owned(),
        "replace".to_owned(),
        net.to_string(),
        "dev".to_owned(),
        if_name.to_owned(),
        "table".to_owned(),
        table.to_owned(),
    ]
}

/// Build the argv for `ip` to delete the `net` route via `if_name` from `table`.
pub(crate) fn route_del_argv(if_name: &str, net: &IpNet, table: &str) -> Vec<String> {
    vec![
        dash_fam(net).to_owned(),
        "route".to_owned(),
        "del".to_owned(),
        net.to_string(),
        "dev".to_owned(),
        if_name.to_owned(),
        "table".to_owned(),
        table.to_owned(),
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
    net: &IpNet,
    table: &str,
    run: impl FnOnce(&[String]) -> Result<(), HostNetError>,
    show: impl FnOnce(&[String]) -> Result<Vec<u8>, HostNetError>,
) -> Result<(), HostNetError> {
    let mut argv = route_del_argv(if_name, net, table);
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
#[cfg(any(target_os = "linux", test))]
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
        InstalledRoutes, MAIN_ROUTE_TABLE, TAILSCALE_ROUTE_TABLE, delete_route,
        policy_rules_add_argvs, policy_rules_del_argvs, resolvectl_dns_argv,
        resolvectl_domain_argv, resolvectl_revert_argv, route_replace_argv,
    };
    use crate::{HostDns, HostNet, HostNetError, HostRoutes, valid_dns_name, valid_if_name};

    /// `ip(8)` binary (iproute2).
    const IP_BIN: &str = "ip";
    /// `resolvectl(1)` binary (systemd-resolved).
    const RESOLVECTL_BIN: &str = "resolvectl";

    /// Go v1.106.0 router_linux.go:1512-1523,1581-1635 assumes a single
    /// owner. Two runtimes would each delete the other's rules and replace
    /// the shared MagicDNS route (ipn/ipnlocal/local.go:7005-7007).
    pub(super) struct PolicyLease {
        #[cfg(target_os = "linux")]
        _socket: std::os::unix::net::UnixDatagram,
    }

    #[cfg(test)]
    impl PolicyLease {
        pub(super) fn fake() -> Self {
            Self {
                #[cfg(target_os = "linux")]
                _socket: std::os::unix::net::UnixDatagram::unbound().unwrap(),
            }
        }
    }

    #[cfg(target_os = "linux")]
    impl PolicyLease {
        /// Abstract socket names are scoped to the network namespace and
        /// released even on a crash. No filesystem or PID cleanup is needed.
        pub(super) fn bind(name: &[u8]) -> Result<Self, HostNetError> {
            use std::os::{
                linux::net::SocketAddrExt,
                unix::net::{SocketAddr, UnixDatagram},
            };

            let addr = SocketAddr::from_abstract_name(name)?;
            let socket = UnixDatagram::bind_addr(&addr).map_err(|e| {
                HostNetError::Route(format!(
                    "cannot claim TUN policy routing in this network namespace: {e}"
                ))
            })?;
            Ok(Self { _socket: socket })
        }
    }

    /// Linux host-networking implementation.
    ///
    /// Tracks exactly what it installed so [`HostNet::teardown`] (and
    /// rollback-on-partial-failure) reverses precisely that and nothing else.
    pub(crate) struct LinuxHostNet {
        /// Expanded route prefixes currently installed, in [`Self::route_table`].
        installed_routes: InstalledRoutes,
        /// Whether the kernel has policy routing, probed on the first route apply.
        policy_routing: Option<bool>,
        /// Track each successful add until its delete succeeds, including
        /// any rollback that teardown must retry.
        rules_installed: [bool; 4],
        /// Held through rollback and until the last route is removed.
        policy_lease: Option<PolicyLease>,
        /// Interface a `resolvectl` DNS config was applied to, if any.
        dns_if: Option<String>,
    }

    impl LinuxHostNet {
        /// Construct an empty instance that has installed nothing yet.
        pub(crate) fn new() -> Self {
            Self {
                installed_routes: InstalledRoutes::default(),
                policy_routing: None,
                rules_installed: [false; 4],
                policy_lease: None,
                dns_if: None,
            }
        }

        /// The table TUN routes go in: 52 with policy routing, else `main`
        /// (Go `wgengine/router/osrouter/router_linux.go:1382-1387`).
        fn route_table(&self) -> &'static str {
            if self.policy_routing == Some(true) {
                TAILSCALE_ROUTE_TABLE
            } else {
                MAIN_ROUTE_TABLE
            }
        }

        /// Install `routes`, and on the first call the policy rules.
        ///
        /// `probe` answers whether the kernel has policy routing (Go runs
        /// `ip rule`, `wgengine/router/osrouter/router_linux.go:157-158`). It
        /// runs once; the answer fixes the route table for this instance. On
        /// the first install the rules are deleted and then added, so rules a
        /// crashed run left behind are replaced, not duplicated (Go `addIPRules`,
        /// `wgengine/router/osrouter/router_linux.go:1512-1525`). Go adds the
        /// rules in `Up` before any route (lines 375-389); so do we.
        pub(super) fn apply_routes_with(
            &mut self,
            routes: &HostRoutes,
            include_v6: bool,
            probe: impl FnOnce() -> bool,
            claim: impl FnOnce() -> Result<PolicyLease, HostNetError>,
            mut run_route_add: impl FnMut(&str, &ipnet::IpNet, &str) -> Result<(), HostNetError>,
            mut run_route_del: impl FnMut(&str, &ipnet::IpNet, &str) -> Result<(), HostNetError>,
            mut run_rule_add: impl FnMut(&[String]) -> Result<(), HostNetError>,
            mut run_rule_del: impl FnMut(&[String]) -> Result<(), HostNetError>,
        ) -> Result<(), HostNetError> {
            // Reject bad input before touching namespace-wide state.
            if !valid_if_name(&routes.if_name) {
                return Err(HostNetError::Route(format!(
                    "invalid interface name: {:?}",
                    routes.if_name
                )));
            }
            let policy_routing = *self.policy_routing.get_or_insert_with(|| {
                let available = probe();
                if !available {
                    tracing::warn!(
                        "kernel has no policy routing; TUN routes go in the main table \
                         and underlay sockets are not kept out of the tunnel"
                    );
                }
                available
            });

            let mut added_rules = false;
            if policy_routing && !self.rules_installed.iter().all(|&installed| installed) {
                if self.policy_lease.is_none() {
                    self.policy_lease = Some(claim()?);
                }
                for (idx, argv) in policy_rules_del_argvs().iter().enumerate() {
                    run_rule_del(argv)?;
                    self.rules_installed[idx] = false;
                }
                for (idx, argv) in policy_rules_add_argvs().iter().enumerate() {
                    if let Err(e) = run_rule_add(argv) {
                        self.delete_rules(&mut run_rule_del);
                        return Err(e);
                    }
                    self.rules_installed[idx] = true;
                }
                added_rules = true;
            }

            let table = self.route_table();
            if let Err(e) = self.installed_routes.apply(
                routes,
                include_v6,
                |iface, net| run_route_add(iface, net, table),
                |iface, net| run_route_del(iface, net, table),
            ) {
                if added_rules {
                    self.delete_rules(&mut run_rule_del);
                }
                return Err(e);
            }
            Ok(())
        }

        /// Withdraw table 52 first, then the bypass rules in reverse order.
        fn delete_rules(
            &mut self,
            run_rule_del: &mut impl FnMut(&[String]) -> Result<(), HostNetError>,
        ) {
            for (idx, argv) in policy_rules_del_argvs().iter().enumerate().rev() {
                if !self.rules_installed[idx] {
                    continue;
                }
                match run_rule_del(argv) {
                    Ok(()) => self.rules_installed[idx] = false,
                    Err(e) => tracing::warn!(error = %e, "failed to delete ip policy rule"),
                }
            }
        }

        /// Remove the policy rules, then the routes (Go `Close`,
        /// `wgengine/router/osrouter/router_linux.go:391-421`).
        pub(super) fn teardown_routes_with(
            &mut self,
            mut run_route_del: impl FnMut(&str, &ipnet::IpNet, &str) -> Result<(), HostNetError>,
            mut run_rule_del: impl FnMut(&[String]) -> Result<(), HostNetError>,
        ) {
            self.delete_rules(&mut run_rule_del);
            let table = self.route_table();
            self.installed_routes
                .teardown(|iface, net| run_route_del(iface, net, table));
            if self.installed_routes.prefixes.is_empty() && !self.rules_installed.contains(&true) {
                self.policy_lease = None;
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

    fn delete_ip_route(
        if_name: &str,
        net: &ipnet::IpNet,
        table: &str,
    ) -> Result<(), HostNetError> {
        delete_route(if_name, net, table, run_ip, |argv| {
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

    /// Whether `ip rule` works, i.e. the kernel has `IP_MULTIPLE_TABLES` (Go
    /// `wgengine/router/osrouter/router_linux.go:157-158`).
    fn policy_routing_available() -> bool {
        Command::new(IP_BIN)
            .args(["-4", "rule"])
            .output()
            .is_ok_and(|o| o.status.success())
    }

    /// Go does not participate in the Rust lease. A live router normally
    /// has at least its service route in table 52. Never take over an
    /// occupied table or mistake a failed inspection for an empty table.
    fn claim_policy_routing() -> Result<PolicyLease, HostNetError> {
        #[cfg(target_os = "linux")]
        let lease = PolicyLease::bind(b"tailscale-rs.ipv4.table.52")?;
        #[cfg(not(target_os = "linux"))]
        let lease = PolicyLease {};
        let output = Command::new(IP_BIN)
            .env("LC_ALL", "C")
            .args(["-4", "route", "show", "table", TAILSCALE_ROUTE_TABLE])
            .output()?;
        check_policy_table(
            output.status.success(),
            &output.stdout,
            &String::from_utf8_lossy(&output.stderr),
        )?;
        Ok(lease)
    }

    pub(super) fn check_policy_table(
        success: bool,
        stdout: &[u8],
        stderr: &str,
    ) -> Result<(), HostNetError> {
        if !stdout.is_empty() {
            return Err(HostNetError::Route(
                "IPv4 table 52 is in use; run only one TUN router per network namespace".into(),
            ));
        }
        // On a fresh namespace iproute2 can report a missing table instead
        // of returning an empty dump. Stale rules alone are safe to replace.
        if success || stderr.contains("FIB table does not exist") {
            return Ok(());
        }
        Err(HostNetError::Route(format!(
            "cannot inspect IPv4 table 52: {}",
            stderr.trim()
        )))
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
                super::interface_v6_usable(&routes.if_name),
                policy_routing_available,
                claim_policy_routing,
                |iface, net, table| run_ip(&route_replace_argv(iface, net, table)),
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
                        "52",
                        |args| {
                            assert_eq!(args, route_del_argv("tun0", &net, "52"));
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
                "52",
                |_| Err(HostNetError::Route("busy".into())),
                |_| result,
            )
            .unwrap_err();
            assert!(matches!(error, HostNetError::Route(msg) if msg == "busy"));
        }
        delete_route(
            "tun0",
            &net,
            "52",
            |_| Ok(()),
            |_| panic!("successful deletion needs no query"),
        )
        .unwrap();
    }

    #[test]
    fn route_replace_argv_exact() {
        let net: IpNet = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_replace_argv("tailscale0", &net, "52"),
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
        let net6: IpNet = "::/1".parse().unwrap();
        assert_eq!(
            route_replace_argv("tailscale0", &net6, "52"),
            vec!["-6", "route", "replace", "::/1", "dev", "tailscale0", "table", "52"]
        );
    }

    #[test]
    fn route_del_argv_exact() {
        let net: IpNet = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_del_argv("tailscale0", &net, "52"),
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
        let net6: IpNet = "8000::/1".parse().unwrap();
        assert_eq!(
            route_del_argv("tailscale0", &net6, "52"),
            vec!["-6", "route", "del", "8000::/1", "dev", "tailscale0", "table", "52"]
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

    /// Records every host call of a fake `LinuxHostNet` run.
    #[derive(Default)]
    struct FakeIp {
        log: std::cell::RefCell<Vec<String>>,
        fail_rule_pref: Option<&'static str>,
        fail_route: Option<&'static str>,
        table_dump: &'static [u8],
    }

    impl FakeIp {
        fn apply(
            &self,
            host: &mut LinuxHostNet,
            r: &HostRoutes,
            policy: bool,
        ) -> Result<(), HostNetError> {
            host.apply_routes_with(
                r,
                false,
                || {
                    self.log.borrow_mut().push("probe".into());
                    policy
                },
                || {
                    self.log.borrow_mut().push("claim".into());
                    imp::check_policy_table(true, self.table_dump, "")?;
                    Ok(imp::PolicyLease::fake())
                },
                |iface, net, table| {
                    self.log
                        .borrow_mut()
                        .push(format!("route-add {iface} {net} table {table}"));
                    if self.fail_route == Some(&*net.to_string()) {
                        return Err(HostNetError::Route("no such device".into()));
                    }
                    Ok(())
                },
                |iface, net, table| {
                    self.log
                        .borrow_mut()
                        .push(format!("route-del {iface} {net} table {table}"));
                    Ok(())
                },
                |argv| {
                    self.log.borrow_mut().push(argv.join(" "));
                    if self
                        .fail_rule_pref
                        .is_some_and(|p| argv.iter().any(|a| a == p))
                    {
                        return Err(HostNetError::Route("permission denied".into()));
                    }
                    Ok(())
                },
                |argv| {
                    self.log.borrow_mut().push(argv.join(" "));
                    Ok(())
                },
            )
        }

        fn teardown(&self, host: &mut LinuxHostNet) {
            host.teardown_routes_with(
                |iface, net, table| {
                    self.log
                        .borrow_mut()
                        .push(format!("route-del {iface} {net} table {table}"));
                    Ok(())
                },
                |argv| {
                    self.log.borrow_mut().push(argv.join(" "));
                    Ok(())
                },
            );
        }

        fn take(&self) -> Vec<String> {
            std::mem::take(&mut *self.log.borrow_mut())
        }
    }

    const DEL_RULES: [&str; 4] = [
        "-4 rule del pref 5210 table main",
        "-4 rule del pref 5230 table default",
        "-4 rule del pref 5250 type unreachable",
        "-4 rule del pref 5270 table 52",
    ];
    const ADD_RULES: [&str; 4] = [
        "-4 rule add pref 5210 fwmark 0x80000/0xff0000 table main",
        "-4 rule add pref 5230 fwmark 0x80000/0xff0000 table default",
        "-4 rule add pref 5250 fwmark 0x80000/0xff0000 type unreachable",
        "-4 rule add pref 5270 table 52",
    ];

    fn rev(rules: &[&str]) -> Vec<String> {
        rules.iter().rev().map(|s| (*s).to_owned()).collect()
    }

    /// Go v1.106.0 router_linux.go:375-389,1512-1525: the first apply probes
    /// once, clears rules a crashed run left, adds the rules, then the routes
    /// in table 52. Later applies touch only routes. Teardown (Go `Close`,
    /// lines 391-421) removes the rules and then the routes.
    #[test]
    fn policy_rules_replace_stale_ones_once_and_go_before_teardown_routes() {
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        fake.apply(&mut host, &routes(vec!["0.0.0.0/0".parse().unwrap()]), true)
            .unwrap();
        let mut want = vec!["probe".to_owned(), "claim".to_owned()];
        want.extend(DEL_RULES.iter().map(|s| (*s).to_owned()));
        want.extend(ADD_RULES.iter().map(|s| (*s).to_owned()));
        want.push("route-add tun0 0.0.0.0/1 table 52".into());
        want.push("route-add tun0 128.0.0.0/1 table 52".into());
        assert_eq!(fake.take(), want);

        // The probe answer is kept: a second apply never asks again or re-adds rules.
        fake.apply(
            &mut host,
            &routes(vec!["100.64.0.0/10".parse().unwrap()]),
            false,
        )
        .unwrap();
        assert_eq!(
            fake.take(),
            [
                "route-add tun0 100.64.0.0/10 table 52",
                "route-del tun0 0.0.0.0/1 table 52",
                "route-del tun0 128.0.0.0/1 table 52",
            ]
        );

        fake.teardown(&mut host);
        let mut want = rev(&DEL_RULES);
        want.push("route-del tun0 100.64.0.0/10 table 52".into());
        assert_eq!(fake.take(), want);

        // A restart in the same process installs everything again.
        fake.apply(
            &mut host,
            &routes(vec!["100.64.0.0/10".parse().unwrap()]),
            true,
        )
        .unwrap();
        assert_eq!(
            fake.take()
                .iter()
                .filter(|c| c.contains("rule add"))
                .count(),
            4
        );
    }

    #[test]
    fn teardown_retries_only_the_failed_rule_then_releases_ownership() {
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        fake.apply(&mut host, &routes(vec![]), true).unwrap();
        fake.take();
        host.teardown_routes_with(
            |_, _, _| unreachable!(),
            |argv| {
                if argv[4] == "5250" {
                    return Err(HostNetError::Route("interrupted".into()));
                }
                Ok(())
            },
        );
        fake.teardown(&mut host);
        assert_eq!(fake.take(), [DEL_RULES[2]]);
        fake.teardown(&mut host);
        assert!(fake.take().is_empty());
        fake.apply(&mut host, &routes(vec![]), true).unwrap();
        assert_eq!(fake.take()[0], "claim");
    }

    #[test]
    fn existing_go_router_keeps_its_rules_and_service_route() {
        // Go v1.106.0 router_linux_test.go:84 and ipn/ipnlocal/local.go:7005-7007.
        let fake = FakeIp {
            table_dump: b"100.100.100.100 dev tailscale0 scope link\n",
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let desired = routes(vec!["100.100.100.100/32".parse().unwrap()]);
        assert!(fake.apply(&mut host, &desired, true).is_err());
        fake.teardown(&mut host);
        assert_eq!(fake.take(), ["probe", "claim"]);
    }

    #[test]
    fn empty_or_absent_table_allows_crash_recovery_but_failed_dump_does_not() {
        assert!(imp::check_policy_table(true, b"", "").is_ok());
        assert!(
            imp::check_policy_table(false, b"", "Error: ipv4: FIB table does not exist.").is_ok()
        );
        assert!(imp::check_policy_table(false, b"", "Operation not permitted").is_err());
        assert!(imp::check_policy_table(false, b"default dev tun1", "Dump interrupted").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn policy_lease_excludes_a_second_runtime_until_drop() {
        let name = format!("tailscale-rs.test.{}", std::process::id());
        let claim = || imp::PolicyLease::bind(name.as_bytes());
        let first = claim().unwrap();
        assert!(claim().is_err());
        drop(first);
        assert!(claim().is_ok());
    }

    #[test]
    fn invalid_interface_does_not_touch_rules() {
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        assert!(fake.apply(&mut host, &HostRoutes::default(), true).is_err());
        fake.teardown(&mut host);
        assert!(fake.take().is_empty());
    }

    #[test]
    fn failed_exit_update_keeps_existing_rules_until_guard_teardown() {
        let fake = FakeIp {
            fail_route: Some("128.0.0.0/1"),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut desired = routes(vec![
            "100.100.100.100/32".parse().unwrap(),
            "192.0.2.0/24".parse().unwrap(),
        ]);
        fake.apply(&mut host, &desired, true).unwrap();
        let log = fake.take();
        assert_eq!(
            &log[log.len() - 2..],
            [
                "route-add tun0 100.100.100.100/32 table 52",
                "route-add tun0 192.0.2.0/24 table 52",
            ]
        );
        desired.routed.push("0.0.0.0/0".parse().unwrap());
        assert!(fake.apply(&mut host, &desired, true).is_err());
        assert_eq!(
            fake.take(),
            [
                "route-add tun0 0.0.0.0/1 table 52",
                "route-add tun0 128.0.0.0/1 table 52",
                "route-del tun0 0.0.0.0/1 table 52",
            ]
        );
        fake.teardown(&mut host);
        let mut want = rev(&DEL_RULES);
        want.push("route-del tun0 100.100.100.100/32 table 52".into());
        want.push("route-del tun0 192.0.2.0/24 table 52".into());
        assert_eq!(fake.take(), want);
    }

    /// Go v1.106.0 router_linux.go:157-158,1382-1387: with no policy routing
    /// in the kernel, routes stay in `main` and no rule is touched, so TUN
    /// mode keeps working there as it did before table 52.
    #[test]
    fn no_policy_routing_keeps_routes_in_main_without_rules() {
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        fake.apply(
            &mut host,
            &routes(vec!["100.64.0.0/10".parse().unwrap()]),
            false,
        )
        .unwrap();
        fake.teardown(&mut host);
        assert_eq!(
            fake.take(),
            [
                "probe",
                "route-add tun0 100.64.0.0/10 table main",
                "route-del tun0 100.64.0.0/10 table main",
            ]
        );
    }

    /// A rule that fails to add rolls back the rules added before it, and no
    /// route is installed (fail closed).
    #[test]
    fn failed_policy_rule_rolls_back_prior_rules_and_adds_no_route() {
        let fake = FakeIp {
            fail_rule_pref: Some("5250"),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let err = fake.apply(&mut host, &routes(vec!["0.0.0.0/0".parse().unwrap()]), true);
        assert!(matches!(err, Err(HostNetError::Route(msg)) if msg == "permission denied"));
        let mut want = vec!["probe".to_owned(), "claim".to_owned()];
        want.extend(DEL_RULES.iter().map(|s| (*s).to_owned()));
        want.extend(ADD_RULES[..3].iter().map(|s| (*s).to_owned()));
        want.extend(rev(&DEL_RULES[..2]));
        assert_eq!(fake.take(), want);

        // The next apply tries the whole install again.
        let fake = FakeIp::default();
        fake.apply(&mut host, &routes(vec!["0.0.0.0/0".parse().unwrap()]), true)
            .unwrap();
        assert_eq!(
            fake.take()
                .iter()
                .filter(|c| c.contains("rule add"))
                .count(),
            4
        );
    }

    /// A route that fails on the call that added the rules removes those rules
    /// again, so a failed start leaves no rule behind.
    #[test]
    fn failed_first_route_removes_the_rules_it_came_with() {
        let fake = FakeIp {
            fail_route: Some("128.0.0.0/1"),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        assert!(
            fake.apply(&mut host, &routes(vec!["0.0.0.0/0".parse().unwrap()]), true)
                .is_err()
        );
        let log = fake.take();
        let tail: Vec<_> = log[log.len() - 5..].to_vec();
        let mut want = vec!["route-del tun0 0.0.0.0/1 table 52".to_owned()];
        want.extend(rev(&DEL_RULES));
        assert_eq!(tail, want);

        fake.teardown(&mut host);
        assert!(fake.take().is_empty(), "nothing left to remove");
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

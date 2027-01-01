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

use core::net::IpAddr;

use ipnet::IpNet;

#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
#[cfg(any(target_os = "linux", test))]
use crate::valid_if_name;
use crate::{HostNetError, HostRoutes, expand_all_routes, expand_best_effort, valid_route_if_name};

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
/// `wgengine/router/osrouter/router_linux.go:1197-1215,1581-1635`). The route also carries
/// [`ROUTE_PROTO`], which Go does not set.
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
        "proto".to_owned(),
        ROUTE_PROTO.to_owned(),
    ]
}

/// Build the argv for `ip` to add `net` via `if_name` in `table` without replacing a route
/// that is already there for the same prefix.
///
/// Used for best-effort LAN routes in `main` (no policy routing): `replace` would overwrite the
/// kernel's connected route for that subnet on the uplink, and nothing restores it after the
/// exit node is cleared. `add` fails with `File exists` instead, and the subnet stays local, as
/// Go's `ip` command path does (v1.106.0 `wgengine/router/osrouter/router_linux.go:1240-1263`).
pub(crate) fn route_add_argv(if_name: &str, net: &IpNet, table: &str) -> Vec<String> {
    let mut argv = route_replace_argv(if_name, net, table);
    argv[2] = "add".to_owned();
    argv
}

/// Build the argv for `ip` to delete the `net` route via `if_name` from `table`.
///
/// It names [`ROUTE_PROTO`]. In `main`, somebody else can have a route for the same prefix on the same
/// interface, with another metric. Without the protocol, the kernel deletes the one with the lowest
/// metric.
pub(crate) fn route_del_argv(if_name: &str, net: &IpNet, table: &str) -> Vec<String> {
    let mut argv = route_replace_argv(if_name, net, table);
    argv[2] = "del".to_owned();
    argv
}

/// Build the argv that puts the node's own address `net` on `if_name`. `replace` accepts an
/// address that is already there, as Go's `AddrReplace` does (v1.106.0
/// `wgengine/router/osrouter/router_linux.go:1001-1025`).
pub(crate) fn addr_replace_argv(if_name: &str, net: &IpNet) -> Vec<String> {
    vec![
        dash_fam(net).to_owned(),
        "addr".to_owned(),
        "replace".to_owned(),
        net.to_string(),
        "dev".to_owned(),
        if_name.to_owned(),
    ]
}

/// Build the argv that takes `net` off `if_name` (Go `delAddress`, `router_linux.go:1030-1052`).
pub(crate) fn addr_del_argv(if_name: &str, net: &IpNet) -> Vec<String> {
    let mut argv = addr_replace_argv(if_name, net);
    argv[2] = "del".to_owned();
    argv
}

/// Address family of a set of `ip rule`s or of table 52 (Go v1.106.0
/// `wgengine/router/osrouter/router_linux.go:1502-1507`, `addrFamilies`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Family {
    V4,
    V6,
}

impl Family {
    /// Both families, in the order rules are installed.
    pub(crate) const ALL: [Self; 2] = [Self::V4, Self::V6];

    /// The `ip(8)` family flag (Go `dashArg`, router_linux.go:1344-1349).
    pub(crate) fn flag(self) -> &'static str {
        match self {
            Self::V4 => "-4",
            Self::V6 => "-6",
        }
    }

    pub(crate) fn index(self) -> usize {
        match self {
            Self::V4 => 0,
            Self::V6 => 1,
        }
    }
}

/// Build the four `ip rule add` argvs for `family` that route marked underlay packets
/// (`SO_MARK = 0x80000`) through `main`/`default`/`unreachable` and unmarked host
/// packets through Tailscale's table 52.
///
/// Port of Go v1.106.0 `wgengine/router/osrouter/router_linux.go:1601-1635,1700-1728`
/// (`baseIPRules` with `ipPolicyPrefBase = 5200`, once per address family).
///
/// Every version so far has set the same four rules. Whoever changes a mark, a priority or a table here
/// must also make the start delete the old rule, which a crash can leave behind.
pub(crate) fn policy_rules_add_argvs(family: Family) -> [Vec<String>; 4] {
    let rule = |rest: &[&str]| {
        let mut argv = vec![
            family.flag().to_owned(),
            "rule".to_owned(),
            "add".to_owned(),
        ];
        argv.extend(rest.iter().map(|s| (*s).to_owned()));
        argv
    };
    [
        rule(&[
            "pref",
            "5210",
            "fwmark",
            LINUX_BYPASS_FWMARK,
            "table",
            "main",
        ]),
        rule(&[
            "pref",
            "5230",
            "fwmark",
            LINUX_BYPASS_FWMARK,
            "table",
            "default",
        ]),
        rule(&[
            "pref",
            "5250",
            "fwmark",
            LINUX_BYPASS_FWMARK,
            "type",
            "unreachable",
        ]),
        rule(&["pref", "5270", "table", TAILSCALE_ROUTE_TABLE]),
    ]
}

/// Build the four `ip rule del` argvs matching [`policy_rules_add_argvs`], with the same words.
///
/// A deliberate difference from Go, which leaves the firewall mark out (v1.106.8
/// `wgengine/router/osrouter/router_linux.go:1780-1811`, `delIPRulesWithIPCommand`). Without it, `ip`
/// deletes the first rule with the same priority and table (or type), also one of another program with
/// another mark, and ours stays.
///
/// Rule 5270 has no mark, and `ip` cannot ask for that. So a rule of another program with this priority
/// that also looks up table 52 can still be deleted in place of ours.
pub(crate) fn policy_rules_del_argvs(family: Family) -> [Vec<String>; 4] {
    policy_rules_add_argvs(family).map(|mut argv| {
        argv[2] = "del".to_owned();
        argv
    })
}

/// Route protocol number that marks the routes this crate installs.
///
/// Go sets no protocol on its routes (v1.106.8
/// `wgengine/router/osrouter/router_linux.go:1197-1238`). We set one so that a restart after a
/// crash can tell its own leftover routes from routes someone else put in the table.
/// 82 (0x52) has no name in iproute2's `rt_protos`; a system that names it makes the dump print
/// the name, and a route is then never taken for one of ours.
const ROUTE_PROTO: &str = "82";

/// Build the argv that keeps `net` out of table 52 with a `throw` route, so its lookup falls
/// through to `main` (Go v1.106.0 `wgengine/router/osrouter/router_linux.go:1219-1238`).
pub(crate) fn throw_replace_argv(net: &IpNet) -> Vec<String> {
    vec![
        dash_fam(net).to_owned(),
        "route".to_owned(),
        "replace".to_owned(),
        "throw".to_owned(),
        net.to_string(),
        "table".to_owned(),
        TAILSCALE_ROUTE_TABLE.to_owned(),
        "proto".to_owned(),
        ROUTE_PROTO.to_owned(),
    ]
}

/// Build the argv that deletes the `throw` route for `net` from table 52 (Go v1.106.0
/// `wgengine/router/osrouter/router_linux.go:1299-1318`).
pub(crate) fn throw_del_argv(net: &IpNet) -> Vec<String> {
    let mut argv = throw_replace_argv(net);
    argv[2] = "del".to_owned();
    argv
}

/// Like Go v1.106.0 wgengine/router/osrouter/router_linux.go:1321-1361,
/// verify the exact route after a failed delete. Only a successful empty
/// lookup proves it is already gone. Preserve the delete error otherwise.
/// `argv` is a `route del` argv; the lookup reuses it with `show`. A lookup that does not end in time
/// makes the whole delete one that did not: the route can be gone.
#[cfg(any(target_os = "linux", test))]
fn delete_route(
    mut argv: Vec<String>,
    run: impl FnOnce(&[String]) -> Result<(), HostNetError>,
    show: impl FnOnce(&[String]) -> Result<Vec<u8>, HostNetError>,
) -> Result<(), HostNetError> {
    if let Err(error) = run(&argv) {
        argv[2] = "show".to_owned();
        // `ip route show` takes a route type only after `type`; a bare `throw` there is read
        // as the prefix and the lookup fails (iproute2 `ip/iproute.c`, `iproute_list_flush_or_save`).
        if argv[3] == "throw" {
            argv.insert(3, "type".to_owned());
        }
        return match show(&argv) {
            Ok(output) if output.is_empty() => Ok(()),
            Err(late) if late.is_timeout() => Err(late),
            _ => Err(error),
        };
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
pub(crate) fn resolvectl_dns_argv(if_name: &str, ns: &[IpAddr]) -> Vec<String> {
    let mut argv = vec!["dns".to_owned(), if_name.to_owned()];
    argv.extend(ns.iter().map(IpAddr::to_string));
    argv
}

/// Build the argv for `resolvectl domain <if_name> <dom...>`.
///
/// A search domain is installed as is, so it is both a search domain and a
/// routing domain, and bare names such as `myhost` expand to it. A match
/// domain gets a `~` prefix, so it only routes queries; one that is also a
/// search domain is skipped, since the search entry already routes it (Go
/// v1.106.0 `net/dns/resolved.go:298-321`).
pub(crate) fn resolvectl_domain_argv(
    if_name: &str,
    search: &[String],
    routing_only: &[String],
) -> Vec<String> {
    let mut argv = vec!["domain".to_owned(), if_name.to_owned()];
    let mut seen = std::collections::HashSet::new();
    for d in search {
        if seen.insert(d.as_str()) {
            argv.push(d.clone());
        }
    }
    for d in routing_only {
        if seen.insert(d.as_str()) {
            argv.push(format!("~{d}"));
        }
    }
    argv
}

/// Build the argv for `resolvectl revert <if_name>` (DNS teardown).
pub(crate) fn resolvectl_revert_argv(if_name: &str) -> Vec<String> {
    vec!["revert".to_owned(), if_name.to_owned()]
}

/// Route state shared by Linux and macOS. Only the command runners differ.
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
#[derive(Default)]
pub(crate) struct InstalledRoutes {
    if_name: String,
    prefixes: Vec<IpNet>,
    /// Best-effort prefixes whose add failed while they stayed desired. Not retried until they
    /// leave the desired set, as Go keeps a failed route in `r.routes`
    /// (`wgengine/router/osrouter/router_userspace_bsd.go:177-195`).
    refused: Vec<IpNet>,
    /// Installed prefixes that another program can have deleted. The next apply adds those that it
    /// needs again. Until that works they stay installed, so that a delete does not miss them.
    unverified: Vec<IpNet>,
    /// Those of an earlier run, until the start has worked. An apply that fails leaves them.
    from_before: Vec<IpNet>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
impl InstalledRoutes {
    /// Install the `routed`/`routed_v6` prefixes of `routes` as required and its
    /// `lan_routes`/`lan_routes_v6` as best effort. IPv6 prefixes only when `include_v6`.
    pub(crate) fn apply(
        &mut self,
        routes: &HostRoutes,
        include_v6: bool,
        add: impl FnMut(&str, &IpNet) -> Result<(), HostNetError>,
        delete: impl FnMut(&str, &IpNet) -> Result<(), HostNetError>,
    ) -> Result<(), HostNetError> {
        let required = expand_all_routes(routes, include_v6);
        let best_effort = expand_best_effort(
            &routes.lan_routes,
            &routes.lan_routes_v6,
            include_v6,
            &required,
        );
        self.apply_sets(&routes.if_name, &required, &best_effort, add, delete)
    }

    /// As in Go wgengine/router/osrouter/router_linux.go:1869-1920, add
    /// before deleting and forget a prefix only after a successful delete.
    ///
    /// A failed `required` add rolls back this call's additions and returns the error. A failed
    /// `best_effort` add is logged and skipped, but one that did not end in time is an error too: all
    /// the others are in, and the next apply has to try that one again. A failed delete of a route no longer wanted keeps
    /// the new routes and the old route tracked, and returns [`HostNetError::RouteCleanup`], as
    /// Go's `cidrDiff` returns its delete failures (router_linux.go:1901-1918).
    pub(crate) fn apply_sets(
        &mut self,
        if_name: &str,
        required: &[IpNet],
        best_effort: &[IpNet],
        mut add: impl FnMut(&str, &IpNet) -> Result<(), HostNetError>,
        mut delete: impl FnMut(&str, &IpNet) -> Result<(), HostNetError>,
    ) -> Result<(), HostNetError> {
        if !valid_route_if_name(if_name, cfg!(windows)) {
            return Err(HostNetError::Route(format!(
                "invalid interface name: {if_name:?}"
            )));
        }
        // The actor owns one device. Never retry cleanup on a different one.
        if !self.prefixes.is_empty() && self.if_name != if_name {
            return Err(HostNetError::Route(format!(
                "route interface changed from {} to {if_name}",
                self.if_name
            )));
        }
        if self.if_name != if_name {
            self.refused.clear();
        }
        self.if_name = if_name.to_owned();
        // First those that are there already as far as we know. An exit node in use must not look
        // incomplete because a new route is refused. Every one gets its try: a refused route must not
        // keep another one out, and afterwards `verified` tells which are really there.
        let mut refused = None;
        self.unverified.retain(|net| {
            if !required.contains(net) {
                return true;
            }
            match add(&self.if_name, net) {
                Ok(()) => false,
                Err(e) => {
                    refused.get_or_insert(e);
                    true
                }
            }
        });
        if let Some(e) = refused {
            // The halves of an exit route that is no longer wanted go all the same.
            let mut keep = self.prefixes.clone();
            keep.retain(|net| {
                !crate::is_exit_route(net)
                    || required.contains(net)
                    || self.from_before.contains(net)
            });
            drop(Self::remove_except(
                &self.if_name,
                &mut self.prefixes,
                &keep,
                &mut delete,
                &mut self.unverified,
            ));
            self.unverified.retain(|net| self.prefixes.contains(net));
            return Err(e);
        }
        let mut added = Vec::new();
        for net in required {
            if self.prefixes.contains(net) || added.contains(net) {
                continue;
            }
            if let Err(e) = add(&self.if_name, net) {
                // The kernel can still finish the call of a program that was killed. So this one goes
                // too, and as long as nobody knows that it is gone, it stays on the list.
                let late = e.is_timeout();
                if late {
                    added.push(*net);
                }
                // HostNet requires rollback of this call's additions. Keep
                // failed rollbacks alongside the untouched old routes.
                // Failed rollbacks are logged; the add error is what the caller needs.
                drop(Self::remove_except(
                    &self.if_name,
                    &mut added,
                    &[],
                    &mut delete,
                    &mut self.unverified,
                ));
                if late && added.contains(net) && !self.unverified.contains(net) {
                    self.unverified.push(*net);
                }
                self.prefixes.extend(added);
                return Err(e);
            }
            added.push(*net);
        }

        self.refused.retain(|net| best_effort.contains(net));
        let mut open = None;
        for net in best_effort {
            let in_doubt = self.unverified.contains(net);
            if self.prefixes.contains(net) && !in_doubt
                || added.contains(net)
                || self.refused.contains(net)
            {
                continue;
            }
            let result = add(&self.if_name, net);
            // Not refused, only without an answer. Without an error nobody would try again.
            if let Err(e) = &result
                && e.is_timeout()
            {
                open.get_or_insert_with(|| {
                    format!("it is not known whether the LAN route {net} is in: {e}")
                });
            }
            match result {
                Ok(()) if in_doubt => self.unverified.retain(|other| other != net),
                Ok(()) => added.push(*net),
                // It can be in, or go in later. The next apply adds it again, or takes it out.
                Err(e) if in_doubt => {
                    // Already in the log. "File exists" comes each time if the route is in `main`.
                    tracing::debug!(if_name = %self.if_name, %net, error = %e, "a LAN route is still in doubt");
                }
                Err(e) if e.is_timeout() => {
                    tracing::warn!(if_name = %self.if_name, %net, error = %e, "a LAN route may be missing");
                    added.push(*net);
                    self.unverified.push(*net);
                }
                Err(e) => {
                    tracing::warn!(
                        if_name = %self.if_name,
                        %net,
                        error = %e,
                        "host refused a LAN route; that subnet stays on the local network"
                    );
                    self.refused.push(*net);
                }
            }
        }

        let keep: Vec<IpNet> = required.iter().chain(best_effort).copied().collect();
        let failed = Self::remove_except(
            &self.if_name,
            &mut self.prefixes,
            &keep,
            delete,
            &mut self.unverified,
        );
        self.prefixes.extend(added);
        self.unverified.retain(|net| self.prefixes.contains(net));
        match failed.as_slice() {
            [] => open.map_or(Ok(()), |open| Err(HostNetError::RouteCleanup(open))),
            [only] => Err(HostNetError::RouteCleanup(only.clone())),
            [first, ..] => Err(HostNetError::RouteCleanup(format!(
                "{} routes are left over; the first: {first}",
                failed.len()
            ))),
        }
    }

    /// Delete every installed prefix not in `desired`, the ones of an exit node first: without an exit
    /// node behind them they take the host off the network. A prefix whose delete fails stays
    /// installed so a later call retries it; the failures are returned. After a delete that did not end
    /// in time the route can be gone all the same, so it is `unverified` then.
    fn remove_except(
        if_name: &str,
        installed: &mut Vec<IpNet>,
        desired: &[IpNet],
        mut delete: impl FnMut(&str, &IpNet) -> Result<(), HostNetError>,
        unverified: &mut Vec<IpNet>,
    ) -> Vec<String> {
        let mut failed = Vec::new();
        for exit in [true, false] {
            installed.retain(|net| {
                if desired.contains(net) || crate::is_exit_route(net) != exit {
                    return true;
                }
                if let Err(e) = delete(if_name, net) {
                    tracing::warn!(%if_name, %net, error = %e, "failed to delete host route");
                    failed.push(format!("could not delete {net}: {e}"));
                    if e.is_timeout() && !unverified.contains(net) {
                        unverified.push(*net);
                    }
                    return true;
                }
                false
            });
        }
        failed
    }

    pub(crate) fn teardown(
        &mut self,
        delete: impl FnMut(&str, &IpNet) -> Result<(), HostNetError>,
    ) {
        self.refused.clear();
        // Teardown is best effort: a failed delete is logged and stays tracked, and so does the doubt
        // about its route.
        drop(Self::remove_except(
            &self.if_name,
            &mut self.prefixes,
            &[],
            delete,
            &mut self.unverified,
        ));
        self.unverified.retain(|net| self.prefixes.contains(net));
    }

    /// Whether nothing is installed.
    pub(crate) fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }

    /// The interface these routes belong to (empty until the first apply).
    #[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
    pub(crate) fn if_name(&self) -> &str {
        &self.if_name
    }

    /// The prefixes currently installed.
    pub(crate) fn installed(&self) -> &[IpNet] {
        &self.prefixes
    }

    /// Drop `prefixes` from the tracked installed and refused sets without issuing deletes
    /// (used when another route in the same table replaced them and was later rolled back, and when
    /// someone else removed them).
    pub(crate) fn forget(&mut self, prefixes: &[IpNet]) {
        if prefixes.is_empty() {
            return;
        }
        self.prefixes.retain(|net| !prefixes.contains(net));
        self.refused.retain(|net| !prefixes.contains(net));
        self.unverified.retain(|net| !prefixes.contains(net));
    }

    /// Have the next apply that wants `net` add it again.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn doubt(&mut self, net: IpNet) {
        if !self.unverified.contains(&net) {
            self.unverified.push(net);
        }
    }

    /// Have the next apply add the routes of an exit node again.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn recheck_exit_routes(&mut self) {
        self.unverified.retain(|net| !crate::is_exit_route(net));
        let exit = self.prefixes.iter().filter(|net| crate::is_exit_route(net));
        self.unverified.extend(exit);
    }

    /// The installed prefixes that are known to be there: no other program can have deleted them since
    /// the last recheck, and the last call about them ended in time.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn verified(&self) -> Vec<IpNet> {
        let mut routes = self.prefixes.clone();
        routes.retain(|net| !self.unverified.contains(net));
        routes
    }

    /// Clear `prefixes` from the refused set so the next `apply_sets` retries adding them
    /// (used when restoring a displaced throw route fails during rollback).
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn allow_retry(&mut self, prefixes: &[IpNet]) {
        if prefixes.is_empty() {
            return;
        }
        self.refused.retain(|net| !prefixes.contains(net));
    }

    /// Record a prefix that was restored directly into the kernel table (for example, putting a
    /// displaced TUN route back over a fallback throw during rollback), or that is found in the route
    /// table again.
    #[cfg(any(target_os = "linux", windows, test))]
    pub(crate) fn record(&mut self, if_name: &str, net: IpNet) {
        if self.prefixes.is_empty() {
            self.if_name = if_name.to_owned();
        }
        self.refused.retain(|p| p != &net);
        if !self.prefixes.contains(&net) {
            self.prefixes.push(net);
        }
    }
}

#[cfg(any(target_os = "linux", test))]
mod imp {
    use std::{
        ffi::OsStr,
        io::ErrorKind,
        process::{Command, Output},
        time::Instant,
    };

    use ipnet::IpNet;

    use super::{
        Family, InstalledRoutes, MAIN_ROUTE_TABLE, ROUTE_PROTO, TAILSCALE_ROUTE_TABLE,
        addr_del_argv, addr_replace_argv, delete_route, policy_rules_add_argvs,
        policy_rules_del_argvs, resolvectl_dns_argv, resolvectl_domain_argv,
        resolvectl_revert_argv, route_add_argv, route_del_argv, route_replace_argv, throw_del_argv,
        throw_replace_argv,
    };
    use crate::{
        HostDns, HostNet, HostNetError, HostRoutes, expand_all_routes, expand_best_effort,
        primary_and_domains, process, valid_dns_name, valid_if_name,
    };

    #[cfg(any(target_os = "linux", all(test, unix)))]
    use crate::linux_dns::Backend;

    /// `ip(8)` binary (iproute2).
    const IP_BIN: &str = "ip";
    /// `resolvectl(1)` binary (systemd-resolved).
    const RESOLVECTL_BIN: &str = "resolvectl";
    /// `busctl(1)` comes with systemd, as `resolvectl` does.
    const BUSCTL_BIN: &str = "busctl";

    /// Go v1.106.0 router_linux.go:1512-1523,1581-1635 assumes a single
    /// owner. Two runtimes would each delete the other's rules and replace
    /// the shared MagicDNS route (ipn/ipnlocal/local.go:7005-7007).
    #[derive(Clone)]
    pub(super) struct PolicyLease {
        #[cfg(target_os = "linux")]
        _socket: std::sync::Arc<std::os::unix::net::UnixDatagram>,
    }

    #[cfg(test)]
    impl PolicyLease {
        pub(super) fn fake() -> Self {
            Self {
                #[cfg(target_os = "linux")]
                _socket: std::os::unix::net::UnixDatagram::unbound().unwrap().into(),
            }
        }
    }

    #[cfg(target_os = "linux")]
    impl PolicyLease {
        /// Abstract socket names are scoped to the network namespace and
        /// released even on a crash. No filesystem or PID cleanup is needed.
        pub(super) fn bind(name: &[u8]) -> std::io::Result<Self> {
            use std::os::{
                linux::net::SocketAddrExt,
                unix::net::{SocketAddr, UnixDatagram},
            };

            let addr = SocketAddr::from_abstract_name(name)?;
            Ok(Self {
                _socket: UnixDatagram::bind_addr(&addr)?.into(),
            })
        }
    }

    /// The routes of this node that a crashed run left in table 52.
    #[derive(Debug, Default, PartialEq, Eq)]
    pub(super) struct Leftovers {
        pub(super) throws: Vec<IpNet>,
        /// Routes into the TUN interface. They stay only if the interface outlives the node.
        pub(super) tun: Vec<IpNet>,
    }

    /// What table `main` has on the TUN interface, without the routes of the kernel.
    #[derive(Debug, Default, PartialEq, Eq)]
    pub(super) struct MainRoutes {
        /// The routes that a crashed run left.
        pub(super) own: Vec<IpNet>,
        pub(super) other: Vec<OtherRoute>,
        /// The prefix of each route, whoever it is from, that `ip route replace` by this node replaces.
        pub(super) there: Vec<IpNet>,
    }

    /// A route on the TUN interface that does not count as one of this node.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct OtherRoute {
        /// The prefix, if `ip route replace` by this node puts its own route in the place of this one.
        pub(super) replaced_by: Option<IpNet>,
        /// Which route it is, why it does not count, and how to remove it.
        pub(super) text: String,
    }

    /// Why table 52 cannot be used.
    #[derive(Debug)]
    pub(super) struct Refused {
        pub(super) error: HostNetError,
        /// The table was read, and no route in it goes to the TUN.
        pub(super) tun_is_clear: bool,
    }

    impl From<HostNetError> for Refused {
        fn from(error: HostNetError) -> Self {
            Self {
                error,
                tun_is_clear: false,
            }
        }
    }

    impl From<Refused> for HostNetError {
        fn from(refused: Refused) -> Self {
            refused.error
        }
    }

    /// What a node finds on the host before its first good apply. A start that fails leaves all of it
    /// ([`LinuxHostNet::leave_found`]): without the exit routes of a crashed run, the traffic of the host
    /// would leave directly.
    #[derive(Debug, Default)]
    struct Found {
        /// The interface had the node's IPv4 address ([`HostNet::address_was_there`]).
        address: bool,
        /// The routes into the TUN, as a rule of a crashed run. Its policy rules and firewall rules belong
        /// to them.
        tun: Vec<IpNet>,
        /// Its `throw` routes.
        throws: Vec<IpNet>,
        /// [`MainRoutes::there`]. Those that the node needs are in `tun` too.
        main: Vec<IpNet>,
    }

    impl Found {
        fn add(&mut self, tun: &[IpNet], throws: &[IpNet]) {
            for (known, new) in [(&mut self.tun, tun), (&mut self.throws, throws)] {
                for net in new {
                    if !known.contains(net) {
                        known.push(*net);
                    }
                }
            }
        }
    }

    /// The `ip(8)` operations [`LinuxHostNet`] needs. The host runs real commands; tests record.
    pub(super) trait IpOps {
        /// Whether `ip <family> rule` works, i.e. the kernel has policy routing for that family
        /// (Go `wgengine/router/osrouter/router_linux.go:157-158`).
        /// An error means that it is not known.
        fn policy_routing(&self, family: Family) -> Result<bool, HostNetError>;
        /// Claim policy routing in this network namespace and inspect table 52 for each of
        /// `families`. Returns what a crashed run left there; `if_name` is the TUN of this one.
        fn claim(
            &self,
            families: &[Family],
            if_name: &str,
        ) -> Result<(PolicyLease, Leftovers), HostNetError>;
        /// Inspect table 52 for `family` under a lease already held, as [`Self::claim`] does.
        fn inspect(&self, family: Family, if_name: &str) -> Result<Leftovers, Refused>;
        /// The routes in table `main` that go to the TUN.
        fn main_routes(&self, family: Family, if_name: &str) -> Result<MainRoutes, HostNetError>;
        fn route_add(&self, if_name: &str, net: &IpNet, table: &str) -> Result<(), HostNetError>;
        /// Add a route without replacing one already there for the prefix ([`route_add_argv`]).
        fn route_add_new(
            &self,
            if_name: &str,
            net: &IpNet,
            table: &str,
        ) -> Result<(), HostNetError>;
        fn route_del(&self, if_name: &str, net: &IpNet, table: &str) -> Result<(), HostNetError>;
        fn throw_add(&self, net: &IpNet) -> Result<(), HostNetError>;
        fn throw_del(&self, net: &IpNet) -> Result<(), HostNetError>;
        /// Whether the rule was missing. Adding one that is already there is not an error.
        fn rule_add(&self, argv: &[String]) -> Result<bool, HostNetError>;
        fn rule_del(&self, argv: &[String]) -> Result<(), HostNetError>;
        fn addr_add(&self, if_name: &str, net: &IpNet) -> Result<(), HostNetError>;
        fn addr_del(&self, if_name: &str, net: &IpNet) -> Result<(), HostNetError>;
        /// The addresses on the interface.
        fn addrs(&self, if_name: &str) -> Result<Vec<IpNet>, HostNetError>;
        /// The table with routes of an exit node that a node left on the TUN, if there is one.
        fn exit_table(
            &self,
            family: Family,
            if_name: &str,
        ) -> Result<Option<&'static str>, HostNetError>;
        /// Whether another node is known to run in this network namespace.
        fn other_node_runs(&self) -> bool;
        /// Whether `if_name` is known to be a TUN that outlives its node.
        fn is_persistent(&self, if_name: &str) -> bool;
    }

    /// Linux host-networking implementation.
    ///
    /// Tracks exactly what it installed so [`HostNet::teardown`] (and
    /// rollback-on-partial-failure) reverses precisely that and nothing else.
    pub(crate) struct LinuxHostNet {
        /// What was on the host before, until the first good apply ([`Self::settle_start`]).
        before_start: Option<Found>,
        /// Expanded route prefixes currently installed, in [`Self::route_table`].
        installed_routes: InstalledRoutes,
        /// The node's IPv6 address on the TUN, while it is there.
        address: InstalledRoutes,
        /// The interface and the IPv4 address that the device came with, from the first claim until the
        /// teardown took the address off. The interface can outlive the node.
        own_v4: Option<(String, IpNet)>,
        /// Whether the interface has no stale addresses ([`Self::sweep_addrs`]).
        swept: bool,
        #[cfg(target_os = "linux")]
        firewall: crate::linux_netfilter::Firewall,
        /// `throw` routes in table 52 for `HostRoutes::local_routes`.
        throw_routes: InstalledRoutes,
        /// Throw routes belonging to the last applied configuration (separate from
        /// `throw_routes.installed()`, which may also contain leftovers from a failed rollback
        /// delete that must be retried rather than preserved).
        applied_throws: Vec<IpNet>,
        /// Displaced throw routes whose rollback restore failed and that must stay retryable
        /// across applies until restored or no longer needed by a successful apply (Go retries
        /// every missing LocalRoute in `cidrDiff`, `wgengine/router/osrouter/router_linux.go:470-474,1882-1892`).
        pending_throw_restores: Vec<IpNet>,
        /// Fallback throw routes deliberately kept because rollback could not restore the TUN
        /// route they displaced. Tracked separately from throws left by a failed rollback delete
        /// so subsequent failed applies preserve the fallback and keep retrying the TUN restore
        /// until it succeeds or an apply commits a new configuration.
        fallback_throws: Vec<IpNet>,
        /// `throw` routes that can be in table 52 although a TUN route should have replaced them, or can
        /// have replaced a TUN route that stays tracked: a call for one of the two did not end in time.
        throws_in_doubt: Vec<IpNet>,
        /// Whether the kernel has policy routing, probed on the first route apply.
        policy_routing: Option<bool>,
        /// Whether the kernel has IPv6 policy routing, probed the first time IPv6 is usable.
        policy_routing_v6: Option<bool>,
        /// Why the IPv6 rules are not in, as the log has it already.
        v6_rules_failure: Option<String>,
        /// IPv6 routes of a crashed run on the TUN that stay while the IPv6 rules are not all in
        /// ([`Self::add_v6_rules`]). An apply does not touch them, but a stop takes them out. `None`
        /// while it is not known whether there are any.
        left_v6: Option<Vec<IpNet>>,
        /// Families whose rules this instance installs. Chosen when no rule is installed.
        families: Vec<Family>,
        /// Track each successful add, per family, until its delete succeeds,
        /// including any rollback that teardown must retry.
        rules_installed: [[bool; 4]; 2],
        /// A rule in `rules_installed` can be missing: another program can have deleted it, or a delete
        /// did not work for sure. The next apply adds the missing ones.
        recheck_rules: bool,
        /// Held through rollback and until the last route is removed.
        policy_lease: Option<PolicyLease>,
        /// Families whose table 52 was inspected under `policy_lease`.
        inspected: Vec<Family>,
        /// Families whose old routes in `main` were taken over ([`Self::take_over_main`]).
        main_taken_over: Vec<Family>,
        /// Why that did not work, as the log has it already.
        main_failure: Option<String>,
        /// Interface a `resolvectl` DNS config was applied to, if any.
        dns_if: Option<String>,
        /// The systemd-resolved that has this config ([`resolved_owner`]).
        resolved: Option<String>,
        /// The time that is left for the change of the DNS settings that has begun. What the caller does
        /// between the calls does not count.
        dns_left: Option<std::time::Duration>,
        /// The DNS settings that [`Self::close_dns`] could not take back, for [`Self::left_behind`].
        dns_stays: Option<&'static str>,
        /// What sets the DNS of this host, once that is known.
        #[cfg(any(target_os = "linux", all(test, unix)))]
        pub(super) dns: Option<crate::linux_dns::Backend>,
        /// The last answer of [`HostNet::base_dns`], which MagicDNS uses.
        #[cfg(target_os = "linux")]
        base_dns: Option<crate::BaseDns>,
        /// The IPv6 routes are gone from the interface, whatever `installed_routes` says.
        #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
        v6_routes_lost: bool,
    }

    impl LinuxHostNet {
        /// Construct an empty instance that has installed nothing yet.
        pub(crate) fn new() -> Self {
            Self {
                before_start: Some(Found::default()),
                installed_routes: InstalledRoutes::default(),
                address: InstalledRoutes::default(),
                own_v4: None,
                swept: false,
                #[cfg(target_os = "linux")]
                firewall: Default::default(),
                throw_routes: InstalledRoutes::default(),
                applied_throws: Vec::new(),
                pending_throw_restores: Vec::new(),
                fallback_throws: Vec::new(),
                throws_in_doubt: Vec::new(),
                policy_routing: None,
                policy_routing_v6: None,
                v6_rules_failure: None,
                left_v6: None,
                families: Vec::new(),
                rules_installed: [[false; 4]; 2],
                recheck_rules: false,
                policy_lease: None,
                inspected: Vec::new(),
                main_taken_over: Vec::new(),
                main_failure: None,
                dns_if: None,
                resolved: None,
                dns_left: None,
                dns_stays: None,
                #[cfg(any(target_os = "linux", all(test, unix)))]
                dns: None,
                #[cfg(target_os = "linux")]
                base_dns: None,
                v6_routes_lost: false,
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

        /// Call `set`, which takes the IPv6 routes off the interface if `drops_v6`, and put them back.
        #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
        pub(super) fn keep_v6_routes_with(
            &mut self,
            drops_v6: bool,
            ops: &impl IpOps,
            set: impl FnOnce(&mut Self) -> Result<(), HostNetError>,
        ) -> Result<(), HostNetError> {
            self.v6_routes_lost |= drops_v6;
            // It can drop them and fail then.
            let result = set(self);
            if self.v6_routes_lost {
                let routes = &self.installed_routes;
                for net in routes.installed().iter().filter(|net| net.addr().is_ipv6()) {
                    ops.route_add(routes.if_name(), net, self.route_table())?;
                }
                self.v6_routes_lost = false;
            }
            result
        }

        fn any_rule_installed(&self) -> bool {
            self.rules_installed.iter().flatten().any(|&r| r)
        }

        fn rules_complete(&self) -> bool {
            !self.families.is_empty()
                && self
                    .families
                    .iter()
                    .all(|f| self.rules_installed[f.index()].iter().all(|&r| r))
        }

        /// [`Self::install_routes_with`], and note whether the start has worked.
        pub(super) fn apply_routes_with(
            &mut self,
            routes: &HostRoutes,
            v6_usable: bool,
            ops: &impl IpOps,
        ) -> Result<(), HostNetError> {
            let result = self.install_routes_with(routes, v6_usable, ops);
            self.settle_start(&result);
            result
        }

        /// The one place that decides when a start is over: with the first apply that puts the routes in.
        /// From then on all that is there belongs to this node, and a stop takes it out. Until then a stop
        /// is the end of a failed start ([`Self::leave_found`]).
        ///
        /// The caller decides in the same way whether the node runs ([`HostNetError::routes_in_place`]).
        fn settle_start(&mut self, result: &Result<(), HostNetError>) {
            if result
                .as_ref()
                .err()
                .is_none_or(HostNetError::routes_in_place)
            {
                self.before_start = None;
            }
        }

        /// Install `routes` and the node's IPv6 address.
        ///
        /// The address goes on wherever IPv6 routes do, and stays off where IPv6 is unavailable
        /// (Go `getV6Available`, `wgengine/router/osrouter/router_linux.go:1001-1004`). It comes
        /// after the routes, which do not need it, so a failed address never keeps an exit
        /// node's routes out.
        fn install_routes_with(
            &mut self,
            routes: &HostRoutes,
            v6_usable: bool,
            ops: &impl IpOps,
        ) -> Result<(), HostNetError> {
            self.forget_dropped_address(v6_usable);
            let mut result = self.apply_route_tables(routes, v6_usable, ops);
            if result.is_ok() && self.recheck_rules {
                result = Err(HostNetError::RouteCleanup(
                    "the policy rules could not be checked".to_owned(),
                ));
            }
            if result.as_ref().is_err_and(|e| !e.routes_in_place()) {
                return self.name_ipv6_around_exit(result, routes, v6_usable);
            }
            let want: Vec<IpNet> = routes
                .self_v6
                .filter(|_| self.v6_routed(v6_usable))
                .map(IpNet::V6)
                .into_iter()
                .collect();
            let address = self.address.apply_sets(
                &routes.if_name,
                &want,
                &[],
                |iface, net| ops.addr_add(iface, net),
                |iface, net| ops.addr_del(iface, net),
            );
            let swept = self.sweep_addrs(routes, ops);
            let result = result
                .and(address.map_err(|e| HostNetError::Address(e.to_string())))
                .and(swept);
            self.name_ipv6_around_exit(result, routes, v6_usable)
        }

        /// Take the Tailscale addresses off the interface that an earlier process left there (Go
        /// v1.106.8 `wgengine/router/osrouter/router_linux.go:487-545`). Once is enough: from then on
        /// this process knows its own.
        ///
        /// The node's own IPv4 address goes on first if it is not there with this prefix. Only then can
        /// the same address with another one go.
        fn sweep_addrs(
            &mut self,
            routes: &HostRoutes,
            ops: &impl IpOps,
        ) -> Result<(), HostNetError> {
            let (false, Some(services), Some((if_name, own_v4))) =
                (self.swept, &routes.service_addrs, &self.own_v4)
            else {
                return Ok(());
            };
            let found = match ops.addrs(if_name) {
                Ok(found) => found,
                Err(error) if error.is_timeout() => {
                    return Err(HostNetError::Address(error.to_string()));
                }
                // As in Go, only the next apply looks again.
                Err(error) => {
                    tracing::warn!(%error, "cannot look for stale addresses on the TUN");
                    return Ok(());
                }
            };
            if !found.contains(own_v4) {
                (ops.addr_add(if_name, own_v4))
                    .map_err(|e| HostNetError::Address(e.to_string()))?;
            }
            let own = [Some(*own_v4), routes.self_v6.map(IpNet::from)];
            let mut failed = Vec::new();
            for net in found {
                // The node's address from before stays while the new one is refused. `apply_sets` takes
                // it off later.
                if own.contains(&Some(net))
                    || self.address.installed().contains(&net)
                    || !crate::is_tailscale_ip(net.addr())
                    || services.contains(&net.addr())
                {
                    continue;
                }
                match ops.addr_del(if_name, &net) {
                    Ok(()) => tracing::info!(%net, "took a stale address off the TUN"),
                    Err(error) => failed.push(format!("{net} of an earlier node stays: {error}")),
                }
            }
            self.swept = failed.is_empty();
            match self.swept {
                true => Ok(()),
                false => Err(HostNetError::Address(failed.join("; "))),
            }
        }

        /// The `result` of an apply, which also says so when IPv6 goes around the exit node in use, or
        /// stays out of the tunnel for a reason that can pass. A failed apply can leave the exit routes
        /// from before in use.
        fn name_ipv6_around_exit(
            &self,
            result: Result<(), HostNetError>,
            routes: &HostRoutes,
            v6_usable: bool,
        ) -> Result<(), HostNetError> {
            // Another program can have deleted the others.
            let verified = &self.installed_routes.verified();
            let failed = result.as_ref().is_err_and(|e| !e.routes_in_place());
            let leftovers = self.v6_leftovers(v6_usable);
            let reason = match self.ipv6_around_exit(routes, v6_usable) {
                Some((reason, retry))
                    if !failed || !routes.new_exit_node && crate::has_v4_exit_routes(verified) =>
                {
                    Some((reason, retry))
                }
                // Nobody has looked yet. The exit routes of a crashed run can be in, and then nothing goes
                // around them.
                _ if failed && !self.has_looked(Family::V4) => None,
                _ if failed => {
                    let installed = self.installed_routes.installed();
                    let v6 = v6_usable && self.has_looked(Family::V6);
                    crate::exit_routes_in_doubt(installed, verified, routes, v6)
                        .map(|reason| (reason, true))
                }
                // Also without any IPv6 route to install: nobody else has the apply tried again.
                _ if leftovers.is_some() => leftovers.map(|reason| (reason, true)),
                // Without an exit node: nothing goes around it, but peers are out of reach over IPv6.
                _ if !routes.routed_v6.is_empty()
                    && v6_usable
                    && !self.v6_routed(v6_usable)
                    && self.policy_routing_v6 != Some(false) =>
                {
                    let reason = "the IPv6 policy rules are not installed, so IPv6 traffic does not go \
                                  into the tunnel";
                    Some((reason.to_owned(), true))
                }
                _ => None,
            };
            match reason {
                Some((reason, retry)) => {
                    Err(HostNetError::partial_family(result, reason, retry, false))
                }
                None => result,
            }
        }

        /// Whether this node knows which exit routes of `family` are on the host. Before its first good
        /// apply it has to look for those of a crashed run.
        fn has_looked(&self, family: Family) -> bool {
            self.before_start.is_none()
                || match self.policy_routing {
                    Some(true) => {
                        self.inspected.contains(&family)
                            || family == Family::V6
                                && (self.policy_routing_v6 == Some(false)
                                    || self.left_v6.as_ref().is_some_and(Vec::is_empty))
                    }
                    Some(false) => self.main_taken_over.contains(&family),
                    None => false,
                }
        }

        /// What to say while the IPv6 rules are not in and IPv6 routes of a crashed run stay in table 52,
        /// or nobody could tell yet whether there are any. The rules of that run can be there too, so the
        /// traffic can go either way.
        fn v6_leftovers(&self, v6_usable: bool) -> Option<String> {
            let waits = v6_usable
                && self.policy_routing == Some(true)
                && self.policy_routing_v6 != Some(false)
                && !self.families.contains(&Family::V6);
            let failure = self.v6_rules_failure.as_ref().filter(|_| waits)?;
            let state = match &self.left_v6 {
                None => {
                    "the IPv6 policy rules are not installed, and it is not known whether an earlier run \
                     left IPv6 routes on the TUN interface"
                }
                Some(left) if left.is_empty() => return None,
                Some(_) => {
                    "IPv6 routes of an earlier run are still on the TUN interface, and the IPv6 policy \
                     rules are not complete"
                }
            };
            Some(format!(
                "{state}, so IPv6 traffic may go into the tunnel or around it: {failure}"
            ))
        }

        /// Why the IPv6 routes of an exit node in `routes` stay out although the interface has IPv6,
        /// and whether to try again: there are no IPv6 policy rules, and IPv6 traffic goes around the
        /// exit node, or would go around one that is new.
        fn ipv6_around_exit(&self, routes: &HostRoutes, v6_usable: bool) -> Option<(String, bool)> {
            let exit = routes.routed_v6.iter().any(|net| net.prefix_len() == 0);
            if !exit || !v6_usable || self.v6_routed(v6_usable) {
                return None;
            }
            if !routes.new_exit_node
                && let Some(reason) = self.v6_leftovers(v6_usable)
            {
                return Some((reason, true));
            }
            let no_policy_routing = self.policy_routing_v6 == Some(false);
            let reason = match (no_policy_routing, routes.new_exit_node) {
                (true, false) => {
                    "the kernel has no IPv6 policy routing, so IPv6 traffic goes around the exit \
                     node; disable IPv6 on the TUN interface to use the exit node for IPv4 only"
                }
                (true, true) => {
                    "the exit node is not used: the kernel has no IPv6 policy routing, so IPv6 \
                     traffic would go around it; disable IPv6 on the TUN interface to use the exit \
                     node for IPv4 only"
                }
                (false, false) => {
                    "the IPv6 policy rules are not installed, so IPv6 traffic goes around the \
                     exit node"
                }
                (false, true) => {
                    "the exit node is not used: the IPv6 policy rules are not installed, so IPv6 \
                     traffic would go around it"
                }
            };
            Some((reason.to_owned(), !no_policy_routing))
        }

        /// See [`HostNet::has_exit_routes`]. IPv6 counts where the interface has it.
        pub(super) fn has_exit_routes_with(&self, v6_usable: bool) -> bool {
            let routes = &self.installed_routes.verified();
            !self.recheck_rules
                && crate::has_v4_exit_routes(routes)
                && (!v6_usable || crate::has_v6_exit_routes(routes))
        }

        /// The kernel drops every IPv6 address when IPv6 goes off on an interface. This comes before
        /// everything that can fail: the DNS settings must not keep a server that is out of reach,
        /// and the address must go on again when IPv6 is back.
        fn forget_dropped_address(&mut self, v6_usable: bool) {
            if !v6_usable {
                let gone = self.address.installed().to_vec();
                self.address.forget(&gone);
            }
        }

        /// Whether IPv6 routes go into the TUN: it has IPv6, and with policy routing also the
        /// IPv6 rules.
        fn v6_routed(&self, v6_usable: bool) -> bool {
            v6_usable && (self.policy_routing != Some(true) || self.families.contains(&Family::V6))
        }

        /// Check `routes` and claim this network namespace, before anything in it changes. Returns
        /// whether the kernel has policy routing. Without it, a claim that fails is no error.
        pub(super) fn claim_with(
            &mut self,
            routes: &HostRoutes,
            v6_usable: bool,
            ops: &impl IpOps,
        ) -> Result<bool, HostNetError> {
            // Reject bad input before touching namespace-wide state.
            if !valid_if_name(&routes.if_name) {
                return Err(HostNetError::Route(format!(
                    "invalid interface name: {:?}",
                    routes.if_name
                )));
            }
            // Before all that can fail.
            self.own_v4
                .get_or_insert_with(|| (routes.if_name.clone(), routes.self_v4.into()));
            for tracked in [&self.installed_routes, &self.throw_routes] {
                if !tracked.is_empty() && tracked.if_name() != routes.if_name {
                    return Err(HostNetError::Route(format!(
                        "route interface changed from {} to {}",
                        tracked.if_name(),
                        routes.if_name
                    )));
                }
            }
            let policy_routing = match self.policy_routing {
                Some(available) => available,
                None => {
                    let available = ops.policy_routing(Family::V4)?;
                    if !available {
                        tracing::warn!(
                            "kernel has no policy routing; TUN routes go in the main table \
                             and underlay sockets are not kept out of the tunnel"
                        );
                    }
                    *self.policy_routing.insert(available)
                }
            };

            if policy_routing && (!self.rules_complete() || self.inspected.is_empty()) {
                if !self.any_rule_installed() {
                    self.families = vec![Family::V4];
                    if v6_usable && self.v6_policy_routing(ops) {
                        self.families.push(Family::V6);
                    }
                }
                if self.policy_lease.is_none() {
                    let (lease, left) = ops.claim(&self.families, &routes.if_name)?;
                    // A failed delete drops the lease here, and the next apply claims again.
                    self.take_over(&routes.if_name, left, ops)?;
                    self.policy_lease = Some(lease);
                    self.inspected = self.families.clone();
                }
                // IPv6 can come up between a failed apply, which keeps the lease, and the next one.
                for family in self.families.clone() {
                    if !self.inspected.contains(&family) {
                        let left = ops.inspect(family, &routes.if_name)?;
                        self.take_over(&routes.if_name, left, ops)?;
                        self.inspected.push(family);
                    }
                }
            } else if !policy_routing {
                self.take_over_main(routes, v6_usable, ops)?;
            }
            Ok(policy_routing)
        }

        /// Without policy routing, take over the routes that a crashed run left in `main`, once for each
        /// IP version. As in [`Self::take_over`], the apply deletes what it does not want.
        ///
        /// A route counts as ours only if all of this is true:
        /// - It has [`ROUTE_PROTO`].
        /// - It goes only to our TUN, and has only the attributes that ours have ([`own_tun_route`]).
        /// - This node has the claim of the network namespace, which it keeps from here on.
        /// - Nobody else has the TUN open. The caller holds it, and Linux lets only one program do that.
        ///
        /// Every other route stays and is no reason to refuse the start: `main` belongs to the host. The
        /// log names those on the TUN once.
        ///
        /// A start that fails must not take out what was there. So before the first good apply, each route on
        /// the TUN for a prefix that the node needs counts as found, whoever it is from: the node puts its own
        /// one in its place.
        ///
        /// # Errors
        ///
        /// Before the first good apply, if the node has routes of an exit node and nobody can tell which are
        /// there already. Nothing has changed then.
        fn take_over_main(
            &mut self,
            routes: &HostRoutes,
            v6_usable: bool,
            ops: &impl IpOps,
        ) -> Result<(), HostNetError> {
            let if_name = &routes.if_name;
            let required = expand_all_routes(routes, v6_usable);
            for family in Family::ALL {
                if self.main_taken_over.contains(&family) || family == Family::V6 && !v6_usable {
                    continue;
                }
                if self.policy_lease.is_none() {
                    match ops.claim(&[], if_name) {
                        Ok((lease, _)) => self.policy_lease = Some(lease),
                        Err(error) => {
                            self.main_failed(if_name, &error);
                            if self.before_start.is_none() {
                                return Ok(());
                            }
                        }
                    }
                }
                let claimed = self.policy_lease.is_some();
                let mut found = match ops.main_routes(family, if_name) {
                    Ok(found) => found,
                    Err(error) => {
                        let exit = required.iter().any(|net| {
                            crate::is_exit_route(net)
                                && net.addr().is_ipv6() == (family == Family::V6)
                        });
                        if exit && self.before_start.is_some() {
                            return Err(HostNetError::Route(format!(
                                "cannot read the main table, so it is not known whether the routes of an \
                                 exit node from an earlier run are still there: {error}"
                            )));
                        }
                        if claimed {
                            self.main_failed(if_name, &error);
                        }
                        continue;
                    }
                };
                // Not what this instance already knows, as what a stop could not delete.
                let known = self.installed_routes.installed();
                found.own.retain(|net| !known.contains(net));
                found.there.retain(|net| !known.contains(net));
                if claimed {
                    self.main_taken_over.push(family);
                    if !found.own.is_empty() {
                        tracing::info!(
                            %if_name,
                            routes = found.own.len(),
                            "took over the routes that an earlier run left in the main table"
                        );
                    }
                    if let Some(before) = &mut self.before_start {
                        before.add(&found.own, &[]);
                    }
                    for net in found.own {
                        self.installed_routes.record(if_name, net);
                    }
                    let installed = self.installed_routes.installed();
                    for route in found.other {
                        // The apply puts its own route in the place of this one, but not if it has taken
                        // one over for this prefix. Then both stay.
                        if route
                            .replaced_by
                            .is_some_and(|net| required.contains(&net) && !installed.contains(&net))
                        {
                            continue;
                        }
                        tracing::warn!("{}", route.text);
                    }
                }
                if let Some(before) = &mut self.before_start {
                    before.main.extend(found.there);
                }
            }
            if let Some(before) = &mut self.before_start {
                for net in before.main.clone() {
                    if required.contains(&net) && !self.installed_routes.installed().contains(&net)
                    {
                        before.add(&[net], &[]);
                        self.installed_routes.record(if_name, net);
                        // Not with our mark yet.
                        self.installed_routes.doubt(net);
                    }
                }
            }
            Ok(())
        }

        /// Log why old routes in `main` stay. Every apply tries again, so the same reason is logged only
        /// once.
        fn main_failed(&mut self, if_name: &str, error: &HostNetError) {
            if error.is_new(&mut self.main_failure) {
                tracing::warn!(
                    %if_name,
                    %error,
                    "cannot take over old routes in the main table; if an earlier run crashed, its \
                     routes on the TUN stay there"
                );
            }
        }

        /// `left` without the routes that this instance already knows, as those that a stop could not delete.
        fn without_own(&self, mut left: Leftovers) -> Leftovers {
            let (tun, throws) = (&self.installed_routes, &self.throw_routes);
            left.tun.retain(|net| !tun.installed().contains(net));
            left.throws.retain(|net| !throws.installed().contains(net));
            left
        }

        /// Take over what a crashed run left in table 52.
        ///
        /// A leftover `throw` keeps its prefix out of the exit node's routes, so all of them go before
        /// the table is used. A route into the TUN stays, as if this instance had installed it: the
        /// apply adds what is missing and then deletes what it does not want. Deleting it here would
        /// send the traffic of an exit node around the tunnel until the apply adds it again. The policy
        /// rules stay for the same reason, and the apply adds the missing ones.
        fn take_over(
            &mut self,
            if_name: &str,
            left: Leftovers,
            ops: &impl IpOps,
        ) -> Result<(), HostNetError> {
            let left = self.without_own(left);
            if let Some(found) = &mut self.before_start {
                found.add(&left.tun, &left.throws);
            }
            for net in &left.throws {
                ops.throw_del(net)?;
            }
            if left.tun.is_empty() {
                return Ok(());
            }
            tracing::info!(
                %if_name,
                routes = left.tun.len(),
                "took over the routes that an earlier run left on the TUN"
            );
            for net in &left.tun {
                self.installed_routes.record(if_name, *net);
            }
            for family in &self.families {
                self.rules_installed[family.index()] = [true; 4];
            }
            self.recheck_rules = true;
            Ok(())
        }

        /// After `claim_with`, claim the firewall separately on kernels without policy routing.
        /// A live router must keep its chains, so without the claim there is no firewall change:
        /// an error if `routes` asks for rules, else `false`.
        pub(super) fn claim_firewall_with(
            &mut self,
            routes: &HostRoutes,
            ops: &impl IpOps,
        ) -> Result<bool, HostNetError> {
            if self.policy_lease.is_none() {
                // No policy routing, so there is no table 52 to inspect. The claim of
                // [`Self::take_over_main`] failed, or was given back by a stop.
                match ops.claim(&[], &routes.if_name) {
                    Ok((lease, _)) => self.policy_lease = Some(lease),
                    Err(_) if routes.netfilter.mode == crate::NetfilterMode::Off => {
                        return Ok(false);
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(true)
        }

        /// Install the routes, and on the first call the policy rules.
        ///
        /// `ops.policy_routing` answers whether the kernel has policy routing (Go runs
        /// `ip rule`, `wgengine/router/osrouter/router_linux.go:157-158`). It
        /// runs once; the answer fixes the route table for this instance. On
        /// the first install the rules are deleted and then added, so rules a
        /// crashed run left behind are replaced, not duplicated (Go `addIPRules`,
        /// `wgengine/router/osrouter/router_linux.go:1512-1525`). Go adds the
        /// rules in `Up` before any route (lines 375-389); so do we.
        ///
        /// IPv6 rules are added with the IPv4 ones when `v6_usable` (IPv6 is enabled on the
        /// TUN) and the kernel has IPv6 policy routing, as Go adds rules for every family in
        /// `addrFamilies` (lines 1502-1507,1666-1698). IPv6 routes then go in table 52 too.
        /// They are never installed with policy routing but without the IPv6 rules: in table 52
        /// they would do nothing, and in `main` they would capture the marked IPv6 underlay
        /// sockets the rules exist to exempt.
        fn apply_route_tables(
            &mut self,
            routes: &HostRoutes,
            v6_usable: bool,
            ops: &impl IpOps,
        ) -> Result<(), HostNetError> {
            let policy_routing = self.claim_with(routes, v6_usable, ops)?;
            let exit = routes.routed.iter().any(|net| net.prefix_len() == 0)
                || routes.routed_v6.iter().any(|net| net.prefix_len() == 0);
            let mut added_rules = false;
            if policy_routing && !self.rules_complete() {
                for family in self.families.clone() {
                    for (idx, argv) in policy_rules_del_argvs(family).iter().enumerate() {
                        ops.rule_del(argv)?;
                        self.rules_installed[family.index()][idx] = false;
                    }
                }
                for family in self.families.clone() {
                    for (idx, argv) in policy_rules_add_argvs(family).iter().enumerate() {
                        if let Err(e) = ops.rule_add(argv) {
                            // The kernel can have it all the same, so it goes too.
                            self.rules_installed[family.index()][idx] = e.is_timeout();
                            self.delete_rules(ops);
                            return Err(e);
                        }
                        self.rules_installed[family.index()][idx] = true;
                    }
                }
                added_rules = true;
                self.recheck_rules = false;
            } else if policy_routing {
                if self.recheck_rules {
                    let mut rules = self
                        .families
                        .iter()
                        .flat_map(|f| policy_rules_add_argvs(*f));
                    let mut missing = 0;
                    let checked = rules.try_for_each(|argv| {
                        missing += usize::from(ops.rule_add(&argv)?);
                        Ok(())
                    });
                    if missing > 0 {
                        tracing::warn!(missing, "policy rules were missing; restored them");
                    }
                    match checked {
                        Ok(()) => self.recheck_rules = false,
                        Err(e) if exit => return Err(e),
                        // The routes of an exit node that is no longer wanted must still go.
                        Err(e) => {
                            tracing::warn!(error = %e, "could not check the policy rules");
                        }
                    }
                }
                if v6_usable && !self.families.contains(&Family::V6) {
                    // IPv6 came up on the TUN after the rules went in for IPv4 only.
                    self.add_v6_rules(&routes.if_name, ops);
                }
            }
            // Now nobody looks for more of them.
            let before = self.before_start.as_ref();
            self.installed_routes.from_before =
                before.map_or(Vec::new(), |found| found.tun.clone());
            if routes.new_exit_node
                && let Some((reason, _)) = self.ipv6_around_exit(routes, v6_usable)
            {
                if added_rules {
                    self.delete_rules(ops);
                }
                return Err(HostNetError::Route(reason.to_owned()));
            }

            let include_v6 = self.v6_routed(v6_usable);
            let table = self.route_table();
            let required = expand_all_routes(routes, include_v6);
            // Every prefix routed into the TUN in table 52: required, then best-effort LAN.
            let tun: Vec<IpNet> = if policy_routing {
                let lan = expand_best_effort(
                    &routes.lan_routes,
                    &routes.lan_routes_v6,
                    include_v6,
                    &required,
                );
                required.iter().chain(&lan).copied().collect()
            } else {
                Vec::new()
            };
            // A prefix in both the TUN set and `local_routes` ends as the TUN route: Go adds the
            // LocalRoutes throws first and then Routes with `RouteReplace`
            // (router_linux.go:470-480,1208-1212,1229-1233), and its `cidrDiff` leaves both
            // tracked on later Sets, so the TUN route stays. Drop such a prefix from the throws
            // here, before any change, so no apply ever adds a throw and a TUN route for the same
            // prefix, and the two tracked sets stay disjoint.
            let local = if policy_routing {
                expand_best_effort(
                    &routes.local_routes,
                    &routes.local_routes_v6,
                    include_v6,
                    &tun,
                )
            } else {
                Vec::new()
            };
            // Go sets LocalRoutes before Routes (router_linux.go:470-480). Throw routes only
            // matter in table 52 (Go addThrowRoute returns early without rules, :1220-1222).
            // The old throws stay until the routes are in, so a failed route update keeps the
            // previous LAN exceptions next to the previous routes.
            let installed_throws = self.throw_routes.installed().to_vec();
            if policy_routing {
                // Retry any displaced throw whose rollback restore failed while it remains
                // desired, without clearing ordinary best-effort LAN refusals. A prefix with an
                // active fallback throw is never skipped by either refusal cache so each apply
                // retries restoring its TUN route (and keeping its fallback throw if needed).
                self.throw_routes.allow_retry(&self.pending_throw_restores);
                self.throw_routes.allow_retry(&self.fallback_throws);
                self.installed_routes.allow_retry(&self.fallback_throws);
                // A throw may replace a TUN route for the same prefix in table 52 before the
                // TUN update deletes it, as Go's `RouteReplace` does (router_linux.go:1229-1233),
                // so the prefix never goes without a route in between. A failed update puts the
                // TUN route back below.
                let both: Vec<IpNet> = local.iter().chain(&installed_throws).copied().collect();
                match self.throw_routes.apply_sets(
                    &routes.if_name,
                    &[],
                    &both,
                    |_, net| ops.throw_add(net),
                    |_, net| ops.throw_del(net),
                ) {
                    Err(HostNetError::RouteCleanup(e)) => {
                        tracing::warn!(error = %e, "failed to update throw routes, will retry");
                    }
                    result => result?,
                }
            }
            // In `main` a LAN route must not replace the uplink's connected route.
            let lan_in_main = if policy_routing {
                Vec::new()
            } else {
                expand_best_effort(
                    &routes.lan_routes,
                    &routes.lan_routes_v6,
                    include_v6,
                    &required,
                )
            };
            // Old throws a TUN route replaced in table 52 during this apply (`route replace`).
            let replaced_throws = std::cell::RefCell::new(Vec::new());
            // Those among them that can still be there: the call for the TUN route did not end in time.
            let mut late_replaced = Vec::new();
            // Throws (fallback or displaced committed) restored atomically during rollback of a
            // newly added TUN route.
            let mut restored_throws = Vec::new();
            let throws_in_doubt = &mut self.throws_in_doubt;
            let fallback_throws = &self.fallback_throws;
            let applied_throws = &self.applied_throws;
            let result = self.installed_routes.apply(
                routes,
                include_v6,
                |iface, net| {
                    if lan_in_main.contains(net) {
                        ops.route_add_new(iface, net, table)
                    } else {
                        let res = ops.route_add(iface, net, table);
                        let maybe_in = res
                            .as_ref()
                            .map_or_else(HostNetError::is_timeout, |()| true);
                        if policy_routing && maybe_in && installed_throws.contains(net) {
                            replaced_throws.borrow_mut().push(*net);
                            if res.is_err() {
                                late_replaced.push(*net);
                            }
                        }
                        res
                    }
                },
                |iface, net| {
                    // Rollback of a newly added TUN route for a fallback prefix or a displaced
                    // committed throw replaces it with its throw atomically via `route replace`
                    // instead of deleting the route and leaving table 52 empty for that prefix. If
                    // the throw add fails, `apply_sets` keeps the TUN route tracked, so table 52
                    // still holds a specific route rather than falling through to an exit default.
                    if policy_routing
                        && !added_rules
                        && (fallback_throws.contains(net)
                            || (applied_throws.contains(net)
                                && replaced_throws.borrow().contains(net)))
                    {
                        let res = ops.throw_add(net);
                        match &res {
                            Ok(()) => restored_throws.push(*net),
                            // A timeout also makes `apply_sets` add the TUN route again if it stays.
                            Err(e) if e.is_timeout() && !throws_in_doubt.contains(net) => {
                                throws_in_doubt.push(*net);
                            }
                            Err(_) => {}
                        }
                        res
                    } else {
                        ops.route_del(iface, net, table)
                    }
                },
            );
            let mut replaced_throws = replaced_throws.into_inner();
            for net in &restored_throws {
                self.throw_routes.record(&routes.if_name, *net);
            }
            replaced_throws.retain(|net| !restored_throws.contains(net));
            for net in late_replaced {
                if !restored_throws.contains(&net) && !self.throws_in_doubt.contains(&net) {
                    self.throws_in_doubt.push(net);
                }
            }
            // A cleanup failure leaves the new routes in, as a success does.
            let routes_in = matches!(result, Ok(()) | Err(HostNetError::RouteCleanup(_)));
            match result {
                Err(e) if added_rules && !routes_in => {
                    self.delete_rules(ops);
                    // `route replace` overwrote these old throws in table 52, whether the TUN
                    // route stays (failed rollback delete, still tracked) or is gone. Forget
                    // them, so teardown below never drops tracking of a live TUN route.
                    self.throw_routes.forget(&replaced_throws);
                    // Any remaining tracked throw that is also a tracked TUN route is a new
                    // throw that overwrote it in table 52; teardown deletes the throw, so stop
                    // tracking the TUN route.
                    let throws = self.throw_routes.installed().to_vec();
                    self.forget_replaced_routes(&throws);
                    self.throw_routes.teardown(|_, net| ops.throw_del(net));
                    self.applied_throws.clear();
                    self.pending_throw_restores.clear();
                    self.fallback_throws.clear();
                    Err(e)
                }
                result => {
                    if policy_routing {
                        let keep: Vec<IpNet> = if routes_in {
                            // `route replace` already overwrote these old throws in table 52, so
                            // they are gone from the kernel. Forget them before cleanup so
                            // `apply_sets` does not issue a redundant `throw del` or turn a
                            // missing-route error into `RouteCleanup`.
                            self.throw_routes.forget(&replaced_throws);
                            // A new throw replaced the TUN route for its prefix in table 52 via
                            // `route replace`. If `route_del` failed (`RouteCleanup`), stop
                            // tracking the overwritten TUN route so a later switch back to TUN
                            // re-adds it instead of deleting the throw and leaving table 52
                            // empty for that prefix.
                            self.forget_replaced_routes(&local);
                            // Drop a fallback entry only once its TUN route is confirmed installed
                            // or the committed configuration no longer routes that prefix into the
                            // TUN. Every remaining fallback prefix keeps its throw in table 52.
                            self.fallback_throws.retain(|net| {
                                tun.contains(net)
                                    && !self.installed_routes.installed().contains(net)
                            });
                            local
                                .iter()
                                .copied()
                                .chain(self.fallback_throws.iter().copied())
                                .filter(|net| !self.installed_routes.installed().contains(net))
                                .collect()
                        } else {
                            // `route replace` overwrote these throws in table 52, so none of them
                            // is in the kernel any more. Forget them all, so a later apply that
                            // wants the throw adds it again. Restore now only those whose TUN
                            // route rollback deleted: a TUN route whose delete failed is still
                            // tracked as installed and must not be overwritten.
                            self.throw_routes.forget(&replaced_throws);
                            // Retry restoring any TUN route displaced in an earlier failed apply
                            // whose rollback kept a fallback throw.
                            let mut restored = Vec::new();
                            let mut remaining_fallbacks = Vec::new();
                            // Either route can be there. The next apply puts the wanted one over it.
                            let mut late = Vec::new();
                            for net in std::mem::take(&mut self.fallback_throws) {
                                if self.installed_routes.installed().contains(&net) {
                                    continue;
                                }
                                if restored_throws.contains(&net) {
                                    remaining_fallbacks.push(net);
                                    continue;
                                }
                                match ops.route_add(&routes.if_name, &net, table) {
                                    Ok(()) => {
                                        self.installed_routes.record(&routes.if_name, net);
                                        restored.push(net);
                                    }
                                    Err(e) if e.is_timeout() => {
                                        self.installed_routes.record(&routes.if_name, net);
                                        late.push(net);
                                    }
                                    Err(e) => {
                                        tracing::warn!(%net, error = %e, "failed to restore TUN route");
                                        remaining_fallbacks.push(net);
                                    }
                                }
                            }
                            self.fallback_throws = remaining_fallbacks;
                            // A new throw replaced a TUN route the rollback still tracks. If the
                            // throw is a pending restore of a committed throw, it replaced a
                            // leftover rollback TUN route: keep the restored throw and forget the
                            // TUN route. Otherwise put the committed TUN route back over the new
                            // throw with `route replace`, so the prefix keeps a route in table 52.
                            // If that fails, keep the throw as a fallback and stop tracking the
                            // TUN route, so a later apply retries restoring it.
                            for net in self.throw_routes.installed().to_vec() {
                                if installed_throws.contains(&net)
                                    || !self.installed_routes.installed().contains(&net)
                                {
                                    continue;
                                }
                                if self.pending_throw_restores.contains(&net) {
                                    self.forget_replaced_routes(&[net]);
                                    continue;
                                }
                                match ops.route_add(&routes.if_name, &net, table) {
                                    Ok(()) => restored.push(net),
                                    Err(e) if e.is_timeout() => late.push(net),
                                    Err(e) => {
                                        tracing::warn!(%net, error = %e, "failed to restore TUN route");
                                        self.installed_routes.forget(&[net]);
                                        if !self.fallback_throws.contains(&net) {
                                            self.fallback_throws.push(net);
                                        }
                                    }
                                }
                            }
                            self.throw_routes.forget(&restored);
                            self.throw_routes.forget(&late);
                            for net in late {
                                self.installed_routes.doubt(net);
                                if !self.throws_in_doubt.contains(&net) {
                                    self.throws_in_doubt.push(net);
                                }
                            }
                            // Keep throws from the last applied configuration (including pending
                            // rollback restores that belong to it) and active fallback throws,
                            // while never overwriting a TUN route that survived rollback, and
                            // never preserving a leftover throw whose earlier rollback delete
                            // failed.
                            self.applied_throws
                                .iter()
                                .copied()
                                .chain(self.pending_throw_restores.iter().copied())
                                .chain(self.fallback_throws.iter().copied())
                                .filter(|net| !self.installed_routes.installed().contains(net))
                                .collect()
                        };
                        // Only fails on an interface name already accepted above, or on a failed
                        // throw delete (`RouteCleanup`).
                        let mut throw_result = self.throw_routes.apply_sets(
                            &routes.if_name,
                            &[],
                            &keep,
                            |_, net| ops.throw_add(net),
                            |_, net| ops.throw_del(net),
                        );
                        if routes_in {
                            throw_result = throw_result.and(self.settle_throws_in_doubt(ops));
                            self.pending_throw_restores.retain(|net| {
                                local.contains(net) && !self.throw_routes.installed().contains(net)
                            });
                            self.applied_throws = local
                                .iter()
                                .copied()
                                .filter(|net| {
                                    self.throw_routes.installed().contains(net)
                                        || self.pending_throw_restores.contains(net)
                                })
                                .collect();
                        } else {
                            // A displaced throw whose rollback restore failed must stay retryable
                            // across later applies until it is restored or a successful apply no
                            // longer needs it (Go retries every missing LocalRoute in cidrDiff,
                            // router_linux.go:470-474,1882-1892).
                            self.pending_throw_restores
                                .retain(|net| !self.throw_routes.installed().contains(net));
                            for net in &replaced_throws {
                                if self.applied_throws.contains(net)
                                    && !self.throw_routes.installed().contains(net)
                                    && !self.pending_throw_restores.contains(net)
                                {
                                    self.pending_throw_restores.push(*net);
                                }
                            }
                        }
                        // Go joins LocalRoutes and Routes errors (`router_linux.go:470-480,1901-1918`).
                        // When the required TUN routes went in, propagate or combine throw cleanup
                        // errors so a stale throw surfaces in router health; when a required TUN
                        // add failed, preserve that original error.
                        return match (result, throw_result) {
                            (Ok(()), Err(e)) => {
                                tracing::warn!(error = %e, "failed to update throw routes");
                                Err(e)
                            }
                            (
                                Err(HostNetError::RouteCleanup(tun_err)),
                                Err(HostNetError::RouteCleanup(throw_err)),
                            ) => {
                                tracing::warn!(error = %throw_err, "failed to update throw routes");
                                Err(HostNetError::RouteCleanup(format!(
                                    "{tun_err}; {throw_err}"
                                )))
                            }
                            (Err(HostNetError::RouteCleanup(tun_err)), Err(other)) => {
                                tracing::warn!(error = %other, "failed to update throw routes");
                                Err(HostNetError::RouteCleanup(tun_err))
                            }
                            (res, Err(e)) => {
                                tracing::warn!(error = %e, "failed to update throw routes");
                                res
                            }
                            (res, Ok(())) => res,
                        };
                    }
                    result
                }
            }
        }

        /// The tracked TUN routes and throw routes, for tests that check them against a kernel
        /// model.
        #[cfg(test)]
        pub(super) fn tracked(&self) -> (&[IpNet], &[IpNet]) {
            (
                self.installed_routes.installed(),
                self.throw_routes.installed(),
            )
        }

        /// Whether the kernel has IPv6 policy routing (`ip -6 rule` works), probed once.
        fn v6_policy_routing(&mut self, ops: &impl IpOps) -> bool {
            if let Some(available) = self.policy_routing_v6 {
                return available;
            }
            match ops.policy_routing(Family::V6) {
                Ok(available) => {
                    if !available {
                        tracing::warn!(
                            "kernel has no IPv6 policy routing; IPv6 routes are not installed on \
                             the TUN"
                        );
                    }
                    *self.policy_routing_v6.insert(available)
                }
                Err(error) => {
                    self.v6_rules_failed(&error);
                    false
                }
            }
        }

        /// Add the IPv6 rules next to IPv4 rules that are already in, once IPv6 is usable on
        /// the TUN. Go picks the families on every rule install (`addrFamilies`,
        /// router_linux.go:1502-1507), but installs rules only in `Up`. Without this, IPv6
        /// routes would stay out of the TUN until a restart.
        ///
        /// On failure the IPv4 rules stay, IPv6 routes stay out, and [`Self::name_ipv6_around_exit`] has
        /// the apply tried again. The routes and rules of a crashed run stay too: without them, the
        /// traffic of an exit node would go around the tunnel.
        fn add_v6_rules(&mut self, if_name: &str, ops: &impl IpOps) {
            if !self.v6_policy_routing(ops) {
                return;
            }
            let left = match ops.inspect(Family::V6, if_name) {
                Ok(left) => left,
                Err(refused) => {
                    // Routes that an earlier look found stay known, so that a stop takes them out.
                    if refused.tun_is_clear {
                        self.left_v6 = Some(Vec::new());
                    } else if self.left_v6.as_ref().is_some_and(Vec::is_empty) {
                        self.left_v6 = None;
                    }
                    return self.v6_rules_failed(&refused.error);
                }
            };
            let left = self.without_own(left);
            self.left_v6 = Some(left.tun.clone());
            if let Some(found) = &mut self.before_start {
                found.add(&left.tun, &left.throws);
            }
            let v6 = Family::V6.index();
            if !left.tun.is_empty() {
                // As in [`Self::take_over`], only the missing rules are added. A stop takes out all four.
                self.rules_installed[v6] = [true; 4];
            }
            for net in &left.throws {
                if let Err(e) = ops.throw_del(net) {
                    return self.v6_rules_failed(&e);
                }
            }
            if left.tun.is_empty() {
                for (idx, argv) in policy_rules_del_argvs(Family::V6).iter().enumerate() {
                    if let Err(e) = ops.rule_del(argv) {
                        return self.v6_rules_failed(&e);
                    }
                    self.rules_installed[v6][idx] = false;
                }
            }
            for (idx, argv) in policy_rules_add_argvs(Family::V6).iter().enumerate() {
                if let Err(e) = ops.rule_add(argv) {
                    if left.tun.is_empty() {
                        self.rules_installed[v6][idx] = e.is_timeout();
                        self.delete_family_rules(Family::V6, ops);
                    }
                    return self.v6_rules_failed(&e);
                }
                self.rules_installed[v6][idx] = true;
            }
            // Only now does the apply delete those that it does not want.
            for net in self.left_v6.take().into_iter().flatten() {
                self.installed_routes.record(if_name, net);
            }
            self.families.push(Family::V6);
            self.v6_rules_failure = None;
        }

        /// Log why the IPv6 rules are not in. The apply is tried again until they are, so the same
        /// reason is logged only once.
        fn v6_rules_failed(&mut self, error: &HostNetError) {
            if error.is_new(&mut self.v6_rules_failure) {
                tracing::warn!(%error, "IPv6 routes are not installed on the TUN yet");
            }
        }

        /// Stop tracking the TUN routes among `nets` that a tracked `throw` route replaced in table 52.
        ///
        /// If the call for the `throw` route did not end in time, either of the two can be there. Then the
        /// TUN route stays tracked and the `throw` route is in doubt: the next apply puts the one that it
        /// wants over it, and a stop takes out both.
        fn forget_replaced_routes(&mut self, nets: &[IpNet]) {
            let verified = self.throw_routes.verified();
            for net in nets {
                if !self.throw_routes.installed().contains(net)
                    || !self.installed_routes.installed().contains(net)
                {
                    continue;
                }
                if verified.contains(net) {
                    self.installed_routes.forget(&[*net]);
                    continue;
                }
                self.throw_routes.forget(&[*net]);
                self.installed_routes.doubt(*net);
                if !self.throws_in_doubt.contains(net) {
                    self.throws_in_doubt.push(*net);
                }
            }
        }

        /// Forget the `throw` routes in doubt whose prefix has its route again, and take out the others.
        ///
        /// This comes after the routes went in. `ip route replace` puts the TUN route over the `throw`
        /// in one step, for IPv4 and IPv6, and also works if the `throw` is not there. Taking it out
        /// first would leave the prefix without a route for a moment, and its traffic could then leave
        /// the host directly or go to an exit node.
        ///
        /// # Errors
        ///
        /// If one cannot go, or can still be there instead of its TUN route. It could keep its prefix out of
        /// the tunnel, so the caller tries again.
        fn settle_throws_in_doubt(&mut self, ops: &impl IpOps) -> Result<(), HostNetError> {
            let mut result = Ok(());
            let throws = self.throw_routes.installed();
            let tun = self.installed_routes.installed();
            let verified = self.installed_routes.verified();
            self.throws_in_doubt.retain(|net| {
                if throws.contains(net) || verified.contains(net) {
                    return false;
                }
                if tun.contains(net) {
                    result = Err(HostNetError::RouteCleanup(format!(
                        "it is not known whether {net} has its throw route or its TUN route"
                    )));
                    return true;
                }
                let error = ops.throw_del(net).err();
                let stays = error.is_some();
                if let Some(e) = error {
                    result = Err(HostNetError::RouteCleanup(format!(
                        "could not delete the throw route {net}: {e}"
                    )));
                }
                stays
            });
            result
        }

        /// Withdraw table 52 first, then the bypass rules in reverse order.
        fn delete_rules(&mut self, ops: &impl IpOps) {
            for family in Family::ALL.into_iter().rev() {
                self.delete_family_rules(family, ops);
            }
        }

        fn delete_family_rules(&mut self, family: Family, ops: &impl IpOps) {
            for (idx, argv) in policy_rules_del_argvs(family).iter().enumerate().rev() {
                if !self.rules_installed[family.index()][idx] {
                    continue;
                }
                match ops.rule_del(argv) {
                    Ok(()) => self.rules_installed[family.index()][idx] = false,
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to delete ip policy rule");
                        // It can be gone all the same, or was never in. A later stop tries again,
                        // and an apply must not count on it.
                        self.recheck_rules = true;
                    }
                }
            }
        }

        /// Stop tracking what was on the host before a start that failed, so that its stop takes out only
        /// what the start itself put there. Returns the routes of the crashed run that this start can have
        /// replaced.
        fn leave_found(&mut self, found: &Found) -> Vec<IpNet> {
            if found.address {
                self.own_v4 = None;
            }
            if found.tun.is_empty() {
                return Vec::new();
            }
            self.rules_installed = [[false; 4]; 2];
            let left_v6 = self.left_v6.take().unwrap_or_default();
            let there = self.installed_routes.verified();
            self.installed_routes.forget(&found.tun);
            let replaced = found.tun.iter().copied();
            replaced
                .filter(|net| !there.contains(net) && !left_v6.contains(net))
                .collect()
        }

        /// Put back the routes of a crashed run that a failed start took out or replaced.
        fn restore_found(&self, if_name: &str, found: &Found, gone: &[IpNet], ops: &impl IpOps) {
            for net in gone {
                if let Err(error) = ops.route_add(if_name, net, self.route_table()) {
                    tracing::warn!(%error, %net, "cannot put a route of an earlier run back");
                }
            }
            if found.tun.is_empty() {
                return;
            }
            // Without them the local network is out of reach too, and nobody reads the tunnel.
            for net in &found.throws {
                if let Err(error) = ops.throw_add(net) {
                    tracing::warn!(%error, %net, "cannot put a throw route of an earlier run back");
                }
            }
        }

        /// Remove the policy rules, then the routes (Go `Close`,
        /// `wgengine/router/osrouter/router_linux.go:391-421`).
        ///
        /// After a start that failed, only what that start put there goes.
        pub(super) fn teardown_routes_with(&mut self, ops: &impl IpOps) {
            let mut found = self.before_start.take();
            let started_on = self.own_v4.clone().filter(|_| found.is_some());
            let replaced = found.as_ref().map(|found| self.leave_found(found));
            self.delete_rules(ops);
            let table = self.route_table();
            if let Some((iface, _)) = &self.own_v4 {
                for net in self.left_v6.take().into_iter().flatten() {
                    self.installed_routes.record(iface, net);
                }
            }
            self.installed_routes
                .teardown(|iface, net| ops.route_del(iface, net, table));
            self.throw_routes.teardown(|_, net| ops.throw_del(net));
            if let Err(error) = self.settle_throws_in_doubt(ops) {
                tracing::warn!(%error, "a throw route may still be there");
            }
            if let (Some((if_name, own_v4)), Some(found)) = (&started_on, &mut found) {
                self.restore_found(if_name, found, &replaced.unwrap_or_default(), ops);
                let has_exit = |nets: &[IpNet], family| {
                    let mut exit = nets.iter().filter(|net| crate::is_exit_route(net));
                    exit.any(|net| net.addr().is_ipv6() == (family == Family::V6))
                };
                // Without those of this start that could not be deleted.
                let left = Family::ALL.map(|family| {
                    let own = has_exit(self.installed_routes.installed(), family)
                        && !has_exit(&found.tun, family);
                    let table = ops.exit_table(family, if_name);
                    table.map(|table| table.filter(|_| !own))
                });
                // Linux deletes the IPv4 routes of an interface with its last IPv4 address. So that stays as
                // long as there can be routes of the crashed run. Those of this node can go with it.
                let v4 = |net: &IpNet| net.addr().is_ipv4();
                let exit_stays = !matches!(left[Family::V4.index()], Ok(None));
                let is_last = || {
                    let addrs = ops.addrs(if_name);
                    !addrs.is_ok_and(|there| there.iter().any(|net| v4(net) && net != own_v4))
                };
                if (exit_stays || found.tun.iter().any(v4)) && is_last() {
                    found.address = true;
                    self.own_v4 = None;
                }
                // The routes of a node that runs are no leftovers.
                if (self.policy_lease.is_some() || !ops.other_node_runs())
                    && let Some(text) = failed_start_text(if_name, &left, ops)
                {
                    tracing::error!("{text}");
                }
            }
            self.address.teardown(|iface, net| ops.addr_del(iface, net));
            if let Some((iface, net)) = &self.own_v4 {
                match ops.addr_del(iface, net) {
                    Ok(()) => self.own_v4 = None,
                    Err(error) => {
                        tracing::warn!(%error, %net, "the node's address stays on the TUN");
                    }
                }
            }
            self.applied_throws.clear();
            self.pending_throw_restores.clear();
            self.fallback_throws.clear();
            if let Some(found) = found {
                // The next apply is a new start. What it finds then, it has to look for, but not the address.
                self.before_start = Some(Found {
                    address: found.address,
                    ..Found::default()
                });
                self.inspected.clear();
                self.left_v6 = None;
                self.main_taken_over.clear();
            }
            if self.installed_routes.is_empty()
                && self.throw_routes.is_empty()
                && self.throws_in_doubt.is_empty()
                && !self.any_rule_installed()
            {
                self.policy_lease = None;
                // Others can use `main` from here on, so a later apply looks again.
                self.main_taken_over.clear();
                self.main_failure = None;
                // A later apply is a new start.
                self.before_start.get_or_insert_default();
            }
        }

        /// Take everything off the host. Best effort.
        pub(super) fn teardown_with(
            &mut self,
            ops: &impl IpOps,
            close_dns: impl FnOnce(&mut Self) -> Result<(), HostNetError>,
        ) {
            // Keep the namespace claimed until all of ours is out. A new router could put its own rules
            // under the same names in between, or its DNS settings on an interface of the same name.
            // This one goes at the end of the function.
            #[cfg(target_os = "linux")]
            let lease = self.policy_lease.clone();
            process::change(process::REST_LIMIT, || {
                #[cfg(target_os = "linux")]
                let routes_stay = self
                    .before_start
                    .as_ref()
                    .is_some_and(|found| !found.tun.is_empty());
                self.teardown_routes_with(ops);
                #[cfg(target_os = "linux")]
                {
                    // As long as the host answers through the tunnel, it must not be possible to spoof
                    // tailnet addresses ([`Self::roll_back_firewall`]).
                    if routes_stay {
                        self.firewall = Default::default();
                    }
                    self.firewall.restore(&Default::default());
                    if !self.firewall.is_empty() {
                        self.policy_lease = lease.clone();
                    }
                }
            });
            if let Err(error) = close_dns(self) {
                tracing::warn!(%error, "cannot take the DNS settings back");
            }
        }

        /// What a stop could not take off the host, for [`stop_error`].
        pub(super) fn left_behind(&self) -> Vec<&'static str> {
            #[cfg(target_os = "linux")]
            let (firewall, late) = (!self.firewall.is_empty(), self.firewall.late().is_some());
            #[cfg(not(target_os = "linux"))]
            let (firewall, late) = (false, false);
            let routes = !self.installed_routes.is_empty()
                || !self.throw_routes.is_empty()
                || !self.throws_in_doubt.is_empty();
            let addresses = !self.address.is_empty() || self.own_v4.is_some();
            [
                (self.any_rule_installed(), "policy rules"),
                (routes, "routes"),
                (addresses, "addresses"),
                (firewall, FIREWALL_LEFT),
                (late, OLD_FIREWALL_LEFT),
                (self.dns_if.is_some(), "DNS settings"),
            ]
            .into_iter()
            .filter_map(|(left, name)| left.then_some(name))
            .chain(self.dns_stays)
            .collect()
        }

        /// An IPv6 nameserver needs the node's IPv6 address on the TUN.
        fn dns_in_reach(&self, dns: &HostDns) -> HostDns {
            dns.reachable(!self.address.is_empty())
        }

        pub(super) fn apply_dns_with(
            &mut self,
            dns: &HostDns,
            mut run: impl FnMut(&[String]) -> Result<(), HostNetError>,
        ) -> Result<(), HostNetError> {
            let dns = &self.dns_in_reach(dns);
            // Go net/dns/manager.go:375-379. An empty scope withdraws; only an
            // explicit root entry asks for a primary resolver.
            if dns.is_withdrawal() {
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
            // The root itself is only ever the caller's explicit primary marker.
            let (primary, domains) = primary_and_domains(&dns.match_domains);
            for d in &domains {
                if !valid_dns_name(d) {
                    return Err(HostNetError::Dns(format!("invalid match domain: {d:?}")));
                }
            }
            for d in &dns.search_domains {
                if !valid_dns_name(d) {
                    return Err(HostNetError::Dns(format!("invalid search domain: {d:?}")));
                }
            }
            // Go net/dns/resolved.go:298-330,347. Split DNS restricts the link
            // before installing a server so it cannot briefly become a default.
            // A primary resolver is the default route, with the search domains
            // kept and a routing-only root `~.` added.
            let iface = &dns.if_name;
            let default_route = if primary { "true" } else { "false" };
            match run(&["default-route".into(), iface.clone(), default_route.into()]) {
                Ok(()) => {}
                // systemd before 240 has no DefaultRoute setting, so there is
                // nothing to set. Go ignores only that case too
                // (net/dns/resolved.go:347-356, "unknown method").
                Err(HostNetError::Dns(msg)) if is_unknown_verb(&msg) => {
                    tracing::debug!("resolvectl has no default-route verb; skipping");
                }
                Err(e) => {
                    // It can have worked all the same.
                    if e.is_timeout() {
                        self.dns_if = Some(iface.clone());
                        if let Err(e) = self.clear_dns(run) {
                            tracing::warn!(error = %e, "failed to roll back link DNS");
                        }
                    }
                    return Err(e);
                }
            }
            self.dns_if = Some(iface.clone());
            let mut domain_argv = resolvectl_domain_argv(iface, &dns.search_domains, &domains);
            if primary {
                domain_argv.push("~.".to_owned());
            }
            let domains_set = match run(&domain_argv) {
                // Older systemd-resolved limits the argument list. Go retries without any
                // `.arpa` domain (v1.106.0 `net/dns/resolved.go:333-341,402-411`). Only the 65
                // tailnet reverse zones make the list long, so a search domain such as
                // `home.arpa` and a configured reverse route stay.
                Err(HostNetError::Dns(msg)) if msg.contains("Argument list too long") => {
                    domain_argv.retain(|d| {
                        !d.strip_prefix('~')
                            .is_some_and(crate::is_tailnet_reverse_zone)
                    });
                    run(&domain_argv)
                }
                other => other,
            };
            if let Err(error) =
                domains_set.and_then(|()| run(&resolvectl_dns_argv(iface, &dns.nameservers)))
            {
                if let Err(e) = self.clear_dns(run) {
                    tracing::warn!(error = %e, "failed to roll back link DNS");
                }
                return Err(error);
            }
            // Go net/dns/resolved.go:358-383. MagicDNS has no multicast, signatures or TLS, and a host
            // that asks for them on every link would refuse its answers. Older versions do not know
            // all of these, and DNS mostly works without them.
            let options = ["llmnr", "mdns", "dnssec", "dnsovertls"];
            let options = options.map(|verb| vec![verb.to_owned(), iface.clone(), "no".to_owned()]);
            // The cache can still say that a name of the tailnet does not exist.
            let flush = vec!["flush-caches".to_owned()];
            for argv in options.into_iter().chain([flush]) {
                if let Err(error) = run(&argv) {
                    tracing::debug!(%error, "a best-effort DNS setting failed");
                }
            }
            Ok(())
        }

        /// Whether another systemd-resolved runs than the one that got our settings, by its `owner`.
        /// Before version 252 it forgets that DNS over TLS is off for the link when it starts again. Go
        /// v1.106.8 also sets everything again then (`net/dns/resolved.go:125-270`).
        pub(super) fn dns_lost(&self, owner: impl FnOnce() -> Option<String>) -> bool {
            self.dns_if.is_some() && self.resolved != owner()
        }

        pub(super) fn set_resolved(&mut self, owner: Option<String>) {
            self.resolved = owner;
        }

        pub(super) fn clear_dns(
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

    /// Run `ip` with `argv` and read its messages in English.
    fn ip<A: AsRef<OsStr>>(argv: impl IntoIterator<Item = A>) -> Result<Output, HostNetError> {
        let mut command = Command::new(IP_BIN);
        command.env("LC_ALL", "C").args(argv);
        Ok(process::output(&mut command, "", process::LIMIT)?)
    }

    fn ip_failure(argv: &[String], output: &Output) -> String {
        format!(
            "{IP_BIN} {} exited with {}: {}",
            argv.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )
    }

    /// Run `ip` with `argv`, returning what it printed, or `Err(Route)` on non-zero exit.
    fn run_ip(argv: &[String]) -> Result<Vec<u8>, HostNetError> {
        let output = ip(argv)?;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(HostNetError::Route(ip_failure(argv, &output)))
        }
    }

    /// Delete a route with `argv`, accepting a failure only once `show` proves it is gone.
    fn delete_ip_route(argv: Vec<String>) -> Result<(), HostNetError> {
        delete_route(argv, |argv| run_ip(argv).map(drop), run_ip)
    }

    /// Take an address off with `argv`. One that is already gone, alone or with its interface, is
    /// what was asked for.
    fn run_ip_addr_del(argv: &[String]) -> Result<(), HostNetError> {
        let output = ip(argv)?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.success()
            || stderr.contains("Cannot assign requested address")
            || stderr.contains("Cannot find device")
        {
            return Ok(());
        }
        Err(HostNetError::Address(ip_failure(argv, &output)))
    }

    /// Runs `resolvectl` for one change of the DNS settings, which ends at `end`.
    fn resolvectl(end: Instant) -> impl FnMut(&[String]) -> Result<(), HostNetError> {
        move |argv| {
            let mut limit = end.saturating_duration_since(Instant::now());
            if argv.first().is_some_and(|verb| verb == "revert") {
                limit = limit.max(process::UNDO_LIMIT);
            }
            let output = process::output(Command::new(RESOLVECTL_BIN).args(argv), "", limit)?;
            if output.status.success() {
                return Ok(());
            }
            Err(HostNetError::Dns(format!(
                "{RESOLVECTL_BIN} {} exited with {}: {}",
                argv.join(" "),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    }

    /// When a change of the DNS settings that begins now must be over.
    fn dns_end() -> Instant {
        Instant::now() + process::DNS_LIMIT
    }

    /// The name of the running systemd-resolved on the system bus. Each start gets a new one. `None`
    /// if it does not run or cannot be asked.
    fn resolved_owner(end: Instant) -> Option<String> {
        let mut command = Command::new(BUSCTL_BIN);
        command.args(["--system", "call"]);
        command.args(["org.freedesktop.DBus", "/org/freedesktop/DBus"]);
        command.args(["org.freedesktop.DBus", "GetNameOwner"]);
        command.args(["s", "org.freedesktop.resolve1"]);
        let limit = end.saturating_duration_since(Instant::now());
        let limit = limit.min(process::UNDO_LIMIT);
        let output = process::output(&mut command, "", limit).ok()?;
        (output.status.success()).then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    /// Whether a failed resolvectl call means the verb itself is unknown, as
    /// on systemd releases older than 240 for `default-route`.
    fn is_unknown_verb(msg: &str) -> bool {
        msg.contains("Unknown operation") || msg.contains("Unknown command verb")
    }

    /// Only one node at a time can have it.
    #[cfg(target_os = "linux")]
    fn claim_namespace() -> std::io::Result<PolicyLease> {
        PolicyLease::bind(b"tailscale-rs.ipv4.table.52")
    }

    /// Call `work` with the `claim`, or without one if it is not known who has it. While another node has
    /// it, do nothing.
    pub(super) fn unless_claimed<T>(
        claim: std::io::Result<T>,
        work: impl FnOnce() -> Result<(), HostNetError>,
    ) -> Result<(), HostNetError> {
        if let Err(error) = &claim {
            if error.kind() == ErrorKind::AddrInUse {
                tracing::info!("a node runs in this network namespace; its settings stay");
                return Ok(());
            }
            tracing::warn!(%error, "cannot see whether a node runs in this network namespace");
        }
        // The claim ends after the work.
        let result = work();
        drop(claim);
        result
    }

    /// Call `work` unless a node runs in this network namespace.
    #[cfg(target_os = "linux")]
    pub(crate) fn while_no_node_runs(
        work: impl FnOnce() -> Result<(), HostNetError>,
    ) -> Result<(), HostNetError> {
        unless_claimed(claim_namespace(), work)
    }

    /// Go does not participate in the Rust lease. A live router normally
    /// has at least its service route in table 52. Never take over an
    /// occupied table or mistake a failed inspection for an empty table.
    fn claim_policy_routing(
        families: &[Family],
        if_name: &str,
    ) -> Result<(PolicyLease, Leftovers), HostNetError> {
        #[cfg(target_os = "linux")]
        let lease = claim_namespace().map_err(|e| {
            HostNetError::Route(format!(
                "cannot claim TUN policy routing in this network namespace: {e}"
            ))
        })?;
        #[cfg(not(target_os = "linux"))]
        let lease = PolicyLease {};
        let mut left = Leftovers::default();
        for &family in families {
            let found = inspect_policy_table(family, if_name)?;
            left.throws.extend(found.throws);
            left.tun.extend(found.tun);
        }
        Ok((lease, left))
    }

    /// Dump table 52 for `family` and decide with [`check_policy_table`].
    fn inspect_policy_table(family: Family, if_name: &str) -> Result<Leftovers, Refused> {
        match run_ip(&[family.flag(), "rule", "show"].map(str::to_owned)) {
            Ok(shown) => {
                for rule in other_policy_rules(family, &String::from_utf8_lossy(&shown)) {
                    tracing::warn!(
                        family = family.flag(),
                        rule = %rule.escape_debug(),
                        "a policy rule that is not from this node has a priority that this node uses"
                    );
                }
            }
            Err(error) => tracing::debug!(%error, "cannot look for policy rules of other programs"),
        }
        let show = ["route", "show", "table", TAILSCALE_ROUTE_TABLE];
        let output = ip([family.flag()].iter().chain(&show))?;
        check_policy_table(
            family,
            if_name,
            output.status.success(),
            &output.stdout,
            &String::from_utf8_lossy(&output.stderr),
        )
    }

    /// The rules in an `ip rule show` dump that have the priority of one of our four
    /// ([`policy_rules_add_argvs`]) and are not that rule.
    pub(super) fn other_policy_rules(family: Family, shown: &str) -> Vec<&str> {
        let ours = policy_rules_add_argvs(family).map(|argv| {
            // `ip` prints `lookup` for `table`, and leaves out the word `type`.
            let words = argv[5..].iter().filter(|word| *word != "type");
            let words = words.map(|word| match word.as_str() {
                "table" => "lookup",
                word => word,
            });
            let rule: Vec<_> = ["from", "all"].into_iter().chain(words).collect();
            (argv[4].clone(), rule.join(" "))
        });
        let other = |line: &&str| {
            line.split_once(':').is_some_and(|(pref, rule)| {
                let rule = rule.split_whitespace().collect::<Vec<_>>().join(" ");
                ours.iter().any(|(at, our)| at == pref && *our != rule)
            })
        };
        shown.lines().filter(other).collect()
    }

    /// Decide whether table 52 is free. Returns the routes in it that a crashed run of this node left
    /// behind. Any other route refuses the table without touching it, and the error names the route.
    ///
    /// `throw` routes with our marker ([`ROUTE_PROTO`]) always stay behind. Routes into the TUN stay
    /// if the interface does. See [`own_tun_route`] for how those are recognised.
    pub(super) fn check_policy_table(
        family: Family,
        if_name: &str,
        success: bool,
        stdout: &[u8],
        stderr: &str,
    ) -> Result<Leftovers, Refused> {
        let name = match family {
            Family::V4 => "IPv4",
            Family::V6 => "IPv6",
        };
        if !success {
            // On a fresh namespace iproute2 can report a missing table instead
            // of returning an empty dump. Stale rules alone are safe to replace.
            if stdout.is_empty() && stderr.contains("FIB table does not exist") {
                return Ok(Leftovers::default());
            }
            let error = format!("cannot inspect {name} table 52: {}", stderr.trim());
            return Err(HostNetError::Route(error).into());
        }
        let dump = String::from_utf8_lossy(stdout);
        let mut left = Leftovers::default();
        let mut foreign = Vec::new();
        let routes = read_routes(&dump);
        for route in &routes {
            let own = if route.kind == Some("throw") && route.value("proto") == Some(ROUTE_PROTO) {
                let net = route.net(family);
                net.map(|net| left.throws.push(net))
                    .ok_or_else(|| "its destination cannot be read".to_owned())
            } else {
                own_tun_route(route, family, if_name, "0.71").map(|net| left.tun.push(net))
            };
            if let Err(reason) = own {
                foreign.push((route, reason));
            }
        }
        let Some((route, reason)) = foreign.first() else {
            return Ok(left);
        };
        let remove = route.how_to_remove(family, TAILSCALE_ROUTE_TABLE, &routes);
        let more = match foreign.len() - 1 {
            0 => String::new(),
            n => format!(" ({n} more like this in the table)"),
        };
        let error = HostNetError::Route(with_time_of_use(format!(
            "{name} table 52 is in use; run only one TUN router per network namespace. The route \
             `{}` does not count as a route of this node: {reason}{more}. If no other VPN program \
             uses it, {remove}",
            route.text.escape_debug()
        )));
        Err(Refused {
            error,
            tun_is_clear: !routes.iter().any(|route| route.goes_to(if_name)),
        })
    }

    /// Read table `main` for `family`. `ip` leaves out the words that a filter names, so this asks for
    /// the whole table.
    fn read_main_table(family: Family) -> Result<String, HostNetError> {
        let shown = run_ip(
            &[family.flag(), "route", "show", "table", MAIN_ROUTE_TABLE].map(str::to_owned),
        )?;
        Ok(String::from_utf8_lossy(&shown).into_owned())
    }

    /// Sort the routes to `if_name` in a dump of table `main`. The kernel's own ones, for the addresses of
    /// the interface, are left out. If `ip` shows no protocols, nobody can tell them apart, so all stay and
    /// none is named.
    pub(super) fn check_main_table(family: Family, if_name: &str, dump: &str) -> MainRoutes {
        let routes = read_routes(dump);
        let mut found = MainRoutes::default();
        let replaced = |route: &ShownRoute<'_>| {
            let [_, other, metric] = route.key(family);
            matches!(
                (family, other, metric),
                (Family::V4, "0", "0") | (Family::V6, "all", "1024")
            )
        };
        let there = routes.iter().filter(|route| {
            route.goes_to(if_name) && route.value("proto") != Some("kernel") && replaced(route)
        });
        found.there = there.filter_map(|route| route.net(family)).collect();
        if !shows_protocols(family, &routes) {
            return found;
        }
        for route in &routes {
            if !route.goes_to(if_name) || route.value("proto") == Some("kernel") {
                continue;
            }
            let reason = match own_tun_route(route, family, if_name, "0.74") {
                Ok(net) => {
                    found.own.push(net);
                    continue;
                }
                Err(reason) => reason,
            };
            // The node can put its own route in the place of this one before somebody uses the command.
            let own = format!("{} dev {if_name} proto {ROUTE_PROTO}", route.dst);
            let words = route.remove_words(MAIN_ROUTE_TABLE);
            let hits_own = route.net(family).is_some()
                && read_routes(&own)
                    .iter()
                    .any(|own| route.hit_by(&words, own, family));
            let remove = match hits_own {
                true => by_hand(family, MAIN_ROUTE_TABLE),
                false => route.how_to_remove(family, MAIN_ROUTE_TABLE, &routes),
            };
            found.other.push(OtherRoute {
                replaced_by: route.net(family).filter(|_| replaced(route)),
                text: with_time_of_use(format!(
                    "the route `{}` in the main table goes to the TUN interface, but does not count as a \
                     route of this node: {reason}. It stays. If nobody needs it, {remove}",
                    route.text.escape_debug()
                )),
            });
        }
        found
    }

    /// Whether the `ip` that printed these `routes` of table `main` shows the protocol of a route. The one of
    /// BusyBox never does. The routes that the kernel sets for the addresses of the host have one, so iproute2
    /// prints one somewhere. An IPv6 table can be without such a route, but there iproute2 prints `pref` for
    /// each one, and BusyBox does not.
    fn shows_protocols(family: Family, routes: &[ShownRoute<'_>]) -> bool {
        let shown = |key| routes.iter().any(|route| route.value(key).is_some());
        shown("proto") || family == Family::V6 && shown("pref")
    }

    /// The halves of the default route that a crashed node left in `main`, as in [`old_exit_routes`], in
    /// a dump of that table: what to say about each, with a command that removes it if one is safe.
    fn exit_routes_in_main(family: Family, if_name: &str, dump: &str) -> Vec<String> {
        let routes = read_routes(dump);
        let old = routes.iter().filter(|route| {
            let half = route.net(family).is_some_and(|net| net.prefix_len() == 1);
            let marked = route.value("proto") == Some(ROUTE_PROTO);
            half && route.kind.is_none() && (marked || route.goes_to(if_name))
        });
        old.map(|route| {
            let remove = match shows_protocols(family, &routes) {
                true => route.how_to_remove(family, MAIN_ROUTE_TABLE, &routes),
                false => by_hand(family, MAIN_ROUTE_TABLE),
            };
            format!("`{}`: {remove}", route.text.escape_debug())
        })
        .collect()
    }

    /// Log an error if a crashed node left the routes of an exit node in `main`. Without policy routing
    /// they also catch the packets of the next node to its control server. It never gets as far as
    /// [`LinuxHostNet::take_over_main`] then, and the host stays off the network. To delete them here
    /// would send the traffic of the host around the exit node, so that is for the user to decide.
    #[cfg(target_os = "linux")]
    pub(crate) fn old_exit_routes(if_name: &str) -> Result<(), HostNetError> {
        while_no_node_runs(|| {
            let families = main_table_families(std::path::Path::new("/proc/net/if_inet6"));
            let (text, result) = look_for_exit_routes(if_name, families, read_main_table);
            if let Some(text) = text {
                tracing::error!("{text}");
            }
            result
        })
    }

    /// The families with a table `main`. A kernel without IPv6, for example with `ipv6.disable=1`, does not
    /// have the file `if_inet6`, and `ip -6 route show` can fail there.
    pub(super) fn main_table_families(if_inet6: &std::path::Path) -> &'static [Family] {
        match if_inet6.try_exists() {
            Ok(false) => &[Family::V4],
            _ => &Family::ALL,
        }
    }

    /// What to say about old exit routes in `main`, and the first error of `read`. A table that cannot be
    /// read does not hide what is in the other one.
    pub(super) fn look_for_exit_routes(
        if_name: &str,
        families: &[Family],
        read: impl Fn(Family) -> Result<String, HostNetError>,
    ) -> (Option<String>, Result<(), HostNetError>) {
        let mut found = Vec::new();
        let mut result = Ok(());
        for &family in families {
            match read(family) {
                Ok(dump) => found.extend(exit_routes_in_main(family, if_name, &dump)),
                Err(error) => result = result.and(Err(error)),
            }
        }
        let text = (!found.is_empty()).then(|| old_exit_routes_text(&found));
        (text, result)
    }

    /// What to say when a start has failed and the exit routes of a crashed run stay on `if_name`. `left`
    /// has the table with them for IPv4 and IPv6 ([`IpOps::exit_table`]).
    fn failed_start_text(
        if_name: &str,
        left: &[Result<Option<&'static str>, HostNetError>; 2],
        ops: &impl IpOps,
    ) -> Option<String> {
        let only = match left {
            [Ok(None), Ok(None)] => return None,
            [Ok(Some(_)), Ok(Some(_))] => "",
            [Ok(Some(_)), Ok(None)] => " for IPv4",
            [Ok(None), Ok(Some(_))] => " for IPv6",
            [Ok(Some(_)), Err(_)] => " for IPv4, and perhaps for IPv6,",
            [Err(_), Ok(Some(_))] => " for IPv6, and perhaps for IPv4,",
            [Err(error), _] | [_, Err(error)] => {
                return Some(format!(
                    "the start failed, and it is not known whether {if_name} still has the exit node routes \
                     of an earlier run that crashed: {error}. If so, this host stays off the network on \
                     purpose. docs/caveats.md says how to end that"
                ));
            }
        };
        let way_out = if ops.is_persistent(if_name) {
            format!("run `ip link set dev {if_name} down`")
        } else {
            let show = Family::ALL.iter().zip(left).filter_map(|(family, table)| {
                let table = table.as_ref().ok()?.as_ref()?;
                Some(format!("`ip {} route show table {table}`", family.flag()))
            });
            let show: Vec<_> = show.collect();
            format!("remove them by hand. To see them: {}", show.join(" and "))
        };
        Some(format!(
            "the start failed, and this host stays off the network{only} on purpose. An earlier run crashed \
             while it used an exit node, and its routes still send this traffic of the host to {if_name}, \
             where no node reads it. They stay, also if this node uses no exit node, because without them \
             the traffic would leave the host directly. The next start that works ends this. To go online \
             before that, with traffic that leaves the host directly, {way_out}"
        ))
    }

    /// Whether the exit routes of a node are on `if_name`, in a dump of a route table. An error if there are
    /// some, but `ip` does not show who added them.
    pub(super) fn has_own_exit_routes(
        family: Family,
        if_name: &str,
        dump: &str,
    ) -> Result<bool, HostNetError> {
        let routes = read_routes(dump);
        let exit = |net: IpNet| crate::is_exit_route(&net);
        let to_tun = |route: &&ShownRoute<'_>| route.kind.is_none() && route.goes_to(if_name);
        let mut halves = routes.iter().filter(to_tun);
        if (halves.clone())
            .any(|route| own_tun_route(route, family, if_name, "0.71").is_ok_and(exit))
        {
            return Ok(true);
        }
        if !shows_protocols(family, &routes)
            && halves.any(|route| route.net(family).is_some_and(exit))
        {
            return Err(HostNetError::Route(format!(
                "`ip` does not show who added the routes to {if_name}"
            )));
        }
        Ok(false)
    }

    /// Whether `ip -details link show` describes a TUN that outlives the program that reads it.
    pub(super) fn shows_persistent_tun(shown: &str) -> bool {
        let words: Vec<_> = shown.split_whitespace().collect();
        let has = |wanted: &[&str]| words.windows(wanted.len()).any(|found| found == wanted);
        has(&["tun", "type", "tun"]) && has(&["persist", "on"])
    }

    fn old_exit_routes_text(found: &[String]) -> String {
        with_time_of_use(format!(
            "routes of an exit node are in the main table, probably from a node that crashed. They send the \
             traffic of this host to a TUN interface, so this node may not reach its control server. They \
             stay, because without them the traffic would leave the host directly. To go back online, \
             remove them: {}",
            found.join("; ")
        ))
    }

    /// `text`, and if it has a command of [`ShownRoute::how_to_remove`], when to use that. A node that runs
    /// can have a route of its own there, which the command would take for the old one.
    fn with_time_of_use(mut text: String) -> String {
        if text.contains(REMOVES_ONE) {
            text.push_str(
                ". Use such a command only before the node starts, or while it is stopped",
            );
        }
        text
    }

    /// What to say about a route before the command that removes it.
    const REMOVES_ONE: &str = "this command removes only that route";

    /// What to say about a route if there is no command that removes only that one.
    fn by_hand(family: Family, table: &str) -> String {
        let flag = family.flag();
        format!("look at it with `ip {flag} route show table {table}` and remove it by hand")
    }

    /// One route of an `ip route show` dump.
    struct ShownRoute<'a> {
        /// The whole route on one line.
        text: String,
        /// The route type, which `ip` leaves out for a unicast route.
        kind: Option<&'a str>,
        dst: &'a str,
        /// Each attribute with its value, in the order of the dump. A word that is not in
        /// [`Self::WITH_VALUE`] has none.
        attrs: Vec<(&'a str, String)>,
        /// Whether the route has next hops on lines of their own.
        multipath: bool,
    }

    impl<'a> ShownRoute<'a> {
        const KINDS: [&'static str; 10] = [
            "unicast",
            "local",
            "broadcast",
            "anycast",
            "multicast",
            "blackhole",
            "unreachable",
            "prohibit",
            "throw",
            "nat",
        ];
        const WITH_VALUE: [&'static str; 12] = [
            "from", "via", "dev", "proto", "scope", "metric", "pref", "src", "tos", "nhid",
            "error", "mtu",
        ];

        fn value(&self, key: &str) -> Option<&str> {
            let attr = self.attrs.iter().find(|(k, _)| *k == key);
            attr.map(|(_, value)| &**value)
        }

        /// Whether the route, or one of its next hops, goes to `if_name`.
        fn goes_to(&self, if_name: &str) -> bool {
            let words: Vec<_> = self.text.split(' ').collect();
            words.windows(2).any(|pair| pair == ["dev", if_name])
        }

        /// The destination, without `default`, which this node never installs in one piece.
        fn net(&self, family: Family) -> Option<IpNet> {
            let net = self.dst.parse::<IpNet>().ok().or_else(|| {
                let addr = self.dst.parse::<core::net::IpAddr>();
                addr.ok().map(IpNet::from)
            })?;
            (net.addr().is_ipv6() == (family == Family::V6)).then_some(net)
        }

        /// What tells routes apart in one table: destination, source, type of service and metric. What
        /// `ip` does not show has the default of the kernel. Only IPv6 routes can have a source, and only
        /// IPv4 routes a type of service.
        fn key(&self, family: Family) -> [&str; 3] {
            let (key, default, metric) = match family {
                Family::V4 => ("tos", "0", "0"),
                Family::V6 => ("from", "all", "1024"),
            };
            let value = match self.value(key) {
                None | Some("0x0" | "0x00" | "default" | "::/0") => default,
                Some(value) => value,
            };
            [self.dst, value, self.value("metric").unwrap_or(metric)]
        }

        /// How to remove this route and no other one of `routes`, all that are in `table`.
        ///
        /// There is a command only if its words match no other route. The user can run it late or two times,
        /// and then it must not hit the next one.
        fn how_to_remove(&self, family: Family, table: &str, routes: &[ShownRoute<'_>]) -> String {
            let words = self.remove_words(table);
            let hits = routes.iter().filter(|r| self.hit_by(&words, r, family));
            let command = match hits.count() {
                1 => self.remove_command(&words, family, table),
                _ => None,
            };
            match command {
                Some(command) => format!("{REMOVES_ONE}: `{command}`"),
                None => by_hand(family, table),
            }
        }

        /// What a command says about this route after its destination.
        fn remove_words(&self, table: &str) -> Vec<(&'static str, &str)> {
            // A route has either a next hop object, or next hops of its own. One with several next hops is
            // named without them.
            let hop: &[&'static str] = match (self.value("nhid"), self.multipath) {
                (Some(_), _) => &["nhid"],
                (None, true) => &[],
                (None, false) => &["via", "dev"],
            };
            let mut words = Vec::new();
            for key in ["from", "tos"]
                .iter()
                .chain(hop)
                .chain(&["proto", "metric"])
            {
                if let Some(value) = self.value(key) {
                    words.push((*key, value));
                } else if *key == "proto" && table == MAIN_ROUTE_TABLE {
                    // `ip` leaves out this one. This node can have put its own route in the place of this
                    // one before somebody uses the command, and that must not go.
                    words.push(("proto", "boot"));
                }
            }
            words
        }

        /// Whether the kernel can delete `other` for a command with this destination and `words`
        /// (`fib_table_delete`, `ip6_route_del`). It takes the first route that has all of them, so what the
        /// command does not name can be anything. Only the source and the type of service must be the same.
        /// For IPv6 it takes one with a next hop object without a look at the interface and the gateway.
        fn hit_by(
            &self,
            words: &[(&'static str, &str)],
            other: &ShownRoute<'_>,
            family: Family,
        ) -> bool {
            let [dst, select, _] = self.key(family);
            let [other_dst, other_select, metric] = other.key(family);
            let any_hop = family == Family::V6 && other.value("nhid").is_some();
            dst == other_dst
                && select == other_select
                && words.iter().all(|&(key, value)| match key {
                    // The number 0 stands for any metric.
                    "metric" => value == "0" || metric == value,
                    "proto" => other.value("proto").unwrap_or("boot") == value,
                    "dev" => any_hop || other.goes_to(value),
                    "via" => any_hop || other.multipath || other.value("via") == Some(value),
                    "nhid" => other.value("nhid") == Some(value),
                    _ => true,
                })
        }

        /// The command that removes this route, if its words can go in one.
        fn remove_command(
            &self,
            words: &[(&'static str, &str)],
            family: Family,
            table: &str,
        ) -> Option<String> {
            // This is no protocol but any one, also that of a route that comes later.
            if words
                .iter()
                .any(|(key, value)| *key == "proto" && matches!(*value, "unspec" | "none" | "0"))
            {
                return None;
            }
            let mut argv = vec!["ip", family.flag(), "route", "del"];
            argv.extend(self.kind);
            argv.push(self.dst);
            for (key, value) in words {
                argv.push(key);
                argv.extend(value.split(' '));
            }
            argv.extend(["table", table]);
            let plain = |c: char| c.is_ascii_alphanumeric() || "-._:/@".contains(c);
            let safe = argv
                .iter()
                .all(|word| !word.is_empty() && word.chars().all(plain));
            safe.then(|| argv.join(" "))
        }
    }

    /// Read what `ip route show` prints: one route on each line, and the next hops of a route on
    /// indented lines after it.
    fn read_routes(dump: &str) -> Vec<ShownRoute<'_>> {
        let mut routes: Vec<ShownRoute<'_>> = Vec::new();
        for line in dump.lines().filter(|line| !line.trim().is_empty()) {
            let mut words = line.split_whitespace().peekable();
            let text = words.clone().collect::<Vec<_>>().join(" ");
            if line.starts_with(char::is_whitespace)
                && let Some(route) = routes.last_mut()
            {
                route.multipath = true;
                route.text = format!("{} {text}", route.text);
                continue;
            }
            let kind = words.next_if(|word| ShownRoute::KINDS.contains(word));
            let dst = words.next().unwrap_or_default();
            let mut attrs = Vec::new();
            while let Some(key) = words.next() {
                let with_value = ShownRoute::WITH_VALUE.contains(&key);
                let mut value = words.next_if(|_| with_value).unwrap_or_default().to_owned();
                // `via inet6 <address>`: an IPv4 route can have an IPv6 next hop.
                if key == "via"
                    && matches!(&*value, "inet" | "inet6")
                    && let Some(address) = words.next()
                {
                    value = format!("{value} {address}");
                }
                attrs.push((key, value));
            }
            routes.push(ShownRoute {
                text,
                kind,
                dst,
                multipath: attrs.iter().any(|(key, _)| *key == "nexthop"),
                attrs,
            });
        }
        routes
    }

    /// The prefix of `route` if it is one that [`route_replace_argv`] put on this TUN, else why it is not.
    /// The caller has already taken the `throw` routes with the marker. `unmarked` is the last version that
    /// did not mark its routes in this table.
    ///
    /// A wrong yes would delete a route of somebody else, so the route must have exactly the attributes
    /// that the kernel shows for ours.
    fn own_tun_route(
        route: &ShownRoute<'_>,
        family: Family,
        if_name: &str,
        unmarked: &str,
    ) -> Result<IpNet, String> {
        match route.kind {
            None if route.multipath => return Err("it has more than one next hop".to_owned()),
            None if route.value("dev") != Some(if_name) => {
                return Err(format!("it does not go to the TUN interface {if_name}"));
            }
            None | Some("throw") => {}
            Some(kind) => return Err(format!("it is a route of the type `{kind}`")),
        }
        match route.value("proto") {
            Some(ROUTE_PROTO) => {}
            Some(proto) => {
                return Err(format!(
                    "its protocol is `{proto}`, and the node marks its routes with {ROUTE_PROTO}"
                ));
            }
            None => {
                let mut reason = format!(
                    "it has no protocol number, and the node marks its routes with {ROUTE_PROTO}"
                );
                if route.kind.is_none() {
                    reason.push_str(&format!(
                        ". A crash of version {unmarked} or older can have left it, because those \
                         versions did not mark it"
                    ));
                }
                return Err(reason);
            }
        }
        for (key, value) in &route.attrs {
            let ours = match *key {
                "dev" | "proto" => true,
                "scope" => value == "link",
                // The kernel gives this metric to an IPv6 route that names none.
                "metric" => family == Family::V6 && value == "1024",
                "pref" => value == "medium",
                // The interface has no node at the moment.
                "linkdown" | "dead" => true,
                _ => false,
            };
            if !ours {
                let attr = format!("{key} {value}");
                return Err(format!(
                    "this node never sets `{}` on a route",
                    attr.trim_end()
                ));
            }
        }
        route
            .net(family)
            .ok_or_else(|| "this node does not install a route to this destination".to_owned())
    }

    /// Run `ip rule add` and return whether the rule was missing. A duplicate one is no error (`File
    /// exists`, Go `wgengine/router/osrouter/router_linux.go:1688`).
    fn run_ip_rule_add(argv: &[String]) -> Result<bool, HostNetError> {
        let output = ip(argv)?;
        if output.status.success() {
            return Ok(true);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("File exists") {
            return Ok(false);
        }
        Err(HostNetError::Route(ip_failure(argv, &output)))
    }

    /// Whether a failed `ip rule del` means the rule is already gone.
    ///
    /// Go accepts exit codes 2 and 254 as "not found"
    /// (`wgengine/router/osrouter/router_linux.go:1781-1787`), but iproute2 returns the same
    /// codes for any netlink error, `EPERM` included. Only the kernel's `ENOENT` proves the rule
    /// is absent; anything else stays installed and is retried.
    pub(super) fn rule_already_gone(code: Option<i32>, stderr: &str) -> bool {
        matches!(code, Some(2 | 254)) && stderr.contains("No such file or directory")
    }

    /// Run `ip rule del`, accepting a rule that is already gone ([`rule_already_gone`]).
    fn run_ip_rule_del(argv: &[String]) -> Result<(), HostNetError> {
        let output = ip(argv)?;
        if output.status.success()
            || rule_already_gone(
                output.status.code(),
                &String::from_utf8_lossy(&output.stderr),
            )
        {
            return Ok(());
        }
        Err(HostNetError::Route(ip_failure(argv, &output)))
    }

    /// [`IpOps`] backed by the `ip(8)` binary.
    struct SystemIp;

    impl IpOps for SystemIp {
        fn policy_routing(&self, family: Family) -> Result<bool, HostNetError> {
            match ip([family.flag(), "rule"]) {
                Err(HostNetError::Io(e)) if e.kind() == ErrorKind::TimedOut => Err(e.into()),
                output => Ok(output.is_ok_and(|o| o.status.success())),
            }
        }

        fn claim(
            &self,
            families: &[Family],
            if_name: &str,
        ) -> Result<(PolicyLease, Leftovers), HostNetError> {
            claim_policy_routing(families, if_name)
        }

        fn inspect(&self, family: Family, if_name: &str) -> Result<Leftovers, Refused> {
            inspect_policy_table(family, if_name)
        }

        fn main_routes(&self, family: Family, if_name: &str) -> Result<MainRoutes, HostNetError> {
            Ok(check_main_table(family, if_name, &read_main_table(family)?))
        }

        fn route_add(&self, if_name: &str, net: &IpNet, table: &str) -> Result<(), HostNetError> {
            run_ip(&route_replace_argv(if_name, net, table)).map(drop)
        }

        fn route_add_new(
            &self,
            if_name: &str,
            net: &IpNet,
            table: &str,
        ) -> Result<(), HostNetError> {
            run_ip(&route_add_argv(if_name, net, table)).map(drop)
        }

        fn route_del(&self, if_name: &str, net: &IpNet, table: &str) -> Result<(), HostNetError> {
            delete_ip_route(route_del_argv(if_name, net, table))
        }

        fn throw_add(&self, net: &IpNet) -> Result<(), HostNetError> {
            run_ip(&throw_replace_argv(net)).map(drop)
        }

        fn throw_del(&self, net: &IpNet) -> Result<(), HostNetError> {
            delete_ip_route(throw_del_argv(net))
        }

        fn rule_add(&self, argv: &[String]) -> Result<bool, HostNetError> {
            run_ip_rule_add(argv)
        }

        fn rule_del(&self, argv: &[String]) -> Result<(), HostNetError> {
            run_ip_rule_del(argv)
        }

        fn addr_add(&self, if_name: &str, net: &IpNet) -> Result<(), HostNetError> {
            run_ip(&addr_replace_argv(if_name, net)).map(drop)
        }

        fn addr_del(&self, if_name: &str, net: &IpNet) -> Result<(), HostNetError> {
            run_ip_addr_del(&addr_del_argv(if_name, net))
        }

        fn addrs(&self, if_name: &str) -> Result<Vec<IpNet>, HostNetError> {
            let output = ip(["-oneline", "addr", "show", "dev", if_name])?;
            if !output.status.success() {
                return Err(HostNetError::Address(
                    String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                ));
            }
            Ok(parse_addrs(&String::from_utf8_lossy(&output.stdout)))
        }

        fn exit_table(
            &self,
            family: Family,
            if_name: &str,
        ) -> Result<Option<&'static str>, HostNetError> {
            if !main_table_families(std::path::Path::new("/proc/net/if_inet6")).contains(&family) {
                return Ok(None);
            }
            let mut result = Ok(None);
            for table in [TAILSCALE_ROUTE_TABLE, MAIN_ROUTE_TABLE] {
                let argv = [family.flag(), "route", "show", "table", table];
                let found = ip(argv).and_then(|shown| {
                    let stderr = String::from_utf8_lossy(&shown.stderr);
                    if shown.status.success() {
                        let dump = String::from_utf8_lossy(&shown.stdout);
                        has_own_exit_routes(family, if_name, &dump)
                    } else if stderr.contains("FIB table does not exist") {
                        Ok(false)
                    } else {
                        let failure = ip_failure(&argv.map(str::to_owned), &shown);
                        Err(HostNetError::Route(failure))
                    }
                });
                match found {
                    Ok(true) => return Ok(Some(table)),
                    Ok(false) => {}
                    Err(error) => result = result.and(Err(error)),
                }
            }
            result
        }

        fn other_node_runs(&self) -> bool {
            #[cfg(target_os = "linux")]
            return claim_namespace().is_err_and(|error| error.kind() == ErrorKind::AddrInUse);
            #[cfg(not(target_os = "linux"))]
            false
        }

        fn is_persistent(&self, if_name: &str) -> bool {
            ip(["-details", "link", "show", "dev", if_name]).is_ok_and(|shown| {
                shown.status.success()
                    && shows_persistent_tun(&String::from_utf8_lossy(&shown.stdout))
            })
        }
    }

    /// The addresses in what `ip -oneline addr show` prints: one on each line, as `inet <cidr>` or
    /// `inet6 <cidr>`.
    pub(super) fn parse_addrs(listing: &str) -> Vec<IpNet> {
        let addr = |line: &str| {
            let mut words = line.split_whitespace();
            words.find(|w| matches!(*w, "inet" | "inet6"))?;
            words.next()?.parse().ok()
        };
        listing.lines().filter_map(addr).collect()
    }

    #[cfg(target_os = "linux")]
    impl LinuxHostNet {
        /// After a failed apply, go back to the firewall rules from before it.
        ///
        /// On a first apply there are none. If routes stay in all the same, for example those of a crashed
        /// run, the new rules stay too: as long as the host answers through the tunnel, it must not be
        /// possible to spoof tailnet addresses. The next apply or the stop changes them.
        fn roll_back_firewall(&mut self, previous: &crate::linux_netfilter::Firewall) {
            let routed = !self.installed_routes.is_empty();
            if !(routed && previous.is_empty() && !self.firewall.is_empty()) {
                self.firewall.restore(previous);
            }
        }

        pub(super) fn apply_with_firewall(
            &mut self,
            routes: &HostRoutes,
            v6: bool,
            ops: &impl IpOps,
            apply: impl FnOnce(&mut crate::linux_netfilter::Firewall) -> Result<(), HostNetError>,
        ) -> Result<(), HostNetError> {
            // The table 52 lease is required for routing. A firewall-only claim or apply
            // failure must still allow the route and address diffs (Go v1.106.0
            // wgengine/router/osrouter/router_linux.go:449-486,616).
            if let Err(e) = self.claim_with(routes, v6, ops) {
                return self.name_ipv6_around_exit(Err(e), routes, v6);
            }
            let previous = self.firewall.clone();
            let firewall = match self.claim_firewall_with(routes, ops) {
                Ok(true) => apply(&mut self.firewall).inspect_err(|_| {
                    // Without a configuration to go back to, the tables that took their rules keep
                    // them, as in Go, which goes on after an error (router_linux.go:457-471). They
                    // replaced the rules of a crashed node, and the routes go in all the same: it
                    // must not be possible to spoof tailnet addresses until the next try.
                    // Without any rules, the next try looks for a tool that works.
                    if !previous.is_empty() || self.firewall.is_empty() {
                        self.firewall.restore(&previous);
                    }
                }),
                Ok(false) => return self.apply_routes_with(routes, v6, ops),
                Err(e) => Err(e),
            };
            // A failed withdrawal must still keep the old configuration.
            if routes.netfilter.mode == crate::NetfilterMode::Off
                && let Err(e) = firewall
            {
                return self.name_ipv6_around_exit(Err(e), routes, v6);
            }
            let result = self.apply_routes_with(routes, v6, ops);
            let Err(error) = firewall else {
                if result.as_ref().is_err_and(|e| !e.routes_in_place()) {
                    self.roll_back_firewall(&previous);
                    return result;
                }
                let Some(late) = self.firewall.late() else {
                    return result;
                };
                // The new rules and routes stay. An error makes the caller try the rest again, also
                // where the error of the routes would not.
                let routes = result.err().map(|e| format!("\n{e}"));
                let routes = routes.unwrap_or_default();
                return Err(HostNetError::Firewall(format!("{late}{routes}")));
            };
            // Netfilter commands use Route for command errors. Report the failing program
            // without implying that the routes themselves failed.
            let message = match error {
                HostNetError::Route(message) => message,
                e => e.to_string(),
            };
            match result {
                Ok(()) => Err(HostNetError::Firewall(message)),
                Err(e) if e.routes_in_place() => {
                    Err(HostNetError::Firewall(format!("{message}\n{e}")))
                }
                Err(e) => {
                    self.roll_back_firewall(&previous);
                    let routes = match e {
                        HostNetError::Route(routes) => routes,
                        e => e.to_string(),
                    };
                    let firewall = HostNetError::Firewall(message);
                    Err(HostNetError::Route(format!("{routes}\n{firewall}")))
                }
            }
        }
    }

    const FIREWALL_LEFT: &str = "firewall rules";
    const OLD_FIREWALL_LEFT: &str = "perhaps firewall rules of an earlier process";

    /// What the log says when a stop left something on the host. An open port can let traffic in to
    /// another program, so the message names it, and says how to close it.
    pub(super) fn stop_error(left: &[&str]) -> Option<String> {
        if left.is_empty() {
            return None;
        }
        let mut message = format!(
            "the node stopped, but this stays on the host: {}. What belongs to the TUN interface goes \
             with it. The next start in TUN mode replaces the rest, except in the cases that \
             docs/caveats.md names.",
            left.join(", ")
        );
        if left.contains(&FIREWALL_LEFT) || left.contains(&OLD_FIREWALL_LEFT) {
            message.push_str(
                " One of the firewall rules can still let in the UDP port of the node. To take it out \
                 by hand, look for the port in `iptables -S ts-input`, `ip6tables -S ts-input` or \
                 `nft -a list ruleset`, and delete that rule.",
            );
        }
        Some(message)
    }

    #[cfg(any(target_os = "linux", all(test, unix)))]
    impl LinuxHostNet {
        /// Take back all that the DNS settings needed. What cannot go back is in [`Self::left_behind`].
        pub(super) fn close_dns(&mut self, end: Instant) -> Result<(), HostNetError> {
            match &mut self.dns {
                Some(backend) if !matches!(backend, Backend::Resolved { .. }) => {
                    let closed = backend.close(end);
                    self.dns_stays = closed.is_err().then(|| backend.left_behind()).flatten();
                    closed
                }
                _ => self.clear_dns(resolvectl(end)),
            }
        }

        pub(super) fn withdraw_dns(
            &mut self,
            ops: &impl IpOps,
            end: Instant,
        ) -> Result<(), HostNetError> {
            let drops_v6 = (self.dns.as_ref()).is_some_and(Backend::clear_drops_v6_routes);
            self.keep_v6_routes_with(drops_v6, ops, |this| match &mut this.dns {
                Some(backend) if !matches!(backend, Backend::Resolved { .. }) => backend.clear(end),
                _ => this.clear_dns(resolvectl(end)),
            })
        }
    }

    #[cfg(target_os = "linux")]
    impl LinuxHostNet {
        /// Go chooses once too, when it starts.
        fn dns_backend(
            &mut self,
            if_name: &str,
            end: Instant,
        ) -> Result<&mut Backend, HostNetError> {
            Ok(match self.dns.take() {
                Some(backend) => self.dns.insert(backend),
                None => self.dns.insert(Backend::detect(if_name, end)?),
            })
        }

        /// Ask the backend something at the start of a change. The rest of the change has the time that is
        /// left then.
        fn ask_dns_backend<T>(
            &mut self,
            if_name: &str,
            limit: std::time::Duration,
            ask: impl FnOnce(&Backend, Instant) -> Result<T, HostNetError>,
        ) -> Result<T, HostNetError> {
            let end = Instant::now() + limit;
            let answer = self
                .dns_backend(if_name, end)
                .and_then(|backend| ask(backend, end));
            let left = end.saturating_duration_since(Instant::now());
            self.dns_left = answer.is_ok().then_some(left);
            answer
        }
    }

    impl HostNet for LinuxHostNet {
        fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError> {
            let v6 = super::interface_v6_usable(&routes.if_name);
            self.forget_dropped_address(v6);
            #[cfg(target_os = "linux")]
            return process::change(process::REST_LIMIT, || {
                self.apply_with_firewall(routes, v6, &SystemIp, |fw| fw.apply(routes, v6))
            });
            #[cfg(not(target_os = "linux"))]
            self.apply_routes_with(routes, v6, &SystemIp)
        }

        fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
            let left = self.dns_left.take().unwrap_or(process::DNS_LIMIT);
            let end = Instant::now() + left;
            #[cfg(target_os = "linux")]
            {
                let dns = self.dns_in_reach(dns);
                if dns.is_withdrawal() {
                    // Nobody asks anything before.
                    return self.withdraw_dns(&SystemIp, dns_end());
                }
                let backend = self.dns_backend(&dns.if_name, end)?;
                if !matches!(backend, Backend::Resolved { .. }) {
                    let drops_v6 = backend.drops_v6_routes();
                    return self.keep_v6_routes_with(drops_v6, &SystemIp, |this| {
                        this.dns_backend(&dns.if_name, end)?.set(&dns, end)
                    });
                }
            }
            // Before the change: a restart during it can lose a part of it.
            let owner = resolved_owner(end);
            self.apply_dns_with(dns, resolvectl(end))?;
            self.set_resolved(owner);
            Ok(())
        }

        fn dns_overwritten(&mut self) -> bool {
            #[cfg(target_os = "linux")]
            if let Some(backend) = &mut self.dns
                && !matches!(backend, Backend::Resolved { .. })
            {
                return backend.overwritten(&mut self.base_dns, dns_end());
            }
            self.dns_lost(|| resolved_owner(dns_end()))
        }

        fn reachable_dns(&self, dns: &HostDns) -> HostDns {
            self.dns_in_reach(dns)
        }

        #[cfg(target_os = "linux")]
        fn splits_dns(&mut self, if_name: &str) -> Result<bool, HostNetError> {
            self.ask_dns_backend(if_name, process::DNS_LIMIT, Backend::splits)
        }

        #[cfg(target_os = "linux")]
        fn base_dns(&mut self, if_name: &str) -> Result<crate::BaseDns, HostNetError> {
            let left = self.dns_left.unwrap_or(process::DNS_LIMIT);
            let base = self.ask_dns_backend(if_name, left, Backend::base)?;
            if base.nameservers.is_empty() {
                // The caller changes nothing then, so the next change is another one.
                self.dns_left = None;
            }
            self.base_dns = Some(base.clone());
            Ok(base)
        }

        #[cfg(target_os = "linux")]
        fn dns_warning(&self) -> Option<String> {
            self.dns.as_ref().and_then(Backend::warning)
        }

        #[cfg(target_os = "linux")]
        fn firewall_mode(&self) -> &'static str {
            self.firewall.mode()
        }

        fn has_exit_routes(&self) -> bool {
            self.has_exit_routes_with(super::interface_v6_usable(self.installed_routes.if_name()))
        }

        fn restore_exit_routes(&mut self) {
            self.installed_routes.recheck_exit_routes();
            self.recheck_rules = self.any_rule_installed();
        }

        fn address_was_there(&mut self) {
            if let Some(found) = &mut self.before_start {
                found.address = true;
            }
        }

        fn teardown(&mut self) {
            self.teardown_with(&SystemIp, |host| {
                // The time limit starts after all the rest.
                #[cfg(any(target_os = "linux", all(test, unix)))]
                return host.close_dns(dns_end());
                #[cfg(not(any(target_os = "linux", all(test, unix))))]
                host.clear_dns(resolvectl(dns_end()))
            });
            // Nobody tries again after this.
            if let Some(message) = stop_error(&self.left_behind()) {
                tracing::error!("{message}");
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) use imp::LinuxHostNet;
#[cfg(target_os = "linux")]
pub(crate) use imp::{old_exit_routes, while_no_node_runs};

#[cfg(test)]
mod tests {
    use core::net::Ipv4Addr;

    use super::*;

    use crate::HostDns;
    use imp::LinuxHostNet;

    /// The calls after which DNS works even if they fail.
    fn best_effort(argv: &[String]) -> bool {
        ["llmnr", "mdns", "dnssec", "dnsovertls", "flush-caches"].contains(&argv[0].as_str())
    }

    /// Go v1.106.8 net/dns/resolved.go:358-383, which only logs when one of them fails.
    #[test]
    fn the_link_needs_no_signatures_and_no_tls() {
        for known in [true, false] {
            let mut host = LinuxHostNet::new();
            let mut calls = Vec::new();
            host.apply_dns_with(&scoped_dns(), |args| {
                calls.push(args.join(" "));
                match known || !best_effort(args) {
                    true => Ok(()),
                    false => Err(HostNetError::Dns("Unknown operation".into())),
                }
            })
            .unwrap();
            assert_eq!(
                calls[2..],
                [
                    "dns tun0 100.100.100.100",
                    "llmnr tun0 no",
                    "mdns tun0 no",
                    "dnssec tun0 no",
                    "dnsovertls tun0 no",
                    "flush-caches"
                ]
            );
        }
    }

    /// Another systemd-resolved has not all of the settings that the last one got.
    #[test]
    fn a_restarted_resolved_has_lost_the_settings() {
        let owner = |name: &str| Some(format!("s \":1.{name}\""));
        let mut host = LinuxHostNet::new();
        assert!(!host.dns_lost(|| owner("7")), "there are none");
        host.apply_dns_with(&scoped_dns(), |_| Ok(())).unwrap();
        assert!(!host.dns_lost(|| None), "nobody can tell");
        assert!(host.dns_lost(|| owner("7")));
        host.set_resolved(owner("7"));
        assert!(!host.dns_lost(|| owner("7")));
        assert!(host.dns_lost(|| owner("8")));
        assert!(host.dns_lost(|| None), "it is about to start");
    }

    fn scoped_dns() -> HostDns {
        HostDns {
            if_name: "tun0".into(),
            nameservers: vec![Ipv4Addr::new(100, 100, 100, 100).into()],
            search_domains: vec!["corp.example".into()],
            match_domains: vec![],
        }
    }

    // Go v1.106.0 net/dns/resolved.go:298-321: search domains are installed as is (search and
    // routing), match domains routing-only with `~`, and a match domain that is also a search
    // domain is skipped.
    #[test]
    fn match_domains_are_routing_only() {
        let dns = HostDns {
            search_domains: vec!["tailnet.ts.net".into()],
            match_domains: vec![
                "corp.example".into(),
                "tailnet.ts.net".into(),
                "64.100.in-addr.arpa".into(),
            ],
            ..scoped_dns()
        };
        let mut host = LinuxHostNet::new();
        let mut calls = Vec::new();
        host.apply_dns_with(&dns, |args| {
            if !best_effort(args) {
                calls.push(args.join(" "));
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(
            calls,
            [
                "default-route tun0 false",
                "domain tun0 tailnet.ts.net ~corp.example ~64.100.in-addr.arpa",
                "dns tun0 100.100.100.100"
            ]
        );
    }

    // Go v1.106.0 net/dns/resolved.go:333-341: older systemd-resolved rejects a long domain list;
    // retry once without the reverse zones.
    #[test]
    fn too_long_domain_list_retries_without_reverse_zones() {
        let mut match_domains = vec!["corp.example".to_owned(), "10.in-addr.arpa".to_owned()];
        match_domains.extend(crate::tailnet_reverse_zones());
        let dns = HostDns {
            search_domains: vec!["home.arpa".into()],
            match_domains,
            ..scoped_dns()
        };
        let mut host = LinuxHostNet::new();
        let mut calls = Vec::new();
        host.apply_dns_with(&dns, |args| {
            if !best_effort(args) {
                calls.push(args.join(" "));
            }
            if args[0] == "domain" && args.len() > 60 {
                return Err(HostNetError::Dns(
                    "resolvectl domain tun0 exited with 1: Argument list too long".into(),
                ));
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(calls.len(), 4);
        assert!(calls[1].contains("~64.100.in-addr.arpa"));
        assert_eq!(
            calls[2..],
            [
                "domain tun0 home.arpa ~corp.example ~10.in-addr.arpa",
                "dns tun0 100.100.100.100"
            ]
        );
    }

    /// systemd-resolved gets the IPv6 nameserver only while the TUN has the node's IPv6 address.
    #[test]
    fn an_ipv6_nameserver_needs_the_ipv6_address() {
        let mut dns = scoped_dns();
        dns.nameservers.push("fd7a:115c:a1e0::53".parse().unwrap());
        let fake = FakeIp {
            policy_v6: true,
            ..FakeIp::default()
        };
        fake.policy.set(true);
        for (usable, servers) in [
            (false, "dns tun0 100.100.100.100"),
            (true, "dns tun0 100.100.100.100 fd7a:115c:a1e0::53"),
        ] {
            let mut host = LinuxHostNet::new();
            host.apply_routes_with(&v6_node("fd7a::1"), usable, &fake)
                .unwrap();
            let mut last = String::new();
            host.apply_dns_with(&dns, |args| {
                if !best_effort(args) {
                    last = args.join(" ");
                }
                Ok(())
            })
            .unwrap();
            assert_eq!(last, servers);
        }
    }

    // Match domains alone still scope the link: split DNS with no search domain.
    #[test]
    fn match_domains_without_search_domains_install_split_dns() {
        let dns = HostDns {
            search_domains: vec![],
            match_domains: vec!["corp.example".into()],
            ..scoped_dns()
        };
        let mut host = LinuxHostNet::new();
        let mut calls = Vec::new();
        host.apply_dns_with(&dns, |args| {
            calls.push(args.join(" "));
            Ok(())
        })
        .unwrap();
        assert_eq!(calls[1], "domain tun0 ~corp.example");
    }

    #[test]
    fn invalid_search_domain_cannot_change_link_settings() {
        let mut host = LinuxHostNet::new();
        let mut dns = scoped_dns();
        dns.search_domains.push("-x".into());
        let result = host.apply_dns_with(&dns, |_| panic!("invalid domain reached resolvectl"));
        assert!(matches!(result, Err(HostNetError::Dns(_))));
    }

    // Go net/dns/resolved.go:298-330,347. Scope the link before making
    // its resolver available, so even a partial install cannot be global.
    // The domain stays a search domain: no `~`, so bare names still expand.
    #[test]
    fn split_dns_is_never_the_default() {
        let mut host = LinuxHostNet::new();
        let mut calls = Vec::new();
        host.apply_dns_with(&scoped_dns(), |args| {
            if !best_effort(args) {
                calls.push(args.join(" "));
            }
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

    // Dropping a bad match domain never makes the link a resolver for every name.
    #[test]
    fn a_dropped_match_domain_never_makes_the_link_the_default() {
        for match_domains in [&["~.", "_msdcs.corp.example"][..], &["~."]] {
            let mut dns = scoped_dns();
            dns.match_domains = match_domains.iter().map(|d| (*d).into()).collect();
            assert_eq!(dns.drop_invalid_domains(), ["~."]);
            let mut calls = Vec::new();
            LinuxHostNet::new()
                .apply_dns_with(&dns, |argv| {
                    calls.push(argv.to_vec());
                    Ok(())
                })
                .unwrap();
            assert_eq!(calls[0], ["default-route", dns.if_name.as_str(), "false"]);
            assert!(!calls.iter().flatten().any(|arg| arg == "~."));
            assert_eq!(
                calls.iter().flatten().any(|a| a == "~_msdcs.corp.example"),
                match_domains.len() == 2
            );
        }
    }

    /// All programs of one change have five seconds together. What the caller does between the calls does
    /// not count, and a new change begins again.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_the_programs_use_up_the_time_of_a_dns_change() {
        use std::{
            os::unix::process::ExitStatusExt as _,
            sync::{Arc, Mutex},
            time::{Duration, Instant},
        };

        use crate::{
            HostNet as _,
            linux_dns::{Backend, Openresolv, Run},
        };

        const ALL: Duration = crate::process::DNS_LIMIT;
        const IDLE: Duration = Duration::from_secs(1);
        // The limit of each call, and how long all of them took.
        let calls = Arc::new(Mutex::new((Vec::new(), Duration::ZERO)));
        let noted = calls.clone();
        let run: Run = Box::new(move |command, _, limit| {
            let start = Instant::now();
            std::thread::sleep(Duration::from_millis(100));
            let mut calls = noted.lock().unwrap();
            calls.0.push(limit);
            calls.1 += start.elapsed();
            let asks = command.get_args().any(|arg| arg == "-i" || arg == "-l");
            Ok(std::process::Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: if asks {
                    "nameserver 192.0.2.1\n".into()
                } else {
                    Vec::new()
                },
                stderr: Vec::new(),
            })
        });
        let mut host = LinuxHostNet::new();
        host.dns = Some(Backend::Openresolv(Openresolv::with(run)));
        let dns = HostDns {
            if_name: "ts0".to_owned(),
            nameservers: vec!["100.100.100.100".parse().unwrap()],
            search_domains: Vec::new(),
            match_domains: vec![".".to_owned()],
        };
        for _ in 0..2 {
            assert!(!host.splits_dns("ts0").unwrap());
            std::thread::sleep(IDLE);
            assert_eq!(host.base_dns("ts0").unwrap().nameservers.len(), 1);
            let (_, spent) = *calls.lock().unwrap();
            std::thread::sleep(IDLE);
            host.apply_dns(&dns).unwrap();
            let (limits, _) = std::mem::take(&mut *calls.lock().unwrap());
            assert_eq!(limits.len(), 3);
            assert!(limits[0] > ALL - IDLE / 2, "{limits:?}");
            assert!(limits[2] <= ALL - spent, "{limits:?} {spent:?}");
            assert!(limits[2] > ALL - spent - IDLE / 2, "{limits:?} {spent:?}");
        }
        // Without a server there is no change, and taking the settings back is always a new one.
        host.splits_dns("ts0").unwrap();
        host.base_dns("ts0").unwrap();
        host.apply_dns(&HostDns::default()).unwrap();
        let (limits, _) = std::mem::take(&mut *calls.lock().unwrap());
        assert!(limits[2] > ALL - Duration::from_millis(50), "{limits:?}");
    }

    // Go net/dns/manager.go:375-379. The empty config itself need not name a link.
    #[test]
    fn empty_dns_reverts_only_the_owned_link_once() {
        check_withdrawal(HostDns::default());
    }

    #[test]
    fn empty_scope_with_nameservers_withdraws_dns() {
        check_withdrawal(HostDns {
            search_domains: vec![],
            match_domains: vec![],
            ..scoped_dns()
        });
    }

    // Go v1.106.0 net/dns/resolved.go:298-330,347. The root entry makes the
    // link the default route with a routing-only `~.`, and the search domains
    // stay. Going back to split DNS restricts the link again.
    #[test]
    fn primary_dns_is_the_default_route_and_keeps_search_domains() {
        let primary = HostDns {
            match_domains: vec![crate::PRIMARY_RESOLVER_DOMAIN.into()],
            ..scoped_dns()
        };
        let mut host = LinuxHostNet::new();
        let mut calls = Vec::new();
        for dns in [&primary, &scoped_dns(), &HostDns::default()] {
            host.apply_dns_with(dns, |args| {
                if !best_effort(args) {
                    calls.push(args.join(" "));
                }
                Ok(())
            })
            .unwrap();
        }
        assert_eq!(
            calls,
            [
                "default-route tun0 true",
                "domain tun0 corp.example ~.",
                "dns tun0 100.100.100.100",
                "default-route tun0 false",
                "domain tun0 corp.example",
                "dns tun0 100.100.100.100",
                "revert tun0",
            ]
        );
    }

    #[test]
    fn primary_dns_tolerates_missing_default_route_verb() {
        let primary = HostDns {
            search_domains: vec![],
            match_domains: vec![crate::PRIMARY_RESOLVER_DOMAIN.into()],
            ..scoped_dns()
        };
        let mut host = LinuxHostNet::new();
        let mut calls = Vec::new();
        host.apply_dns_with(&primary, |args| {
            if !best_effort(args) {
                calls.push(args.join(" "));
            }
            if args[0] == "default-route" {
                return Err(HostNetError::Dns(
                    "resolvectl default-route tun0 true exited with 1: Unknown operation default-route".into(),
                ));
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(
            calls,
            [
                "default-route tun0 true",
                "domain tun0 ~.",
                "dns tun0 100.100.100.100"
            ]
        );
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
            if !best_effort(args) {
                calls.push(args[0].clone());
            }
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

    /// The first step can have worked although its program did not end in time.
    #[test]
    fn a_first_dns_step_that_ends_too_late_is_reverted() {
        let mut host = LinuxHostNet::new();
        let mut calls = Vec::new();
        let result = host.apply_dns_with(&scoped_dns(), |args| {
            calls.push(args.join(" "));
            Err(late())
        });
        assert!(result.unwrap_err().is_timeout());
        assert_eq!(calls, ["default-route tun0 false", "revert tun0"]);
        calls.clear();
        host.apply_dns_with(&HostDns::default(), |args| {
            calls.push(args.join(" "));
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, ["revert tun0"], "the first revert failed too");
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
            refused: Vec::new(),
            unverified: Vec::new(),
            from_before: vec![],
        };
        let desired = routes(vec![new_v4, new_v4]);
        let calls = RefCell::new(Vec::new());
        let result = installed.apply(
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
        );
        // Go returns the delete failure from router.Set (router_linux.go:1913-1915); the new
        // route stays in and the old one stays tracked.
        assert!(
            matches!(&result, Err(HostNetError::RouteCleanup(msg)) if msg.contains("192.0.2.1/32")),
            "{result:?}"
        );
        assert_eq!(installed.prefixes, [old, new]);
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
            refused: Vec::new(),
            unverified: Vec::new(),
            from_before: vec![],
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
            refused: Vec::new(),
            unverified: Vec::new(),
            from_before: vec![],
        };
        installed
            .apply(
                &routes(vec![]),
                true,
                |_, _| unreachable!(),
                |iface, prefix| {
                    delete_route(
                        route_del_argv(iface, prefix, "52"),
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
                                    "52",
                                    "proto",
                                    "82"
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

    /// A throw route that is already gone must be confirmed absent with a lookup `ip` accepts,
    /// or a re-enabled LAN exception is never put back.
    #[test]
    fn missing_throw_route_is_confirmed_with_a_valid_lookup() {
        let net: IpNet = "192.0.2.0/24".parse().unwrap();
        let mut throws = InstalledRoutes::default();
        throws
            .apply_sets("tun0", &[], &[net], |_, _| Ok(()), |_, _| unreachable!())
            .unwrap();
        // The throw has disappeared from table 52; the delete fails and the lookup is empty.
        throws
            .apply_sets(
                "tun0",
                &[],
                &[],
                |_, _| unreachable!(),
                |_, prefix| {
                    delete_route(
                        throw_del_argv(prefix),
                        |_| Err(HostNetError::Route("No such process".into())),
                        |args| {
                            // `ip -4 route show throw ...` exits 1 with `inet prefix is expected
                            // rather than "throw"`.
                            if args[3] == "throw" {
                                return Err(HostNetError::Route("bad lookup".into()));
                            }
                            assert_eq!(
                                args,
                                [
                                    "-4",
                                    "route",
                                    "show",
                                    "type",
                                    "throw",
                                    "192.0.2.0/24",
                                    "table",
                                    "52",
                                    "proto",
                                    "82"
                                ]
                            );
                            Ok(vec![])
                        },
                    )
                },
            )
            .unwrap();
        assert!(throws.installed().is_empty());
        // Turning LAN access back on installs the throw again.
        let mut added = Vec::new();
        throws
            .apply_sets(
                "tun0",
                &[],
                &[net],
                |_, prefix| {
                    added.push(*prefix);
                    Ok(())
                },
                |_, _| unreachable!(),
            )
            .unwrap();
        assert_eq!(added, [net]);
        assert_eq!(throws.installed(), [net]);
    }

    #[test]
    fn only_confirmed_absence_overrides_a_delete_failure() {
        let net: IpNet = "192.0.2.0/24".parse().unwrap();
        for result in [
            Ok(b"192.0.2.0/24 dev tun0".to_vec()),
            Err(HostNetError::Route("lookup failed".into())),
        ] {
            let error = delete_route(
                route_del_argv("tun0", &net, "52"),
                |_| Err(HostNetError::Route("busy".into())),
                |_| result,
            )
            .unwrap_err();
            assert!(matches!(error, HostNetError::Route(msg) if msg == "busy"));
        }
        delete_route(
            route_del_argv("tun0", &net, "52"),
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
                "52",
                "proto",
                "82"
            ]
        );
        let net6: IpNet = "::/1".parse().unwrap();
        assert_eq!(
            route_replace_argv("tailscale0", &net6, "52"),
            vec![
                "-6",
                "route",
                "replace",
                "::/1",
                "dev",
                "tailscale0",
                "table",
                "52",
                "proto",
                "82"
            ]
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
                "52",
                "proto",
                "82"
            ]
        );
        let net6: IpNet = "8000::/1".parse().unwrap();
        assert_eq!(
            route_del_argv("tailscale0", &net6, "52"),
            vec![
                "-6",
                "route",
                "del",
                "8000::/1",
                "dev",
                "tailscale0",
                "table",
                "52",
                "proto",
                "82"
            ]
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
        let adds: Vec<String> = policy_rules_add_argvs(Family::V4)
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
        let dels: Vec<String> = policy_rules_del_argvs(Family::V4)
            .into_iter()
            .map(|a| a.join(" "))
            .collect();
        assert_eq!(
            dels,
            [
                "-4 rule del pref 5210 fwmark 0x80000/0xff0000 table main",
                "-4 rule del pref 5230 fwmark 0x80000/0xff0000 table default",
                "-4 rule del pref 5250 fwmark 0x80000/0xff0000 type unreachable",
                "-4 rule del pref 5270 table 52",
            ]
        );
    }

    /// The error of a program that did not end in time.
    fn late() -> HostNetError {
        std::io::Error::from(std::io::ErrorKind::TimedOut).into()
    }

    /// Records every host call of a fake `LinuxHostNet` run.
    #[derive(Default)]
    struct FakeIp {
        log: std::cell::RefCell<Vec<String>>,
        policy: std::cell::Cell<bool>,
        /// Whether the kernel answers `ip -6 rule`.
        policy_v6: bool,
        /// Whether IPv6 is enabled on the TUN.
        v6_usable: bool,
        probe_hangs: std::cell::Cell<bool>,
        fail_claim: bool,
        fail_rule_pref: Option<&'static str>,
        fail_rule_del_pref: Option<&'static str>,
        /// The kernel adds this rule, but the program does not end in time.
        late_rule_pref: Option<&'static str>,
        fail_route: Option<&'static str>,
        /// The kernel adds this route, but the program does not end in time.
        late_route: std::cell::Cell<Option<&'static str>>,
        /// The program does not end in time, and the kernel does not add this route.
        lost_route: std::cell::Cell<Option<&'static str>>,
        /// Like `late_route`, for a delete, a `throw` route, and the list of the addresses.
        late_route_del: std::cell::Cell<Option<&'static str>>,
        late_throw: std::cell::Cell<Option<&'static str>>,
        late_addrs: std::cell::Cell<bool>,
        /// What the first claim gets instead of a lease that claims nothing.
        #[cfg(target_os = "linux")]
        lease: std::cell::RefCell<Option<imp::PolicyLease>>,
        fail_routes: std::cell::RefCell<Vec<&'static str>>,
        allow_route_once: std::cell::RefCell<Vec<&'static str>>,
        fail_route_del: std::cell::Cell<Option<&'static str>>,
        fail_throw: Option<&'static str>,
        fail_throw_del: Option<&'static str>,
        fail_addr_add: std::cell::Cell<bool>,
        fail_addr_del: std::cell::Cell<bool>,
        table_dump: &'static [u8],
        /// Nobody can read table 52 for a look under the lease already held.
        fail_inspect: bool,
        /// Table `main`, for IPv4 and IPv6, and whether nobody can read it.
        main_dumps: [&'static str; 2],
        fail_main: bool,
        /// What is on the interface.
        addrs: &'static [&'static str],
        fail_addrs: bool,
        /// Model of table 52: prefix -> `"unicast"` (a TUN route) or `"throw"`. Each successful
        /// add replaces the entry, as `ip route replace` does; a successful delete removes only
        /// a route of its own kind.
        table52: std::cell::RefCell<std::collections::BTreeMap<String, &'static str>>,
        /// Prefix whose table-52 entry must never disappear, and whether it did.
        watch: std::cell::RefCell<Option<(String, bool)>>,
    }

    impl FakeIp {
        fn set52(&self, table: &str, net: &IpNet, kind: Option<&'static str>, del: &str) {
            if table != "52" {
                return;
            }
            let key = net.to_string();
            let mut t = self.table52.borrow_mut();
            match kind {
                Some(kind) => {
                    t.insert(key.clone(), kind);
                }
                None => {
                    if t.get(&key) == Some(&del) {
                        t.remove(&key);
                    }
                }
            }
            if let Some((w, gap)) = &mut *self.watch.borrow_mut()
                && *w == key
                && !t.contains_key(&key)
            {
                *gap = true;
            }
        }

        /// Check the route invariants against the table-52 model: the tracked TUN and throw
        /// sets are disjoint, and every tracked prefix has its own route in table 52.
        fn check(&self, host: &LinuxHostNet) {
            let (tun, throws) = host.tracked();
            if !self.policy.get() {
                // Without policy routing the TUN routes are in `main`, which is not modelled,
                // and no throw route is ever added.
                assert!(throws.is_empty(), "{throws:?}");
                return;
            }
            let t = self.table52.borrow();
            for net in tun {
                assert!(
                    !throws.contains(net),
                    "{net} tracked as TUN and throw: {t:?}"
                );
                assert_eq!(
                    t.get(&net.to_string()),
                    Some(&"unicast"),
                    "tracked TUN route {net} missing from table 52 (tun {tun:?} throws {throws:?})"
                );
            }
            for net in throws {
                assert_eq!(
                    t.get(&net.to_string()),
                    Some(&"throw"),
                    "tracked throw {net} missing from table 52 (tun {tun:?} throws {throws:?})"
                );
            }
        }

        /// What table 52 holds for `net`.
        fn kernel_entry(&self, net: &str) -> Option<&'static str> {
            self.table52.borrow().get(net).copied()
        }

        /// Table 52 as `prefix kind` lines.
        fn kernel(&self) -> Vec<String> {
            self.table52
                .borrow()
                .iter()
                .map(|(net, kind)| format!("{net} {kind}"))
                .collect()
        }
    }

    impl imp::IpOps for FakeIp {
        fn policy_routing(&self, family: Family) -> Result<bool, HostNetError> {
            if self.probe_hangs.get() {
                return Err(late());
            }
            Ok(match family {
                Family::V4 => {
                    self.log.borrow_mut().push("probe".into());
                    self.policy.get()
                }
                Family::V6 => {
                    self.log.borrow_mut().push("probe -6".into());
                    self.policy_v6
                }
            })
        }

        fn claim(
            &self,
            families: &[Family],
            if_name: &str,
        ) -> Result<(imp::PolicyLease, imp::Leftovers), HostNetError> {
            self.log.borrow_mut().push("claim".into());
            if self.fail_claim {
                return Err(HostNetError::Route("namespace busy".into()));
            }
            let mut left = imp::Leftovers::default();
            for &family in families {
                let found = imp::check_policy_table(family, if_name, true, self.table_dump, "")?;
                left.throws.extend(found.throws);
                left.tun.extend(found.tun);
            }
            #[cfg(target_os = "linux")]
            if let Some(lease) = self.lease.take() {
                return Ok((lease, left));
            }
            Ok((imp::PolicyLease::fake(), left))
        }

        fn inspect(&self, family: Family, if_name: &str) -> Result<imp::Leftovers, imp::Refused> {
            self.log
                .borrow_mut()
                .push(format!("inspect {}", family.flag()));
            imp::check_policy_table(family, if_name, !self.fail_inspect, self.table_dump, "")
        }

        fn main_routes(
            &self,
            family: Family,
            if_name: &str,
        ) -> Result<imp::MainRoutes, HostNetError> {
            self.log
                .borrow_mut()
                .push(format!("main {}", family.flag()));
            if self.fail_main {
                return Err(HostNetError::Route("no answer".into()));
            }
            let dump = self.main_dumps[family.index()];
            Ok(imp::check_main_table(family, if_name, dump))
        }

        fn route_add_new(&self, iface: &str, net: &IpNet, table: &str) -> Result<(), HostNetError> {
            self.log
                .borrow_mut()
                .push(format!("route-add-new {iface} {net} table {table}"));
            if self.fail_route == Some(&*net.to_string()) {
                return Err(HostNetError::Route("File exists".into()));
            }
            Ok(())
        }

        fn route_add(&self, iface: &str, net: &IpNet, table: &str) -> Result<(), HostNetError> {
            self.log
                .borrow_mut()
                .push(format!("route-add {iface} {net} table {table}"));
            let s = net.to_string();
            let mut allow = self.allow_route_once.borrow_mut();
            if let Some(pos) = allow.iter().position(|&p| p == s) {
                allow.remove(pos);
                drop(allow);
                self.set52(table, net, Some("unicast"), "");
                return Ok(());
            }
            drop(allow);
            if self.fail_route == Some(&*s) || self.fail_routes.borrow().iter().any(|&p| p == s) {
                return Err(HostNetError::Route("no such device".into()));
            }
            if self.lost_route.get() == Some(&*s) {
                return Err(late());
            }
            self.set52(table, net, Some("unicast"), "");
            if self.late_route.get() == Some(&*s) {
                return Err(late());
            }
            Ok(())
        }

        fn route_del(&self, iface: &str, net: &IpNet, table: &str) -> Result<(), HostNetError> {
            self.log
                .borrow_mut()
                .push(format!("route-del {iface} {net} table {table}"));
            if self.fail_route_del.get() == Some(&*net.to_string()) {
                return Err(HostNetError::Route("operation not permitted".into()));
            }
            self.set52(table, net, None, "unicast");
            if self.late_route_del.get() == Some(&*net.to_string()) {
                return Err(late());
            }
            Ok(())
        }

        fn throw_add(&self, net: &IpNet) -> Result<(), HostNetError> {
            self.log.borrow_mut().push(format!("throw-add {net}"));
            if self.fail_throw == Some(&*net.to_string()) {
                return Err(HostNetError::Route("invalid argument".into()));
            }
            self.set52("52", net, Some("throw"), "");
            if self.late_throw.get() == Some(&*net.to_string()) {
                return Err(late());
            }
            Ok(())
        }

        fn throw_del(&self, net: &IpNet) -> Result<(), HostNetError> {
            self.log.borrow_mut().push(format!("throw-del {net}"));
            if self.fail_throw_del == Some(&*net.to_string()) {
                return Err(HostNetError::Route("operation not permitted".into()));
            }
            self.set52("52", net, None, "throw");
            Ok(())
        }

        fn addr_add(&self, iface: &str, net: &IpNet) -> Result<(), HostNetError> {
            self.log
                .borrow_mut()
                .push(format!("addr-add {iface} {net}"));
            if self.fail_addr_add.get() {
                return Err(HostNetError::Route("no buffer space".into()));
            }
            Ok(())
        }

        fn addrs(&self, _: &str) -> Result<Vec<IpNet>, HostNetError> {
            if self.late_addrs.get() {
                return Err(late());
            }
            if self.fail_addrs {
                return Err(HostNetError::Address("no answer".into()));
            }
            Ok(self.addrs.iter().map(|a| a.parse().unwrap()).collect())
        }

        fn exit_table(
            &self,
            family: Family,
            if_name: &str,
        ) -> Result<Option<&'static str>, HostNetError> {
            let dump = String::from_utf8_lossy(self.table_dump);
            if imp::has_own_exit_routes(family, if_name, &dump)? {
                return Ok(Some("52"));
            }
            if self.fail_main {
                return Err(HostNetError::Route("no answer".into()));
            }
            let main = self.main_dumps[family.index()];
            let found = imp::has_own_exit_routes(family, if_name, main)?;
            Ok(found.then_some("main"))
        }

        fn other_node_runs(&self) -> bool {
            self.fail_claim
        }

        fn is_persistent(&self, _: &str) -> bool {
            true
        }

        fn addr_del(&self, iface: &str, net: &IpNet) -> Result<(), HostNetError> {
            self.log
                .borrow_mut()
                .push(format!("addr-del {iface} {net}"));
            if self.fail_addr_del.get() {
                return Err(HostNetError::Route("operation not permitted".into()));
            }
            Ok(())
        }

        fn rule_add(&self, argv: &[String]) -> Result<bool, HostNetError> {
            self.log.borrow_mut().push(argv.join(" "));
            if self
                .fail_rule_pref
                .is_some_and(|p| argv.iter().any(|a| a == p))
            {
                return Err(HostNetError::Route("permission denied".into()));
            }
            if self
                .late_rule_pref
                .is_some_and(|p| argv.iter().any(|a| a == p))
            {
                return Err(late());
            }
            Ok(true)
        }

        fn rule_del(&self, argv: &[String]) -> Result<(), HostNetError> {
            self.log.borrow_mut().push(argv.join(" "));
            if self
                .fail_rule_del_pref
                .is_some_and(|p| argv.iter().any(|a| a == p))
            {
                return Err(HostNetError::Route("interrupted".into()));
            }
            Ok(())
        }
    }

    impl FakeIp {
        fn apply(
            &self,
            host: &mut LinuxHostNet,
            r: &HostRoutes,
            policy: bool,
        ) -> Result<(), HostNetError> {
            self.policy.set(policy);
            let result = host.apply_routes_with(r, self.v6_usable, self);
            // Every apply, whatever its outcome, leaves the tracked sets matching table 52.
            self.check(host);
            result
        }

        fn teardown(&self, host: &mut LinuxHostNet) {
            host.teardown_routes_with(self);
            self.check(host);
        }

        fn take(&self) -> Vec<String> {
            let mut log = std::mem::take(&mut *self.log.borrow_mut());
            // Most tests have routes without an address of the node.
            log.retain(|call| call != "addr-del tun0 0.0.0.0/0");
            log
        }
    }

    const DEL_RULES: [&str; 4] = [
        "-4 rule del pref 5210 fwmark 0x80000/0xff0000 table main",
        "-4 rule del pref 5230 fwmark 0x80000/0xff0000 table default",
        "-4 rule del pref 5250 fwmark 0x80000/0xff0000 type unreachable",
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
    fn ipv6_routes_come_back_after_a_dns_program_dropped_them() {
        let mut fake = FakeIp {
            policy_v6: true,
            v6_usable: true,
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let desired = HostRoutes {
            routed_v6: vec!["::/0".parse().unwrap()],
            ..routes(vec!["0.0.0.0/0".parse().unwrap()])
        };
        fake.apply(&mut host, &desired, true).unwrap();
        fake.take();
        host.keep_v6_routes_with(false, &fake, |_| Ok(())).unwrap();
        assert!(fake.take().is_empty());

        // Neither its own failure nor that of a route ends the attempts.
        let refuses = |_: &mut LinuxHostNet| Err(HostNetError::Dns("refused".into()));
        fake.fail_route = Some("8000::/1");
        host.keep_v6_routes_with(true, &fake, refuses).unwrap_err();
        fake.fail_route = None;
        fake.take();
        host.keep_v6_routes_with(false, &fake, |_| Ok(())).unwrap();
        let back = ["::/1", "8000::/1"].map(|net| format!("route-add tun0 {net} table 52"));
        assert_eq!(fake.take(), back);
        host.keep_v6_routes_with(false, &fake, |_| Ok(())).unwrap();
        assert!(fake.take().is_empty());
    }

    /// NetworkManager can take the routes off the interface although the change fails, and again when
    /// the withdrawal is the first call that it accepts.
    #[cfg(unix)]
    #[test]
    fn a_dns_withdrawal_puts_the_ipv6_routes_back() {
        use std::os::unix::process::ExitStatusExt;

        let mut fake = FakeIp {
            policy_v6: true,
            v6_usable: true,
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let desired = HostRoutes {
            routed_v6: vec!["::/0".parse().unwrap()],
            ..routes(vec!["0.0.0.0/0".parse().unwrap()])
        };
        fake.apply(&mut host, &desired, true).unwrap();
        let end = || std::time::Instant::now() + std::time::Duration::from_millis(50);
        let codes = std::sync::Arc::new(std::sync::atomic::AtomicI32::new(4 << 8));
        let code = codes.clone();
        let mut backend = crate::linux_dns::Backend::network_manager_for_test(Box::new(
            move |_: &mut _, _: &str, _| {
                Ok(std::process::Output {
                    status: ExitStatusExt::from_raw(code.load(std::sync::atomic::Ordering::SeqCst)),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                })
            },
        ));
        backend.set(&scoped_dns(), end()).unwrap_err();
        host.dns = Some(backend);
        fake.take();

        codes.store(0, std::sync::atomic::Ordering::SeqCst);
        fake.fail_route = Some("8000::/1");
        host.withdraw_dns(&fake, end()).unwrap_err();
        let back = ["::/1", "8000::/1"].map(|net| format!("route-add tun0 {net} table 52"));
        assert_eq!(fake.take(), back);
        // The settings are gone, but a route is still missing.
        fake.fail_route = None;
        host.withdraw_dns(&fake, end()).unwrap();
        assert_eq!(fake.take(), back);
        host.withdraw_dns(&fake, end()).unwrap();
        assert!(fake.take().is_empty());
    }

    #[test]
    fn teardown_retries_only_the_failed_rule_then_releases_ownership() {
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        fake.apply(&mut host, &routes(vec![]), true).unwrap();
        fake.take();
        let failing = FakeIp {
            fail_rule_del_pref: Some("5250"),
            ..FakeIp::default()
        };
        failing.teardown(&mut host);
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
        let v4 = Family::V4;
        assert!(imp::check_policy_table(v4, "tun0", true, b"", "").is_ok());
        assert!(
            imp::check_policy_table(
                v4,
                "tun0",
                false,
                b"",
                "Error: ipv4: FIB table does not exist."
            )
            .is_ok()
        );
        assert!(
            imp::check_policy_table(v4, "tun0", false, b"", "Operation not permitted").is_err()
        );
        assert!(
            imp::check_policy_table(v4, "tun0", false, b"default dev tun1", "Dump interrupted")
                .is_err()
        );
    }

    /// The start of a second node must not take the DNS settings of the first one away.
    #[test]
    fn a_dns_clean_up_needs_the_claim_of_the_namespace() {
        use std::io::{Error, ErrorKind};

        for (claim, runs) in [
            (Ok(()), true),
            (Err(Error::from(ErrorKind::AddrInUse)), false),
            (Err(Error::from(ErrorKind::PermissionDenied)), true),
        ] {
            let case = format!("{claim:?}");
            let mut ran = false;
            imp::unless_claimed(claim, || {
                ran = true;
                Ok(())
            })
            .unwrap();
            assert_eq!(ran, runs, "{case}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn policy_lease_excludes_a_second_runtime_until_drop() {
        let name = format!("tailscale-rs.test.{}", std::process::id());
        let claim = || imp::PolicyLease::bind(name.as_bytes());
        let first = claim().unwrap();
        let refused = claim().map(drop).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::AddrInUse);
        drop(first);
        assert!(claim().is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_firewall_keeps_routes_and_address() {
        use crate::NetfilterMode;

        for mode in [NetfilterMode::On, NetfilterMode::NoDivert] {
            let fake = FakeIp {
                policy: true.into(),
                policy_v6: true,
                ..FakeIp::default()
            };
            let mut host = LinuxHostNet::new();
            let mut desired = v6_node("fd7a::1");
            desired.netfilter.mode = mode;
            let missing = std::io::Error::from_raw_os_error(libc::ENOENT);
            let error = host
                .apply_with_firewall(&desired, true, &fake, |_| {
                    Err(HostNetError::Route(format!("nft: {missing}")))
                })
                .unwrap_err();
            assert_eq!(fake.kernel_entry("0.0.0.0/1"), Some("unicast"));
            assert_eq!(fake.kernel_entry("::/1"), Some("unicast"));
            assert!(fake.take().contains(&"addr-add tun0 fd7a::1/128".into()));
            assert!(error.routes_in_place(), "{error}");
            assert_eq!(
                error.to_string(),
                format!("netfilter configuration failed: nft: {missing}")
            );
            fake.teardown(&mut host);
            assert!(fake.kernel().is_empty());
        }
    }

    /// The tool chosen for a first apply that put nothing in can be the wrong one: the next try looks
    /// again.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_firewall_tool_that_did_nothing_is_forgotten() {
        let fake = FakeIp {
            policy: true.into(),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut desired = exit_routes();
        desired.netfilter.mode = crate::NetfilterMode::On;
        for _ in 0..2 {
            host.apply_with_firewall(&desired, false, &fake, |firewall| {
                assert!(firewall.chooses_for_test());
                Err(HostNetError::Route("iptables failed".into()))
            })
            .unwrap_err();
        }
    }

    /// Rules of an earlier process that a hanging program left keep the routes in, in every mode, but
    /// the caller hears of them.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_firewall_sweep_that_hangs_is_tried_again() {
        use crate::NetfilterMode;

        for mode in [
            NetfilterMode::On,
            NetfilterMode::NoDivert,
            NetfilterMode::Off,
        ] {
            let fake = FakeIp {
                policy: true.into(),
                ..FakeIp::default()
            };
            let mut host = LinuxHostNet::new();
            let mut desired = exit_routes();
            desired.netfilter.mode = mode;
            let mut apply = |hangs| {
                host.apply_with_firewall(&desired, false, &fake, |firewall| {
                    firewall.hangs_in_sweep_for_test(hangs);
                    Ok(())
                })
            };
            let error = apply(true).unwrap_err();
            assert!(matches!(error, HostNetError::Firewall(_)), "{error}");
            assert!(error.routes_in_place(), "{error}");
            assert_eq!(fake.kernel_entry("0.0.0.0/1"), Some("unicast"));
            apply(false).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn firewall_failure_does_not_hide_a_route_failure() {
        let fake = FakeIp {
            policy: true.into(),
            fail_route: Some("128.0.0.0/1"),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut desired = exit_routes();
        desired.netfilter.mode = crate::NetfilterMode::On;
        let error = host
            .apply_with_firewall(&desired, false, &fake, |_| {
                Err(HostNetError::Route("iptables missing".into()))
            })
            .unwrap_err();
        assert!(!error.routes_in_place(), "{error}");
        assert!(error.to_string().contains("no such device"), "{error}");
        assert!(error.to_string().contains("iptables missing"), "{error}");
        assert!(fake.kernel().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_claim_blocks_routes_only_with_policy_routing() {
        use crate::NetfilterMode;

        for mode in [
            NetfilterMode::Off,
            NetfilterMode::On,
            NetfilterMode::NoDivert,
        ] {
            for policy in [false, true] {
                let fake = FakeIp {
                    policy: policy.into(),
                    fail_claim: true,
                    ..FakeIp::default()
                };
                let mut host = LinuxHostNet::new();
                let mut desired = routes(vec!["192.0.2.0/24".parse().unwrap()]);
                desired.netfilter.mode = mode;
                let result = host.apply_with_firewall(&desired, false, &fake, |_| {
                    panic!("no firewall changes without a claim")
                });
                assert_eq!(result.is_ok(), !policy && mode == NetfilterMode::Off);
                if let Err(e) = result {
                    assert_eq!(e.routes_in_place(), !policy, "{e}");
                }
                assert_eq!(host.tracked().0.is_empty(), policy);
            }
        }
    }

    // The firewall takes over every ts-* chain, so the namespace is claimed before it runs, also
    // on a kernel without policy routing. A router that is alive keeps its chains.
    #[test]
    fn the_firewall_waits_for_the_namespace_claim() {
        use crate::NetfilterMode;

        for policy in [true, false] {
            let fake = FakeIp::default();
            fake.policy.set(policy);
            let mut host = LinuxHostNet::new();
            let desired = routes(vec!["192.0.2.0/24".parse().unwrap()]);
            host.claim_with(&desired, false, &fake).unwrap();
            assert!(host.claim_firewall_with(&desired, &fake).unwrap());
            let mut want = vec!["probe", "claim"];
            // Without policy routing, the claim also covers the look for old routes.
            want.extend((!policy).then_some("main -4"));
            assert_eq!(fake.take(), want, "policy routing {policy}");
            host.claim_with(&desired, false, &fake).unwrap();
            assert!(host.claim_firewall_with(&desired, &fake).unwrap());
            fake.apply(&mut host, &desired, false).unwrap();
            assert!(!fake.take().contains(&"claim".to_owned()), "claimed twice");
        }

        let busy = FakeIp {
            policy: true.into(),
            table_dump: b"default dev tailscale0",
            ..FakeIp::default()
        };
        for mode in [NetfilterMode::Off, NetfilterMode::On] {
            let mut desired = routes(vec![]);
            desired.netfilter.mode = mode;
            let mut host = LinuxHostNet::new();
            assert!(host.claim_with(&desired, false, &busy).is_err());
        }
    }

    // A first apply that fails after the claim installs no rule. If IPv6 is usable on the next one,
    // its table 52 is inspected before anything goes in it.
    #[test]
    fn ipv6_that_comes_up_after_a_failed_apply_is_inspected() {
        let desired = routes(vec!["192.0.2.0/24".parse().unwrap()]);
        let mut host = LinuxHostNet::new();
        let fake = FakeIp::default();
        fake.policy.set(true);
        assert!(host.claim_with(&desired, false, &fake).unwrap());

        let stale = FakeIp {
            policy: true.into(),
            policy_v6: true,
            table_dump: b"throw 2001:db8::/32 proto 82 metric 1024\n",
            ..FakeIp::default()
        };
        assert!(host.claim_with(&desired, true, &stale).unwrap());
        let log = stale.take();
        assert!(log.contains(&"inspect -6".into()), "{log:?}");
        assert!(!log.contains(&"claim".into()), "claimed twice: {log:?}");
        assert!(log.iter().any(|l| l.contains("2001:db8::/32")), "{log:?}");
        assert!(host.claim_with(&desired, true, &stale).unwrap());
        assert!(!stale.take().contains(&"inspect -6".into()), "only once");

        let busy = FakeIp {
            policy: true.into(),
            policy_v6: true,
            table_dump: b"default dev tailscale0",
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        assert!(host.claim_with(&desired, false, &fake).unwrap());
        assert!(host.claim_with(&desired, true, &busy).is_err());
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
                "claim",
                "main -4",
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
        let exit = routes(vec!["0.0.0.0/0".parse().unwrap()]);
        let err = fake.apply(&mut host, &exit, true).unwrap_err();
        let around = "permission denied; also, IPv4 traffic goes around the exit node";
        assert!(
            matches!(&err, HostNetError::Route(msg) if msg.starts_with(around)),
            "{err}"
        );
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

    fn v6_rules(verb: &str) -> Vec<String> {
        let argvs = if verb == "add" {
            policy_rules_add_argvs(Family::V6)
        } else {
            policy_rules_del_argvs(Family::V6)
        };
        argvs.iter().map(|a| a.join(" ")).collect()
    }

    fn exit_routes() -> HostRoutes {
        HostRoutes {
            if_name: "tun0".to_owned(),
            routed: vec!["0.0.0.0/0".parse().unwrap()],
            routed_v6: vec!["::/0".parse().unwrap()],
            ..HostRoutes::default()
        }
    }

    /// [`exit_routes`] with an address, which a stop takes off.
    fn exit_routes_and_address() -> HostRoutes {
        HostRoutes {
            self_v4: "100.64.0.1/32".parse().unwrap(),
            ..exit_routes()
        }
    }

    /// The error names every IP version that goes around the exit node in use when another program
    /// deleted its routes and the kernel does not take them back. One version that goes back in is not
    /// named, whichever comes first.
    #[test]
    fn lost_exit_routes_are_named_for_each_ip_version() {
        let v4 =
            "; also, the IPv4 routes of the exit node could not be checked, so IPv4 traffic may";
        let v6 =
            "; also, the IPv6 routes of the exit node could not be checked, so IPv6 traffic may";
        let both = "; also, the routes of the exit node could not be checked, so traffic may";
        for (lost, named) in [
            (&["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"][..], both),
            (&["128.0.0.0/1", "8000::/1"], both),
            (&["0.0.0.0/1"], v4),
            (&["::/1"], v6),
        ] {
            let fake = FakeIp {
                v6_usable: true,
                policy_v6: true,
                ..FakeIp::default()
            };
            let mut host = LinuxHostNet::new();
            fake.apply(&mut host, &exit_routes(), true).unwrap();
            crate::HostNet::restore_exit_routes(&mut host);
            *fake.fail_routes.borrow_mut() = lost.to_vec();
            for _ in 0..2 {
                let error = fake.apply(&mut host, &exit_routes(), true).unwrap_err();
                assert!(error.should_retry() && !error.routes_in_place(), "{error}");
                let error = error.to_string();
                for text in [v4, v6, both] {
                    assert_eq!(error.contains(text), text == named, "{lost:?}: {error}");
                }
                // The kernel may still have them.
                assert!(!error.contains("goes around"), "{error}");
            }
            fake.fail_routes.borrow_mut().clear();
            fake.apply(&mut host, &exit_routes(), true).unwrap();
            assert!(host.has_exit_routes_with(true));
        }
    }

    /// Without policy routing the node has no rules, so a check of them must not add any.
    #[test]
    fn a_check_adds_no_rules_without_policy_routing() {
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        // `FakeIp::apply` would turn policy routing on.
        host.apply_routes_with(&exit_routes(), false, &fake)
            .unwrap();
        fake.take();
        crate::HostNet::restore_exit_routes(&mut host);
        host.apply_routes_with(&exit_routes(), false, &fake)
            .unwrap();
        let calls = fake.take();
        assert!(!calls.is_empty(), "the exit routes go in again");
        assert!(calls.iter().all(|c| !c.contains("rule")), "{calls:?}");
    }

    /// An apply skips a route that it takes for installed. A selected exit node needs its routes, so
    /// they go in again, and both families count.
    #[test]
    fn exit_routes_that_another_program_deleted_go_in_again() {
        let mut fake = FakeIp {
            v6_usable: true,
            policy_v6: true,
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut wanted = exit_routes();
        wanted.routed.push("192.0.2.0/24".parse().unwrap());
        fake.apply(&mut host, &wanted, true).unwrap();
        assert!(host.has_exit_routes_with(true));
        fake.take();
        fake.apply(&mut host, &wanted, true).unwrap();
        assert!(fake.take().is_empty(), "nothing changed");

        // The rules too: without them nothing looks into table 52.
        let mut again: Vec<String> = ADD_RULES.iter().map(|s| (*s).to_owned()).collect();
        again.extend(v6_rules("add"));
        let halves = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"];
        again.extend(halves.map(|net| format!("route-add tun0 {net} table 52")));
        crate::HostNet::restore_exit_routes(&mut host);
        assert!(!host.has_exit_routes_with(true), "not checked yet");
        fake.apply(&mut host, &wanted, true).unwrap();
        assert_eq!(fake.take(), again);
        assert!(host.has_exit_routes_with(true));
        fake.apply(&mut host, &wanted, true).unwrap();
        assert!(fake.take().is_empty(), "checked once");

        // One that cannot go back is missing, and each apply tries it until it is in.
        for pref in ["5210", "5270"] {
            fake.fail_rule_pref = Some(pref);
            crate::HostNet::restore_exit_routes(&mut host);
            for _ in 0..2 {
                assert!(fake.apply(&mut host, &wanted, true).is_err());
                assert!(!host.has_exit_routes_with(true));
            }
            let log = fake.take();
            assert!(!log.iter().any(|c| c.contains("del")), "{log:?}");
            fake.fail_rule_pref = None;
            fake.apply(&mut host, &wanted, true).unwrap();
            assert!(host.has_exit_routes_with(true));
        }
        for lost in halves {
            fake.fail_route = Some(lost);
            crate::HostNet::restore_exit_routes(&mut host);
            for _ in 0..2 {
                assert!(fake.apply(&mut host, &wanted, true).is_err());
                assert!(!host.has_exit_routes_with(true));
            }
            // It may still be there, so a clear deletes it as well.
            let mut cleared = wanted.clone();
            cleared.routed.remove(0);
            cleared.routed_v6.clear();
            fake.apply(&mut host, &cleared, true).unwrap();
            assert_eq!(fake.kernel(), ["192.0.2.0/24 unicast"], "{lost}");
            fake.fail_route = None;
            fake.apply(&mut host, &wanted, true).unwrap();
            assert!(host.has_exit_routes_with(true));
        }

        // A rule that cannot go back does not keep the routes of an exit node that is cleared. The
        // apply still reports it, so that it is tried again.
        let mut cleared = wanted.clone();
        cleared.routed.remove(0);
        cleared.routed_v6.clear();
        for pref in ["5210", "5250"] {
            fake.fail_rule_pref = Some(pref);
            crate::HostNet::restore_exit_routes(&mut host);
            assert!(fake.apply(&mut host, &wanted, true).is_err());
            for _ in 0..2 {
                let result = fake.apply(&mut host, &cleared, true);
                assert!(matches!(result, Err(HostNetError::RouteCleanup(_))));
                assert_eq!(fake.kernel(), ["192.0.2.0/24 unicast"]);
            }
            fake.fail_rule_pref = None;
            fake.take();
            fake.apply(&mut host, &cleared, true).unwrap();
            let log = fake.take();
            assert!(log.iter().any(|c| c.contains(pref)), "{log:?}");
            fake.apply(&mut host, &wanted, true).unwrap();
        }

        // A subnet route that is one half of an exit route and cannot go back does not keep the other
        // halves of an exit node that is cleared.
        wanted.routed.push("0.0.0.0/1".parse().unwrap());
        cleared.routed.push("0.0.0.0/1".parse().unwrap());
        fake.fail_route = Some("0.0.0.0/1");
        crate::HostNet::restore_exit_routes(&mut host);
        assert!(fake.apply(&mut host, &wanted, true).is_err());
        assert!(fake.apply(&mut host, &cleared, true).is_err());
        assert_eq!(fake.kernel(), ["0.0.0.0/1 unicast", "192.0.2.0/24 unicast"]);
        fake.fail_route = None;
        // A half that went is a new route when it is wanted again, so it is deleted in the end.
        cleared.routed.pop();
        cleared.routed.push("128.0.0.0/1".parse().unwrap());
        fake.apply(&mut host, &cleared, true).unwrap();
        assert_eq!(
            fake.kernel(),
            ["128.0.0.0/1 unicast", "192.0.2.0/24 unicast"]
        );
        fake.teardown(&mut host);
        assert!(fake.kernel().is_empty());

        // Without IPv6 on the interface its routes are not needed.
        let mut host = LinuxHostNet::new();
        fake.v6_usable = false;
        fake.apply(&mut host, &wanted, true).unwrap();
        assert!(host.has_exit_routes_with(false));
    }

    /// Go v1.106.0 router_linux.go:1502-1507,1666-1728 installs the policy rules once per
    /// address family. IPv6 routes go in table 52 behind the `-6` rules, so marked IPv6
    /// underlay sockets still reach `main`.
    #[test]
    fn ipv6_rules_and_routes_follow_ipv4_into_table_52() {
        let fake = FakeIp {
            v6_usable: true,
            policy_v6: true,
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        fake.apply(&mut host, &exit_routes(), true).unwrap();
        let mut want = vec![
            "probe".to_owned(),
            "probe -6".to_owned(),
            "claim".to_owned(),
        ];
        want.extend(DEL_RULES.iter().map(|s| (*s).to_owned()));
        want.extend(v6_rules("del"));
        want.extend(ADD_RULES.iter().map(|s| (*s).to_owned()));
        want.extend(v6_rules("add"));
        for net in ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"] {
            want.push(format!("route-add tun0 {net} table 52"));
        }
        assert_eq!(fake.take(), want);
        assert_eq!(
            v6_rules("add")[0],
            "-6 rule add pref 5210 fwmark 0x80000/0xff0000 table main"
        );

        fake.teardown(&mut host);
        let mut want: Vec<String> = v6_rules("del").into_iter().rev().collect();
        want.extend(rev(&DEL_RULES));
        for net in ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"] {
            want.push(format!("route-del tun0 {net} table 52"));
        }
        assert_eq!(fake.take(), want);
    }

    /// Without the `-6` rules, an IPv6 route in table 52 would do nothing and one in `main`
    /// would capture the marked IPv6 underlay sockets. So no IPv6 route is installed.
    #[test]
    fn ipv6_routes_need_ipv6_rules_when_policy_routing_is_on() {
        for (v6_usable, policy_v6) in [(true, false), (false, true)] {
            let fake = FakeIp {
                v6_usable,
                policy_v6,
                ..FakeIp::default()
            };
            let mut host = LinuxHostNet::new();
            let result = fake.apply(&mut host, &exit_routes(), true);
            let log = fake.take();
            assert!(!log.iter().any(|c| c.starts_with("-6")), "{log:?}");
            assert!(!log.iter().any(|c| c.contains("::")), "{log:?}");
            assert_eq!(log.contains(&"probe -6".to_owned()), v6_usable);
            // IPv6 that goes around the exit node is an error that lasts, not one to retry.
            assert_eq!(host.has_exit_routes_with(v6_usable), !v6_usable);
            match result {
                Err(e) => assert!(v6_usable && e.routes_in_place() && !e.should_retry(), "{e}"),
                Ok(()) => assert!(!v6_usable),
            }

            // A new exit node is refused, and nothing of it stays.
            let mut host = LinuxHostNet::new();
            let new = HostRoutes {
                new_exit_node: true,
                ..exit_routes()
            };
            let refused = fake.apply(&mut host, &new, true);
            if v6_usable {
                assert!(
                    matches!(refused, Err(HostNetError::Route(_))),
                    "{refused:?}"
                );
                assert!(host.tracked().0.is_empty());
                let log = fake.take();
                assert!(log.ends_with(&rev(&DEL_RULES)), "{log:?}");
            } else {
                refused.unwrap();
                fake.take();
            }
        }
    }

    /// A new subnet that the kernel refuses does not make the exit node in use look incomplete, also
    /// when it comes before the exit routes.
    #[test]
    fn a_refused_subnet_leaves_the_exit_routes_verified() {
        let mut fake = FakeIp {
            v6_usable: true,
            policy_v6: true,
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let exit = exit_routes();
        fake.apply(&mut host, &exit, true).unwrap();
        crate::HostNet::restore_exit_routes(&mut host);
        assert!(!host.has_exit_routes_with(true));
        let mut wider = exit.clone();
        wider.routed.insert(0, "192.0.2.0/24".parse().unwrap());
        fake.fail_route = Some("192.0.2.0/24");
        let refused = fake.apply(&mut host, &wider, true);
        assert!(
            matches!(refused, Err(HostNetError::Route(_))),
            "{refused:?}"
        );
        assert!(host.has_exit_routes_with(true));
    }

    /// The interface gets IPv6 while the exit node is in use, and a new subnet is refused. The IPv4
    /// exit routes stay in use, so the error must also say that IPv6 goes around them.
    #[test]
    fn a_refused_subnet_does_not_hide_ipv6_around_the_exit_node() {
        let mut fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        let exit = exit_routes();
        let mut wider = exit.clone();
        wider.routed.push("192.0.2.0/24".parse().unwrap());
        fake.fail_route = Some("192.0.2.0/24");
        fake.v6_usable = true;
        // Without an exit node in use there is nothing to go around, also when accepted subnets cover
        // all of IPv4.
        let error = fake.apply(&mut host, &wider, true).unwrap_err().to_string();
        assert!(!error.contains("IPv6 traffic"), "{error}");

        fake.v6_usable = false;
        fake.apply(&mut host, &exit, true).unwrap();
        fake.v6_usable = true;
        let error = fake.apply(&mut host, &wider, true).unwrap_err();
        assert!(matches!(error, HostNetError::Route(_)), "{error:?}");
        for part in ["no such device", "IPv6 traffic goes around"] {
            assert!(error.to_string().contains(part), "{part}: {error}");
        }
        assert!(host.has_exit_routes_with(false));

        // A firewall that cannot be withdrawn stops the apply before the routes.
        #[cfg(target_os = "linux")]
        {
            let mut off = exit.clone();
            off.netfilter.mode = crate::NetfilterMode::Off;
            let error = host
                .apply_with_firewall(&off, true, &fake, |_| {
                    Err(HostNetError::Route("no firewall".into()))
                })
                .unwrap_err()
                .to_string();
            for part in ["no firewall", "IPv6 traffic goes around"] {
                assert!(error.contains(part), "{part}: {error}");
            }
        }

        // Also when the kernel can take the IPv6 routes, which the failed apply took back.
        let mut fake = FakeIp {
            policy_v6: true,
            ..FakeIp::default()
        };
        for policy in [true, false] {
            let mut host = LinuxHostNet::new();
            fake.v6_usable = false;
            fake.fail_route = None;
            fake.apply(&mut host, &exit, policy).unwrap();
            fake.v6_usable = true;
            fake.fail_route = Some("192.0.2.0/24");
            let error = fake.apply(&mut host, &wider, policy).unwrap_err();
            assert!(!error.routes_in_place() && error.should_retry(), "{error}");
            assert!(
                error.to_string().contains("IPv6 traffic goes around"),
                "{error}"
            );
            fake.fail_route = None;
            fake.apply(&mut host, &wider, policy).unwrap();
            fake.teardown(&mut host);
        }
    }

    #[test]
    fn accepted_subnets_are_no_exit_node_for_ipv6_to_go_around() {
        for policy_v6 in [false, true] {
            let mut fake = FakeIp {
                policy_v6,
                ..FakeIp::default()
            };
            let mut host = LinuxHostNet::new();
            let halves = ["0.0.0.0/1", "128.0.0.0/1"].map(|net| net.parse().unwrap());
            fake.apply(&mut host, &routes(halves.to_vec()), true)
                .unwrap();
            let mut first = exit_routes();
            first.new_exit_node = true;
            first.routed.push("192.0.2.0/24".parse().unwrap());
            fake.fail_route = Some("192.0.2.0/24");
            fake.v6_usable = policy_v6;
            let error = fake.apply(&mut host, &first, true).unwrap_err();
            assert!(!error.to_string().contains("goes around"), "{error}");
        }
    }

    /// An error to start `ip` names the family too, and stays one that is retried.
    #[test]
    fn an_io_error_does_not_hide_the_family_that_goes_around() {
        let io = HostNetError::Io(std::io::ErrorKind::OutOfMemory.into());
        let text = io.to_string();
        let error = HostNetError::partial_family(Err(io), "IPv6 does".into(), false, false);
        assert!(!error.routes_in_place() && error.should_retry());
        let error = error.to_string();
        assert!(
            error.contains(&text) && error.contains("IPv6 does"),
            "{error}"
        );
    }

    /// Another exit node is refused for the one reason alone, which is said once.
    #[test]
    fn a_refused_exit_node_names_the_reason_once() {
        let mut fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        let exit = exit_routes();
        fake.apply(&mut host, &exit, true).unwrap();
        fake.v6_usable = true;
        let new = HostRoutes {
            new_exit_node: true,
            ..exit
        };
        let error = fake.apply(&mut host, &new, true).unwrap_err().to_string();
        assert_eq!(
            error.matches("IPv6 traffic would go around it").count(),
            1,
            "{error}"
        );
        assert!(!error.contains("goes around"), "{error}");
    }

    /// An old route that cannot be deleted does not hide that IPv6 goes around the exit node.
    #[test]
    fn a_failed_cleanup_does_not_hide_ipv6_around_the_exit_node() {
        let fake = FakeIp {
            v6_usable: true,
            policy_v6: false,
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let exit = exit_routes();
        let mut wider = exit.clone();
        wider.routed.push("192.0.2.0/24".parse().unwrap());
        for (routes, stuck, retry) in [
            (&wider, None, false),
            (&exit, Some("192.0.2.0/24"), true),
            (&exit, None, false),
        ] {
            fake.fail_route_del.set(stuck);
            let error = fake.apply(&mut host, routes, true).unwrap_err();
            assert!(
                matches!(error, HostNetError::PartialFamily { .. }),
                "{error:?}"
            );
            assert!(
                error.to_string().contains("IPv6 traffic goes around"),
                "{error}"
            );
            assert_eq!(error.should_retry(), retry, "{error}");
        }
    }

    /// With no policy routing at all, IPv6 routes go in `main` beside the IPv4 ones, as Go does
    /// (router_linux.go:1382-1387).
    #[test]
    fn no_policy_routing_puts_ipv6_routes_in_main() {
        let fake = FakeIp {
            v6_usable: true,
            policy_v6: true,
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        fake.apply(&mut host, &exit_routes(), false).unwrap();
        assert_eq!(
            fake.take(),
            [
                "probe",
                "claim",
                "main -4",
                "main -6",
                "route-add tun0 0.0.0.0/1 table main",
                "route-add tun0 128.0.0.0/1 table main",
                "route-add tun0 ::/1 table main",
                "route-add tun0 8000::/1 table main",
            ]
        );
    }

    /// Go v1.106.0 router_linux.go:470-480,1219-1238: `LocalRoutes` become `throw` routes in
    /// table 52 before the routes are set, so LAN subnets fall through to `main` while the
    /// split default captures everything else. Without policy routing nothing is thrown.
    #[test]
    fn local_routes_become_throw_routes_in_table_52() {
        let fake = FakeIp {
            v6_usable: true,
            policy_v6: true,
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut desired = exit_routes();
        desired.local_routes = vec!["192.168.1.7/24".parse().unwrap()];
        desired.local_routes_v6 = vec!["2001:db8:1::/64".parse().unwrap()];
        fake.apply(&mut host, &desired, true).unwrap();
        let log = fake.take();
        let first_route = log.iter().position(|c| c.starts_with("route-add")).unwrap();
        assert_eq!(
            log[first_route - 2..first_route],
            ["throw-add 192.168.1.0/24", "throw-add 2001:db8:1::/64"]
        );

        // LAN access turned off: the TUN routes replace the throws in table 52 directly.
        desired.lan_routes = vec!["192.168.1.0/24".parse().unwrap()];
        desired.lan_routes_v6 = vec!["2001:db8:1::/64".parse().unwrap()];
        desired.local_routes.clear();
        desired.local_routes_v6.clear();
        fake.apply(&mut host, &desired, true).unwrap();
        assert_eq!(
            fake.take(),
            [
                "route-add tun0 192.168.1.0/24 table 52",
                "route-add tun0 2001:db8:1::/64 table 52",
            ]
        );

        // And back: the throw replaces the TUN route before it is deleted, as Go does, so the
        // LAN subnet never falls to a broader table-52 route (the exit node) in between.
        desired.local_routes = vec!["192.168.1.0/24".parse().unwrap()];
        desired.lan_routes.clear();
        fake.apply(&mut host, &desired, true).unwrap();
        assert_eq!(
            fake.take(),
            [
                "throw-add 192.168.1.0/24",
                "route-del tun0 192.168.1.0/24 table 52",
            ]
        );

        fake.teardown(&mut host);
        let log = fake.take();
        assert!(
            log.contains(&"throw-del 192.168.1.0/24".to_owned()),
            "{log:?}"
        );

        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        fake.apply(&mut host, &desired, false).unwrap();
        assert!(!fake.take().iter().any(|c| c.starts_with("throw")));
    }

    /// A throw route the kernel refuses is logged, not fatal, and not retried while desired.
    #[test]
    fn refused_throw_route_does_not_fail_the_apply() {
        let fake = FakeIp {
            fail_throw: Some("192.168.1.0/24"),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut desired = exit_routes();
        desired.local_routes = vec!["192.168.1.0/24".parse().unwrap()];
        fake.apply(&mut host, &desired, true).unwrap();
        assert!(fake.take().contains(&"throw-add 192.168.1.0/24".to_owned()));
        fake.apply(&mut host, &desired, true).unwrap();
        assert!(fake.take().is_empty());
    }

    /// Throw routes outlive a crash (the TUN routes vanish with the device). A table 52 that
    /// holds only throw routes is crash residue: claim it and delete them. A device route
    /// still means another router owns the table.
    #[test]
    fn stale_throw_routes_are_cleared_but_a_device_route_still_refuses() {
        let fake = FakeIp {
            table_dump: b"throw 192.168.9.0/24 proto 82\nthrow 10.1.0.0/16 proto 82 metric 5\n",
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        fake.apply(&mut host, &routes(vec![]), true).unwrap();
        let log = fake.take();
        assert_eq!(
            log[..4],
            [
                "probe",
                "claim",
                "throw-del 192.168.9.0/24",
                "throw-del 10.1.0.0/16"
            ]
        );

        for dump in [
            &b"throw 192.168.9.0/24 proto 82\n100.100.100.100 dev tailscale0 scope link\n"[..],
            b"throw nonsense proto 82\n",
            b"unreachable 10.0.0.0/8\n",
            // A throw without our marker is someone else's policy: refuse, never delete it.
            b"throw 192.168.9.0/24\n",
            b"throw 10.1.0.0/16 proto static\n",
            b"throw 10.1.0.0/16 proto 820\n",
        ] {
            assert!(imp::check_policy_table(Family::V4, "tun0", true, dump, "").is_err());
        }
        assert_eq!(
            imp::check_policy_table(
                Family::V6,
                "tun0",
                true,
                b"throw 2001:db8::/64 proto 82 metric 1024 pref medium\n",
                ""
            )
            .unwrap()
            .throws,
            ["2001:db8::/64".parse::<IpNet>().unwrap()]
        );
    }

    /// A rule at one of our priorities that differs from ours in anything is named in the log.
    #[test]
    fn policy_rules_of_other_programs_are_found() {
        let ours = "0:\tfrom all lookup local\n\
                    5210:\tfrom all fwmark 0x80000/0xff0000 lookup main\n\
                    5230:\tfrom all fwmark 0x80000/0xff0000 lookup default\n\
                    5250:\tfrom all fwmark 0x80000/0xff0000 unreachable\n\
                    5270:\tfrom all lookup 52\n\
                    5271:\tfrom all lookup 53\n\
                    32766:\tfrom all lookup main\n";
        for family in [Family::V4, Family::V6] {
            assert_eq!(imp::other_policy_rules(family, ours), [""; 0]);
        }
        let others = [
            "5210:\tfrom all fwmark 0x40000/0xff0000 lookup main",
            "5210:\tfrom 10.0.0.0/8 lookup main",
            "5230:\tfrom all lookup default",
            "5250:\tnot from all fwmark 0x80000/0xff0000 unreachable",
            "5270:\tfrom all lookup 53",
            "5270:\tfrom all iif lan0 lookup 52",
        ];
        let shown = format!("{ours}{}\n", others.join("\n"));
        assert_eq!(imp::other_policy_rules(Family::V4, &shown), others);
    }

    /// Only a route that has everything ours have counts as ours. For every other one the error says
    /// why it does not, and how to remove it alone.
    #[test]
    fn only_marked_routes_on_the_own_tun_are_taken_over() {
        let check = |family, dump: &str| {
            imp::check_policy_table(family, "tun0", true, dump.as_bytes(), "").map_err(|r| r.error)
        };
        let nets =
            |nets: &[&str]| -> Vec<IpNet> { nets.iter().map(|n| n.parse().unwrap()).collect() };
        let v4 = "0.0.0.0/1 dev tun0 proto 82 scope link \n\
                  100.64.0.9 dev tun0 proto 82 scope link linkdown \n\
                  throw 192.168.1.0/24 proto 82 \n";
        let left = check(Family::V4, v4).unwrap();
        assert_eq!(left.tun, nets(&["0.0.0.0/1", "100.64.0.9/32"]));
        assert_eq!(left.throws, nets(&["192.168.1.0/24"]));
        let v6 = "::/1 dev tun0 proto 82 metric 1024 pref medium\n\
                  fd7a:115c:a1e0::/48 dev tun0 proto 82 metric 1024 dead linkdown pref medium\n";
        let left = check(Family::V6, v6).unwrap();
        assert_eq!(left.tun, nets(&["::/1", "fd7a:115c:a1e0::/48"]));

        let old = "version 0.71 or older";
        for (route, reason, remove) in [
            (
                "10.0.0.0/8 dev tun0 scope link",
                old,
                "ip -4 route del 10.0.0.0/8 dev tun0 table 52",
            ),
            (
                "10.0.0.0/8 dev tun1 proto 82 scope link",
                "not go to the TUN interface tun0",
                "ip -4 route del 10.0.0.0/8 dev tun1 proto 82 table 52",
            ),
            (
                "100.100.100.100 dev tailscale0 scope link",
                "not go to the TUN interface tun0",
                "ip -4 route del 100.100.100.100 dev tailscale0 table 52",
            ),
            (
                "10.0.0.0/8 dev tun0 proto static scope link",
                "its protocol is `static`",
                "ip -4 route del 10.0.0.0/8 dev tun0 proto static table 52",
            ),
            (
                "10.0.0.0/8 dev tun0 proto 820 scope link",
                "its protocol is `820`",
                "ip -4 route del 10.0.0.0/8 dev tun0 proto 820 table 52",
            ),
            (
                "10.0.0.0/8 via 10.1.1.1 dev tun0 proto 82",
                "`via 10.1.1.1`",
                "ip -4 route del 10.0.0.0/8 via 10.1.1.1 dev tun0 proto 82 table 52",
            ),
            (
                "10.0.0.0/8 dev tun0 proto 82 scope link metric 5",
                "`metric 5`",
                "ip -4 route del 10.0.0.0/8 dev tun0 proto 82 metric 5 table 52",
            ),
            (
                "10.0.0.0/8 tos 0x10 dev tun0 proto 82 scope link",
                "`tos 0x10`",
                "ip -4 route del 10.0.0.0/8 tos 0x10 dev tun0 proto 82 table 52",
            ),
            (
                "10.0.0.0/8 nhid 7 dev tun0 proto 82 scope link",
                "`nhid 7`",
                "ip -4 route del 10.0.0.0/8 nhid 7 proto 82 table 52",
            ),
            (
                "10.0.0.0/8 dev tun0 proto 82 scope link wonder",
                "`wonder`",
                "ip -4 route del 10.0.0.0/8 dev tun0 proto 82 table 52",
            ),
            (
                "10.0.0.0/8 proto 82 \n\tnexthop dev tun0 weight 1 \n\tnexthop dev tun1 weight 1 ",
                "more than one next hop",
                "ip -4 route del 10.0.0.0/8 proto 82 table 52",
            ),
            (
                "blackhole 10.0.0.0/8 proto 82",
                "type `blackhole`",
                "ip -4 route del blackhole 10.0.0.0/8 proto 82 table 52",
            ),
            (
                "throw 10.0.0.0/8",
                "no protocol number",
                "ip -4 route del throw 10.0.0.0/8 table 52",
            ),
            (
                "10.0.0.0/8 via inet6 fe80::1 dev tun0 proto 82",
                "never sets `via inet6 fe80::1`",
                "ip -4 route del 10.0.0.0/8 via inet6 fe80::1 dev tun0 proto 82 table 52",
            ),
            (
                "default dev tun0 proto 82 scope link",
                "this destination",
                "ip -4 route del default dev tun0 proto 82 table 52",
            ),
            (
                "2001:db8::/32 dev tun0 proto 82 scope link",
                "this destination",
                "ip -4 route del 2001:db8::/32 dev tun0 proto 82 table 52",
            ),
        ] {
            // Next to ours, which must not go through either.
            let error = check(Family::V4, &format!("{v4}{route}\n")).unwrap_err();
            let error = error.to_string();
            let shown = route.split_whitespace().collect::<Vec<_>>().join(" ");
            for part in [&*format!("`{shown}`"), reason, &*format!("`{remove}`")] {
                assert!(error.contains(part), "no {part:?} in: {error}");
            }
            assert_eq!(error.contains(old), reason == old, "{error}");
            assert!(!error.contains("more like this"), "{error}");
        }
        // IPv6 can have routes for one source only. One for every source can have the same destination.
        let from = "fd00:9::/48 from fd00:8::/64 dev tun0 proto 82 metric 1024 pref medium\n";
        let error = check(Family::V6, from).unwrap_err().to_string();
        for part in [
            "never sets `from fd00:8::/64`",
            "`ip -6 route del fd00:9::/48 from fd00:8::/64 dev tun0 proto 82 metric 1024 table 52`",
        ] {
            assert!(error.contains(part), "no {part:?} in: {error}");
        }
        let two = "throw 10.0.0.0/8\nthrow 10.0.0.0/9\n";
        let error = check(Family::V4, two).unwrap_err().to_string();
        assert!(error.contains("(1 more like this in the table)"), "{error}");
        // `ip route append` adds a route with the destination and the metric of one of ours. If a command for
        // it can hit ours, there is none. With another metric or another device it gets its command.
        let hops = "proto 82 \n\tnexthop dev tun0 weight 1 \n\tnexthop dev tun1 weight 1 ";
        let hops_v6 = "proto 82 metric 1024 pref medium\n\t\
                       nexthop via fe80::1 dev tun0 weight 1 \n\tnexthop via fe80::2 dev tun1 weight 1 ";
        for (family, ours, route, remove) in [
            (
                Family::V4,
                v4,
                "100.64.0.9 dev tun0 scope link".to_owned(),
                None,
            ),
            (
                Family::V4,
                v4,
                "100.64.0.9 tos 0x00 dev tun0 scope link metric 0".to_owned(),
                None,
            ),
            (
                Family::V4,
                v4,
                "100.64.0.9 dev tun1 scope link".to_owned(),
                Some("`ip -4 route del 100.64.0.9 dev tun1 table 52`"),
            ),
            (Family::V4, v4, format!("100.64.0.9 {hops}"), None),
            (
                Family::V4,
                v4,
                "100.64.0.9 dev tun0 scope link metric 7".to_owned(),
                Some("`ip -4 route del 100.64.0.9 dev tun0 metric 7 table 52`"),
            ),
            (
                Family::V4,
                v4,
                format!("100.64.0.9 metric 7 {hops}"),
                Some("`ip -4 route del 100.64.0.9 proto 82 metric 7 table 52`"),
            ),
            (Family::V6, v6, "::/1 dev tun0 pref medium".to_owned(), None),
            (
                Family::V6,
                v6,
                "::/1 from default dev tun0 metric 1024 pref medium".to_owned(),
                None,
            ),
            (
                Family::V6,
                v6,
                "::/1 dev tun1 metric 1024 pref medium".to_owned(),
                Some("`ip -6 route del ::/1 dev tun1 metric 1024 table 52`"),
            ),
            (Family::V6, v6, format!("::/1 {hops_v6}"), None),
            (
                Family::V6,
                v6,
                "::/1 dev tun0 metric 7 pref medium".to_owned(),
                Some("`ip -6 route del ::/1 dev tun0 metric 7 table 52`"),
            ),
        ] {
            let error = check(family, &format!("{ours}{route}\n"))
                .unwrap_err()
                .to_string();
            match remove {
                Some(remove) => assert!(error.contains(remove), "no {remove} in: {error}"),
                None => {
                    assert!(!error.contains("route del"), "{error}");
                    assert!(
                        error.contains("route show table 52` and remove it by hand"),
                        "{error}"
                    );
                }
            }
        }
        // The name of an interface can hold almost anything. It must not get into a command.
        let odd = "10.0.0.0/8 dev a;`id` scope link\n";
        let error = check(Family::V4, odd).unwrap_err().to_string();
        assert!(!error.contains("route del"), "{error}");
        assert!(error.contains("`ip -4 route show table 52`"), "{error}");
    }

    /// The command that frees a host is only for an interface that outlives its node. Texts of iproute2 6.1;
    /// BusyBox shows no details.
    #[test]
    fn only_a_persistent_tun_gets_the_command() {
        let tun = |persist| {
            format!(
                "7: ts0: <NO-CARRIER,POINTOPOINT,MULTICAST,NOARP,UP> mtu 1500 qdisc fq_codel state DOWN \
                 mode DEFAULT group default qlen 500\n    link/none  promiscuity 0  allmulti 0 minmtu 68 \
                 maxmtu 65535 \n    tun type tun pi off vnet_hdr off persist {persist} addrgenmode random"
            )
        };
        assert!(imp::shows_persistent_tun(&tun("on")));
        for other in [
            &tun("off"),
            &tun("on").replace("type tun", "type tap"),
            "7: ts0: <UP> mtu 1500\n    link/ether 02:00:00:00:00:01\n    dummy addrgenmode eui64",
            "7: ts0: <POINTOPOINT,MULTICAST,NOARP,UP> mtu 1500 qdisc noop qlen 500\n    link/[65534]",
            "",
        ] {
            assert!(!imp::shows_persistent_tun(other), "{other}");
        }
    }

    /// A node that starts after a crash keeps the routes that it wants and the policy rules: at no time
    /// does the traffic of the exit node have none. What it does not want goes after the new routes are
    /// in.
    #[test]
    fn a_start_after_a_crash_takes_its_routes_over() {
        let fake = FakeIp {
            table_dump: b"0.0.0.0/1 dev tun0 proto 82 scope link linkdown\n\
                          128.0.0.0/1 dev tun0 proto 82 scope link linkdown\n\
                          10.9.0.0/16 dev tun0 proto 82 scope link linkdown\n",
            ..FakeIp::default()
        };
        let crashed = || {
            let nets = ["0.0.0.0/1", "128.0.0.0/1", "10.9.0.0/16"];
            *fake.table52.borrow_mut() = nets.map(|net| (net.to_owned(), "unicast")).into();
        };
        crashed();
        let mut host = LinuxHostNet::new();
        let mut wanted = exit_routes();
        wanted.routed = ["0.0.0.0/0", "10.8.0.0/16"]
            .map(|n| n.parse().unwrap())
            .into();
        fake.apply(&mut host, &wanted, true).unwrap();
        let mut want = vec!["probe".to_owned(), "claim".to_owned()];
        want.extend(ADD_RULES.map(str::to_owned));
        want.push("route-add tun0 10.8.0.0/16 table 52".into());
        want.push("route-del tun0 10.9.0.0/16 table 52".into());
        assert_eq!(fake.take(), want);
        assert!(host.has_exit_routes_with(false));
        fake.teardown(&mut host);
        assert!(fake.kernel().is_empty(), "{:?}", fake.kernel());
        assert!(host.left_behind().is_empty(), "{:?}", host.left_behind());

        // A stop directly after the claim, with no update in between, is the end of a failed start. All
        // stays, and the log says so.
        crashed();
        let left = fake.kernel();
        fake.take();
        let mut host = LinuxHostNet::new();
        crate::HostNet::address_was_there(&mut host);
        host.claim_with(&wanted, false, &fake).unwrap();
        let (guard, messages) = ts_test_util::log_messages();
        fake.teardown(&mut host);
        drop(guard);
        assert_eq!(fake.kernel(), left);
        assert_eq!(fake.take(), ["probe", "claim"]);
        assert!(host.left_behind().is_empty(), "{:?}", host.left_behind());
        let messages = messages.lock().unwrap().join("\n");
        assert!(
            messages.contains("off the network for IPv4 on purpose")
                && messages.contains("`ip link set dev tun0 down`"),
            "{messages}"
        );

        // A route of somebody else next to ours: nothing changes.
        crashed();
        let fake = FakeIp {
            table_dump: b"0.0.0.0/1 dev tun0 proto 82 scope link\n10.0.0.0/8 dev tun0 scope link\n",
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        fake.apply(&mut host, &wanted, true).unwrap_err();
        fake.teardown(&mut host);
        assert_eq!(fake.take(), ["probe", "claim"]);
    }

    /// In `main`, only a route that has everything ours have counts as ours. The text about each other one
    /// on the TUN says why it does not, and how to remove it alone. Routes elsewhere are not named.
    #[test]
    fn only_marked_routes_on_the_own_tun_in_main_are_taken_over() {
        let v4 = "default via 192.0.2.1 dev lan0 proto dhcp src 192.0.2.2 metric 100 \n\
                  0.0.0.0/1 dev tun0 proto 82 scope link \n\
                  100.64.0.9 dev tun0 proto 82 scope link linkdown \n\
                  10.7.0.0/24 dev tun0 proto kernel scope link src 10.7.0.1 \n\
                  10.8.0.0/16 dev tun01 proto 82 scope link \n\
                  192.0.2.0/24 dev lan0 proto kernel scope link src 192.0.2.2 \n";
        let v6 = "::/1 dev tun0 proto 82 metric 1024 pref medium\n\
                  fd7a:115c:a1e0::1 dev tun0 proto kernel metric 256 pref medium\n\
                  fe80::/64 dev tun0 proto kernel metric 256 pref medium\n";
        let hops = "proto 82 \n\tnexthop dev tun0 weight 1 \n\tnexthop dev lan0 weight 1 ";
        let net = "10.9.0.0/16";
        let net6 = "2001:db8:9::/48";
        for (family, route, replaced, reason, remove) in [
            (Family::V4, "", false, "", ""),
            (Family::V6, "", false, "", ""),
            (
                Family::V4,
                "10.9.0.0/16 dev tun0 scope link",
                true,
                "version 0.74 or older",
                "ip -4 route del 10.9.0.0/16 dev tun0 proto boot table main",
            ),
            (
                Family::V4,
                "10.9.0.0/16 dev tun0 proto static scope link metric 50",
                false,
                "its protocol is `static`",
                "ip -4 route del 10.9.0.0/16 dev tun0 proto static metric 50 table main",
            ),
            (
                Family::V4,
                "10.9.0.0/16 dev tun0 proto 82 scope link metric 50",
                false,
                "never sets `metric 50`",
                "ip -4 route del 10.9.0.0/16 dev tun0 proto 82 metric 50 table main",
            ),
            (
                Family::V4,
                "10.9.0.0/16 via 10.7.0.2 dev tun0 proto 82",
                true,
                "never sets `via 10.7.0.2`",
                "ip -4 route del 10.9.0.0/16 via 10.7.0.2 dev tun0 proto 82 table main",
            ),
            (
                Family::V4,
                &format!("10.9.0.0/16 {hops}"),
                true,
                "more than one next hop",
                "by hand",
            ),
            // The command for this one would also fit the route that the node can put in its place.
            (
                Family::V4,
                "10.9.0.0/16 dev tun0 proto 82 scope link mtu 1400",
                true,
                "never sets `mtu 1400`",
                "by hand",
            ),
            (
                Family::V6,
                "2001:db8:9::/48 dev tun0 proto 82 metric 1024 mtu 1400 pref medium",
                true,
                "never sets `mtu 1400`",
                "by hand",
            ),
            (
                Family::V4,
                "default dev tun0 proto 82 scope link",
                false,
                "this destination",
                "",
            ),
            (
                Family::V6,
                "2001:db8:9::/48 dev tun0 metric 1024 pref medium",
                true,
                "version 0.74 or older",
                "ip -6 route del 2001:db8:9::/48 dev tun0 proto boot metric 1024 table main",
            ),
            (
                Family::V6,
                "2001:db8:9::/48 dev tun0 proto 82 metric 100 pref medium",
                false,
                "never sets `metric 100`",
                "ip -6 route del 2001:db8:9::/48 dev tun0 proto 82 metric 100 table main",
            ),
            (
                Family::V6,
                "2001:db8:9::/48 from fd00:8::/64 dev tun0 proto 82 metric 1024 pref medium",
                false,
                "never sets `from fd00:8::/64`",
                "ip -6 route del 2001:db8:9::/48 from fd00:8::/64 dev tun0 proto 82 metric 1024 \
                 table main",
            ),
        ] {
            let (ours, own, net): (_, &[_], _) = match family {
                Family::V4 => (v4, &["0.0.0.0/1", "100.64.0.9/32"], net),
                Family::V6 => (v6, &["::/1"], net6),
            };
            let found = imp::check_main_table(family, "tun0", &format!("{ours}{route}\n"));
            let own: Vec<IpNet> = own.iter().map(|n| n.parse().unwrap()).collect();
            assert_eq!(found.own, own, "{route}");
            if route.is_empty() {
                assert_eq!(found.other, []);
                continue;
            }
            let [other] = &found.other[..] else {
                panic!("{route}: {:?}", found.other);
            };
            let by = replaced.then(|| net.parse().unwrap());
            assert_eq!(other.replaced_by, by, "{route}");
            let remove = match remove {
                "" => "`ip -4 route del default dev tun0 proto 82 table main`".to_owned(),
                "by hand" => "and remove it by hand".to_owned(),
                remove => format!("`{remove}`"),
            };
            for part in [reason, &remove] {
                assert!(other.text.contains(part), "no {part} in: {}", other.text);
            }
            let by_hand = remove.ends_with("by hand");
            assert_eq!(!other.text.contains(" route del "), by_hand, "{route}");
            let when = "Use such a command only before the node starts, or while it is stopped";
            assert_eq!(!other.text.ends_with(when), by_hand, "{route}");
        }
    }

    /// The user can run a command late or two times. So there is one only if its words match no other route
    /// of the table: the kernel takes any metric and any protocol for one that is not named.
    ///
    /// For IPv6, it takes a route with a next hop object also if the command names another interface.
    #[test]
    fn a_command_that_can_hit_another_route_is_not_given() {
        let hops = "proto static \n\tnexthop dev tun0 weight 1 \n\tnexthop dev lan0 weight 1 ";
        let first = "10.9.0.0/16 dev tun0 proto static scope link";
        let command = Some("ip -4 route del 10.9.0.0/16 dev tun0 proto static table main");
        let first_v6 = "2001:db8:9::/48 dev tun0 proto static metric 100 pref medium";
        let command_v6 =
            Some("ip -6 route del 2001:db8:9::/48 dev tun0 proto static metric 100 table main");
        for (route, next, remove) in [
            (
                first_v6,
                "2001:db8:9::/48 nhid 10 via fe80::1 dev lan0 proto static metric 100 pref medium",
                None,
            ),
            (
                "2001:db8:9::/48 via fe80::2 dev tun0 proto static metric 100 pref medium",
                "2001:db8:9::/48 nhid 10 via fe80::1 dev lan0 proto static metric 100 pref medium",
                None,
            ),
            (
                first_v6,
                "2001:db8:9::/48 nhid 10 via fe80::1 dev lan0 proto static metric 200 pref medium",
                command_v6,
            ),
            (
                first_v6,
                "2001:db8:9::/48 via fe80::1 dev lan0 proto static metric 100 pref medium",
                command_v6,
            ),
            // For IPv4 it refuses the one with the object.
            (
                first,
                "10.9.0.0/16 nhid 10 via 192.0.2.1 dev lan0 proto static metric 50",
                command,
            ),
            // The same route with a metric is next in line.
            (
                first,
                "10.9.0.0/16 dev tun0 proto static scope link metric 50",
                None,
            ),
            // One of its next hops goes to the same interface.
            (
                first,
                "10.9.0.0/16 proto static metric 50 \n\tnexthop dev lan0 weight 1 \n\tnexthop dev tun0 weight 1 ",
                None,
            ),
            // A route with several next hops is named without an interface.
            (
                &format!("10.9.0.0/16 {hops}"),
                "10.9.0.0/16 dev lan0 proto static scope link metric 50",
                None,
            ),
            // This stands for every protocol.
            ("10.9.0.0/16 dev tun0 proto unspec scope link", "", None),
            // The kernel tells these apart.
            (
                first,
                "10.9.0.0/16 dev lan0 proto static scope link metric 50",
                command,
            ),
            (
                first,
                "10.9.0.0/16 dev tun0 proto bird scope link metric 50",
                command,
            ),
            (first, "10.9.0.0/16 dev tun0 scope link metric 50", command),
            (
                first,
                "10.9.0.0/17 dev tun0 proto static scope link metric 50",
                command,
            ),
            (
                first,
                "10.9.0.0/16 tos 0x10 dev tun0 proto static scope link",
                command,
            ),
        ] {
            let dump = format!("{route}\n{next}\n");
            let (family, flag) = match route.contains("2001:") {
                true => (Family::V6, "-6"),
                false => (Family::V4, "-4"),
            };
            let found = imp::check_main_table(family, "tun0", &dump);
            let text = &found.other[0].text;
            match remove {
                Some(remove) => assert!(text.contains(&format!("`{remove}`")), "{dump}{text}"),
                None => {
                    assert!(!text.contains("route del"), "{dump}{text}");
                    assert!(
                        text.contains(&format!("`ip {flag} route show table main` and remove it")),
                        "{dump}{text}"
                    );
                }
            }
        }
    }

    /// Without policy routing, a node that starts after a crash takes its routes in `main` over. It keeps
    /// those that it wants and deletes the others after the new ones are in. It names each route that is
    /// not its own once, and never touches it.
    #[test]
    fn a_start_after_a_crash_takes_its_routes_in_main_over() {
        let fake = FakeIp {
            main_dumps: [
                "0.0.0.0/1 dev tun0 proto 82 scope link linkdown\n\
             128.0.0.0/1 dev tun0 proto 82 scope link linkdown\n\
             10.9.0.0/16 dev tun0 proto 82 scope link linkdown\n\
             10.9.0.0/16 dev tun0 proto static scope link metric 50 linkdown\n\
             10.8.0.0/16 dev tun0 scope link linkdown\n",
                "2001:db8:9::/48 dev tun0 proto 82 metric 1024 pref medium\n\
             2001:db8:7::/48 dev tun0 metric 1024 pref medium\n",
            ],
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut wanted = exit_routes();
        // The unmarked route for this prefix gets replaced, so nobody has to remove it.
        wanted.routed = ["0.0.0.0/0", "10.8.0.0/16"]
            .map(|n| n.parse().unwrap())
            .into();
        let (guard, messages) = ts_test_util::log_messages();
        fake.apply(&mut host, &wanted, false).unwrap();
        assert_eq!(
            fake.take(),
            [
                "probe",
                "claim",
                "main -4",
                "route-add tun0 10.8.0.0/16 table main",
                "route-del tun0 10.9.0.0/16 table main",
            ]
        );
        assert!(host.has_exit_routes_with(false));
        // IPv6 comes up later.
        host.apply_routes_with(&wanted, true, &fake).unwrap();
        assert_eq!(
            fake.take(),
            [
                "main -6",
                "route-add tun0 ::/1 table main",
                "route-add tun0 8000::/1 table main",
                "route-del tun0 2001:db8:9::/48 table main",
            ]
        );
        host.apply_routes_with(&wanted, true, &fake).unwrap();
        assert_eq!(fake.take(), [""; 0]);
        drop(guard);
        let mut named = std::mem::take(&mut *messages.lock().unwrap());
        named.retain(|m| m.contains("does not count as a route of this node"));
        assert_eq!(named.len(), 2, "{named:?}");
        assert!(named[0].contains("`10.9.0.0/16 dev tun0 proto static"));
        assert!(named[1].contains("`2001:db8:7::/48 dev tun0 metric 1024"));
        fake.teardown(&mut host);
        assert_eq!(host.left_behind(), [""; 0]);
        // The stop gave the claim back. Somebody else can have used the table since then.
        fake.take();
        fake.apply(&mut host, &wanted, false).unwrap();
        assert_eq!(fake.take()[..2], ["claim", "main -4"]);
    }

    /// Somebody added a route for a prefix that the node has too, with the same metric. If the node takes
    /// its own one over, it does not replace the other one, so the log names that.
    #[test]
    fn a_route_next_to_one_that_is_taken_over_is_named() {
        let own = "10.8.0.0/16 dev tun0 proto 82 scope link linkdown\n";
        let other = "10.8.0.0/16 dev tun0 scope link linkdown\n";
        for (dump, named) in [
            (format!("{own}{other}"), 1),
            (format!("{other}{own}"), 1),
            (other.to_owned(), 0),
        ] {
            let fake = FakeIp {
                main_dumps: [dump.clone().leak(), ""],
                ..FakeIp::default()
            };
            let mut wanted = exit_routes();
            wanted.routed = vec!["10.8.0.0/16".parse().unwrap()];
            let mut host = LinuxHostNet::new();
            let (guard, messages) = ts_test_util::log_messages();
            fake.apply(&mut host, &wanted, false).unwrap();
            drop(guard);
            let add = "route-add tun0 10.8.0.0/16 table main".to_owned();
            assert_eq!(fake.take().contains(&add), named == 0, "{dump}");
            let messages = std::mem::take(&mut *messages.lock().unwrap());
            let text = "`ip -4 route del 10.8.0.0/16 dev tun0 proto boot table main`";
            let count = messages.iter().filter(|m| m.contains(text)).count();
            assert_eq!(count, named, "{dump}{messages:?}");
        }
    }

    /// While another node has the claim, or the table cannot be read, nobody can tell whose routes these
    /// are. They stay, the node starts all the same, and the log says so once. The next apply tries again.
    #[test]
    fn routes_in_main_stay_while_nobody_can_tell_whose_they_are() {
        let main_dumps = ["10.9.0.0/16 dev tun0 proto 82 scope link\n", ""];
        let del = "route-del tun0 10.9.0.0/16 table main".to_owned();
        let mut no_exit = exit_routes();
        no_exit.routed = vec!["10.8.0.0/16".parse().unwrap()];
        for (fail_claim, fail_main, wanted) in
            [(true, false, &exit_routes()), (false, true, &no_exit)]
        {
            let failing = FakeIp {
                fail_claim,
                fail_main,
                main_dumps,
                ..FakeIp::default()
            };
            let mut host = LinuxHostNet::new();
            let (guard, messages) = ts_test_util::log_messages();
            for _ in 0..2 {
                failing.apply(&mut host, wanted, false).unwrap();
            }
            drop(guard);
            let messages = std::mem::take(&mut *messages.lock().unwrap());
            let said = messages
                .iter()
                .filter(|m| m.contains("cannot take over old routes"));
            assert_eq!(said.count(), 1, "{messages:?}");
            assert!(!failing.take().contains(&del));

            let works = FakeIp {
                main_dumps,
                ..FakeIp::default()
            };
            works.apply(&mut host, wanted, false).unwrap();
            assert!(works.take().contains(&del));
        }
    }

    /// The first start of a node with an exit node, and nobody can read `main`. The routes of an exit node
    /// can be there already. If the start replaced them and then failed, it would take them out.
    #[test]
    fn a_start_that_cannot_read_main_changes_nothing() {
        let fake = FakeIp {
            fail_main: true,
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        for _ in 0..2 {
            let error = fake
                .apply(&mut host, &exit_routes_and_address(), false)
                .unwrap_err();
            assert!(!error.routes_in_place());
            let error = error.to_string();
            assert!(error.contains("cannot read the main table"), "{error}");
            assert!(!error.contains("around the exit node"), "{error}");
        }
        let (guard, messages) = ts_test_util::log_messages();
        fake.teardown(&mut host);
        drop(guard);
        let changes = ["probe", "claim", "main -4", "main -4"];
        // The address too: nobody knows whether the routes need it.
        assert_eq!(fake.take(), changes);
        let messages = messages.lock().unwrap().join("\n");
        assert!(
            messages.contains("it is not known whether tun0"),
            "{messages}"
        );
        assert!(host.left_behind().is_empty(), "{:?}", host.left_behind());

        // A node that already has its routes in keeps them, and goes on.
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        fake.apply(&mut host, &exit_routes_and_address(), false)
            .unwrap();
        let fake = FakeIp {
            fail_main: true,
            ..FakeIp::default()
        };
        host.apply_routes_with(&exit_routes_and_address(), true, &fake)
            .unwrap();
    }

    /// Without policy routing, a route to the TUN for a prefix that the node needs was there before the
    /// start, and not with our mark, or `ip` does not show one. A start that fails does not take it out.
    /// The address of the start stays with it, and the log does not say more than it knows.
    #[test]
    fn a_failed_start_leaves_what_was_in_main() {
        let busybox = "default via 192.0.2.1 dev lan0 \n\
                       0.0.0.0/1 dev tun0 scope link \n\
                       128.0.0.0/1 dev tun0 scope link \n";
        let marked = "default via 192.0.2.1 dev lan0 proto static \n\
                      0.0.0.0/1 dev tun0 proto 82 scope link \n\
                      128.0.0.0/1 dev tun0 proto 82 scope link \n";
        let mut wanted = exit_routes_and_address();
        wanted.routed = ["10.7.0.0/16", "0.0.0.0/0", "10.8.0.0/16"]
            .map(|net| net.parse().unwrap())
            .into();
        let mut no_exit = wanted.clone();
        no_exit.routed.remove(1);
        for (dump, fail_claim, says) in [
            (busybox, false, "it is not known whether tun0"),
            (marked, false, "off the network for IPv4 on purpose"),
            // Another node runs, perhaps the one whose routes these are.
            (busybox, true, ""),
            (marked, true, ""),
        ] {
            // The second list is for a second apply before the stop. The routes count for it too.
            for lists in [[&wanted, &wanted], [&no_exit, &wanted], [&wanted, &no_exit]] {
                let fake = FakeIp {
                    main_dumps: [dump, ""],
                    fail_claim,
                    fail_routes: vec!["10.8.0.0/16"].into(),
                    ..FakeIp::default()
                };
                let mut host = LinuxHostNet::new();
                let (guard, messages) = ts_test_util::log_messages();
                for routes in lists {
                    fake.apply(&mut host, routes, false).unwrap_err();
                }
                fake.teardown(&mut host);
                drop(guard);
                let mut gone = fake.take();
                gone.retain(|call| call.contains("-del"));
                let own = "route-del tun0 10.7.0.0/16 table main";
                assert_eq!(gone, [own, own], "{dump}");
                let messages = messages.lock().unwrap().join("\n");
                let said = messages.contains("the start failed");
                assert_eq!(said, !says.is_empty(), "{messages}");
                assert!(messages.contains(says), "{messages}");
            }
        }
        // A start that works has its own ones there, and its stop takes them out.
        let fake = FakeIp {
            main_dumps: [busybox, ""],
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        fake.apply(&mut host, &wanted, false).unwrap();
        assert!(host.has_exit_routes_with(false));
        fake.take();
        fake.teardown(&mut host);
        let gone = fake.take();
        for net in ["0.0.0.0/1", "128.0.0.0/1"] {
            assert!(gone.contains(&format!("route-del tun0 {net} table main")));
        }
        assert!(
            gone.iter().any(|call| call.starts_with("addr-del tun0")),
            "{gone:?}"
        );
    }

    /// A second apply before the first good one wants no exit node any more, and a route from the first try
    /// is refused again. The exit routes of the crashed run stay.
    #[test]
    fn a_second_try_of_a_start_leaves_the_exit_routes() {
        let fake = FakeIp {
            table_dump: b"0.0.0.0/1 dev tun0 proto 82 scope link\n\
                          128.0.0.0/1 dev tun0 proto 82 scope link\n",
            late_route: Some("10.8.0.0/16").into(),
            fail_route_del: Some("10.8.0.0/16").into(),
            ..FakeIp::default()
        };
        let nets = ["0.0.0.0/1", "128.0.0.0/1"];
        *fake.table52.borrow_mut() = nets.map(|net| (net.to_owned(), "unicast")).into();
        let left = fake.kernel();
        let mut host = LinuxHostNet::new();
        let mut wanted = exit_routes();
        wanted.routed.push("10.8.0.0/16".parse().unwrap());
        fake.apply(&mut host, &wanted, true).unwrap_err();
        wanted.routed.retain(|net| net.prefix_len() != 0);
        fake.late_route.set(None);
        fake.fail_routes.borrow_mut().push("10.8.0.0/16");
        fake.apply(&mut host, &wanted, true).unwrap_err();
        fake.fail_route_del.set(None);
        fake.teardown(&mut host);
        assert_eq!(fake.kernel(), left);
        let calls = fake.take();
        for net in nets {
            assert!(
                !calls.contains(&format!("route-del tun0 {net} table 52")),
                "{calls:?}"
            );
        }
    }

    /// The start is refused, so nobody has looked at the routes of the crashed run. The address stays if the
    /// interface had it, also for a second start of the same [`LinuxHostNet`], and if Linux would delete
    /// IPv4 routes of the exit node with it. Without them it goes, and also if there is another address.
    #[test]
    fn a_refused_start_keeps_the_address_for_the_routes() {
        let foreign = "10.0.0.0/8 dev tun0 scope link\n";
        let v4 = format!("0.0.0.0/1 dev tun0 proto 82 scope link\n{foreign}");
        const OWN: &str = "100.64.0.1/32";
        for (dump, addrs, was_there, goes) in [
            (foreign, &[OWN][..], false, true),
            (foreign, &[OWN], true, false),
            (&v4, &[OWN], false, false),
            (&v4, &[OWN], true, false),
            (&v4, &[OWN, "fd7a::1/128"], false, false),
            (&v4, &[OWN, "192.0.2.3/32"], false, true),
            (&v4, &[OWN, "192.0.2.3/32"], true, false),
        ] {
            let fake = FakeIp {
                addrs,
                table_dump: dump.to_owned().leak().as_bytes(),
                ..FakeIp::default()
            };
            let mut host = LinuxHostNet::new();
            if was_there {
                crate::HostNet::address_was_there(&mut host);
            }
            for n in 1..=2 {
                fake.apply(&mut host, &exit_routes_and_address(), true)
                    .unwrap_err();
                fake.teardown(&mut host);
                let calls = fake.take();
                let gone = calls.iter().any(|call| call.starts_with("addr-del tun0"));
                assert_eq!(gone, goes, "{dump}: start {n}");
            }
        }
    }

    const OLD_EXIT: &str = "default via 192.0.2.1 dev lan0 proto static \n\
                            0.0.0.0/1 dev tun0 proto 82 scope link \n\
                            128.0.0.0/1 dev tun0 proto 82 scope link \n";

    /// Nobody could read `main`, and the node wants no exit node, so the start went on. It fails, and a route
    /// that it added cannot be deleted. That is no reason to take the address off: the old exit routes need
    /// it.
    #[test]
    fn a_route_that_stays_does_not_let_the_address_go() {
        let mut wanted = exit_routes_and_address();
        wanted.routed = ["10.7.0.0/16", "10.8.0.0/16"]
            .map(|net| net.parse().unwrap())
            .into();
        for (main, fail_main) in [(OLD_EXIT, false), ("", true)] {
            let fake = |fail_main| FakeIp {
                main_dumps: [main, ""],
                fail_main,
                fail_routes: vec!["10.8.0.0/16"].into(),
                fail_route_del: Some("10.7.0.0/16").into(),
                ..FakeIp::default()
            };
            let mut host = LinuxHostNet::new();
            fake(true).apply(&mut host, &wanted, false).unwrap_err();
            let fake = fake(fail_main);
            fake.teardown(&mut host);
            let calls = fake.take();
            assert!(calls.contains(&"route-del tun0 10.7.0.0/16 table main".into()));
            assert!(
                !calls.iter().any(|call| call.starts_with("addr-del")),
                "{calls:?}"
            );
        }
    }

    /// Without a crash before: an exit route of the start itself cannot be deleted. The log does not say that
    /// an earlier run crashed, and the address goes. Linux then deletes the route.
    #[test]
    fn an_own_exit_route_that_stays_is_not_one_of_a_crash() {
        let mut wanted = exit_routes_and_address();
        wanted.routed.push("10.8.0.0/16".parse().unwrap());
        let fake = |main| FakeIp {
            main_dumps: [main, ""],
            fail_routes: vec!["10.8.0.0/16"].into(),
            fail_route_del: Some("0.0.0.0/1").into(),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        fake("").apply(&mut host, &wanted, false).unwrap_err();
        let (guard, messages) = ts_test_util::log_messages();
        let fake = fake("0.0.0.0/1 dev tun0 proto 82 scope link \n");
        fake.teardown(&mut host);
        drop(guard);
        let messages = messages.lock().unwrap().join("\n");
        assert!(!messages.contains("crashed"), "{messages}");
        let calls = fake.take();
        assert!(
            calls.iter().any(|call| call.starts_with("addr-del")),
            "{calls:?}"
        );
    }

    /// The stop after a failed start could not delete a route, and the same [`LinuxHostNet`] starts again. It
    /// looks again, so the exit routes of the crashed run stay. The route of its own is not one of them.
    #[test]
    fn a_new_start_after_a_stop_that_left_something_looks_again() {
        let mut wanted = exit_routes_and_address();
        wanted.routed = ["10.7.0.0/16", "0.0.0.0/0", "10.8.0.0/16"]
            .map(|net| net.parse().unwrap())
            .into();
        let and_own = format!("{OLD_EXIT}10.7.0.0/16 dev tun0 proto 82 scope link \n");
        let own = "route-del tun0 10.7.0.0/16 table main".to_owned();
        let mut host = LinuxHostNet::new();
        for (main, fail_route_del) in [(OLD_EXIT, Some("10.7.0.0/16")), (and_own.leak(), None)] {
            let fake = FakeIp {
                main_dumps: [main, ""],
                fail_routes: vec!["10.8.0.0/16"].into(),
                fail_route_del: fail_route_del.into(),
                ..FakeIp::default()
            };
            fake.apply(&mut host, &wanted, false).unwrap_err();
            fake.teardown(&mut host);
            let mut calls = fake.take();
            assert!(calls.contains(&"main -4".to_owned()), "{calls:?}");
            calls.retain(|call| call.contains("-del"));
            assert!(
                calls.iter().all(|call| *call == own) && !calls.is_empty(),
                "{calls:?}"
            );
        }
        assert!(host.left_behind().is_empty(), "{:?}", host.left_behind());
    }

    /// The start fails because another node runs. Its routes are no leftovers.
    #[test]
    fn a_failed_start_does_not_say_that_a_running_node_crashed() {
        for (fail_claim, says) in [(true, false), (false, true)] {
            let fake = FakeIp {
                table_dump: b"0.0.0.0/1 dev tun0 proto 82 scope link\n\
                              10.0.0.0/8 dev tun0 scope link\n",
                fail_claim,
                ..FakeIp::default()
            };
            let mut host = LinuxHostNet::new();
            fake.apply(&mut host, &exit_routes(), true).unwrap_err();
            let (guard, messages) = ts_test_util::log_messages();
            fake.teardown(&mut host);
            drop(guard);
            let messages = messages.lock().unwrap().join("\n");
            assert_eq!(messages.contains("run crashed"), says, "{messages}");
        }
    }

    /// An IP version whose routes nobody can read is not one without routes.
    #[test]
    fn a_failed_start_says_what_it_does_not_know() {
        let fake = FakeIp {
            table_dump: b"0.0.0.0/1 dev tun0 proto 82 scope link\n\
                          10.0.0.0/8 dev tun0 scope link\n",
            fail_main: true,
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        fake.apply(&mut host, &exit_routes(), true).unwrap_err();
        let (guard, messages) = ts_test_util::log_messages();
        fake.teardown(&mut host);
        drop(guard);
        let messages = messages.lock().unwrap().join("\n");
        assert!(
            messages.contains("off the network for IPv4, and perhaps for IPv6, on purpose"),
            "{messages}"
        );
    }

    /// Before the node contacts control, it names the halves of the default route that a crash left in
    /// `main`: those with our mark, and those on its own TUN from a version that did not mark them.
    #[test]
    fn exit_routes_of_a_crash_in_main_are_named_with_their_commands() {
        let dump = "0.0.0.0/1 dev tun7 proto 82 scope link linkdown \n\
                    default via 192.0.2.1 dev lan0 \n\
                    10.0.0.0/8 dev tun0 proto 82 scope link \n\
                    128.0.0.0/1 dev tun0 scope link linkdown \n\
                    128.0.0.0/1 dev vpn0 scope link metric 3 \n\
                    0.0.0.0/1 dev vpn0 proto 82 scope link metric 3 \n";
        let v6 = "::/1 dev tun0 proto 82 metric 1024 linkdown pref medium\n";
        let commands = |read: &dyn Fn(Family) -> Result<String, HostNetError>| {
            let (text, result) = imp::look_for_exit_routes("tun0", &Family::ALL, read);
            let text = text.unwrap_or_default();
            let parts = text.split('`').filter(|part| part.starts_with("ip -"));
            (parts.map(str::to_owned).collect::<Vec<_>>(), result.is_ok())
        };
        let v4_commands = [
            "ip -4 route del 0.0.0.0/1 dev tun7 proto 82 table main",
            "ip -4 route del 128.0.0.0/1 dev tun0 proto boot table main",
            "ip -4 route del 0.0.0.0/1 dev vpn0 proto 82 metric 3 table main",
        ];
        let v6_command = "ip -6 route del ::/1 dev tun0 proto 82 metric 1024 table main";
        let (found, ok) = commands(&|family| Ok([dump, v6][family.index()].to_owned()));
        assert_eq!(found, [&v4_commands[..], &[v6_command]].concat());
        assert!(ok);
        // A table that cannot be read does not hide the other one.
        for unreadable in Family::ALL {
            let (found, ok) = commands(&|family| match family == unreadable {
                true => Err(HostNetError::Route("no answer".into())),
                false => Ok([dump, v6][family.index()].to_owned()),
            });
            match unreadable {
                Family::V4 => assert_eq!(found, [v6_command]),
                Family::V6 => assert_eq!(found, v4_commands),
            }
            assert!(!ok);
        }
        let (found, ok) = commands(&|_| Ok("default via 192.0.2.1 dev lan0\n".to_owned()));
        assert!(found.is_empty() && ok);
    }

    /// The `ip` of BusyBox shows no protocols, not even the one of the kernel's own routes. Nothing counts as
    /// ours then, and no text says what nobody can know. The halves of the default route are still named, but
    /// without a command: one with the wrong protocol would find nothing.
    #[test]
    fn an_ip_program_that_shows_no_protocols_gives_no_command() {
        // From BusyBox 1.37.0. The node set the first route of each table with `proto 82`.
        let v4 = "0.0.0.0/1 dev ts0 scope link \n\
                  10.9.0.0/16 dev ts0 scope link  metric 50 \n\
                  192.0.2.0/24 dev lan0 scope link  src 192.0.2.2 \n";
        let v6 = "::/1 dev ts0  metric 1024 \nfe80::/64 dev ts0  metric 256 \n";
        for (family, dump, half) in [
            (Family::V4, v4, "`0.0.0.0/1 dev ts0 scope link`"),
            (Family::V6, v6, "`::/1 dev ts0 metric 1024`"),
        ] {
            let found = imp::check_main_table(family, "ts0", dump);
            assert_eq!((found.own, found.other), (vec![], vec![]));
            let (text, result) =
                imp::look_for_exit_routes("ts0", &[family], |_| Ok(dump.to_owned()));
            result.unwrap();
            let text = text.unwrap();
            assert!(text.contains(half), "{text}");
            assert!(text.contains("remove it by hand"), "{text}");
            assert!(!text.contains("route del"), "{text}");
        }
    }

    /// On a host without IPv6 on its LAN, an old version can have left the only routes of the table. They have
    /// no protocol, but `ip` would show one. The name of an interface says nothing about that.
    #[test]
    fn an_ipv6_table_with_unmarked_routes_only_still_gives_commands() {
        let dump = "::/1 dev proto metric 1024 pref medium\n";
        let command = "`ip -6 route del ::/1 dev proto proto boot metric 1024 table main`";
        let found = imp::check_main_table(Family::V6, "proto", dump);
        assert!(found.other[0].text.contains(command), "{found:?}");
        let read = |_| Ok(dump.to_owned());
        let (text, _) = imp::look_for_exit_routes("proto", &[Family::V6], read);
        assert!(text.unwrap().contains(command));
        // The same from BusyBox.
        let dump = "::/1 dev proto  metric 1024 \n";
        assert_eq!(imp::check_main_table(Family::V6, "proto", dump).other, []);
    }

    /// `ip -6 route show` can fail on a kernel without IPv6. That is no reason for a warning at each start.
    #[test]
    fn a_kernel_without_ipv6_is_not_asked_for_ipv6_routes() {
        let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let read = |family| match family {
            Family::V4 => Ok(String::new()),
            Family::V6 => Err(HostNetError::Route("no answer".into())),
        };
        for (file, ok) in [("if_inet6-is-not-here", true), ("Cargo.toml", false)] {
            let families = imp::main_table_families(&here.join(file));
            let (text, result) = imp::look_for_exit_routes("tun0", families, read);
            assert_eq!((text, result.is_ok()), (None, ok), "{file}");
        }
    }

    /// A leftover throw that cannot be deleted must not stay behind an active table 52: the
    /// claim fails before any rule goes in, and the next apply claims again.
    #[test]
    fn failed_stale_throw_delete_keeps_table_52_inactive() {
        let fake = FakeIp {
            table_dump: b"throw 192.168.9.0/24 proto 82\n",
            fail_throw_del: Some("192.168.9.0/24"),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        assert!(fake.apply(&mut host, &exit_routes(), true).is_err());
        let log = fake.take();
        assert_eq!(log, ["probe", "claim", "throw-del 192.168.9.0/24"]);

        let fake = FakeIp {
            table_dump: b"throw 192.168.9.0/24 proto 82\n",
            ..FakeIp::default()
        };
        fake.apply(&mut host, &exit_routes(), true).unwrap();
        let log = fake.take();
        assert_eq!(log[..2], ["claim", "throw-del 192.168.9.0/24"]);
        assert!(log.contains(&"route-add tun0 0.0.0.0/1 table 52".to_owned()));
    }

    fn v6_node(addr: &str) -> HostRoutes {
        HostRoutes {
            self_v6: Some(format!("{addr}/128").parse().unwrap()),
            ..exit_routes()
        }
    }

    /// The node's own IPv6 address goes on the TUN with the IPv6 routes, once; a new address goes
    /// on before the old one comes off; the teardown takes it off (Go v1.106.0
    /// router_linux.go:483-500,1001-1052).
    #[test]
    fn the_nodes_ipv6_address_is_on_the_tun() {
        let fake = FakeIp {
            policy_v6: true,
            ..FakeIp::default()
        };
        fake.policy.set(true);
        let addr_calls = |fake: &FakeIp| -> Vec<String> {
            let log = fake.take();
            log.into_iter().filter(|c| c.starts_with("addr")).collect()
        };
        let mut host = LinuxHostNet::new();
        let (one, two) = (v6_node("fd7a::1"), v6_node("fd7a::2"));
        host.apply_routes_with(&one, true, &fake).unwrap();
        assert_eq!(addr_calls(&fake), ["addr-add tun0 fd7a::1/128"]);
        host.apply_routes_with(&one, true, &fake).unwrap();
        assert!(fake.take().is_empty(), "nothing changed");

        host.apply_routes_with(&two, true, &fake).unwrap();
        assert_eq!(
            addr_calls(&fake),
            ["addr-add tun0 fd7a::2/128", "addr-del tun0 fd7a::1/128"]
        );

        // IPv6 goes off on the TUN, which drops the address, and on again.
        host.apply_routes_with(&two, false, &fake).unwrap();
        assert!(addr_calls(&fake).is_empty());
        host.apply_routes_with(&two, true, &fake).unwrap();
        assert_eq!(addr_calls(&fake), ["addr-add tun0 fd7a::2/128"]);

        // Also when the routes of that apply fail.
        let mut bad = v6_node("fd7a::2");
        bad.if_name = "tun 0".into();
        host.apply_routes_with(&bad, false, &fake).unwrap_err();
        host.apply_routes_with(&two, true, &fake).unwrap();
        assert_eq!(addr_calls(&fake), ["addr-add tun0 fd7a::2/128"]);

        fake.teardown(&mut host);
        assert_eq!(addr_calls(&fake), ["addr-del tun0 fd7a::2/128"]);
    }

    /// An interface that outlives the node loses the addresses of an earlier process, but not those of
    /// the Services of this node, which the operator put there, nor those of the operator (Go v1.106.8
    /// `TestSetRemovesOrphanedTailscaleAddrs`, `TestSetKeepsServiceAddrs`).
    #[test]
    fn stale_addresses_go_and_service_addresses_stay() {
        let fake = FakeIp {
            policy_v6: true,
            addrs: &[
                "100.64.0.1/32",
                "100.99.1.1/32",
                "100.64.0.99/32",
                "192.0.2.1/24",
                "fe80::1/64",
                "fd7a:115c:a1e0::1/128",
                "fd7a:115c:a1e0::9901/128",
                "fd7a:115c:a1e0::99/128",
            ],
            ..FakeIp::default()
        };
        fake.policy.set(true);
        let deleted = |fake: &FakeIp| -> Vec<String> {
            let log = fake.take();
            log.into_iter().filter(|c| c.contains("addr-del")).collect()
        };
        let mut host = LinuxHostNet::new();
        let mut routes = HostRoutes {
            self_v4: "100.64.0.1/32".parse().unwrap(),
            ..v6_node("fd7a:115c:a1e0::1")
        };
        host.apply_routes_with(&routes, true, &fake).unwrap();
        assert!(deleted(&fake).is_empty(), "the Services are not known");

        routes.service_addrs = Some(vec![
            "100.99.1.1".parse().unwrap(),
            "fd7a:115c:a1e0::9901".parse().unwrap(),
        ]);
        host.apply_routes_with(&routes, true, &fake).unwrap();
        assert_eq!(
            deleted(&fake),
            [
                "addr-del tun0 100.64.0.99/32",
                "addr-del tun0 fd7a:115c:a1e0::99/128"
            ]
        );
        host.apply_routes_with(&routes, true, &fake).unwrap();
        assert!(deleted(&fake).is_empty(), "once");

        fake.teardown(&mut host);
        assert_eq!(
            deleted(&fake),
            [
                "addr-del tun0 fd7a:115c:a1e0::1/128",
                "addr-del tun0 100.64.0.1/32"
            ]
        );
    }

    /// The address that the device came with goes, also if the node stopped before it looked for stale
    /// ones or could not (Go v1.106.8 router_linux.go:391-421,482-487).
    #[test]
    fn the_nodes_ipv4_address_goes_whatever_happened_before() {
        let good = || FakeIp {
            policy: true.into(),
            ..FakeIp::default()
        };
        let withdrawn = HostRoutes {
            self_v4: "100.64.0.1/32".parse().unwrap(),
            ..routes(vec![])
        };
        let services = HostRoutes {
            service_addrs: Some(vec![]),
            ..withdrawn.clone()
        };
        let claimed = FakeIp {
            fail_claim: true,
            ..good()
        };
        let hangs = good();
        hangs.probe_hangs.set(true);
        let unlisted = FakeIp {
            fail_addrs: true,
            ..good()
        };
        for (fake, routes, works) in [
            (good(), &withdrawn, true),
            (claimed, &services, false),
            (hangs, &services, false),
            (unlisted, &services, true),
        ] {
            let mut host = LinuxHostNet::new();
            assert_eq!(host.apply_routes_with(routes, false, &fake).is_ok(), works);
            fake.take();
            host.teardown_routes_with(&fake);
            assert!(fake.take().contains(&"addr-del tun0 100.64.0.1/32".into()));
            host.teardown_routes_with(&fake);
            assert!(fake.take().is_empty(), "once");
        }
    }

    /// The kernel can refuse the node's address while the same one with another prefix is there. That
    /// one goes only once the node has its own.
    #[test]
    fn an_address_with_another_prefix_is_not_the_nodes() {
        let fake = FakeIp {
            policy: true.into(),
            addrs: &["100.64.0.1/24"],
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let routes = HostRoutes {
            self_v4: "100.64.0.1/32".parse().unwrap(),
            service_addrs: Some(vec![]),
            ..routes(vec![])
        };
        fake.fail_addr_add.set(true);
        let error = host.apply_routes_with(&routes, false, &fake).unwrap_err();
        assert!(matches!(error, HostNetError::Address(_)), "{error}");
        assert_eq!(
            fake.take().last().unwrap(),
            "addr-add tun0 100.64.0.1/32",
            "nothing is deleted"
        );

        fake.fail_addr_add.set(false);
        host.apply_routes_with(&routes, false, &fake).unwrap();
        assert_eq!(
            fake.take(),
            ["addr-add tun0 100.64.0.1/32", "addr-del tun0 100.64.0.1/24"]
        );
    }

    /// Go v1.106.8 router_linux.go:532-536 reports it too.
    #[test]
    fn a_stale_address_that_stays_is_reported_and_tried_again() {
        let fake = FakeIp {
            policy: true.into(),
            addrs: &["100.64.0.1/32", "100.64.0.98/32", "100.64.0.99/32"],
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let routes = HostRoutes {
            self_v4: "100.64.0.1/32".parse().unwrap(),
            service_addrs: Some(vec![]),
            ..routes(vec![])
        };
        let both = [
            "addr-del tun0 100.64.0.98/32",
            "addr-del tun0 100.64.0.99/32",
        ];
        fake.fail_addr_del.set(true);
        let error = host.apply_routes_with(&routes, false, &fake).unwrap_err();
        assert!(error.routes_in_place() && error.should_retry());
        for ip in ["100.64.0.98/32", "100.64.0.99/32"] {
            assert!(error.to_string().contains(ip), "{error}");
        }
        assert!(fake.take().ends_with(&both.map(String::from)));

        fake.fail_addr_del.set(false);
        host.apply_routes_with(&routes, false, &fake).unwrap();
        assert_eq!(fake.take(), both);
        host.apply_routes_with(&routes, false, &fake).unwrap();
        assert!(fake.take().is_empty());
    }

    /// The route of an `ip` that was killed can go in after all. Without an exit node behind it, it takes
    /// the host off the network, so it must go, also if that does not work at once.
    #[test]
    fn a_route_that_goes_in_after_its_time_is_not_forgotten() {
        for late in ["0.0.0.0/1", "128.0.0.0/1"] {
            let fake = FakeIp::default();
            fake.policy.set(true);
            let mut host = LinuxHostNet::new();
            let tailnet = routes(vec!["100.64.0.0/10".parse().unwrap()]);
            host.apply_routes_with(&tailnet, false, &fake).unwrap();
            let kernel = fake.kernel();

            let mut exit = tailnet.clone();
            exit.routed.push("0.0.0.0/0".parse().unwrap());
            exit.new_exit_node = true;
            fake.late_route.set(Some(late));
            host.apply_routes_with(&exit, false, &fake).unwrap_err();
            assert_eq!(fake.kernel(), kernel, "gone at once");

            // The delete does not work either.
            fake.fail_route_del.set(Some(late));
            host.apply_routes_with(&exit, false, &fake).unwrap_err();
            assert_eq!(fake.kernel_entry(late), Some("unicast"));
            assert!(!host.has_exit_routes_with(false));
            let error = host.apply_routes_with(&tailnet, false, &fake).unwrap_err();
            assert!(
                error.should_retry() && error.to_string().contains(late),
                "{error}"
            );
            fake.fail_route_del.set(None);
            host.apply_routes_with(&tailnet, false, &fake).unwrap();
            assert_eq!(fake.kernel(), kernel);

            // If the exit node is still wanted, nobody takes the route for installed.
            fake.fail_route_del.set(Some(late));
            host.apply_routes_with(&exit, false, &fake).unwrap_err();
            fake.late_route.set(None);
            fake.take();
            host.apply_routes_with(&exit, false, &fake).unwrap();
            assert!(
                fake.take()
                    .contains(&format!("route-add tun0 {late} table 52"))
            );
            assert!(host.has_exit_routes_with(false));
        }
    }

    /// A delete that did not end in time can have worked. A route that is wanted again goes in again.
    #[test]
    fn a_route_that_goes_out_after_its_time_goes_in_again() {
        let fake = FakeIp::default();
        fake.policy.set(true);
        let mut host = LinuxHostNet::new();
        let one = routes(vec!["100.64.0.0/10".parse().unwrap()]);
        let mut two = one.clone();
        two.routed.push("10.8.0.0/16".parse().unwrap());
        host.apply_routes_with(&two, false, &fake).unwrap();
        fake.late_route_del.set(Some("10.8.0.0/16"));
        host.apply_routes_with(&one, false, &fake).unwrap_err();
        fake.late_route_del.set(None);
        host.apply_routes_with(&two, false, &fake).unwrap();
        assert_eq!(fake.kernel_entry("10.8.0.0/16"), Some("unicast"));
        fake.check(&host);
    }

    /// A `throw` route that did not go in on time can be in. The next apply adds it again, and it goes
    /// when nobody wants it any more.
    #[test]
    fn a_throw_that_goes_in_after_its_time_is_not_forgotten() {
        let lan = "192.168.1.0/24";
        let mut local = exit_routes();
        local.local_routes = vec![lan.parse().unwrap()];
        for stop in [false, true] {
            let fake = FakeIp::default();
            fake.policy.set(true);
            fake.late_throw.set(Some(lan));
            let mut host = LinuxHostNet::new();
            let error = host.apply_routes_with(&local, false, &fake).unwrap_err();
            assert!(error.routes_in_place() && error.should_retry(), "{error}");
            fake.late_throw.set(None);
            fake.take();
            host.apply_routes_with(&local, false, &fake).unwrap();
            assert_eq!(fake.take(), [format!("throw-add {lan}")]);
            host.apply_routes_with(&local, false, &fake).unwrap();
            assert!(fake.take().is_empty(), "it is known to be there");

            let mut host = LinuxHostNet::new();
            fake.late_throw.set(Some(lan));
            host.apply_routes_with(&local, false, &fake).unwrap_err();
            fake.late_throw.set(None);
            match stop {
                true => host.teardown_routes_with(&fake),
                false => host
                    .apply_routes_with(&exit_routes(), false, &fake)
                    .unwrap(),
            }
            assert_eq!(fake.kernel_entry(lan), None, "stop: {stop}");
        }
    }

    /// The rollback of a failed update puts a `throw` route back, and `ip` does not end in time. Then
    /// nobody knows which of the two routes is there.
    #[test]
    fn a_rollback_that_ends_too_late_is_not_trusted() {
        let lan = "192.168.1.0/24";
        let mut local = exit_routes();
        local.local_routes = vec![lan.parse().unwrap()];
        let mut tun = exit_routes();
        tun.routed.push(lan.parse().unwrap());
        for (next, want) in [
            (Some(&tun), Some("unicast")),
            (Some(&local), Some("throw")),
            (Some(&exit_routes()), None),
            (None, None),
        ] {
            let mut fake = FakeIp::default();
            fake.policy.set(true);
            let mut host = LinuxHostNet::new();
            host.apply_routes_with(&local, false, &fake).unwrap();
            fake.fail_route = Some("10.9.0.0/16");
            fake.late_throw.set(Some(lan));
            let mut fails = tun.clone();
            fails.routed.push("10.9.0.0/16".parse().unwrap());
            host.apply_routes_with(&fails, false, &fake).unwrap_err();
            assert_eq!(fake.kernel_entry(lan), Some("throw"));

            fake.fail_route = None;
            fake.late_throw.set(None);
            *fake.watch.borrow_mut() = Some((lan.to_owned(), false));
            match next {
                Some(next) => host.apply_routes_with(next, false, &fake).unwrap(),
                None => host.teardown_routes_with(&fake),
            }
            assert_eq!(fake.kernel_entry(lan), want, "{next:?}");
            let gap = fake.watch.borrow().as_ref().unwrap().1;
            assert_eq!(gap, want.is_none(), "a moment without a route: {next:?}");
            fake.check(&host);
        }
    }

    /// A `throw` route in doubt that nobody wants keeps its prefix out of the tunnel. While it cannot go,
    /// the apply says so and is tried again.
    #[test]
    fn a_throw_route_in_doubt_that_cannot_go_is_tried_again() {
        let lan = "192.168.1.0/24";
        let mut local = exit_routes();
        local.local_routes = vec![lan.parse().unwrap()];
        let mut fails = exit_routes();
        fails.routed.push(lan.parse().unwrap());
        fails.routed.push("10.9.0.0/16".parse().unwrap());
        let mut fake = FakeIp::default();
        fake.policy.set(true);
        let mut host = LinuxHostNet::new();
        host.apply_routes_with(&local, false, &fake).unwrap();
        fake.fail_route = Some("10.9.0.0/16");
        fake.late_throw.set(Some(lan));
        host.apply_routes_with(&fails, false, &fake).unwrap_err();

        fake.fail_route = None;
        fake.late_throw.set(None);
        fake.fail_throw_del = Some(lan);
        for _ in 0..2 {
            let error = host
                .apply_routes_with(&exit_routes(), false, &fake)
                .unwrap_err();
            assert!(error.routes_in_place() && error.should_retry(), "{error}");
            assert!(error.to_string().contains(lan), "{error}");
        }
        fake.fail_throw_del = None;
        host.apply_routes_with(&exit_routes(), false, &fake)
            .unwrap();
        assert_eq!(fake.kernel_entry(lan), None);
        fake.check(&host);
    }

    /// A failed update put a `throw` route over a TUN route, and the rollback puts the TUN route back.
    /// `ip` does not end in time. Then nobody knows which of the two is there. The same goes for a later
    /// rollback, which tries again after the first one was refused.
    #[test]
    fn a_tun_route_that_comes_back_too_late_is_not_trusted() {
        let lan = "192.168.1.0/24";
        let mut local = exit_routes();
        local.local_routes = vec![lan.parse().unwrap()];
        let mut tun = exit_routes();
        tun.routed.push(lan.parse().unwrap());
        let mut fails = local.clone();
        fails.routed.push("10.9.0.0/16".parse().unwrap());
        for refused_first in [false, true] {
            for (next, want) in [
                (Some(&tun), Some("unicast")),
                (Some(&local), Some("throw")),
                (Some(&exit_routes()), None),
                (None, None),
            ] {
                let mut fake = FakeIp::default();
                fake.policy.set(true);
                let mut host = LinuxHostNet::new();
                host.apply_routes_with(&tun, false, &fake).unwrap();
                fake.fail_route = Some("10.9.0.0/16");
                if refused_first {
                    fake.fail_routes.borrow_mut().push(lan);
                    host.apply_routes_with(&fails, false, &fake).unwrap_err();
                    assert_eq!(fake.kernel_entry(lan), Some("throw"));
                    fake.fail_routes.borrow_mut().clear();
                }
                fake.late_route.set(Some(lan));
                host.apply_routes_with(&fails, false, &fake).unwrap_err();
                assert_eq!(fake.kernel_entry(lan), Some("unicast"));

                fake.fail_route = None;
                fake.late_route.set(None);
                *fake.watch.borrow_mut() = Some((lan.to_owned(), false));
                match next {
                    Some(next) => host.apply_routes_with(next, false, &fake).unwrap(),
                    None => host.teardown_routes_with(&fake),
                }
                assert_eq!(fake.kernel_entry(lan), want, "{refused_first} {next:?}");
                let gap = fake.watch.borrow().as_ref().unwrap().1;
                assert_eq!(gap, want.is_none(), "a moment without a route: {next:?}");
                fake.check(&host);
            }
        }
    }

    /// A TUN route should replace a `throw` route. `ip` does not end in time and changes nothing. The
    /// `throw` route still keeps its prefix out of the tunnel, so it is not forgotten.
    #[test]
    fn a_throw_route_that_was_not_replaced_is_not_forgotten() {
        let lan = "192.168.1.0/24";
        let mut local = exit_routes();
        local.local_routes = vec![lan.parse().unwrap()];
        let mut best_effort = exit_routes();
        best_effort.lan_routes = vec![lan.parse().unwrap()];
        let mut required = exit_routes();
        required.routed.push(lan.parse().unwrap());
        for tun in [&best_effort, &required] {
            for (next, want) in [
                (Some(tun), Some("unicast")),
                (Some(&local), Some("throw")),
                (Some(&exit_routes()), None),
                (None, None),
            ] {
                let mut fake = FakeIp::default();
                fake.policy.set(true);
                let mut host = LinuxHostNet::new();
                host.apply_routes_with(&local, false, &fake).unwrap();
                fake.lost_route.set(Some(lan));
                // The rollback of a required route cannot put the `throw` route back.
                fake.fail_throw = Some(lan);
                let result = host.apply_routes_with(tun, false, &fake);
                assert_eq!(fake.kernel_entry(lan), Some("throw"));

                fake.lost_route.set(None);
                fake.fail_throw = None;
                match next {
                    Some(next) => host.apply_routes_with(next, false, &fake).unwrap(),
                    None => host.teardown_routes_with(&fake),
                }
                assert_eq!(fake.kernel_entry(lan), want, "{tun:?} {next:?}");
                fake.check(&host);
                let error = result.expect_err("the prefix can still be out of the tunnel");
                assert!(error.should_retry(), "{error}");
                assert_eq!(error.routes_in_place(), tun == &best_effort, "{error}");
            }
        }
    }

    /// `ip` adds a policy rule and does not end in time. The rollback takes that rule out too.
    #[test]
    fn a_policy_rule_that_goes_in_too_late_is_taken_out() {
        let mut both = routes(vec!["100.64.0.0/10".parse().unwrap()]);
        both.routed_v6 = vec!["fd7a:115c:a1e0::/48".parse().unwrap()];
        for family in ["-4", "-6"] {
            let mut fake = FakeIp {
                policy_v6: true,
                ..FakeIp::default()
            };
            fake.policy.set(true);
            let mut host = LinuxHostNet::new();
            if family == "-6" {
                host.apply_routes_with(&both, false, &fake).unwrap();
            }
            fake.late_rule_pref = Some("5250");
            fake.log.borrow_mut().clear();
            host.apply_routes_with(&both, family == "-6", &fake)
                .unwrap_err();
            let log = fake.log.borrow();
            let last = |verb: &str| {
                let rule = format!("{family} rule {verb} pref 5250");
                log.iter().rposition(|line| line.starts_with(&rule))
            };
            assert!(
                last("add").is_some() && last("del") > last("add"),
                "{log:?}"
            );
        }
    }

    /// IPv6 comes up on the interface while `ip` does not say whether there are IPv6 rules. Without an
    /// exit node, only the error makes somebody try again.
    #[test]
    fn ipv6_routes_that_stay_out_are_tried_again() {
        let net = "fd7a:115c:a1e0::/48";
        let mut tailnet = routes(vec!["100.64.0.0/10".parse().unwrap()]);
        tailnet.routed_v6 = vec![net.parse().unwrap()];
        for policy_v6 in [true, false] {
            let fake = FakeIp {
                policy_v6,
                ..FakeIp::default()
            };
            fake.policy.set(true);
            let mut host = LinuxHostNet::new();
            host.apply_routes_with(&tailnet, false, &fake).unwrap();
            fake.probe_hangs.set(true);
            let error = host.apply_routes_with(&tailnet, true, &fake).unwrap_err();
            assert!(error.routes_in_place() && error.should_retry(), "{error}");
            assert_eq!(fake.kernel_entry("100.64.0.0/10"), Some("unicast"));
            // The next tries fail in the same way, and the log does not say so again.
            let (guard, messages) = ts_test_util::log_messages();
            for _ in 0..2 {
                host.apply_routes_with(&tailnet, true, &fake).unwrap_err();
            }
            drop(guard);
            let messages = std::mem::take(&mut *messages.lock().unwrap());
            assert!(!messages.iter().any(|m| m.contains("IPv6 routes are not")));
            // A kernel without IPv6 rules is no error, as before.
            fake.probe_hangs.set(false);
            host.apply_routes_with(&tailnet, true, &fake).unwrap();
            assert_eq!(fake.kernel_entry(net), policy_v6.then_some("unicast"));
        }
    }

    /// Without the list, a stale address stays and the node's own can have the wrong prefix.
    #[test]
    fn a_list_of_addresses_that_comes_too_late_is_asked_for_again() {
        let fake = FakeIp {
            policy: true.into(),
            addrs: &["100.64.0.1/32", "100.64.0.99/32"],
            late_addrs: true.into(),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let routes = HostRoutes {
            self_v4: "100.64.0.1/32".parse().unwrap(),
            service_addrs: Some(vec![]),
            ..routes(vec![])
        };
        let error = host.apply_routes_with(&routes, false, &fake).unwrap_err();
        assert!(error.routes_in_place() && error.should_retry(), "{error}");
        fake.late_addrs.set(false);
        fake.take();
        host.apply_routes_with(&routes, false, &fake).unwrap();
        assert_eq!(fake.take(), ["addr-del tun0 100.64.0.99/32"]);
    }

    /// The node gets another IPv6 address, and the host refuses it while the list of addresses is still
    /// due. Then the address from before stays, and only the one of an earlier node goes.
    #[test]
    fn the_address_from_before_stays_while_the_new_one_is_refused() {
        let (old, new) = ("fd7a:115c:a1e0::1/128", "fd7a:115c:a1e0::2/128");
        let mut fake = FakeIp {
            policy: true.into(),
            policy_v6: true,
            addrs: &["100.64.0.1/32", "fd7a:115c:a1e0::1/128", "100.64.0.99/32"],
            late_addrs: true.into(),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut routes = HostRoutes {
            self_v4: "100.64.0.1/32".parse().unwrap(),
            self_v6: Some(old.parse().unwrap()),
            service_addrs: Some(vec![]),
            ..routes(vec![])
        };
        host.apply_routes_with(&routes, true, &fake).unwrap_err();
        fake.late_addrs.set(false);
        fake.fail_addr_add.set(true);
        fake.take();
        routes.self_v6 = Some(new.parse().unwrap());
        host.apply_routes_with(&routes, true, &fake).unwrap_err();
        let dels = |log: Vec<String>| -> Vec<String> {
            log.into_iter()
                .filter(|l| l.starts_with("addr-del"))
                .collect()
        };
        assert_eq!(dels(fake.take()), ["addr-del tun0 100.64.0.99/32"]);

        fake.fail_addr_add.set(false);
        fake.addrs = &["100.64.0.1/32", "fd7a:115c:a1e0::1/128"];
        host.apply_routes_with(&routes, true, &fake).unwrap();
        assert_eq!(dels(fake.take()), [format!("addr-del tun0 {old}")]);
    }

    /// A change that is cut off gives the host its own network back first.
    #[test]
    fn the_routes_of_an_exit_node_go_first() {
        let fake = FakeIp::default();
        fake.policy.set(true);
        let mut host = LinuxHostNet::new();
        let nets = ["198.51.100.0/24", "203.0.113.0/24", "0.0.0.0/0"];
        let all = routes(nets.map(|net| net.parse().unwrap()).to_vec());
        host.apply_routes_with(&all, false, &fake).unwrap();
        fake.take();
        let none = routes(vec![]);
        host.apply_routes_with(&none, false, &fake).unwrap();
        let log = fake.take();
        let deleted: Vec<_> = log.iter().filter(|c| c.starts_with("route-del")).collect();
        assert_eq!(deleted.len(), 4);
        for (call, net) in deleted.iter().zip(["0.0.0.0/1", "128.0.0.0/1"]) {
            assert_eq!(**call, format!("route-del tun0 {net} table 52"));
        }
    }

    #[test]
    fn a_stop_knows_what_it_leaves() {
        let mut fake = FakeIp::default();
        fake.policy.set(true);
        let mut host = LinuxHostNet::new();
        let nets = vec!["100.64.0.0/10".parse().unwrap()];
        host.apply_routes_with(&routes(nets), false, &fake).unwrap();
        fake.fail_rule_del_pref = Some("5270");
        fake.fail_route_del.set(Some("100.64.0.0/10"));
        host.teardown_routes_with(&fake);
        assert_eq!(host.left_behind(), ["policy rules", "routes"]);
        fake.fail_route_del.set(None);
        host.teardown_routes_with(&fake);
        assert_eq!(host.left_behind(), ["policy rules"]);
    }

    /// A TUN route should have replaced a `throw` route, but `ip` did not end in time and changed
    /// nothing. The stop cannot delete the TUN route. The next one can, and still takes out the `throw`.
    #[test]
    fn a_stop_that_fails_does_not_forget_a_route_in_doubt() {
        let lan = "192.168.1.0/24";
        let fake = FakeIp::default();
        fake.policy.set(true);
        let mut host = LinuxHostNet::new();
        let mut desired = exit_routes();
        desired.local_routes = vec![lan.parse().unwrap()];
        host.apply_routes_with(&desired, false, &fake).unwrap();
        std::mem::swap(&mut desired.local_routes, &mut desired.lan_routes);
        fake.lost_route.set(Some(lan));
        host.apply_routes_with(&desired, false, &fake).unwrap_err();
        assert_eq!(fake.kernel_entry(lan), Some("throw"));

        fake.fail_route_del.set(Some(lan));
        host.teardown_routes_with(&fake);
        assert!(host.left_behind().contains(&"routes"));
        fake.fail_route_del.set(None);
        host.teardown_routes_with(&fake);
        assert_eq!(fake.kernel_entry(lan), None);
    }

    /// A new router can use an interface of the same name, and the revert goes by the name.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_namespace_stays_claimed_until_the_dns_settings_are_out() {
        let claim = || imp::PolicyLease::bind(b"tailscale-rs.test.dns-before-lease");
        let fake = FakeIp {
            lease: Some(claim().unwrap()).into(),
            ..FakeIp::default()
        };
        fake.policy.set(true);
        let mut host = LinuxHostNet::new();
        host.apply_routes_with(&exit_routes(), false, &fake)
            .unwrap();
        host.apply_dns_with(&scoped_dns(), |_| Ok(())).unwrap();
        let mut reverts = 0;
        host.teardown_with(&fake, |host| {
            host.clear_dns(|argv| {
                assert_eq!(argv[0], "revert");
                assert!(claim().is_err(), "another router can start already");
                reverts += 1;
                Ok(())
            })
        });
        assert_eq!(reverts, 1);
        assert_eq!(host.left_behind(), [""; 0]);
        claim().unwrap();
    }

    /// If `/etc/resolv.conf` cannot go back, the message of the stop names it, and no other router can
    /// start before the node has tried. The next stop tries again.
    #[cfg(unix)]
    #[test]
    fn a_stop_names_the_dns_file_that_it_could_not_put_back() {
        #[cfg(target_os = "linux")]
        let claim = || imp::PolicyLease::bind(b"tailscale-rs.test.dns-file-before-lease");
        let fake = FakeIp {
            policy: true.into(),
            #[cfg(target_os = "linux")]
            lease: Some(claim().unwrap()).into(),
            ..FakeIp::default()
        };
        let root = std::env::temp_dir().join(format!("ts-stop-dns-{}", std::process::id()));
        let file = root.join("etc/resolv.conf");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(&file, "nameserver 192.0.2.1\n").unwrap();
        let end = || std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut backend = crate::linux_dns::Backend::direct_for_test(root.clone());
        let mut dns = scoped_dns();
        dns.match_domains = vec![crate::PRIMARY_RESOLVER_DOMAIN.into()];
        backend.set(&dns, end()).unwrap();
        let ours = std::fs::read_to_string(&file).unwrap();
        assert!(ours.contains("nameserver 100.100.100.100"), "{ours}");

        let mut host = LinuxHostNet::new();
        host.dns = Some(backend);
        host.apply_routes_with(&exit_routes(), false, &fake)
            .unwrap();
        // Another process changes the DNS settings and does not finish.
        let other = std::fs::File::open(root.join("etc")).unwrap();
        other.lock().unwrap();
        let mut closes = 0;
        host.teardown_with(&fake, |host| {
            closes += 1;
            let closed = host.close_dns(std::time::Instant::now());
            #[cfg(target_os = "linux")]
            assert!(claim().is_err(), "another router can start already");
            closed
        });
        assert_eq!(closes, 1);
        #[cfg(target_os = "linux")]
        drop(claim().unwrap());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), ours);
        let message = imp::stop_error(&host.left_behind()).unwrap();
        assert!(
            message.contains("DNS settings in /etc/resolv.conf"),
            "{message}"
        );

        drop(other);
        host.teardown_with(&fake, |host| host.close_dns(end()));
        assert_eq!(host.left_behind(), [""; 0]);
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(text, "nameserver 192.0.2.1\n");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A rule that stays can hold the UDP port open for another program, so the user has to see it.
    #[test]
    fn a_stop_names_the_open_port_if_firewall_rules_stay() {
        assert_eq!(imp::stop_error(&[]), None);
        let routes = imp::stop_error(&["policy rules", "routes"]).unwrap();
        assert!(routes.contains("policy rules, routes."), "{routes}");
        assert!(!routes.contains("UDP port"), "{routes}");
        let firewall = imp::stop_error(&["policy rules", "firewall rules"]).unwrap();
        assert!(firewall.contains("UDP port"), "{firewall}");
    }

    /// The same with what a stop really leaves.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_stop_names_the_open_port_of_an_earlier_process() {
        let fake = FakeIp {
            policy: true.into(),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut desired = exit_routes();
        desired.netfilter.mode = crate::NetfilterMode::On;
        host.apply_with_firewall(&desired, true, &fake, |firewall| {
            firewall.hangs_in_sweep_for_test(true);
            Ok(())
        })
        .unwrap_err();
        let error = imp::stop_error(&host.left_behind()).unwrap();
        for part in ["UDP port", "iptables -S ts-input", "nft -a list ruleset"] {
            assert!(error.contains(part), "{error}");
        }
    }

    /// The kernel has no IPv6 policy routing, which nobody tries again. What is left of the firewall
    /// rules is tried again all the same.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_firewall_that_is_not_done_is_tried_again_next_to_another_error() {
        let fake = FakeIp {
            policy: true.into(),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut desired = exit_routes();
        desired.netfilter.mode = crate::NetfilterMode::On;
        let mut apply = |hangs| {
            host.apply_with_firewall(&desired, true, &fake, |firewall| {
                firewall.hangs_in_sweep_for_test(hangs);
                Ok(())
            })
            .unwrap_err()
        };
        assert!(!apply(false).should_retry());
        let error = apply(true);
        assert!(error.should_retry() && error.routes_in_place(), "{error}");
        assert!(error.to_string().contains("IPv6 policy routing"), "{error}");
    }

    /// The route was gone already, so the delete fails, and `ip` hangs when it has to list it.
    #[test]
    fn a_delete_whose_lookup_hangs_is_in_doubt() {
        let argv = route_del_argv("tun0", &"10.0.0.0/8".parse().unwrap(), "52");
        let gone = |_: &[String]| Err(HostNetError::Route("No such process".into()));
        let error = delete_route(argv, gone, |_| Err(late())).unwrap_err();
        assert!(error.is_timeout(), "{error}");
    }

    /// An `ip` that hangs says nothing about the kernel. Without policy rules the traffic of the node
    /// itself could go into the tunnel.
    #[test]
    fn a_probe_that_hangs_is_tried_again() {
        let fake = FakeIp::default();
        fake.policy.set(true);
        fake.probe_hangs.set(true);
        let mut host = LinuxHostNet::new();
        let error = host
            .apply_routes_with(&exit_routes(), false, &fake)
            .unwrap_err();
        assert!(!error.routes_in_place(), "{error}");
        fake.probe_hangs.set(false);
        host.apply_routes_with(&exit_routes(), false, &fake)
            .unwrap();
        assert!(fake.take().contains(&ADD_RULES[0].to_owned()));
    }

    #[test]
    fn addresses_are_read_from_ip() {
        let listing = "\
7: tun0    inet 100.64.0.1/32 scope global tun0\\       valid_lft forever preferred_lft forever
7: tun0    inet 192.0.2.1 peer 192.0.2.2/32 scope global tun0\\       valid_lft forever
7: tun0    inet6 fd7a:115c:a1e0::1/128 scope global \\       valid_lft forever preferred_lft forever
";
        assert_eq!(
            imp::parse_addrs(listing),
            [
                "100.64.0.1/32".parse::<IpNet>().unwrap(),
                "fd7a:115c:a1e0::1/128".parse().unwrap()
            ]
        );
    }

    /// No address where the IPv6 routes stay out: IPv6 off on the TUN, or no IPv6 policy routing.
    #[test]
    fn no_ipv6_address_without_ipv6_routes() {
        for (usable, policy_v6) in [(false, true), (true, false)] {
            let fake = FakeIp {
                policy_v6,
                ..FakeIp::default()
            };
            fake.policy.set(true);
            // The exit node of `v6_node` is then for IPv4 only, which is an error if IPv6 is on.
            let result = LinuxHostNet::new().apply_routes_with(&v6_node("fd7a::1"), usable, &fake);
            assert!(result.map_or_else(|e| usable && e.routes_in_place(), |()| !usable));
            let log = fake.take();
            assert!(!log.iter().any(|c| c.starts_with("addr")), "{log:?}");
        }
    }

    /// A refused address is reported and tried again, and does not take the routes out. An address
    /// that cannot be deleted stays tracked.
    #[test]
    fn a_refused_ipv6_address_keeps_the_routes() {
        let fake = FakeIp {
            policy_v6: true,
            ..FakeIp::default()
        };
        fake.policy.set(true);
        fake.fail_addr_add.set(true);
        let mut host = LinuxHostNet::new();
        let one = v6_node("fd7a::1");
        let error = host.apply_routes_with(&one, true, &fake).unwrap_err();
        assert!(matches!(error, HostNetError::Address(_)), "{error}");
        assert!(error.routes_in_place());
        assert_eq!(fake.kernel_entry("::/1"), Some("unicast"));
        fake.take();

        fake.fail_addr_add.set(false);
        host.apply_routes_with(&one, true, &fake).unwrap();
        assert_eq!(fake.take(), ["addr-add tun0 fd7a::1/128"]);

        fake.fail_addr_del.set(true);
        let error = host
            .apply_routes_with(&exit_routes(), true, &fake)
            .unwrap_err();
        assert!(matches!(error, HostNetError::Address(_)), "{error}");
        fake.fail_addr_del.set(false);
        fake.take();
        host.apply_routes_with(&exit_routes(), true, &fake).unwrap();
        assert_eq!(fake.take(), ["addr-del tun0 fd7a::1/128"]);
    }

    #[test]
    fn addr_argv_exact() {
        let net: IpNet = "fd7a:115c:a1e0::1/128".parse().unwrap();
        assert_eq!(
            addr_replace_argv("tailscale0", &net).join(" "),
            "-6 addr replace fd7a:115c:a1e0::1/128 dev tailscale0"
        );
        assert_eq!(
            addr_del_argv("tailscale0", &net).join(" "),
            "-6 addr del fd7a:115c:a1e0::1/128 dev tailscale0"
        );
    }

    /// IPv6 enabled on the TUN after the first apply: the IPv6 rules join the IPv4 ones, which
    /// stay in place, and the IPv6 routes follow into table 52.
    #[test]
    fn ipv6_rules_are_added_when_ipv6_comes_up_later() {
        let fake = FakeIp {
            policy_v6: true,
            ..FakeIp::default()
        };
        fake.policy.set(true);
        let mut host = LinuxHostNet::new();
        host.apply_routes_with(&exit_routes(), false, &fake)
            .unwrap();
        let log = fake.take();
        assert!(!log.iter().any(|c| c.starts_with("-6") || c.contains("::")));

        host.apply_routes_with(&exit_routes(), true, &fake).unwrap();
        let log = fake.take();
        let mut want = vec!["probe -6".to_owned(), "inspect -6".to_owned()];
        want.extend(v6_rules("del"));
        want.extend(v6_rules("add"));
        want.push("route-add tun0 ::/1 table 52".to_owned());
        want.push("route-add tun0 8000::/1 table 52".to_owned());
        assert_eq!(log, want);

        // Steady state: nothing more to do.
        host.apply_routes_with(&exit_routes(), true, &fake).unwrap();
        assert!(fake.take().is_empty());

        fake.teardown(&mut host);
        let log = fake.take();
        for argv in v6_rules("del") {
            assert!(log.contains(&argv), "{log:?}");
        }
    }

    /// The same after a crash: the routes and the rules that the earlier run left for IPv6 stay, so that
    /// no traffic of the exit node goes around the tunnel. That is also so when the probe hangs or a rule
    /// cannot be added. The next apply tries again.
    #[test]
    fn late_ipv6_after_a_crash_keeps_the_rules_that_are_there() {
        let fake = |fail_rule_pref| {
            let fake = FakeIp {
                policy_v6: true,
                fail_rule_pref,
                table_dump: b"::/1 dev tun0 proto 82 metric 1024 pref medium\n\
                              8000::/1 dev tun0 proto 82 metric 1024 pref medium\n",
                ..FakeIp::default()
            };
            fake.policy.set(true);
            fake
        };
        for stops_after_failure in [false, true] {
            let mut host = LinuxHostNet::new();
            let v4 = FakeIp::default();
            v4.policy.set(true);
            host.apply_routes_with(&exit_routes(), false, &v4).unwrap();

            let failing = fake(Some("5250"));
            failing.probe_hangs.set(true);
            host.apply_routes_with(&exit_routes(), true, &failing)
                .unwrap_err();
            assert!(failing.take().is_empty());
            failing.probe_hangs.set(false);
            host.apply_routes_with(&exit_routes(), true, &failing)
                .unwrap_err();
            let log = failing.take();
            assert!(!log.iter().any(|call| call.contains("del")), "{log:?}");

            let works = fake(None);
            if !stops_after_failure {
                host.apply_routes_with(&exit_routes(), true, &works)
                    .unwrap();
                let mut want = vec!["inspect -6".to_owned()];
                want.extend(v6_rules("add"));
                assert_eq!(works.take(), want);
            }
            host.teardown_routes_with(&works);
            let log = works.take();
            let mut gone = v6_rules("del");
            gone.extend(["::/1", "8000::/1"].map(|net| format!("route-del tun0 {net} table 52")));
            for call in gone {
                assert!(log.contains(&call), "no {call} in: {log:?}");
            }
            assert_eq!(host.left_behind(), [""; 0]);
        }
    }

    /// The same in a start that fails. The IPv6 routes that it finds so late stay too, with their rules.
    #[test]
    fn late_ipv6_routes_of_a_crash_stay_when_the_start_fails() {
        let mut wanted = exit_routes();
        wanted.routed.push("10.8.0.0/16".parse().unwrap());
        let fake = |table_dump| FakeIp {
            policy: true.into(),
            policy_v6: true,
            fail_route: Some("10.8.0.0/16"),
            table_dump,
            ..FakeIp::default()
        };
        let v4 = fake(
            b"0.0.0.0/1 dev tun0 proto 82 scope link\n128.0.0.0/1 dev tun0 proto 82 scope link\n",
        );
        let v6 = fake(
            b"::/1 dev tun0 proto 82 metric 1024 pref medium\n\
              8000::/1 dev tun0 proto 82 metric 1024 pref medium\n",
        );
        let mut host = LinuxHostNet::new();
        crate::HostNet::address_was_there(&mut host);
        host.apply_routes_with(&wanted, false, &v4).unwrap_err();
        host.apply_routes_with(&wanted, true, &v6).unwrap_err();
        assert!(v6.take().contains(&"inspect -6".to_owned()));
        host.teardown_routes_with(&v6);
        assert_eq!(v6.take(), [""; 0]);
        assert_eq!(host.left_behind(), [""; 0]);
    }

    /// A start that fails before it has looked for the exit routes of a crashed run does not say that
    /// traffic goes around the exit node. They can be in, and then nothing leaves the host.
    #[test]
    fn a_start_that_has_not_looked_says_nothing_about_the_exit_node() {
        for (fail_claim, probe_hangs) in [(true, false), (false, true)] {
            let fake = FakeIp {
                policy: true.into(),
                fail_claim,
                probe_hangs: probe_hangs.into(),
                ..FakeIp::default()
            };
            let mut host = LinuxHostNet::new();
            let error = host.apply_routes_with(&exit_routes(), true, &fake);
            let error = error.unwrap_err().to_string();
            assert!(!error.contains("around"), "{error}");
        }
    }

    /// IPv6 comes up late, and its rules cannot go in. If a crashed run left IPv6 routes, or nobody can tell,
    /// an apply asks for another try, also for a node without any IPv6 route. The error says why, but not
    /// which way the traffic goes: the rules of that run can be there or not.
    ///
    /// If no route in the table goes to the TUN, that run left nothing. A node without an IPv6 route has
    /// nothing to wait for then, whatever else stops the rules.
    #[test]
    fn ipv6_leftovers_are_tried_again_without_an_ipv6_route() {
        let left: &[u8] = b"::/1 dev tun0 proto 82 metric 1024 pref medium\n\
                            8000::/1 dev tun0 proto 82 metric 1024 pref medium\n";
        let unmarked: &[u8] = b"2001:db8:7::/48 dev tun0 metric 1024 pref medium\n";
        let other: &[u8] = b"2001:db8::/32 dev lan0 metric 1024 pref medium\n";
        let mut v4_only = exit_routes();
        v4_only.routed_v6.clear();
        let stay = "IPv6 routes of an earlier run are still on the TUN interface";
        let unknown = "it is not known whether an earlier run left IPv6 routes";
        for (dump, fail_inspect, state, why) in [
            (left, false, Some(stay), "permission denied"),
            (unmarked, false, Some(unknown), "2001:db8:7::/48 dev tun0"),
            (b"", true, Some(unknown), "cannot inspect IPv6 table 52"),
            (other, false, None, ""),
        ] {
            for wanted in [&v4_only, &exit_routes()] {
                let mut host = LinuxHostNet::new();
                let ok = FakeIp {
                    policy_v6: true,
                    ..FakeIp::default()
                };
                ok.policy.set(true);
                host.apply_routes_with(wanted, false, &ok).unwrap();
                let failing = FakeIp {
                    policy_v6: true,
                    fail_rule_pref: Some("5250"),
                    fail_inspect,
                    table_dump: dump,
                    ..FakeIp::default()
                };
                failing.policy.set(true);
                for _ in 0..2 {
                    let result = host.apply_routes_with(wanted, true, &failing);
                    if state.is_none() && wanted.routed_v6.is_empty() {
                        result.unwrap();
                        continue;
                    }
                    let error = result.unwrap_err();
                    assert!(error.routes_in_place() && error.should_retry(), "{error}");
                    let error = error.to_string();
                    let Some(state) = state else {
                        assert!(error.contains("goes around the exit node"), "{error}");
                        continue;
                    };
                    for part in [state, why] {
                        assert!(error.contains(part), "no {part} in: {error}");
                    }
                    assert!(!error.contains("goes around"), "{error}");
                    assert!(!error.contains("does not go"), "{error}");
                }
                // The next try works. What the node does not want goes.
                let works = FakeIp {
                    policy_v6: true,
                    table_dump: left,
                    ..FakeIp::default()
                };
                works.policy.set(true);
                host.apply_routes_with(wanted, true, &works).unwrap();
                let gone = works
                    .take()
                    .contains(&"route-del tun0 ::/1 table 52".into());
                assert_eq!(gone, wanted.routed_v6.is_empty());
            }
        }
        // Without leftovers, a node without IPv6 routes has nothing to wait for.
        let mut host = LinuxHostNet::new();
        let failing = FakeIp {
            policy_v6: true,
            fail_rule_pref: Some("5250"),
            ..FakeIp::default()
        };
        failing.policy.set(true);
        host.apply_routes_with(
            &v4_only,
            false,
            &FakeIp {
                policy: true.into(),
                ..FakeIp::default()
            },
        )
        .unwrap();
        host.apply_routes_with(&v4_only, true, &failing).unwrap();
    }

    /// What the last look at table 52 said counts, not an earlier one. Only routes that are known to be there
    /// stay known, so that a stop takes them out.
    #[test]
    fn a_later_look_at_the_ipv6_table_can_say_that_it_is_not_known() {
        let left: &[u8] = b"::/1 dev tun0 proto 82 metric 1024 pref medium\n";
        let unmarked: &[u8] = b"2001:db8:7::/48 dev tun0 metric 1024 pref medium\n";
        let other: &[u8] = b"2001:db8::/32 dev lan0 metric 1024 pref medium\n";
        let mut v4_only = exit_routes();
        v4_only.routed_v6.clear();
        let fake = |dump, fail_inspect| {
            let fake = FakeIp {
                policy_v6: true,
                fail_rule_pref: Some("5250"),
                fail_inspect,
                table_dump: dump,
                ..FakeIp::default()
            };
            fake.policy.set(true);
            fake
        };
        let started = || {
            let mut host = LinuxHostNet::new();
            let ok = FakeIp::default();
            ok.policy.set(true);
            host.apply_routes_with(&v4_only, false, &ok).unwrap();
            host
        };
        for (dump, fail_inspect) in [(unmarked, false), (b"", true)] {
            let mut host = started();
            host.apply_routes_with(&v4_only, true, &fake(other, false))
                .unwrap();
            let error = host
                .apply_routes_with(&v4_only, true, &fake(dump, fail_inspect))
                .unwrap_err();
            assert!(error.should_retry(), "{error}");
            assert!(error.to_string().contains("it is not known"), "{error}");
            // And back.
            host.apply_routes_with(&v4_only, true, &fake(other, false))
                .unwrap();
        }
        let mut host = started();
        for fake in [fake(left, false), fake(b"", true)] {
            let error = host
                .apply_routes_with(&v4_only, true, &fake)
                .unwrap_err()
                .to_string();
            assert!(error.contains("are still on the TUN"), "{error}");
        }
        let stop = fake(b"", true);
        host.teardown_routes_with(&stop);
        assert!(
            stop.take()
                .contains(&"route-del tun0 ::/1 table 52".to_owned())
        );
    }

    /// A partial failure while adding late IPv6 rules rolls back only the IPv6 rules, keeps
    /// IPv4 untouched and IPv6 routes out, and retries on the next apply.
    #[test]
    fn late_ipv6_rule_failure_keeps_ipv4_and_retries() {
        let mut host = LinuxHostNet::new();
        let ok = FakeIp {
            policy_v6: true,
            ..FakeIp::default()
        };
        ok.policy.set(true);
        host.apply_routes_with(&exit_routes(), false, &ok).unwrap();
        ok.take();

        let failing = FakeIp {
            policy_v6: true,
            fail_rule_pref: Some("5250"),
            ..FakeIp::default()
        };
        failing.policy.set(true);
        // An exit node that is new is refused. IPv6 goes around one that is in use until the retry.
        for new_exit_node in [true, false] {
            let routes = HostRoutes {
                new_exit_node,
                ..exit_routes()
            };
            let error = host.apply_routes_with(&routes, true, &failing).unwrap_err();
            assert_eq!(error.routes_in_place(), !new_exit_node, "{error}");
            assert!(error.should_retry());
            assert!(!host.has_exit_routes_with(true));
        }
        let log = failing.take();
        assert!(
            !log.iter().any(|c| c.starts_with("-4") || c.contains("::")),
            "IPv4 rules must stay untouched and IPv6 routes must stay out: {log:?}"
        );
        assert!(
            log.contains(&"-6 rule del pref 5230 fwmark 0x80000/0xff0000 table default".to_owned())
        );
        assert!(
            log.contains(&"-6 rule del pref 5210 fwmark 0x80000/0xff0000 table main".to_owned())
        );

        // Next apply retries and installs IPv6 rules + routes without re-probing.
        host.apply_routes_with(&exit_routes(), true, &ok).unwrap();
        let log = ok.take();
        let mut want = vec!["inspect -6".to_owned()];
        want.extend(v6_rules("del"));
        want.extend(v6_rules("add"));
        want.push("route-add tun0 ::/1 table 52".to_owned());
        want.push("route-add tun0 8000::/1 table 52".to_owned());
        assert_eq!(log, want);
    }

    /// A route update that fails keeps the LAN exceptions that went with the previous routes:
    /// the new throws are withdrawn and the old ones are never touched.
    #[test]
    fn failed_route_update_keeps_previous_lan_exceptions() {
        let fake = FakeIp {
            fail_route: Some("10.9.0.0/16"),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut desired = exit_routes();
        desired.local_routes = vec!["192.168.1.0/24".parse().unwrap()];
        fake.apply(&mut host, &desired, true).unwrap();
        fake.take();

        desired.local_routes = vec!["192.168.2.0/24".parse().unwrap()];
        desired.routed.push("10.9.0.0/16".parse().unwrap());
        assert!(fake.apply(&mut host, &desired, true).is_err());
        let log = fake.take();
        assert_eq!(
            log,
            [
                "throw-add 192.168.2.0/24",
                "route-add tun0 10.9.0.0/16 table 52",
                "throw-del 192.168.2.0/24",
            ]
        );
    }

    /// When a new required route has the same prefix as an existing throw route, `route replace`
    /// overwrites that throw in table 52. If a later required route fails, rollback deletes the
    /// TUN route and must restore the overwritten throw route.
    #[test]
    fn failed_route_update_restores_overwritten_throw_route() {
        let fake = FakeIp {
            fail_route: Some("10.9.0.0/16"),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut desired = exit_routes();
        desired.local_routes = vec!["192.168.1.0/24".parse().unwrap()];
        fake.apply(&mut host, &desired, true).unwrap();
        fake.take();

        desired.routed.push("192.168.1.0/24".parse().unwrap());
        desired.routed.push("10.9.0.0/16".parse().unwrap());
        assert!(fake.apply(&mut host, &desired, true).is_err());
        let log = fake.take();
        assert_eq!(
            log,
            [
                "route-add tun0 192.168.1.0/24 table 52",
                "route-add tun0 10.9.0.0/16 table 52",
                "throw-add 192.168.1.0/24",
            ]
        );
    }

    /// If rollback cannot restore a displaced committed throw over the newly added TUN route, the
    /// TUN route stays tracked in table 52 and the throw is forgotten. Once the transient throw
    /// error clears, the next apply that wants the LAN exception adds the throw again and forgets
    /// the overwritten TUN route even if `route-del` fails (`RouteCleanup`).
    #[test]
    fn failed_rollback_over_an_overwritten_throw_restores_it_later() {
        let mut fake = FakeIp {
            fail_route: Some("10.9.0.0/16"),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut desired = exit_routes();
        desired.local_routes = vec!["192.168.1.0/24".parse().unwrap()];
        let lan_only = desired.clone();
        fake.apply(&mut host, &desired, true).unwrap();
        fake.take();

        fake.fail_throw = Some("192.168.1.0/24");
        desired.routed.push("192.168.1.0/24".parse().unwrap());
        desired.routed.push("10.9.0.0/16".parse().unwrap());
        assert!(fake.apply(&mut host, &desired, true).is_err());
        assert_eq!(
            fake.take(),
            [
                "route-add tun0 192.168.1.0/24 table 52",
                "route-add tun0 10.9.0.0/16 table 52",
                "throw-add 192.168.1.0/24",
            ]
        );
        assert_eq!(fake.kernel_entry("192.168.1.0/24"), Some("unicast"));

        // A route cleanup failure after `throw-add` already replaced the TUN route in table 52
        // keeps the throw and stops tracking the overwritten TUN route, so a later switch back
        // to TUN re-adds it instead of deleting the throw and leaving table 52 empty.
        fake.fail_throw = None;
        fake.fail_route_del.set(Some("192.168.1.0/24"));
        assert!(matches!(
            fake.apply(&mut host, &lan_only, true),
            Err(HostNetError::RouteCleanup(_))
        ));
        assert_eq!(
            fake.take(),
            [
                "throw-add 192.168.1.0/24",
                "route-del tun0 192.168.1.0/24 table 52",
            ]
        );

        fake.fail_route_del.set(None);
        fake.apply(&mut host, &lan_only, true).unwrap();
        assert!(fake.take().is_empty());

        let mut back_to_tun = exit_routes();
        back_to_tun.lan_routes = vec!["192.168.1.0/24".parse().unwrap()];
        fake.apply(&mut host, &back_to_tun, true).unwrap();
        assert_eq!(fake.take(), ["route-add tun0 192.168.1.0/24 table 52"]);
    }

    /// When rollback cannot put a tracked TUN route back over a new throw, the throw stays in
    /// table 52 and the TUN route is forgotten so a later apply that wants it adds it again.
    #[test]
    fn failed_tun_restore_on_rollback_keeps_throw_and_readds_tun_later() {
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        let mut tun_lan = exit_routes();
        tun_lan.lan_routes = vec!["192.168.1.0/24".parse().unwrap()];
        fake.apply(&mut host, &tun_lan, true).unwrap();
        fake.take();

        // Fail both the new required route and the rollback restore of the overwritten TUN route.
        *fake.fail_routes.borrow_mut() = vec!["10.9.0.0/16", "192.168.1.0/24"];
        let mut next_fail = exit_routes();
        next_fail.local_routes = vec!["192.168.1.0/24".parse().unwrap()];
        next_fail.routed.push("10.9.0.0/16".parse().unwrap());
        assert!(fake.apply(&mut host, &next_fail, true).is_err());
        assert_eq!(
            fake.take(),
            [
                "throw-add 192.168.1.0/24",
                "route-add tun0 10.9.0.0/16 table 52",
                "route-add tun0 192.168.1.0/24 table 52",
            ]
        );

        // Once the failure clears, switching back to the TUN route re-adds it over the kept throw.
        fake.fail_routes.borrow_mut().clear();
        fake.apply(&mut host, &tun_lan, true).unwrap();
        assert_eq!(fake.take(), ["route-add tun0 192.168.1.0/24 table 52"]);
    }

    /// If a failed initial apply leaves a TUN route tracked (failed rollback delete) and a second
    /// failed initial apply installs and tears down a throw over it, the TUN route is forgotten so
    /// a later apply re-adds it.
    #[test]
    fn failed_initial_apply_teardown_forgets_tun_route_overwritten_by_throw() {
        let fake = FakeIp {
            fail_route: Some("10.9.0.0/16"),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        fake.fail_route_del.set(Some("192.168.1.0/24"));

        let mut first = HostRoutes {
            if_name: "tun0".to_owned(),
            routed: vec![
                "192.168.1.0/24".parse().unwrap(),
                "10.9.0.0/16".parse().unwrap(),
            ],
            ..HostRoutes::default()
        };
        assert!(fake.apply(&mut host, &first, true).is_err());
        fake.take();

        // Rules were torn down, so the second apply is still an initial apply (`added_rules`).
        let second = HostRoutes {
            if_name: "tun0".to_owned(),
            routed: vec!["10.9.0.0/16".parse().unwrap()],
            local_routes: vec!["192.168.1.0/24".parse().unwrap()],
            ..HostRoutes::default()
        };
        assert!(fake.apply(&mut host, &second, true).is_err());
        let log = fake.take();
        assert!(
            log.contains(&"throw-add 192.168.1.0/24".to_owned()),
            "{log:?}"
        );
        assert!(
            log.contains(&"throw-del 192.168.1.0/24".to_owned()),
            "{log:?}"
        );

        // Third apply wants 192.168.1.0/24 back as a TUN route and must actually add it.
        first.routed.retain(|n| n.to_string() != "10.9.0.0/16");
        fake.apply(&mut host, &first, true).unwrap();
        let log = fake.take();
        assert!(
            log.contains(&"route-add tun0 192.168.1.0/24 table 52".to_owned()),
            "{log:?}"
        );
    }

    /// A prefix in both the TUN set and `local_routes` is only ever a TUN route, as in Go's end
    /// state (router_linux.go:470-480: LocalRoutes throws first, then Routes with
    /// `RouteReplace`, :1208-1212,1229-1233). No throw goes in for it, repeated applies change
    /// nothing (Go's `cidrDiff` keeps both sets stable), and teardown deletes exactly the TUN
    /// route.
    #[test]
    fn prefix_in_tun_and_local_routes_stays_a_tun_route() {
        let p = "192.168.1.0/24";
        for lan in [true, false] {
            let fake = FakeIp::default();
            let mut host = LinuxHostNet::new();
            let mut both = exit_routes();
            if lan {
                both.lan_routes = vec![p.parse().unwrap()];
            } else {
                both.routed.push(p.parse().unwrap());
            }
            both.local_routes = vec![p.parse().unwrap()];
            fake.apply(&mut host, &both, true).unwrap();
            let log = fake.take();
            assert!(
                log.contains(&format!("route-add tun0 {p} table 52")),
                "{log:?}"
            );
            assert!(!log.iter().any(|c| c.starts_with("throw")), "{log:?}");

            // Repeated identical applies never flip the prefix to a throw.
            for _ in 0..3 {
                fake.apply(&mut host, &both, true).unwrap();
                assert!(fake.take().is_empty());
                assert!(fake.kernel().contains(&format!("{p} unicast")));
            }

            fake.teardown(&mut host);
            let log = fake.take();
            assert!(
                log.contains(&format!("route-del tun0 {p} table 52")),
                "{log:?}"
            );
            assert!(!log.iter().any(|c| c.starts_with("throw")), "{log:?}");
            assert!(fake.kernel().is_empty(), "{:?}", fake.kernel());
        }
    }

    /// The reverse moves of an overlapping prefix: leaving the TUN set while staying in
    /// `local_routes` puts the throw in before the TUN route goes, with no moment without a
    /// route; leaving `local_routes` while staying in the TUN set changes nothing.
    #[test]
    fn overlapping_prefix_moves_without_a_route_gap() {
        let p = "192.168.1.0/24";
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        let mut both = exit_routes();
        both.lan_routes = vec![p.parse().unwrap()];
        both.local_routes = vec![p.parse().unwrap()];
        let mut local_only = exit_routes();
        local_only.local_routes = vec![p.parse().unwrap()];
        let mut tun_only = exit_routes();
        tun_only.lan_routes = vec![p.parse().unwrap()];
        fake.apply(&mut host, &both, true).unwrap();
        fake.take();

        *fake.watch.borrow_mut() = Some((p.to_owned(), false));
        fake.apply(&mut host, &local_only, true).unwrap();
        assert_eq!(
            fake.take(),
            [
                format!("throw-add {p}"),
                format!("route-del tun0 {p} table 52"),
            ]
        );
        assert_eq!(fake.kernel_entry(p), Some("throw"));

        fake.apply(&mut host, &both, true).unwrap();
        assert_eq!(fake.take(), [format!("route-add tun0 {p} table 52")]);
        assert_eq!(fake.kernel_entry(p), Some("unicast"));

        fake.apply(&mut host, &tun_only, true).unwrap();
        assert!(fake.take().is_empty());
        assert_eq!(fake.watch.borrow().as_ref().map(|w| w.1), Some(false));

        fake.teardown(&mut host);
        assert!(fake.kernel().is_empty(), "{:?}", fake.kernel());
    }

    /// A failed initial apply whose throw teardown fails leaves the throw tracked. A retry that
    /// adds the same prefix as a required TUN route `route replace`s that throw; when the retry
    /// fails too and its rollback cannot delete the TUN route, the TUN route stays tracked (it
    /// is what table 52 holds) and the replaced throw is forgotten, so teardown deletes the TUN
    /// route instead of leaking it.
    #[test]
    fn failed_initial_retry_over_a_stale_throw_keeps_the_tun_route_tracked() {
        let p = "192.168.1.0/24";
        let fake = FakeIp {
            fail_route: Some("10.9.0.0/16"),
            fail_throw_del: Some("192.168.1.0/24"),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut first = exit_routes();
        first.local_routes = vec![p.parse().unwrap()];
        first.routed.push("10.9.0.0/16".parse().unwrap());
        assert!(fake.apply(&mut host, &first, true).is_err());
        assert_eq!(host.tracked().1, [p.parse::<IpNet>().unwrap()]);
        fake.take();

        fake.fail_route_del.set(Some(p));
        let mut retry = exit_routes();
        retry.routed.push(p.parse().unwrap());
        retry.routed.push("10.9.0.0/16".parse().unwrap());
        assert!(fake.apply(&mut host, &retry, true).is_err());
        let log = fake.take();
        assert!(
            log.contains(&format!("route-add tun0 {p} table 52")),
            "{log:?}"
        );
        assert_eq!(
            host.tracked(),
            (&[p.parse::<IpNet>().unwrap()][..], &[][..])
        );
        assert_eq!(fake.kernel_entry(p), Some("unicast"));

        fake.fail_route_del.set(None);
        fake.teardown(&mut host);
        let log = fake.take();
        assert!(
            log.contains(&format!("route-del tun0 {p} table 52")),
            "{log:?}"
        );
        assert!(fake.kernel().is_empty(), "{:?}", fake.kernel());
    }

    /// The tracked TUN and throw sets match table 52 and stay disjoint after every kind of
    /// apply: success, a failed required add with rollback, a failed delete (`RouteCleanup`), a
    /// failed TUN restore, and a rejected interface change. Teardown then removes every route
    /// we installed.
    #[test]
    fn route_sets_match_table_52_after_every_outcome() {
        let p = "192.168.1.0/24";
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        let mut tun_lan = exit_routes();
        tun_lan.lan_routes = vec![p.parse().unwrap()];
        let mut local = exit_routes();
        local.local_routes = vec![p.parse().unwrap()];
        let mut local_fail = local.clone();
        local_fail.routed.push("10.9.0.0/16".parse().unwrap());
        let mut tun_fail = tun_lan.clone();
        tun_fail.routed.push("10.9.0.0/16".parse().unwrap());

        // Success, and a successful TUN -> throw -> TUN switch without a gap.
        fake.apply(&mut host, &tun_lan, true).unwrap();
        *fake.watch.borrow_mut() = Some((p.to_owned(), false));
        fake.apply(&mut host, &local, true).unwrap();
        fake.apply(&mut host, &tun_lan, true).unwrap();
        assert_eq!(fake.watch.borrow_mut().take().map(|w| w.1), Some(false));

        // Failed required add: rollback in both directions.
        fake.fail_routes.borrow_mut().push("10.9.0.0/16");
        assert!(fake.apply(&mut host, &local_fail, true).is_err());
        assert_eq!(fake.kernel_entry(p), Some("unicast"));
        fake.fail_routes.borrow_mut().clear();
        fake.apply(&mut host, &local, true).unwrap();
        fake.fail_routes.borrow_mut().push("10.9.0.0/16");
        assert!(fake.apply(&mut host, &tun_fail, true).is_err());
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        fake.fail_routes.borrow_mut().clear();

        // RouteCleanup: the TUN route delete fails after the throw replaced it.
        fake.apply(&mut host, &tun_lan, true).unwrap();
        fake.fail_route_del.set(Some(p));
        assert!(matches!(
            fake.apply(&mut host, &local, true),
            Err(HostNetError::RouteCleanup(_))
        ));
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        fake.fail_route_del.set(None);

        // Failed TUN restore on rollback keeps the throw.
        fake.apply(&mut host, &tun_lan, true).unwrap();
        *fake.fail_routes.borrow_mut() = vec!["10.9.0.0/16", "192.168.1.0/24"];
        assert!(fake.apply(&mut host, &local_fail, true).is_err());
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        fake.fail_routes.borrow_mut().clear();

        // Interface change rejected before any change.
        let mut tun1 = local.clone();
        tun1.if_name = "tun1".to_owned();
        fake.take();
        assert!(fake.apply(&mut host, &tun1, true).is_err());
        assert!(fake.take().is_empty());

        fake.apply(&mut host, &tun_lan, true).unwrap();
        fake.teardown(&mut host);
        assert!(fake.kernel().is_empty(), "{:?}", fake.kernel());
        assert_eq!(host.tracked(), (&[][..], &[][..]));
    }

    /// A TUN route that replaced a throw stays the only route for the prefix even when the
    /// throw delete fails, so a later switch back to the LAN exception adds the throw again
    /// before the TUN route goes.
    #[test]
    fn failed_throw_delete_after_tun_replace_readds_throw_later() {
        let fake = FakeIp {
            fail_throw_del: Some("192.168.1.0/24"),
            ..FakeIp::default()
        };
        let mut host = LinuxHostNet::new();
        let mut lan_local = exit_routes();
        lan_local.local_routes = vec!["192.168.1.0/24".parse().unwrap()];
        fake.apply(&mut host, &lan_local, true).unwrap();
        fake.take();

        let mut lan_tun = exit_routes();
        lan_tun.lan_routes = vec!["192.168.1.0/24".parse().unwrap()];
        fake.apply(&mut host, &lan_tun, true).unwrap();
        assert_eq!(fake.take(), ["route-add tun0 192.168.1.0/24 table 52"]);

        fake.apply(&mut host, &lan_local, true).unwrap();
        assert_eq!(
            fake.take(),
            [
                "throw-add 192.168.1.0/24",
                "route-del tun0 192.168.1.0/24 table 52",
            ]
        );
    }

    /// When a TUN route overwrites a tracked committed throw and a later required add fails,
    /// rollback replaces TUN P with throw P atomically. If that restore fails, TUN P stays
    /// installed and tracked in table 52 and the throw stays retryable on the next update instead
    /// of being permanently refused (Go retries every missing LocalRoute in `cidrDiff`,
    /// router_linux.go:470-474,1882-1892).
    #[test]
    fn failed_rollback_throw_restore_is_retried_on_next_apply() {
        let p = "192.168.1.0/24";
        let mut fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        let mut lan_local = exit_routes();
        lan_local.local_routes = vec![p.parse().unwrap()];
        fake.apply(&mut host, &lan_local, true).unwrap();
        fake.take();

        // Required add of 10.9.0.0/16 fails after TUN P replaced throw P; atomic rollback fails to
        // restore throw P, so TUN P stays in table 52 and tracked rather than leaving a gap.
        fake.fail_route = Some("10.9.0.0/16");
        fake.fail_throw = Some(p);
        let mut failing_tun = exit_routes();
        failing_tun.routed.push(p.parse().unwrap());
        failing_tun.routed.push("10.9.0.0/16".parse().unwrap());
        assert!(fake.apply(&mut host, &failing_tun, true).is_err());
        assert_eq!(fake.kernel_entry(p), Some("unicast"));
        fake.take();

        // Once the transient throw error clears, the next apply wanting P as a local exception
        // must retry adding the throw rather than treating it as permanently refused.
        fake.fail_route = None;
        fake.fail_throw = None;
        fake.apply(&mut host, &lan_local, true).unwrap();
        assert_eq!(
            fake.take(),
            [
                format!("throw-add {p}"),
                format!("route-del tun0 {p} table 52"),
            ]
        );
        assert_eq!(fake.kernel_entry(p), Some("throw"));

        // Because rollback restores committed throw P via `throw-add` (`route replace`) without
        // deleting TUN P first, a `route-del` failure on P does not block restoring the throw.
        fake.fail_route = Some("10.9.0.0/16");
        fake.fail_route_del.set(Some(p));
        assert!(fake.apply(&mut host, &failing_tun, true).is_err());
        let log = fake.take();
        assert!(
            log.contains(&format!("throw-add {p}")),
            "atomic rollback must restore committed throw P without route-del: {log:?}"
        );
        assert_eq!(fake.kernel_entry(p), Some("throw"));
    }

    /// A displaced throw whose rollback restore failed must stay retryable across multiple
    /// applies while the exception remains desired, without changing ordinary best-effort LAN
    /// refusal caching. Once the throw is installed or a successful apply no longer needs it, the
    /// restoration obligation clears.
    #[test]
    fn failed_rollback_throw_restore_retries_across_multiple_applies() {
        let p = "192.168.1.0/24";
        let mut fake = FakeIp::default();
        let mut host = LinuxHostNet::new();

        let mut lan_local = exit_routes();
        lan_local.local_routes = vec![p.parse().unwrap()];
        fake.apply(&mut host, &lan_local, true).unwrap();
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        fake.take();

        // Displace throw P with a required TUN route, then fail a later required add while
        // throw-add P fails so atomic rollback keeps TUN P tracked and leaves P pending.
        fake.fail_route = Some("10.9.0.0/16");
        fake.fail_throw = Some(p);
        let mut failing_tun = exit_routes();
        failing_tun.routed.push(p.parse().unwrap());
        failing_tun.routed.push("10.9.0.0/16".parse().unwrap());
        assert!(fake.apply(&mut host, &failing_tun, true).is_err());
        assert_eq!(fake.kernel_entry(p), Some("unicast"));
        fake.take();

        // Next apply wants P while throw-add P still fails. Required routes succeed, so the apply
        // returns Ok(()): P's throw-add is retried and fails again, and the leftover TUN P is
        // removed.
        fake.fail_route = None;
        fake.apply(&mut host, &lan_local, true).unwrap();
        assert_eq!(
            fake.take(),
            [
                format!("throw-add {p}"),
                format!("route-del tun0 {p} table 52"),
            ]
        );
        assert_eq!(fake.kernel_entry(p), None);

        // Once the transient throw error clears, an identical apply must still retry and restore P.
        fake.fail_throw = None;
        fake.apply(&mut host, &lan_local, true).unwrap();
        assert_eq!(fake.take(), [format!("throw-add {p}")]);
        assert_eq!(fake.kernel_entry(p), Some("throw"));

        // Trigger another failed rollback restore for P, then run a successful apply that no
        // longer needs P. That clears P's restoration obligation.
        fake.fail_route = Some("10.9.0.0/16");
        fake.fail_throw = Some(p);
        assert!(fake.apply(&mut host, &failing_tun, true).is_err());
        assert_eq!(fake.kernel_entry(p), Some("unicast"));
        fake.take();

        fake.fail_route = None;
        fake.apply(&mut host, &exit_routes(), true).unwrap();
        fake.take();

        // Re-adding P now when throw-add fails is an ordinary best-effort refusal, not a rollback
        // restore, so it is cached and not retried on an identical apply even after errors clear.
        fake.apply(&mut host, &lan_local, true).unwrap();
        assert_eq!(fake.take(), [format!("throw-add {p}")]);
        assert_eq!(fake.kernel_entry(p), None);

        fake.fail_throw = None;
        fake.apply(&mut host, &lan_local, true).unwrap();
        assert!(
            fake.take().is_empty(),
            "ordinary refusal after obligation cleared must not retry while desired"
        );
        assert_eq!(fake.kernel_entry(p), None);
        fake.teardown(&mut host);
    }

    /// When a pending rollback throw restore succeeds at the start of a later apply, an unrelated
    /// required TUN add failure must keep that restored throw (it belongs to the previous
    /// configuration) while still discarding genuinely new throws.
    #[test]
    fn restored_pending_throw_survives_unrelated_required_add_failure() {
        let p = "192.168.1.0/24";
        let q = "192.168.2.0/24";
        let mut fake = FakeIp::default();
        let mut host = LinuxHostNet::new();

        let mut lan_local = exit_routes();
        lan_local.local_routes = vec![p.parse().unwrap()];
        fake.apply(&mut host, &lan_local, true).unwrap();
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        fake.take();

        // Displace throw P with a required TUN route, then fail an unrelated required add while
        // throw-add P fails so atomic rollback keeps TUN P tracked and leaves P pending.
        fake.fail_route = Some("10.9.0.0/16");
        fake.fail_throw = Some(p);
        let mut failing_displace = exit_routes();
        failing_displace.routed.push(p.parse().unwrap());
        failing_displace.routed.push("10.9.0.0/16".parse().unwrap());
        assert!(fake.apply(&mut host, &failing_displace, true).is_err());
        assert_eq!(fake.kernel_entry(p), Some("unicast"));
        fake.take();

        // Throw-add P now succeeds, while the unrelated required TUN add still fails. Include a
        // genuinely new throw Q to verify rollback keeps restored P and discards Q.
        fake.fail_throw = None;
        let mut retry_with_new_throw = exit_routes();
        retry_with_new_throw.local_routes = vec![p.parse().unwrap(), q.parse().unwrap()];
        retry_with_new_throw
            .routed
            .push("10.9.0.0/16".parse().unwrap());
        assert!(fake.apply(&mut host, &retry_with_new_throw, true).is_err());
        assert_eq!(
            fake.kernel_entry(p),
            Some("throw"),
            "restored pending throw P must survive rollback of an unrelated required TUN add"
        );
        assert_eq!(
            fake.kernel_entry(q),
            None,
            "genuinely new throw Q must still be discarded on rollback"
        );
        let (tracked_tun, tracked_throw) = host.tracked();
        assert!(!tracked_tun.contains(&p.parse().unwrap()));
        assert!(tracked_throw.contains(&p.parse().unwrap()));
        assert!(!tracked_throw.contains(&q.parse().unwrap()));
        fake.teardown(&mut host);
    }

    /// When a required TUN add displaces a LAN throw for P and atomic rollback's `throw-add` fails
    /// so TUN P survives rollback, P's restoration obligation must still be recorded in
    /// `pending_throw_restores` so a later transient throw-add failure does not permanently cache
    /// P as refused.
    #[test]
    fn displaced_throw_stays_retryable_when_rollback_keeps_surviving_tun_route() {
        let p = "192.168.1.0/24";
        let mut fake = FakeIp::default();
        let mut host = LinuxHostNet::new();

        let mut lan_local = exit_routes();
        lan_local.local_routes = vec![p.parse().unwrap()];
        fake.apply(&mut host, &lan_local, true).unwrap();
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        fake.take();

        // Displace throw P with a required TUN route, fail an unrelated required add, and fail
        // atomic rollback's throw-add so TUN P survives rollback.
        fake.fail_route = Some("10.9.0.0/16");
        fake.fail_throw = Some(p);
        let mut failing_displace = exit_routes();
        failing_displace.routed.push(p.parse().unwrap());
        failing_displace.routed.push("10.9.0.0/16".parse().unwrap());
        assert!(fake.apply(&mut host, &failing_displace, true).is_err());
        let log = fake.take();
        assert!(
            !log.contains(&format!("route-del tun0 {p} table 52")),
            "atomic rollback must not delete TUN P before restoring throw: {log:?}"
        );
        assert_eq!(fake.kernel_entry(p), Some("unicast"));
        let (tracked_tun, tracked_throw) = host.tracked();
        assert!(tracked_tun.contains(&p.parse().unwrap()));
        assert!(!tracked_throw.contains(&p.parse().unwrap()));

        // Next apply wants P as a LAN exception again: TUN P deletes cleanly, while throw-add P
        // still fails transiently.
        fake.fail_route = None;
        fake.apply(&mut host, &lan_local, true).unwrap();
        assert_eq!(fake.kernel_entry(p), None);
        fake.take();

        // Once the transient throw error clears, an identical apply must still retry and restore P.
        fake.fail_throw = None;
        fake.apply(&mut host, &lan_local, true).unwrap();
        assert_eq!(fake.take(), [format!("throw-add {p}")]);
        assert_eq!(
            fake.kernel_entry(p),
            Some("throw"),
            "displaced throw P must remain retryable after rollback kept its TUN route"
        );
        let (tracked_tun, tracked_throw) = host.tracked();
        assert!(!tracked_tun.contains(&p.parse().unwrap()));
        assert!(tracked_throw.contains(&p.parse().unwrap()));
        fake.teardown(&mut host);
    }

    /// When a stale throw route is NOT replaced by a TUN route and its delete fails, `apply`
    /// returns `RouteCleanup` so router health surfaces the stale exception (Go joins
    /// LocalRoutes and Routes errors, router_linux.go:470-480,1901-1918). When both a TUN delete
    /// and a throw delete fail, both errors are combined. When a required TUN add fails, that
    /// original add error is preserved over any throw cleanup error.
    #[test]
    fn failed_stale_throw_delete_returns_or_combines_route_cleanup() {
        let p = "192.168.1.0/24";
        let q = "192.168.2.0/24";
        let r = "10.8.0.0/16";
        let mut fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        let mut initial = exit_routes();
        initial.local_routes = vec![p.parse().unwrap()];
        initial.routed.push(r.parse().unwrap());
        fake.apply(&mut host, &initial, true).unwrap();
        fake.take();

        // Stale throw P fails to delete while TUN routes succeed -> RouteCleanup returned.
        fake.fail_throw_del = Some(p);
        let mut swap_lan = exit_routes();
        swap_lan.local_routes = vec![q.parse().unwrap()];
        swap_lan.routed.push(r.parse().unwrap());
        let err = fake.apply(&mut host, &swap_lan, true).unwrap_err();
        assert!(
            matches!(&err, HostNetError::RouteCleanup(msg) if msg.contains(p)),
            "expected RouteCleanup for {p}, got {err:?}"
        );
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        assert_eq!(fake.kernel_entry(q), Some("throw"));

        // Both a stale TUN route R and stale throw P fail to delete -> combined RouteCleanup.
        fake.fail_route_del.set(Some(r));
        let mut drop_r = exit_routes();
        drop_r.local_routes = vec![q.parse().unwrap()];
        let err = fake.apply(&mut host, &drop_r, true).unwrap_err();
        assert!(
            matches!(&err, HostNetError::RouteCleanup(msg) if msg.contains(r) && msg.contains(p)),
            "expected combined RouteCleanup for {r} and {p}, got {err:?}"
        );

        // Required TUN add fails AND stale throw delete fails -> preserve the required-add error.
        fake.fail_route_del.set(None);
        fake.fail_route = Some("10.9.0.0/16");
        let mut fail_req = drop_r.clone();
        fail_req.routed.push("10.9.0.0/16".parse().unwrap());
        fail_req
            .local_routes
            .push("192.168.3.0/24".parse().unwrap());
        fake.fail_throw_del = Some("192.168.3.0/24");
        let err = fake.apply(&mut host, &fail_req, true).unwrap_err();
        assert!(
            matches!(&err, HostNetError::Route(msg) if msg.contains("no such device")),
            "expected original required-add Route error, got {err:?}"
        );

        // Once throw delete error clears, stale throw P is removed and apply succeeds.
        fake.fail_route = None;
        fake.fail_throw_del = None;
        fake.apply(&mut host, &drop_r, true).unwrap();
        assert_eq!(fake.kernel_entry(p), None);
        assert_eq!(fake.kernel_entry(q), Some("throw"));
    }

    /// A new throw Q whose rollback delete failed must not be treated as part of the last applied
    /// configuration on a subsequent failed update: once deletion succeeds, rollback must remove Q
    /// while preserving throws that belong to the last applied configuration.
    #[test]
    fn failed_rollback_throw_delete_is_not_preserved_as_previous_config() {
        let p = "192.168.1.0/24";
        let q = "192.168.2.0/24";
        let mut fake = FakeIp::default();
        let mut host = LinuxHostNet::new();

        // Last applied configuration has throw P.
        let mut applied = exit_routes();
        applied.local_routes = vec![p.parse().unwrap()];
        fake.apply(&mut host, &applied, true).unwrap();
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        fake.take();

        // Next update adds throw Q and fails an unrelated required TUN add; rollback tries to
        // delete Q, but throw-del Q fails, leaving Q tracked in installed throws.
        fake.fail_route = Some("10.9.0.0/16");
        fake.fail_throw_del = Some(q);
        let mut fail_with_q = applied.clone();
        fail_with_q.local_routes.push(q.parse().unwrap());
        fail_with_q.routed.push("10.9.0.0/16".parse().unwrap());
        assert!(fake.apply(&mut host, &fail_with_q, true).is_err());
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        assert_eq!(fake.kernel_entry(q), Some("throw"));
        fake.take();

        // Throw deletion can now succeed. The next update omits Q and still fails the required
        // TUN add: rollback must retry deleting Q instead of preserving it, while keeping P.
        fake.fail_throw_del = None;
        let mut fail_without_q = applied.clone();
        fail_without_q.routed.push("10.9.0.0/16".parse().unwrap());
        assert!(fake.apply(&mut host, &fail_without_q, true).is_err());
        assert_eq!(
            fake.kernel_entry(p),
            Some("throw"),
            "last-applied throw P must stay preserved on rollback"
        );
        assert_eq!(
            fake.kernel_entry(q),
            None,
            "leftover throw Q from a failed rollback must be deleted once deletion succeeds"
        );
        let (_, tracked_throw) = host.tracked();
        assert!(tracked_throw.contains(&p.parse().unwrap()));
        assert!(!tracked_throw.contains(&q.parse().unwrap()));
        fake.teardown(&mut host);
    }

    /// A fallback throw kept because rollback could not restore its displaced TUN route must
    /// survive subsequent failed applies (while unrelated throws left by a failed rollback delete
    /// are still removed), keep retrying the TUN restore, and only disappear once the TUN route
    /// is restored or an apply commits a new configuration for that prefix.
    #[test]
    fn fallback_throw_survives_second_failed_apply_and_retries_tun_restore() {
        let p = "192.168.1.0/24";
        let q = "192.168.2.0/24";
        let r = "10.9.0.0/16";
        let mut fake = FakeIp::default();
        let mut host = LinuxHostNet::new();

        // Live exit configuration with TUN route P.
        let mut initial = exit_routes();
        initial.lan_routes = vec![p.parse().unwrap()];
        fake.apply(&mut host, &initial, true).unwrap();
        assert_eq!(fake.kernel_entry(p), Some("unicast"));
        fake.take();

        // Update #1 replaces TUN P with throw P, adds unrelated throw Q, and fails required add R.
        // Restoring TUN P also fails (so throw P stays as a fallback) and deleting throw Q fails.
        *fake.fail_routes.borrow_mut() = vec![r, p];
        fake.fail_throw_del = Some(q);
        let mut fail_with_p_q = exit_routes();
        fail_with_p_q.local_routes = vec![p.parse().unwrap(), q.parse().unwrap()];
        fail_with_p_q.routed.push(r.parse().unwrap());
        assert!(fake.apply(&mut host, &fail_with_p_q, true).is_err());
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        assert_eq!(fake.kernel_entry(q), Some("throw"));
        fake.take();

        // Update #2: throw-del Q can now succeed, while restoring TUN P and adding R still fail.
        // Rollback must preserve fallback throw P and delete unrelated leftover throw Q.
        fake.fail_throw_del = None;
        let mut fail_with_p = exit_routes();
        fail_with_p.local_routes = vec![p.parse().unwrap()];
        fail_with_p.routed.push(r.parse().unwrap());
        assert!(fake.apply(&mut host, &fail_with_p, true).is_err());
        assert_eq!(
            fake.kernel_entry(p),
            Some("throw"),
            "fallback throw P must stay installed across a second failed apply"
        );
        assert_eq!(
            fake.kernel_entry(q),
            None,
            "unrelated leftover throw Q must still be deleted"
        );
        let (tracked_tun, tracked_throw) = host.tracked();
        assert!(!tracked_tun.contains(&p.parse().unwrap()));
        assert!(tracked_throw.contains(&p.parse().unwrap()));
        assert!(!tracked_throw.contains(&q.parse().unwrap()));
        fake.take();

        // Update #3: restoring TUN P can now succeed while R still fails.
        // Rollback must retry and restore TUN P over fallback throw P.
        *fake.fail_routes.borrow_mut() = vec![r];
        assert!(fake.apply(&mut host, &fail_with_p, true).is_err());
        assert_eq!(
            fake.kernel_entry(p),
            Some("unicast"),
            "rollback must restore displaced TUN route P once route-add succeeds"
        );
        let (tracked_tun, tracked_throw) = host.tracked();
        assert!(tracked_tun.contains(&p.parse().unwrap()));
        assert!(!tracked_throw.contains(&p.parse().unwrap()));
        fake.take();

        // Re-enter fallback state for P, then commit a new configuration that drops P:
        // the fallback throw must be removed.
        *fake.fail_routes.borrow_mut() = vec![r, p];
        assert!(fake.apply(&mut host, &fail_with_p, true).is_err());
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        fake.fail_routes.borrow_mut().clear();
        let drop_p = exit_routes();
        fake.apply(&mut host, &drop_p, true).unwrap();
        assert_eq!(
            fake.kernel_entry(p),
            None,
            "committing a new configuration without P must remove the fallback throw"
        );
        let (tracked_tun, tracked_throw) = host.tracked();
        assert!(!tracked_tun.contains(&p.parse().unwrap()));
        assert!(!tracked_throw.contains(&p.parse().unwrap()));

        fake.teardown(&mut host);
    }

    /// Once an apply commits a configuration without a fallback throw's prefix, the fallback is
    /// forgotten: a later failed apply must not restore the displaced TUN route, because the
    /// committed configuration no longer routes that prefix.
    #[test]
    fn committed_apply_forgets_fallback_throw_before_later_rollback() {
        let p = "192.168.1.0/24";
        let r = "10.9.0.0/16";
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();

        // Live exit configuration with TUN route P.
        let mut initial = exit_routes();
        initial.lan_routes = vec![p.parse().unwrap()];
        fake.apply(&mut host, &initial, true).unwrap();
        fake.take();

        // A failed update leaves throw P as the fallback for the TUN route it displaced.
        *fake.fail_routes.borrow_mut() = vec![r, p];
        let mut fail_with_p = exit_routes();
        fail_with_p.local_routes = vec![p.parse().unwrap()];
        fail_with_p.routed.push(r.parse().unwrap());
        assert!(fake.apply(&mut host, &fail_with_p, true).is_err());
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        fake.take();

        // A committed configuration without P removes the fallback throw.
        fake.fail_routes.borrow_mut().clear();
        fake.apply(&mut host, &exit_routes(), true).unwrap();
        assert_eq!(fake.kernel_entry(p), None);
        fake.take();

        // A later failed update must roll back to that committed configuration, with no route
        // for P in table 52.
        *fake.fail_routes.borrow_mut() = vec![r];
        let mut fail_r = exit_routes();
        fail_r.routed.push(r.parse().unwrap());
        assert!(fake.apply(&mut host, &fail_r, true).is_err());
        assert_eq!(
            fake.kernel_entry(p),
            None,
            "rollback must not restore a TUN route the committed configuration dropped"
        );
        let (tracked_tun, tracked_throw) = host.tracked();
        assert!(!tracked_tun.contains(&p.parse().unwrap()));
        assert!(!tracked_throw.contains(&p.parse().unwrap()));

        fake.teardown(&mut host);
    }

    /// When a retry adds a required TUN route P over its fallback throw and a later required add R
    /// fails, rollback must undo this call's TUN addition without leaving table 52 empty for P,
    /// even if both a later TUN restore and throw add fail.
    #[test]
    fn rollback_of_fallback_tun_add_keeps_table_52_route_when_restore_and_throw_add_fail() {
        let p = "192.168.1.0/24";
        let r = "10.9.0.0/16";
        let mut fake = FakeIp::default();
        let mut host = LinuxHostNet::new();

        // Live exit configuration with TUN route P.
        let mut initial = exit_routes();
        initial.lan_routes = vec![p.parse().unwrap()];
        fake.apply(&mut host, &initial, true).unwrap();
        assert_eq!(fake.kernel_entry(p), Some("unicast"));
        fake.take();

        // Failed update leaves throw P as the fallback for the displaced TUN route.
        *fake.fail_routes.borrow_mut() = vec![r, p];
        let mut fail_with_p = exit_routes();
        fail_with_p.local_routes = vec![p.parse().unwrap()];
        fail_with_p.routed.push(r.parse().unwrap());
        assert!(fake.apply(&mut host, &fail_with_p, true).is_err());
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        fake.take();

        // Retry #1 lists P as a required TUN route followed by R: P's add succeeds (replacing the
        // fallback throw), R fails, and any second route_add for P fails. Rollback must undo this
        // call's TUN addition by restoring the fallback throw without any gap in table 52.
        *fake.watch.borrow_mut() = Some((p.to_owned(), false));
        *fake.allow_route_once.borrow_mut() = vec![p];
        let mut retry_p_r = exit_routes();
        retry_p_r.routed.push(p.parse().unwrap());
        retry_p_r.routed.push(r.parse().unwrap());
        assert!(fake.apply(&mut host, &retry_p_r, true).is_err());
        assert_eq!(
            fake.kernel_entry(p),
            Some("throw"),
            "rollback must undo this call's TUN addition and keep fallback throw P in table 52"
        );
        assert!(
            !fake.watch.borrow().as_ref().unwrap().1,
            "table 52 must never have a gap for P during rollback"
        );
        let (tracked_tun, tracked_throw) = host.tracked();
        assert!(!tracked_tun.contains(&p.parse().unwrap()));
        assert!(tracked_throw.contains(&p.parse().unwrap()));
        fake.take();

        // Retry #2: same scenario, except throw_add for P also fails during rollback. Table 52
        // must still hold a route for P (never None), matching the tracked sets.
        *fake.watch.borrow_mut() = Some((p.to_owned(), false));
        *fake.allow_route_once.borrow_mut() = vec![p];
        fake.fail_throw = Some(p);
        assert!(fake.apply(&mut host, &retry_p_r, true).is_err());
        assert!(
            fake.kernel_entry(p).is_some(),
            "P must still have a route in table 52 when rollback restore and throw-add both fail"
        );
        assert!(
            !fake.watch.borrow().as_ref().unwrap().1,
            "table 52 must never lose P"
        );

        fake.fail_throw = None;
        fake.fail_routes.borrow_mut().clear();
        fake.teardown(&mut host);
    }

    /// Rollback of a newly added TUN route that displaced a committed LAN throw replaces it
    /// atomically via `throw-add` (`route replace`) without deleting TUN P first, so table 52
    /// never loses a specific route for P. If `throw-add` fails, TUN P stays installed and
    /// tracked while P's throw restoration stays pending for the next apply. Plain new TUN
    /// additions still use the delete path.
    #[test]
    fn rollback_of_displaced_committed_throw_replaces_atomically_and_keeps_tun_on_failure() {
        let p = "192.168.1.0/24";
        let s = "10.8.0.0/16";
        let r = "10.9.0.0/16";
        let mut fake = FakeIp::default();
        let mut host = LinuxHostNet::new();

        let mut lan_local = exit_routes();
        lan_local.local_routes = vec![p.parse().unwrap()];
        fake.apply(&mut host, &lan_local, true).unwrap();
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        fake.take();

        // Case 1: throw-add succeeds during rollback -> atomic replace (no route-del for P),
        // no gap in table 52, while plain new TUN route S is still deleted via route-del.
        *fake.watch.borrow_mut() = Some((p.to_owned(), false));
        fake.fail_route = Some(r);
        let mut failing_tun = exit_routes();
        failing_tun.routed.push(p.parse().unwrap());
        failing_tun.routed.push(s.parse().unwrap());
        failing_tun.routed.push(r.parse().unwrap());
        assert!(fake.apply(&mut host, &failing_tun, true).is_err());
        let log = fake.take();
        assert!(
            !log.contains(&format!("route-del tun0 {p} table 52")),
            "displaced committed throw P must be restored atomically without route-del: {log:?}"
        );
        assert!(
            log.contains(&format!("route-del tun0 {s} table 52")),
            "plain new TUN addition S must keep the delete path: {log:?}"
        );
        assert!(
            !fake.watch.borrow().as_ref().unwrap().1,
            "table 52 must never have a gap for committed throw P during rollback"
        );
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        assert_eq!(fake.kernel_entry(s), None);

        // Case 2: throw-add fails during rollback -> TUN P stays in table 52 and tracked (never
        // falling through to the exit default), while S is still deleted and P stays pending.
        *fake.watch.borrow_mut() = Some((p.to_owned(), false));
        fake.fail_throw = Some(p);
        assert!(fake.apply(&mut host, &failing_tun, true).is_err());
        let log = fake.take();
        assert!(
            !log.contains(&format!("route-del tun0 {p} table 52")),
            "failed atomic restore must not delete TUN P: {log:?}"
        );
        assert!(
            log.contains(&format!("route-del tun0 {s} table 52")),
            "plain new TUN addition S must still be deleted: {log:?}"
        );
        assert!(
            !fake.watch.borrow().as_ref().unwrap().1,
            "table 52 must never have a gap for P when rollback throw-add fails"
        );
        assert_eq!(fake.kernel_entry(p), Some("unicast"));
        assert_eq!(fake.kernel_entry(s), None);
        let (tracked_tun, tracked_throw) = host.tracked();
        assert!(tracked_tun.contains(&p.parse().unwrap()));
        assert!(!tracked_throw.contains(&p.parse().unwrap()));

        // Once the transient throw error clears, the next apply wanting P as a local exception
        // restores the throw atomically and drops TUN P tracking.
        fake.fail_route = None;
        fake.fail_throw = None;
        fake.apply(&mut host, &lan_local, true).unwrap();
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        let (tracked_tun, tracked_throw) = host.tracked();
        assert!(!tracked_tun.contains(&p.parse().unwrap()));
        assert!(tracked_throw.contains(&p.parse().unwrap()));
        fake.teardown(&mut host);
    }

    /// A committed apply that lists a fallback-throw prefix P in `lan_routes` whose best-effort
    /// TUN add fails must keep P's fallback throw in table 52 and keep retrying P on subsequent
    /// identical applies (never skipping P through the refusal cache) until the TUN route succeeds.
    #[test]
    fn committed_apply_keeps_fallback_throw_and_retries_refused_lan_route() {
        let p = "192.168.1.0/24";
        let r = "10.9.0.0/16";
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();

        // Live exit configuration with LAN TUN route P.
        let mut initial = exit_routes();
        initial.lan_routes = vec![p.parse().unwrap()];
        fake.apply(&mut host, &initial, true).unwrap();
        assert_eq!(fake.kernel_entry(p), Some("unicast"));
        fake.take();

        // Failed update replaces TUN P with throw P and fails both R and restoring TUN P.
        *fake.fail_routes.borrow_mut() = vec![r, p];
        let mut fail_with_p = exit_routes();
        fail_with_p.local_routes = vec![p.parse().unwrap()];
        fail_with_p.routed.push(r.parse().unwrap());
        assert!(fake.apply(&mut host, &fail_with_p, true).is_err());
        assert_eq!(fake.kernel_entry(p), Some("throw"));
        fake.take();

        // Committed apply wants P in `lan_routes`, but P's best-effort TUN add still fails.
        // The apply commits the required routes, yet P must keep its fallback throw.
        *fake.fail_routes.borrow_mut() = vec![p];
        fake.apply(&mut host, &initial, true).unwrap();
        assert_eq!(
            fake.kernel_entry(p),
            Some("throw"),
            "refused best-effort LAN route P must keep its fallback throw on committed apply"
        );
        let (tracked_tun, tracked_throw) = host.tracked();
        assert!(!tracked_tun.contains(&p.parse().unwrap()));
        assert!(tracked_throw.contains(&p.parse().unwrap()));
        fake.take();

        // A later identical apply once P's route-add succeeds must retry P (not skip it via the
        // refusal cache) and restore TUN route P over the fallback throw.
        fake.fail_routes.borrow_mut().clear();
        fake.apply(&mut host, &initial, true).unwrap();
        assert_eq!(
            fake.kernel_entry(p),
            Some("unicast"),
            "identical apply must retry fallback prefix P and restore its TUN route"
        );
        let (tracked_tun, tracked_throw) = host.tracked();
        assert!(tracked_tun.contains(&p.parse().unwrap()));
        assert!(!tracked_throw.contains(&p.parse().unwrap()));

        fake.teardown(&mut host);
    }

    /// Changing the interface name while routes are installed is rejected before touching throw
    /// routes or rolling back onto the rejected interface.
    #[test]
    fn interface_change_with_local_routes_is_rejected_before_touching_throws() {
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        let mut tun0 = exit_routes();
        tun0.lan_routes = vec!["192.168.1.0/24".parse().unwrap()];
        fake.apply(&mut host, &tun0, true).unwrap();
        fake.take();

        let mut tun1 = exit_routes();
        tun1.if_name = "tun1".to_owned();
        tun1.local_routes = vec!["192.168.1.0/24".parse().unwrap()];
        assert!(fake.apply(&mut host, &tun1, true).is_err());
        assert!(fake.take().is_empty());
    }

    /// Without policy routing a LAN route goes in `main`, where `replace` would overwrite the
    /// uplink's connected route. It is added without replacing, so a clash leaves the subnet
    /// local and the apply still succeeds.
    #[test]
    fn lan_routes_in_main_do_not_replace_the_connected_route() {
        let fake = FakeIp {
            fail_route: Some("192.168.1.0/24"),
            ..FakeIp::default()
        };
        let mut desired = exit_routes();
        desired.lan_routes = vec!["192.168.1.0/24".parse().unwrap()];
        let mut host = LinuxHostNet::new();
        fake.apply(&mut host, &desired, false).unwrap();
        let log = fake.take();
        assert!(log.contains(&"route-add-new tun0 192.168.1.0/24 table main".to_owned()));
        assert!(log.contains(&"route-add tun0 0.0.0.0/1 table main".to_owned()));

        // In table 52 nothing else lives there, so replace stays.
        let fake = FakeIp::default();
        let mut host = LinuxHostNet::new();
        fake.apply(&mut host, &desired, true).unwrap();
        assert!(
            fake.take()
                .contains(&"route-add tun0 192.168.1.0/24 table 52".to_owned())
        );
    }

    /// iproute2 exits 2 or 254 for any netlink error; only `ENOENT` means the rule is gone.
    #[test]
    fn rule_delete_failure_counts_as_gone_only_for_enoent() {
        let gone = "RTNETLINK answers: No such file or directory";
        assert!(imp::rule_already_gone(Some(2), gone));
        assert!(imp::rule_already_gone(Some(254), gone));
        assert!(!imp::rule_already_gone(
            Some(2),
            "RTNETLINK answers: Operation not permitted"
        ));
        assert!(!imp::rule_already_gone(Some(254), ""));
        assert!(!imp::rule_already_gone(Some(1), gone));
        assert!(!imp::rule_already_gone(None, gone));
    }

    #[test]
    fn route_add_argv_exact() {
        let net: IpNet = "192.168.1.0/24".parse().unwrap();
        assert_eq!(
            route_add_argv("tailscale0", &net, "main"),
            [
                "-4",
                "route",
                "add",
                "192.168.1.0/24",
                "dev",
                "tailscale0",
                "table",
                "main",
                "proto",
                "82"
            ]
        );
    }

    #[test]
    fn throw_argvs_exact() {
        let net: IpNet = "192.168.1.0/24".parse().unwrap();
        assert_eq!(
            throw_replace_argv(&net),
            [
                "-4",
                "route",
                "replace",
                "throw",
                "192.168.1.0/24",
                "table",
                "52",
                "proto",
                "82"
            ]
        );
        let net6: IpNet = "2001:db8::/64".parse().unwrap();
        assert_eq!(
            throw_del_argv(&net6),
            [
                "-6",
                "route",
                "del",
                "throw",
                "2001:db8::/64",
                "table",
                "52",
                "proto",
                "82"
            ]
        );
    }

    /// The route went in, but its program did not end in time. In `main` each later try then answers
    /// "File exists", and the log does not say each time that the route may be missing.
    #[test]
    fn a_lan_route_in_doubt_is_logged_once() {
        let lan: IpNet = "192.168.1.0/24".parse().unwrap();
        let mut installed = InstalledRoutes::default();
        let (_guard, messages) = ts_test_util::log_messages();
        for late in [true, false, false] {
            let add = |_: &str, _: &IpNet| match late {
                true => Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into()),
                false => Err(HostNetError::Route("File exists".into())),
            };
            let result = installed.apply_sets("tun0", &[], &[lan], add, |_, _| Ok(()));
            // An answer ends the tries, also this one.
            assert_eq!(result.is_err_and(|e| e.should_retry()), late);
            assert_eq!(installed.installed(), [lan]);
        }
        let messages = messages.lock().unwrap();
        let missing = |m: &&String| m.contains("a LAN route may be missing");
        assert_eq!(messages.iter().filter(missing).count(), 1, "{messages:?}");
    }

    /// macOS answers `EEXIST` for an interface route over an on-link LAN subnet. A refused
    /// LAN route must not fail the apply or roll back the required routes, and is not retried
    /// while it stays desired (Go router_userspace_bsd.go:177-195, router_linux.go:1254-1263).
    #[test]
    fn refused_lan_route_is_skipped_without_failing_the_apply() {
        let lan: IpNet = "192.168.1.0/24".parse().unwrap();
        let mut desired = exit_routes();
        desired.lan_routes = vec!["192.168.1.0/24".parse().unwrap()];
        let mut installed = InstalledRoutes::default();
        let mut added = Vec::new();
        installed
            .apply(
                &desired,
                false,
                |_, net| {
                    added.push(*net);
                    if *net == lan {
                        return Err(HostNetError::Route("File exists".into()));
                    }
                    Ok(())
                },
                |_, _| panic!("nothing to delete"),
            )
            .unwrap();
        assert_eq!(added.last(), Some(&lan));
        assert_eq!(
            installed.prefixes.len(),
            2,
            "the split default stays installed"
        );
        assert!(
            !installed.prefixes.contains(&lan),
            "a refused route is not ours to delete"
        );

        installed
            .apply(
                &desired,
                false,
                |_, net| panic!("{net} must not be retried"),
                |_, _| panic!("nothing to delete"),
            )
            .unwrap();

        // Once the subnet leaves the desired set and returns, it is tried again.
        desired.lan_routes.clear();
        installed
            .apply(
                &desired,
                false,
                |_, _| unreachable!(),
                |_, _| unreachable!(),
            )
            .unwrap();
        desired.lan_routes = vec!["192.168.1.0/24".parse().unwrap()];
        let mut retried = Vec::new();
        installed
            .apply(
                &desired,
                false,
                |_, net| {
                    retried.push(*net);
                    Ok(())
                },
                |_, _| unreachable!(),
            )
            .unwrap();
        assert_eq!(retried, [lan]);

        // A required route that fails still fails the apply.
        let mut fresh = InstalledRoutes::default();
        assert!(
            fresh
                .apply(
                    &desired,
                    false,
                    |_, net| {
                        if net.prefix_len() == 1 {
                            return Err(HostNetError::Route("File exists".into()));
                        }
                        Ok(())
                    },
                    |_, _| Ok(()),
                )
                .is_err()
        );
    }

    #[test]
    fn resolvectl_dns_argv_exact() {
        let ns = [[100, 100, 100, 100], [8, 8, 8, 8]].map(IpAddr::from);
        assert_eq!(
            resolvectl_dns_argv("tailscale0", &ns),
            vec!["dns", "tailscale0", "100.100.100.100", "8.8.8.8"]
        );
    }

    #[test]
    fn resolvectl_domain_argv_exact() {
        let search = ["ts.net".to_owned(), "example.com".to_owned()];
        let routing = ["corp.example".to_owned(), "ts.net".to_owned()];
        assert_eq!(
            resolvectl_domain_argv("tailscale0", &search, &routing),
            vec![
                "domain",
                "tailscale0",
                "ts.net",
                "example.com",
                "~corp.example"
            ]
        );
    }

    #[test]
    fn resolvectl_revert_argv_exact() {
        assert_eq!(
            resolvectl_revert_argv("tailscale0"),
            vec!["revert", "tailscale0"]
        );
    }

    /// Every `ip` call of an update or a stop hangs once, in each way that a caller cannot tell apart. The
    /// model is the host: its routes, policy rules and addresses.
    mod hanging {
        use std::{
            cell::{Cell, RefCell},
            collections::{BTreeMap, BTreeSet},
        };

        use super::*;

        /// Which calls do not end in time, counted from 1, and whether the kernel does their work.
        #[derive(Clone, Copy, Debug)]
        enum Hang {
            /// One call, and nothing changed.
            Lost(usize),
            /// One call, and the change is in.
            Late(usize),
            /// This call and all later ones, as when `ip` has used up its time.
            AllLost(usize),
            AllLate(usize),
            /// The change of the first one is in, those of the later ones are not.
            LateThenLost(usize),
            /// The same, but only the next one hangs too.
            LateAndLost(usize),
        }

        const HANGS: [fn(usize) -> Hang; 6] = [
            Hang::Lost,
            Hang::Late,
            Hang::AllLost,
            Hang::AllLate,
            Hang::LateThenLost,
            Hang::LateAndLost,
        ];

        impl Hang {
            /// Whether call `n` hangs, and then whether its change is in.
            fn at(self, n: usize) -> Option<bool> {
                match self {
                    Self::Lost(k) => (n == k).then_some(false),
                    Self::Late(k) => (n == k).then_some(true),
                    Self::AllLost(k) => (n >= k).then_some(false),
                    Self::AllLate(k) => (n >= k).then_some(true),
                    Self::LateThenLost(k) => (n >= k).then_some(n == k),
                    Self::LateAndLost(k) => (n == k || n == k + 1).then_some(n == k),
                }
            }
        }

        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        struct State {
            /// By table and prefix: a prefix has one route in a table.
            routes: BTreeMap<(String, IpNet), &'static str>,
            rules: BTreeSet<String>,
            addrs: BTreeSet<IpNet>,
        }

        /// The host as `ip` sees it.
        struct Model {
            state: RefCell<State>,
            policy: bool,
            policy_v6: bool,
            calls: Cell<usize>,
            hang: Cell<Option<Hang>>,
            /// Nobody could read table `main`.
            main_unread: Cell<bool>,
        }

        impl Model {
            fn call<T: Default>(
                &self,
                work: impl FnOnce(&mut State) -> Result<T, HostNetError>,
            ) -> Result<T, HostNetError> {
                let n = self.calls.get() + 1;
                self.calls.set(n);
                let hangs = self.hang.get().and_then(|hang| hang.at(n));
                match hangs {
                    None => work(&mut self.state.borrow_mut()),
                    Some(works) => {
                        if works {
                            drop(work(&mut self.state.borrow_mut()));
                        }
                        Err(super::late())
                    }
                }
            }

            fn stale(state: &State, family: Family) -> imp::Leftovers {
                let v6 = family == Family::V6;
                let mut left = imp::Leftovers::default();
                for ((table, net), kind) in &state.routes {
                    if table == "52" && net.addr().is_ipv6() == v6 {
                        match *kind {
                            "throw" => left.throws.push(*net),
                            _ => left.tun.push(*net),
                        }
                    }
                }
                left
            }
        }

        impl imp::IpOps for Model {
            fn policy_routing(&self, family: Family) -> Result<bool, HostNetError> {
                let has = match family {
                    Family::V4 => self.policy,
                    Family::V6 => self.policy_v6,
                };
                self.call(|_| Ok(has))
            }

            fn claim(
                &self,
                families: &[Family],
                if_name: &str,
            ) -> Result<(imp::PolicyLease, imp::Leftovers), HostNetError> {
                let mut left = imp::Leftovers::default();
                for &family in families {
                    let found = self.inspect(family, if_name)?;
                    left.throws.extend(found.throws);
                    left.tun.extend(found.tun);
                }
                Ok((imp::PolicyLease::fake(), left))
            }

            fn inspect(&self, family: Family, _: &str) -> Result<imp::Leftovers, imp::Refused> {
                Ok(self.call(|s| Ok(Self::stale(s, family)))?)
            }

            fn main_routes(
                &self,
                family: Family,
                _: &str,
            ) -> Result<imp::MainRoutes, HostNetError> {
                self.call(|s| {
                    let routes = s.routes.iter().filter(|((table, net), kind)| {
                        table == "main"
                            && **kind == "tun"
                            && net.addr().is_ipv6() == (family == Family::V6)
                    });
                    Ok(imp::MainRoutes {
                        own: routes.map(|((_, net), _)| *net).collect(),
                        ..Default::default()
                    })
                })
                .inspect_err(|_| self.main_unread.set(true))
            }

            fn route_add_new(&self, _: &str, net: &IpNet, table: &str) -> Result<(), HostNetError> {
                self.call(|s| match s.routes.contains_key(&(table.to_owned(), *net)) {
                    true => Err(HostNetError::Route("File exists".into())),
                    false => {
                        s.routes.insert((table.to_owned(), *net), "tun");
                        Ok(())
                    }
                })
            }

            fn route_add(&self, _: &str, net: &IpNet, table: &str) -> Result<(), HostNetError> {
                self.call(|s| {
                    s.routes.insert((table.to_owned(), *net), "tun");
                    Ok(())
                })
            }

            fn route_del(&self, _: &str, net: &IpNet, table: &str) -> Result<(), HostNetError> {
                self.call(|s| {
                    let key = (table.to_owned(), *net);
                    if s.routes.get(&key) == Some(&"tun") {
                        s.routes.remove(&key);
                    }
                    Ok(())
                })
            }

            fn throw_add(&self, net: &IpNet) -> Result<(), HostNetError> {
                self.call(|s| {
                    s.routes.insert(("52".to_owned(), *net), "throw");
                    Ok(())
                })
            }

            fn throw_del(&self, net: &IpNet) -> Result<(), HostNetError> {
                self.call(|s| {
                    let key = ("52".to_owned(), *net);
                    if s.routes.get(&key) == Some(&"throw") {
                        s.routes.remove(&key);
                    }
                    Ok(())
                })
            }

            fn rule_add(&self, argv: &[String]) -> Result<bool, HostNetError> {
                let rule = format!("{} {}", argv[0], argv[4]);
                self.call(|s| Ok(s.rules.insert(rule.clone())))
            }

            fn rule_del(&self, argv: &[String]) -> Result<(), HostNetError> {
                let rule = format!("{} {}", argv[0], argv[4]);
                self.call(|s| {
                    s.rules.remove(&rule);
                    Ok(())
                })
            }

            fn addr_add(&self, _: &str, net: &IpNet) -> Result<(), HostNetError> {
                self.call(|s| {
                    s.addrs.insert(*net);
                    Ok(())
                })
            }

            fn addr_del(&self, _: &str, net: &IpNet) -> Result<(), HostNetError> {
                self.call(|s| {
                    s.addrs.remove(net);
                    if !s.addrs.iter().any(|net| net.addr().is_ipv4()) {
                        s.routes
                            .retain(|(_, net), kind| net.addr().is_ipv6() || *kind != "tun");
                    }
                    Ok(())
                })
            }

            fn addrs(&self, _: &str) -> Result<Vec<IpNet>, HostNetError> {
                self.call(|s| Ok(s.addrs.iter().copied().collect()))
            }

            fn exit_table(
                &self,
                family: Family,
                _: &str,
            ) -> Result<Option<&'static str>, HostNetError> {
                let state = self.state.borrow();
                let mut exit = state.routes.iter().filter(|((_, net), kind)| {
                    **kind == "tun"
                        && crate::is_exit_route(net)
                        && net.addr().is_ipv6() == (family == Family::V6)
                });
                Ok(exit.next().map(|_| if self.policy { "52" } else { "main" }))
            }

            fn other_node_runs(&self) -> bool {
                false
            }

            fn is_persistent(&self, _: &str) -> bool {
                true
            }
        }

        const LAN: &str = "192.168.1.0/24";

        const STALE_ADDR: &str = "100.99.9.9/32";
        const STALE_THROW: &str = "192.168.9.0/24";

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Lan {
            Nowhere,
            /// Into the tunnel, best effort.
            Blocked,
            /// Around the tunnel.
            Allowed,
            /// A subnet route of a peer.
            Required,
        }

        /// What a node wants. `address` picks one of two IPv6 addresses.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct Want {
            exit: bool,
            lan: Lan,
            address: u8,
        }

        const WANTS: [Want; 7] = [
            want(false, Lan::Nowhere, 1),
            want(false, Lan::Required, 1),
            want(true, Lan::Nowhere, 1),
            want(true, Lan::Blocked, 1),
            want(true, Lan::Allowed, 1),
            want(true, Lan::Required, 1),
            want(true, Lan::Nowhere, 2),
        ];

        const fn want(exit: bool, lan: Lan, address: u8) -> Want {
            Want { exit, lan, address }
        }

        #[derive(Clone, Copy, Debug)]
        struct Kind {
            policy: bool,
            policy_v6: bool,
            /// Whether the interface has IPv6 at the start, and from the update on that hangs.
            v6: [bool; 2],
            /// Another program deletes the policy rules and the exit routes before that update.
            wiped: bool,
        }

        struct Node {
            host: LinuxHostNet,
            model: Model,
            v6: bool,
        }

        impl Node {
            fn new(kind: Kind) -> Self {
                let mut state = State::default();
                state.addrs.insert("100.64.0.1/32".parse().unwrap());
                state.addrs.insert(STALE_ADDR.parse().unwrap());
                if kind.policy {
                    let key = ("52".to_owned(), STALE_THROW.parse().unwrap());
                    state.routes.insert(key, "throw");
                }
                Self {
                    host: LinuxHostNet::new(),
                    model: Model {
                        state: RefCell::new(state),
                        policy: kind.policy,
                        policy_v6: kind.policy_v6,
                        calls: Cell::new(0),
                        hang: Cell::new(None),
                        main_unread: Cell::new(false),
                    },
                    v6: kind.v6[0],
                }
            }

            /// The kernel takes the IPv6 addresses and routes of an interface without IPv6 away.
            fn set_v6(&mut self, v6: bool) {
                self.v6 = v6;
                if !v6 {
                    let mut state = self.model.state.borrow_mut();
                    state.addrs.retain(|net| net.addr().is_ipv4());
                    let gone = |net: &IpNet, kind: &str| net.addr().is_ipv6() && kind == "tun";
                    state.routes.retain(|(_, net), kind| !gone(net, kind));
                }
            }

            fn wipe(&mut self) {
                let mut state = self.model.state.borrow_mut();
                state.rules.clear();
                state.routes.retain(|(_, net), _| net.prefix_len() != 1);
                drop(state);
                crate::HostNet::restore_exit_routes(&mut self.host);
            }

            fn hang(&self, hang: Option<Hang>) {
                self.model.calls.set(0);
                self.model.hang.set(hang);
            }

            fn apply(&mut self, want: Want, hang: Option<Hang>) -> Result<(), HostNetError> {
                self.hang(hang);
                let lan = vec![LAN.parse().unwrap()];
                let mut routes = HostRoutes {
                    if_name: "tun0".into(),
                    self_v4: "100.64.0.1/32".parse().unwrap(),
                    self_v6: Some(match want.address {
                        1 => "fd7a:115c:a1e0::1/128".parse().unwrap(),
                        _ => "fd7a:115c:a1e0::2/128".parse().unwrap(),
                    }),
                    routed: vec!["100.64.0.0/10".parse().unwrap()],
                    routed_v6: vec!["fd7a:115c:a1e0::/48".parse().unwrap()],
                    service_addrs: Some(vec![]),
                    new_exit_node: want.exit && !self.host.has_exit_routes_with(self.v6),
                    ..Default::default()
                };
                if want.exit {
                    routes.routed.push("0.0.0.0/0".parse().unwrap());
                    routes.routed_v6.push("::/0".parse().unwrap());
                }
                match want.lan {
                    Lan::Nowhere => {}
                    Lan::Blocked => routes.lan_routes = lan,
                    Lan::Allowed => routes.local_routes = lan,
                    // First, so that a rollback starts with it.
                    Lan::Required => routes.routed.insert(0, lan[0]),
                }
                self.host.apply_routes_with(&routes, self.v6, &self.model)
            }

            fn stop(&mut self, hang: Option<Hang>) {
                self.hang(hang);
                self.host.teardown_routes_with(&self.model);
            }

            fn state(&self) -> State {
                self.model.state.borrow().clone()
            }
        }

        /// Up to the update that hangs.
        fn before(kind: Kind, from: Option<Want>) -> Node {
            let mut node = Node::new(kind);
            if let Some(from) = from {
                drop(node.apply(from, None));
            }
            node.set_v6(kind.v6[1]);
            if kind.wiped {
                node.wipe();
            }
            node
        }

        /// What the host must have after an update to `want`.
        fn expected(kind: Kind, v6: bool, want: Want) -> State {
            let table = if kind.policy { "52" } else { "main" };
            let v6_routed = v6 && (!kind.policy || kind.policy_v6);
            let mut state = State::default();
            let mut nets = vec!["100.64.0.0/10"];
            if v6_routed {
                nets.push("fd7a:115c:a1e0::/48");
            }
            if want.exit {
                nets.extend(["0.0.0.0/1", "128.0.0.0/1"]);
                if v6_routed {
                    nets.extend(["::/1", "8000::/1"]);
                }
            }
            if matches!(want.lan, Lan::Blocked | Lan::Required) {
                nets.push(LAN);
            }
            for net in nets {
                state
                    .routes
                    .insert((table.to_owned(), net.parse().unwrap()), "tun");
            }
            if want.lan == Lan::Allowed && kind.policy {
                state
                    .routes
                    .insert((table.to_owned(), LAN.parse().unwrap()), "throw");
            }
            if kind.policy {
                let families = if v6_routed {
                    &Family::ALL[..]
                } else {
                    &Family::ALL[..1]
                };
                for family in families {
                    for argv in policy_rules_add_argvs(*family) {
                        state.rules.insert(format!("{} {}", argv[0], argv[4]));
                    }
                }
            }
            state.addrs.insert("100.64.0.1/32".parse().unwrap());
            if v6_routed {
                let own = if want.address == 1 {
                    "fd7a:115c:a1e0::1/128"
                } else {
                    "fd7a:115c:a1e0::2/128"
                };
                state.addrs.insert(own.parse().unwrap());
            }
            state
        }

        /// Whether `node` has what it must have. That includes a LAN route: only the kernel can refuse
        /// it, and here it never does.
        fn is_right(node: &Node, kind: Kind, want: Want) -> bool {
            let mut have = node.state();
            // IPv6 rules without IPv6 on the interface do nothing.
            if !node.v6 {
                have.rules.retain(|rule| rule.starts_with("-4"));
            }
            have == expected(kind, node.v6, want)
        }

        /// The next update or the stop, in which nothing hangs. Then the host must be right.
        fn finish(mut node: Node, kind: Kind, next: Option<Want>, why: &str) {
            let Some(next) = next else {
                node.stop(None);
                let mut left = node.state();
                // Those of an earlier node, if this one never got to them.
                left.addrs.remove(&STALE_ADDR.parse().unwrap());
                left.routes
                    .remove(&("52".into(), STALE_THROW.parse().unwrap()));
                assert_eq!(left, State::default(), "{why}, then a stop");
                return;
            };
            let result = node.apply(next, None);
            // A new exit node is refused if IPv6 would go around it.
            if kind.policy && !kind.policy_v6 && node.v6 && next.exit && !in_place(&result) {
                return;
            }
            let state = node.state();
            assert!(!retries(&result), "{why}, then {next:?}: {result:?}");
            assert!(
                is_right(&node, kind, next),
                "{why}, then {next:?}: {state:?}"
            );
        }

        fn in_place(result: &Result<(), HostNetError>) -> bool {
            result
                .as_ref()
                .map_or_else(|e| e.routes_in_place(), |()| true)
        }

        fn retries(result: &Result<(), HostNetError>) -> bool {
            result.as_ref().is_err_and(HostNetError::should_retry)
        }

        const fn kind(policy: [bool; 2], v6: [bool; 2], wiped: bool) -> Kind {
            let [policy, policy_v6] = policy;
            Kind {
                policy,
                policy_v6,
                v6,
                wiped,
            }
        }

        const KINDS: [Kind; 6] = [
            kind([true, true], [true, true], false),
            kind([true, true], [true, true], true),
            kind([true, true], [false, true], false),
            kind([true, true], [true, false], false),
            kind([true, false], [true, true], false),
            kind([false, false], [true, true], false),
        ];

        /// Runs `check` with each hang, until there are no more calls: `check` returns how many there were.
        /// Returns how often something hung.
        fn each_hang(mut check: impl FnMut(Hang) -> usize) -> usize {
            let mut hung = 0;
            for hang in HANGS {
                hung += (1..).take_while(|n| check(hang(*n)) >= *n).count();
            }
            hung
        }

        /// One call of an update hangs, or all from one on. If the update says that it needs no other
        /// try, the host is right. In any case it is after the next update, and empty after a stop.
        #[test]
        fn the_host_is_right_after_an_update_that_hangs() {
            let mut hung = 0;
            for kind in KINDS {
                for from in [None].into_iter().chain(WANTS.map(Some)) {
                    for to in WANTS {
                        hung += each_hang(|hang| {
                            let update = || {
                                let mut node = before(kind, from);
                                let result = node.apply(to, Some(hang));
                                (node, result)
                            };
                            let (node, result) = update();
                            let why = format!("{kind:?}: {from:?} to {to:?}, {hang:?}: {result:?}");
                            let calls = node.model.calls.get();
                            assert!(
                                retries(&result) || is_right(&node, kind, to),
                                "{why}: {:?}",
                                node.state()
                            );
                            for next in WANTS.map(Some).into_iter().chain([None]) {
                                finish(update().0, kind, next, &why);
                            }
                            calls
                        });
                    }
                }
            }
            assert!(hung > 10_000, "{hung}");
        }

        /// The same with a second update that hangs too, for a prefix that changes between the two kinds
        /// of routes.
        #[test]
        fn the_host_is_right_after_two_updates_that_hang() {
            let allowed = want(true, Lan::Allowed, 1);
            let mut hung = 0;
            let blocked = want(true, Lan::Blocked, 1);
            let required = want(false, Lan::Required, 1);
            for (kind, from, to, back) in [
                (KINDS[1], Some(allowed), blocked, allowed),
                (KINDS[1], Some(blocked), allowed, blocked),
                (KINDS[1], Some(allowed), required, allowed),
                (KINDS[1], Some(required), allowed, required),
                // Without an update before, the policy rules are new and go again.
                (KINDS[0], None, required, allowed),
            ] {
                each_hang(|first| {
                    let mut calls = 0;
                    hung += each_hang(|second| {
                        let updates = || {
                            let mut node = before(kind, from);
                            drop(node.apply(to, Some(first)));
                            let calls = node.model.calls.get();
                            drop(node.apply(back, Some(second)));
                            (node, calls)
                        };
                        let (node, of_first) = updates();
                        calls = of_first;
                        let why = format!("{from:?} to {to:?} {first:?} to {back:?} {second:?}");
                        for next in [Some(back), Some(to), Some(WANTS[0]), None] {
                            finish(updates().0, kind, next, &why);
                        }
                        node.model.calls.get()
                    });
                    calls
                });
            }
            assert!(hung > 1_000, "{hung}");
        }

        /// A node crashes on an interface that outlives it, during an update or after it. Whatever is on
        /// the host then, the next node has it right after its first update that does not hang, and takes
        /// out everything at a stop. If its start fails, the stop leaves all as it was after the crash.
        #[test]
        fn a_start_after_a_crash_gets_the_host_right() {
            let (mut hung, mut failed) = (0, 0);
            for kind in KINDS.into_iter().filter(|kind| kind.v6[1]) {
                for from in WANTS {
                    for to in WANTS {
                        // The crash comes during an update.
                        hung += each_hang(|hang| {
                            let mut calls = 0;
                            for next in WANTS {
                                let mut node = before(kind, Some(from));
                                drop(node.apply(to, Some(hang)));
                                calls = node.model.calls.get();
                                node.host = LinuxHostNet::new();
                                let why =
                                    format!("{kind:?}: {from:?} to {to:?}, {hang:?}, a crash");
                                finish(node, kind, Some(next), &why);
                            }
                            calls
                        });
                        // The crash comes after an update, and the first one of the next node hangs.
                        hung += each_hang(|hang| {
                            let again = |node: &mut Node| {
                                node.host = LinuxHostNet::new();
                                crate::HostNet::address_was_there(&mut node.host);
                                node.apply(to, Some(hang))
                            };
                            let start = || {
                                let mut node = before(kind, Some(from));
                                let crashed = node.state();
                                let result = again(&mut node);
                                (node, result, crashed)
                            };
                            let (mut node, result, crashed) = start();
                            let why = format!("{kind:?}: {from:?}, a crash, {to:?}, {hang:?}");
                            if in_place(&result) && node.model.main_unread.get() {
                                // Without an exit node the start goes on, and the log says it.
                                assert!(!to.exit, "{why}");
                                finish(node, kind, Some(to), &why);
                                return start().0.model.calls.get();
                            }
                            assert!(
                                retries(&result) || is_right(&node, kind, to),
                                "{why}: {:?}",
                                node.state()
                            );
                            let calls = node.model.calls.get();
                            for next in WANTS {
                                finish(start().0, kind, Some(next), &why);
                            }
                            if in_place(&result) {
                                // An address of the crashed node can stay: a start looks for those last.
                                node.stop(None);
                                let left = node.state();
                                assert!(
                                    left.routes.is_empty() && left.rules.is_empty(),
                                    "{why}, then a stop: {left:?}"
                                );
                                return calls;
                            }
                            let same = |node: &Node, why: &str| {
                                let (mut left, mut crashed) = (node.state(), crashed.clone());
                                if node.model.main_unread.get() {
                                    // Without an exit node the start went on. Then only the routes of the
                                    // crashed one have to stay.
                                    for state in [&mut left, &mut crashed] {
                                        state.routes.retain(|(_, net), _| net.prefix_len() == 1);
                                        state.addrs.retain(|net| net.addr().is_ipv4());
                                    }
                                }
                                // A crash can come before all rules are in. Then the start adds them.
                                left.rules.retain(|rule| {
                                    crashed.rules.contains(rule) || crashed.rules.len() == 8
                                });
                                assert_eq!(left, crashed, "{why}");
                            };
                            // A second try before the stop, perhaps for other routes.
                            for second in [WANTS[0], WANTS[3], WANTS[5]] {
                                let mut node = start().0;
                                if !in_place(&node.apply(second, Some(hang))) {
                                    node.stop(None);
                                    same(&node, &format!("{why}, failed try for {second:?}"));
                                    failed += 1;
                                }
                            }
                            // The stop hangs too, and then the same [`LinuxHostNet`] starts again. Whatever
                            // else is left then, the traffic of the host stays in.
                            let exit_routes = |state: &State| {
                                let mut routes = state.routes.clone();
                                routes.retain(|(_, net), _| net.prefix_len() == 1);
                                routes
                            };
                            let mut again = start().0;
                            again.stop(Some(hang));
                            if !in_place(&again.apply(to, Some(hang))) {
                                again.stop(None);
                                assert_eq!(
                                    exit_routes(&again.state()),
                                    exit_routes(&crashed),
                                    "{why}, a stop that hangs, and a failed start"
                                );
                            }
                            for n in 1..=2 {
                                node.stop(None);
                                same(&node, &format!("{why}, failed start {n}"));
                                // The same [`LinuxHostNet`] again. It knows that the address was there.
                                if in_place(&node.apply(to, Some(hang))) {
                                    break;
                                }
                                failed += 1;
                            }
                            calls
                        });
                    }
                }
            }
            assert!(hung > 10_000, "{hung}");
            assert!(failed > 1_000, "{failed}");
        }

        /// IPv6 comes up on the interface between two tries of a start, and the crashed run left IPv6 routes of
        /// an exit node. The second try wants no exit node, and gets a route refused.
        #[test]
        fn a_second_try_with_ipv6_leaves_the_exit_routes() {
            let (exit, subnet) = (WANTS[2], WANTS[1]);
            let mut failed = 0;
            each_hang(|first| {
                let mut calls = 0;
                each_hang(|second| {
                    let mut node = before(KINDS[0], Some(exit));
                    let crashed = node.state();
                    node.host = LinuxHostNet::new();
                    crate::HostNet::address_was_there(&mut node.host);
                    node.v6 = false;
                    let result = node.apply(subnet, Some(first));
                    calls = node.model.calls.get();
                    if in_place(&result) {
                        return 0;
                    }
                    node.v6 = true;
                    let result = node.apply(subnet, Some(second));
                    let of_second = node.model.calls.get();
                    if !in_place(&result) {
                        failed += 1;
                        let why = format!("{first:?}, {second:?}: {result:?}");
                        // Also before the stop, which puts back what is missing.
                        let now = node.state().routes;
                        for route in crashed.routes.keys() {
                            let (_, net) = route;
                            assert!(
                                net.prefix_len() != 1 || now.contains_key(route),
                                "{why}: {now:?}"
                            );
                        }
                        node.stop(None);
                        assert_eq!(node.state().routes, crashed.routes, "{why}");
                    }
                    of_second
                });
                calls
            });
            assert!(failed > 100, "{failed}");
        }

        /// The stop of a node hangs. Nobody tries again, so it must name what stays.
        #[test]
        fn a_stop_that_hangs_names_what_stays() {
            let mut hung = 0;
            for kind in KINDS {
                for from in WANTS {
                    hung += each_hang(|hang| {
                        let mut node = before(kind, Some(from));
                        node.stop(Some(hang));
                        let (state, left) = (node.state(), node.host.left_behind());
                        // The stale address stays if the only update was refused.
                        let stale = STALE_ADDR.parse().unwrap();
                        for (stays, name) in [
                            (!state.rules.is_empty(), "policy rules"),
                            (!state.routes.is_empty(), "routes"),
                            (state.addrs.iter().any(|net| *net != stale), "addresses"),
                        ] {
                            assert!(
                                !stays || left.contains(&name),
                                "{kind:?} {from:?} {hang:?}: {state:?}, but only {left:?}"
                            );
                        }
                        let calls = node.model.calls.get();
                        finish(node, kind, None, &format!("{kind:?} {from:?} {hang:?}"));
                        calls
                    });
                }
            }
            assert!(hung > 1_000, "{hung}");
        }
    }
}

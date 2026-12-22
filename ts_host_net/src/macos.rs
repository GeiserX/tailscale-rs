//! macOS implementation of [`HostNet`].
//!
//! Shells out to the system `route(8)` and `scutil(8)` binaries, mirroring Go
//! `tailscaled`'s `router_darwin`. No new crate dependencies: pure `std`.
//!
//! Route programming uses the `-interface` form (point-to-point on the TUN);
//! DNS programming writes a `State:/Network/Service/tailscale-rs/DNS`
//! dictionary via `scutil`. All argv/script construction is factored into pure
//! free functions ([`route_add_argv`], [`route_del_argv`],
//! [`scutil_set_script`], [`scutil_teardown_script`]) so they can be unit-tested
//! without root.

use core::net::Ipv4Addr;
use std::{
    io::Write as _,
    process::{Command, Output, Stdio},
};

use ipnet::IpNet;

use crate::{
    HostDns, HostNet, HostNetError, HostRoutes, is_tailnet_reverse_zone, linux::InstalledRoutes,
    primary_and_domains, valid_dns_name,
};

/// `route(8)` binary path. On macOS `route(8)` lives in `/sbin` (NOT `/usr/sbin`, which is the
/// Linux/iproute2 location and does not exist here) — a wrong path makes `Command::new` fail with
/// ENOENT ("No such file or directory (os error 2)"), which `TunActor` treats as fatal and
/// fail-closes the interface. `scutil(8)` below genuinely is in `/usr/sbin`.
const ROUTE_BIN: &str = "/sbin/route";
/// `scutil(8)` binary path.
const SCUTIL_BIN: &str = "/usr/sbin/scutil";
/// SCDynamicStore DNS key owned by this fork.
const DNS_KEY: &str = "State:/Network/Service/tailscale-rs/DNS";

/// macOS host-networking implementation.
///
/// Tracks exactly what it installed so [`HostNet::teardown`] (and
/// rollback-on-partial-failure) reverses precisely that and nothing else.
pub(crate) struct MacOsHostNet {
    /// Route prefixes currently installed in the host FIB by this instance.
    installed_routes: InstalledRoutes,
    /// Whether a `scutil` DNS dictionary key is currently installed.
    dns_set: bool,
}

impl MacOsHostNet {
    /// Construct an empty instance that has installed nothing yet.
    pub(crate) fn new() -> Self {
        Self {
            installed_routes: InstalledRoutes::default(),
            dns_set: false,
        }
    }

    fn apply_dns_with(
        &mut self,
        dns: &HostDns,
        mut run: impl FnMut(&str) -> Result<Output, HostNetError>,
    ) -> Result<(), HostNetError> {
        // Go net/dns/manager_darwin.go:61-70,123. An empty scope withdraws:
        // only an explicit root entry installs a primary resolver.
        let remove = dns.is_withdrawal();
        let script = if remove {
            if !self.dns_set {
                return Ok(());
            }
            scutil_teardown_script()
        } else {
            scutil_set_script(&dns.nameservers, &dns.search_domains, &dns.match_domains)?
        };
        match run(&script).and_then(|out| check_scutil(out, remove)) {
            Ok(()) => {
                self.dns_set = !remove;
                Ok(())
            }
            // A failed removal may have left the key: keep ownership so a retry removes it.
            Err(e) if remove => Err(e),
            Err(e) => {
                // scutil keeps going past a rejected verb, so a failed install can still have
                // set the key, possibly without its SupplementalMatchDomains (a global
                // resolver). Remove it now. If that fails too, keep ownership so withdrawal or
                // teardown retries the removal instead of leaving the key untracked.
                self.dns_set = run(&scutil_teardown_script())
                    .and_then(|out| check_scutil(out, true))
                    .is_err();
                Err(e)
            }
        }
    }
}

/// Family flag for macOS `route(8)` (Go v1.106.0 `wgengine/router/osrouter/router_userspace_bsd.go:96-101`).
fn inet_flag(net: &IpNet) -> &'static str {
    match net {
        IpNet::V4(_) => "-inet",
        IpNet::V6(_) => "-inet6",
    }
}

/// Build the argv for adding `net` as a point-to-point route via `if_name`.
pub(crate) fn route_add_argv(if_name: &str, net: &IpNet) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "-q".to_owned(),
        "add".to_owned(),
        inet_flag(net).to_owned(),
        net.to_string(),
        "-interface".to_owned(),
        if_name.to_owned(),
    ]
}

/// Build the argv for deleting the `net` point-to-point route via `if_name`.
pub(crate) fn route_del_argv(if_name: &str, net: &IpNet) -> Vec<String> {
    vec![
        "-n".to_owned(),
        "-q".to_owned(),
        "delete".to_owned(),
        inet_flag(net).to_owned(),
        net.to_string(),
        "-interface".to_owned(),
        if_name.to_owned(),
    ]
}

/// Whether `scutil` takes `domains` as the values of one `d.add` line. It refuses more than 99
/// values ("too many arguments"), and silently cuts a line off at about 2048 bytes.
fn fits_scutil(domains: &[&str]) -> bool {
    const MAX_VALUES: usize = 99;
    /// Leaves room on the line for the verb and the key.
    const MAX_BYTES: usize = 1900;
    domains.len() <= MAX_VALUES && domains.iter().map(|d| d.len() + 1).sum::<usize>() <= MAX_BYTES
}

/// Build the `scutil` script that installs the DNS dictionary.
///
/// A primary resolver (a [`PRIMARY_RESOLVER_DOMAIN`](crate::PRIMARY_RESOLVER_DOMAIN) match entry)
/// keeps `search_domains` as its search domains. Split DNS scopes the resolver to the search
/// domains and the match domains together, as before the two were separate. `scutil` limits that
/// list ([`fits_scutil`]), so the 65 tailnet reverse zones are left out when it is too long. Go
/// writes one `/etc/resolver` file per domain instead (v1.106.0
/// `net/dns/manager_darwin.go:71-122`), which has no such limit. A scope that holds only reverse
/// zones never becomes an empty one: that would install a resolver for every name.
///
/// The domains originate from the untrusted control server and are
/// interpolated into a newline-delimited `scutil` interpreter script, so each is
/// validated as a strict DNS name first ([`valid_dns_name`]). A domain
/// containing a newline could otherwise inject an arbitrary `scutil` verb (e.g.
/// repoint the system global resolver) — this is the host-side anti-leak
/// chokepoint, so it fails closed (`Err(Dns)`) on any invalid domain rather than
/// feeding the interpreter attacker-shaped input. `nameservers` are
/// `Ipv4Addr`-typed and thus structurally safe.
///
/// # Panics
///
/// Empty `nameservers` require removing the dictionary instead of setting it.
pub(crate) fn scutil_set_script(
    nameservers: &[Ipv4Addr],
    search_domains: &[String],
    match_domains: &[String],
) -> Result<String, HostNetError> {
    debug_assert!(
        !nameservers.is_empty(),
        "scutil_set_script must not be called with empty nameservers"
    );
    let servers = nameservers
        .iter()
        .map(Ipv4Addr::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    let mut script = String::new();
    script.push_str("open\n");
    script.push_str("d.init\n");
    let (primary, matches) = primary_and_domains(match_domains);
    for d in matches.iter().chain(search_domains) {
        if !valid_dns_name(d) {
            return Err(HostNetError::Dns(format!("invalid match domain: {d:?}")));
        }
    }
    let domains = if primary {
        search_domains.join(" ")
    } else {
        let mut scope: Vec<&str> = Vec::new();
        for d in search_domains.iter().chain(&matches) {
            if !scope.contains(&d.as_str()) {
                scope.push(d);
            }
        }
        if !fits_scutil(&scope) {
            scope.retain(|d| {
                !is_tailnet_reverse_zone(d) || search_domains.iter().any(|search| search == d)
            });
            if scope.is_empty() {
                return Err(HostNetError::Dns("too many match domains".into()));
            }
        }
        scope.join(" ")
    };
    if primary {
        // Go v1.106.0 net/dns/manager_darwin.go:135-158: a default resolver
        // with the search domains kept.
        script.push_str("d.add SearchOrder # 100000\n");
        script.push_str(&format!("d.add ServerAddresses * {servers}\n"));
        // An empty SupplementalMatchDomains entry makes this a default resolver.
        script.push_str("d.add SupplementalMatchDomains * \"\"\n");
        if !domains.is_empty() {
            script.push_str(&format!("d.add SearchDomains * {domains}\n"));
        }
    } else {
        script.push_str(&format!("d.add ServerAddresses * {servers}\n"));
        if !domains.is_empty() {
            script.push_str(&format!("d.add SupplementalMatchDomains * {domains}\n"));
        }
    }
    script.push_str(&format!("set {DNS_KEY}\n"));
    script.push_str("quit\n");
    Ok(script)
}

/// Build the `scutil` script that removes the DNS dictionary on teardown.
pub(crate) fn scutil_teardown_script() -> String {
    format!("open\nremove {DNS_KEY}\nquit\n")
}

/// Run `route(8)` with `argv`; see [`check_route`].
fn run_route(argv: &[String], deleting: bool) -> Result<(), HostNetError> {
    let output = Command::new(ROUTE_BIN)
        .env("LC_ALL", "C")
        .args(argv)
        .output()?;
    check_route(
        argv,
        deleting,
        output.status.success(),
        &String::from_utf8_lossy(&output.stderr),
    )
}

/// Decide whether a `route(8)` call did what it asked.
///
/// `route` exits 0 even when the routing socket refuses the change. It only prints
/// `route: writing to routing socket: <error>` to stderr (macOS 26.6: a duplicate `add` prints
/// `File exists`, a `delete` of a missing route prints `not in table`, both with exit 0). Go
/// reads only the exit status (`wgengine/router/osrouter/router_userspace_bsd.go:177-195`), so
/// a refused add is recorded as installed, and the later `delete -interface utunN` removes the
/// route that was there first, on whatever interface owns it. A `delete` that finds nothing
/// already has the outcome it wanted.
fn check_route(
    argv: &[String],
    deleting: bool,
    success: bool,
    stderr: &str,
) -> Result<(), HostNetError> {
    let refused = stderr.contains("writing to routing socket");
    if success && (!refused || (deleting && stderr.contains("not in table"))) {
        return Ok(());
    }
    let detail = stderr.trim();
    let detail = if detail.is_empty() {
        "non-zero exit status"
    } else {
        detail
    };
    Err(HostNetError::Route(format!(
        "{ROUTE_BIN} {} failed: {detail}",
        argv.join(" "),
    )))
}

/// Feed `script` to `scutil` and capture diagnostics on both output streams.
fn run_scutil(script: &str) -> Result<Output, HostNetError> {
    let mut child = Command::new(SCUTIL_BIN)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let write = child
        .stdin
        .take()
        .ok_or_else(|| HostNetError::Dns("scutil stdin unavailable".to_owned()))?
        .write_all(script.as_bytes());
    let output = child.wait_with_output()?;
    write?;
    Ok(output)
}

// scutil can report a failed verb on stdout with a successful exit.
// Go net/dns/manager_darwin.go:159-166,176-180,191-198.
fn check_scutil(output: Output, remove: bool) -> Result<(), HostNetError> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let message = format!("{stdout}\n{stderr}");
    let message = message.trim();
    if output.status.success() && (message.is_empty() || (remove && message == "No such key")) {
        Ok(())
    } else {
        Err(HostNetError::Dns(format!(
            "{SCUTIL_BIN} exited with {}: {message}",
            output.status
        )))
    }
}

impl HostNet for MacOsHostNet {
    fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError> {
        self.installed_routes.apply(
            routes,
            true,
            |iface, net| run_route(&route_add_argv(iface, net), false),
            |iface, net| run_route(&route_del_argv(iface, net), true),
        )
    }

    fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
        self.apply_dns_with(dns, run_scutil)
    }

    fn teardown(&mut self) {
        self.installed_routes
            .teardown(|iface, net| run_route(&route_del_argv(iface, net), true));

        if let Err(e) = self.apply_dns(&HostDns::default()) {
            tracing::debug!(error = %e, "ignoring scutil DNS teardown failure");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `route` exits 0 when the routing socket refuses an add, so the error text decides.
    /// Output as printed by macOS 26.6.
    #[test]
    fn route_refusal_is_read_from_stderr() {
        let net: IpNet = "192.168.1.0/24".parse().unwrap();
        let add = route_add_argv("utun9", &net);
        let add_iface_named_delete = route_add_argv("delete", &net);
        let del = route_del_argv("utun9", &net);
        let exists = "route: writing to routing socket: File exists\n";
        let missing = "route: writing to routing socket: not in table\n";

        assert!(check_route(&add, false, true, "").is_ok());
        assert!(check_route(&add, false, true, exists).is_err());
        assert!(check_route(&add, false, false, "").is_err());
        assert!(check_route(&del, true, true, "").is_ok());
        assert!(check_route(&del, true, true, missing).is_ok());
        assert!(
            check_route(
                &del,
                true,
                true,
                "route: writing to routing socket: Operation not permitted\n"
            )
            .is_err()
        );
        assert!(check_route(&add, false, true, missing).is_err());
        assert!(check_route(&add_iface_named_delete, false, true, missing).is_err());
    }

    fn scoped_dns() -> HostDns {
        HostDns {
            if_name: "utun9".into(),
            nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
            search_domains: vec!["corp.example".into()],
            match_domains: vec![],
        }
    }

    fn split_scope(search_domains: &[String], match_domains: &[String]) -> Vec<String> {
        let script = scutil_set_script(
            &[Ipv4Addr::new(100, 100, 100, 100)],
            search_domains,
            match_domains,
        )
        .unwrap();
        let (_, scope) = script
            .split_once("d.add SupplementalMatchDomains * ")
            .expect("a split resolver is always scoped");
        let (scope, _) = scope.split_once('\n').unwrap();
        scope.split(' ').map(str::to_owned).collect()
    }

    // Split DNS scopes the resolver to the search and match domains together, each once.
    #[test]
    fn split_dns_scopes_search_and_match_domains_with_reverse_zones() {
        let zones = crate::tailnet_reverse_zones();
        let mut match_domains = vec!["routed.example".to_owned(), "corp.example".to_owned()];
        match_domains.extend(zones.clone());
        let mut want = vec!["corp.example".to_owned(), "routed.example".to_owned()];
        want.extend(zones);
        assert_eq!(
            split_scope(&["corp.example".to_owned()], &match_domains),
            want
        );
    }

    // scutil refuses more than 99 values and cuts a long line off, so the tailnet reverse zones
    // are the ones to go. An explicit search domain or reverse route stays.
    #[test]
    fn split_dns_drops_reverse_zones_when_scutil_would_not_take_them() {
        let zones = crate::tailnet_reverse_zones();
        let many = (0..35).map(|n| format!("d{n}.example")).collect::<Vec<_>>();
        let long = (0..12)
            .map(|n| format!("{n}{}.example", "x".repeat(50)))
            .collect::<Vec<_>>();
        for names in [many, long] {
            let mut own = names;
            own.push("10.in-addr.arpa".to_owned());
            let mut match_domains = own.clone();
            match_domains.extend(zones.clone());
            assert_eq!(split_scope(&[], &match_domains), own);
        }
    }

    // A scope of reverse zones only must not become a resolver for every name.
    #[test]
    fn reverse_zones_alone_never_install_a_global_resolver() {
        let zones = crate::tailnet_reverse_zones();
        assert_eq!(split_scope(&[], &zones), zones);
    }

    fn output(stdout: &str, stderr: &str) -> Output {
        Output {
            status: std::process::ExitStatus::default(),
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    // Go net/dns/manager_darwin.go:61-70,123,176-180.
    #[test]
    fn empty_dns_removes_owned_key_once() {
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

    // Go v1.106.0 net/dns/manager_darwin.go:61-67,135-158. The root entry
    // installs a default resolver that keeps the search domains; split DNS
    // replaces it, and an empty config removes the key.
    #[test]
    fn primary_dns_installs_default_resolver_with_search_domains() {
        let primary = HostDns {
            match_domains: vec![crate::PRIMARY_RESOLVER_DOMAIN.into()],
            ..scoped_dns()
        };
        let mut host = MacOsHostNet::new();
        let mut calls = Vec::new();
        for dns in [&primary, &scoped_dns(), &HostDns::default()] {
            host.apply_dns_with(dns, |script| {
                calls.push(script.to_owned());
                Ok(output("", ""))
            })
            .unwrap();
        }
        assert_eq!(
            calls,
            [
                "open\n\
                 d.init\n\
                 d.add SearchOrder # 100000\n\
                 d.add ServerAddresses * 100.100.100.100\n\
                 d.add SupplementalMatchDomains * \"\"\n\
                 d.add SearchDomains * corp.example\n\
                 set State:/Network/Service/tailscale-rs/DNS\n\
                 quit\n"
                    .to_owned(),
                "open\n\
                 d.init\n\
                 d.add ServerAddresses * 100.100.100.100\n\
                 d.add SupplementalMatchDomains * corp.example\n\
                 set State:/Network/Service/tailscale-rs/DNS\n\
                 quit\n"
                    .to_owned(),
                scutil_teardown_script(),
            ]
        );
        assert!(!host.dns_set);
    }

    fn check_withdrawal(empty: HostDns) {
        let mut host = MacOsHostNet::new();
        host.apply_dns_with(&scoped_dns(), |_| Ok(output("", "")))
            .unwrap();
        let mut calls = Vec::new();
        for _ in 0..2 {
            host.apply_dns_with(&empty, |script| {
                calls.push(script.to_owned());
                Ok(output("No such key\n", ""))
            })
            .unwrap();
        }
        assert_eq!(calls, [scutil_teardown_script()]);
        assert!(!host.dns_set);
    }

    // Go net/dns/manager_darwin.go:159-166,191-198.
    #[test]
    fn scutil_errors_on_either_stream_fail_even_on_zero_exit() {
        for (stdout, stderr) in [("No such key", ""), ("", "Access denied")] {
            let mut host = MacOsHostNet::new();
            let mut calls = Vec::new();
            let err = host.apply_dns_with(&scoped_dns(), |script| {
                calls.push(script.to_owned());
                Ok(if calls.len() == 1 {
                    output(stdout, stderr)
                } else {
                    output("", "")
                })
            });
            assert!(matches!(err, Err(HostNetError::Dns(_))));
            // The failed install is rolled back, and only a clean rollback drops ownership.
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[1], scutil_teardown_script());
            assert!(!host.dns_set);
        }
    }

    // scutil rejects a verb (e.g. more than 99 SupplementalMatchDomains values) yet still runs
    // `set` and exits 0. If the rollback fails too, the key may be installed: keep ownership so
    // withdrawal and teardown still remove it.
    #[test]
    fn failed_install_with_failed_rollback_keeps_ownership() {
        let mut host = MacOsHostNet::new();
        let err = host.apply_dns_with(&scoped_dns(), |_| Ok(output("d.add: too many values", "")));
        assert!(matches!(err, Err(HostNetError::Dns(_))));
        assert!(host.dns_set);

        let mut calls = Vec::new();
        host.apply_dns_with(&HostDns::default(), |script| {
            calls.push(script.to_owned());
            Ok(output("", ""))
        })
        .unwrap();
        assert_eq!(calls, [scutil_teardown_script()]);
        assert!(!host.dns_set);
    }

    // A spawn failure before scutil ran is also rolled back; a failed rollback keeps ownership.
    #[test]
    fn failed_spawn_with_failed_rollback_keeps_ownership() {
        let mut host = MacOsHostNet::new();
        let err = host.apply_dns_with(&scoped_dns(), |_| {
            Err(HostNetError::Dns("scutil stdin unavailable".into()))
        });
        assert!(matches!(err, Err(HostNetError::Dns(_))));
        assert!(host.dns_set);
    }

    #[test]
    fn scutil_failed_remove_can_be_retried() {
        let mut host = MacOsHostNet::new();
        host.apply_dns_with(&scoped_dns(), |_| Ok(output("", "")))
            .unwrap();
        let empty = HostDns::default();
        let err = host.apply_dns_with(&empty, |_| Ok(output("Access denied", "")));
        assert!(matches!(err, Err(HostNetError::Dns(_))));
        assert!(host.dns_set);
        host.apply_dns_with(&empty, |_| Ok(output("", ""))).unwrap();
        assert!(!host.dns_set);
    }

    #[test]
    fn route_add_argv_exact() {
        let net: IpNet = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_add_argv("utun9", &net),
            vec![
                "-n",
                "-q",
                "add",
                "-inet",
                "100.64.0.0/10",
                "-interface",
                "utun9"
            ]
        );
        let net6: IpNet = "::/1".parse().unwrap();
        assert_eq!(
            route_add_argv("utun9", &net6),
            vec!["-n", "-q", "add", "-inet6", "::/1", "-interface", "utun9"]
        );
    }

    #[test]
    fn route_del_argv_exact() {
        let net: IpNet = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            route_del_argv("utun9", &net),
            vec![
                "-n",
                "-q",
                "delete",
                "-inet",
                "100.64.0.0/10",
                "-interface",
                "utun9"
            ]
        );
        let net6: IpNet = "8000::/1".parse().unwrap();
        assert_eq!(
            route_del_argv("utun9", &net6),
            vec![
                "-n",
                "-q",
                "delete",
                "-inet6",
                "8000::/1",
                "-interface",
                "utun9"
            ]
        );
    }

    #[test]
    fn route_argv_default_exit_route() {
        let net: IpNet = "0.0.0.0/0".parse().unwrap();
        let argv = route_add_argv("utun9", &net);
        assert_eq!(argv[3], "-inet");
        assert_eq!(argv[4], "0.0.0.0/0");

        let net6: IpNet = "::/0".parse().unwrap();
        let argv6 = route_add_argv("utun9", &net6);
        assert_eq!(argv6[3], "-inet6");
        assert_eq!(argv6[4], "::/0");
    }

    #[test]
    fn scutil_set_script_with_match_domains() {
        let script = scutil_set_script(
            &[Ipv4Addr::new(100, 100, 100, 100)],
            &[],
            &["ts.net".to_owned(), "example.com".to_owned()],
        )
        .unwrap();
        assert_eq!(
            script,
            "open\n\
             d.init\n\
             d.add ServerAddresses * 100.100.100.100\n\
             d.add SupplementalMatchDomains * ts.net example.com\n\
             set State:/Network/Service/tailscale-rs/DNS\n\
             quit\n"
        );
    }

    /// The script `scutil_set_script` produces with NO match domains is a `ServerAddresses`-only
    /// dict — which macOS configd treats as the PRIMARY/GLOBAL resolver (it captures all host DNS).
    /// `scutil_set_script` still produces it (it is a pure builder), but `apply_dns` now refuses to
    /// CALL it with empty match domains (see `apply_dns_skips_when_no_match_domains`). A primary
    /// resolver is only ever installed through the explicit root entry, in Go's shape (see
    /// `primary_dns_installs_default_resolver_with_search_domains`). The test pins the shape so the
    /// hazard is documented and a future caller that bypasses the guard is reminded what it would
    /// emit.
    #[test]
    fn scutil_set_script_no_match_domains_omits_line() {
        let script = scutil_set_script(
            &[Ipv4Addr::new(100, 100, 100, 100), Ipv4Addr::new(8, 8, 8, 8)],
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(
            script,
            "open\n\
             d.init\n\
             d.add ServerAddresses * 100.100.100.100 8.8.8.8\n\
             set State:/Network/Service/tailscale-rs/DNS\n\
             quit\n"
        );
        assert!(!script.contains("SupplementalMatchDomains"));
    }

    /// `apply_dns` must NOT install a resolver when there are no match domains: a `ServerAddresses`-
    /// only dict would be the global/primary resolver (all host DNS captured), so with nothing to
    /// scope to we install nothing (Go `manager_darwin.go` writes zero resolver files). This is the
    /// host-side anti-leak invariant — the MagicDNS resolver is split-DNS only. We assert the
    /// early-return: `dns_set` stays false and no `scutil` is run (the call returns `Ok` without
    /// touching the system). With nameservers present but match domains empty, `apply_dns` returns
    /// `Ok(())` and leaves `dns_set == false`.
    #[test]
    fn apply_dns_skips_when_no_match_domains() {
        let dns = HostDns {
            if_name: "utun9".to_owned(),
            nameservers: vec![Ipv4Addr::new(100, 100, 100, 100)],
            search_domains: vec![],
            match_domains: vec![], // nothing to scope to
        };
        let mut host = MacOsHostNet::new();
        host.apply_dns_with(&dns, |_| panic!("no key to remove"))
            .expect("empty match domains is a clean no-op, not an error");
        assert!(
            !host.dns_set,
            "no resolver installed when there is nothing to scope to (no global capture)"
        );
    }

    #[test]
    fn scutil_teardown_script_exact() {
        assert_eq!(
            scutil_teardown_script(),
            "open\nremove State:/Network/Service/tailscale-rs/DNS\nquit\n"
        );
    }

    #[test]
    fn scutil_set_script_rejects_injection_via_match_domain() {
        // A newline in a control-supplied domain would otherwise inject a fresh
        // scutil verb (e.g. repoint the global resolver). It must fail closed.
        let evil = "x\nd.add ServerAddresses * 6.6.6.6\nset State:/Network/Global/DNS";
        let err = scutil_set_script(
            &[Ipv4Addr::new(100, 100, 100, 100)],
            &[],
            &[evil.to_owned()],
        );
        assert!(matches!(err, Err(HostNetError::Dns(_))));
        let err = scutil_set_script(
            &[Ipv4Addr::new(100, 100, 100, 100)],
            &[evil.to_owned()],
            &[],
        );
        assert!(matches!(err, Err(HostNetError::Dns(_))));
    }

    #[test]
    fn empty_nameservers_never_builds_script() {
        // apply_dns short-circuits to Ok before constructing any script. Mirror
        // that invariant: callers must not reach scutil_set_script with empty
        // nameservers. We assert the guard precondition holds here so the build
        // path is never exercised with an empty set.
        let dns = HostDns {
            if_name: "utun9".to_owned(),
            nameservers: vec![],
            search_domains: vec![],
            match_domains: vec!["ts.net".to_owned()],
        };
        let mut net = MacOsHostNet::new();
        assert!(
            net.apply_dns_with(&dns, |_| panic!("no key to remove"))
                .is_ok()
        );
        assert!(!net.dns_set, "no DNS key should be installed on no-op");
    }
}

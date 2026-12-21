//! Go v1.106.0 wgengine/router/osrouter/router_linux.go:748-888,1162-1176,
//! 1813-1856. Commit one table at a time. Never flush a built-in chain or
//! adopt an existing ts-* chain that might belong to another router.

use crate::{
    CGNAT_RANGE, CHROMEOS_VM_RANGE, HostNetError, HostRoutes, NetfilterMode, linux::Family,
};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backend {
    Ipt,
    Nft,
}

// Go util/linuxfw/detector.go:34-75,106-158. In auto, prefer the only
// backend with rules, then nft on a tie. None means a failed probe.
fn choose(mode: &str, missing: bool, ipt: Option<bool>, nft: Option<bool>) -> Backend {
    match mode {
        "nftables" => Backend::Nft,
        "" if missing => Backend::Nft,
        "auto" if nft == Some(true) || (nft.is_some() && ipt != Some(true)) => Backend::Nft,
        _ => Backend::Ipt,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Driver {
    backend: Backend,
    v6_filter: bool,
    v6_nat: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Table {
    family: Family,
    name: &'static str,
    chains: Vec<&'static str>,
    rules: Vec<(&'static str, String)>,
    hooks: Vec<(&'static str, String)>,
}

impl Driver {
    // Go util/linuxfw/iptables_runner.go:83-85,140-209,228-262,351-376,
    // 453-460,475-520,536-595,697-719 and nftables_runner.go:931-978,
    // 1098-1130,1347-1382,1614-1650,1708-1796,1879-1898,1946-2018,
    // 2148-2259. The nft runner also permits explicitly untracked packets.
    fn tables(self, routes: &HostRoutes) -> Result<Vec<Table>, HostNetError> {
        let prefs = routes.netfilter;
        if prefs.mode == NetfilterMode::Off {
            return Ok(Vec::new());
        }
        let tun = &routes.if_name;
        if !crate::valid_if_name(tun) {
            return Err(HostNetError::Route("invalid netfilter interface".into()));
        }
        let nft = self.backend == Backend::Nft;
        let rule = |ipt: String, native: String| if nft { native } else { ipt };
        let jump = |target| rule(format!("-j {target}"), format!("jump {target}"));
        let divert = prefs.mode == NetfilterMode::On;
        let mut tables = Vec::new();
        for family in Family::ALL {
            let v4 = family == Family::V4;
            if !v4 && !self.v6_filter {
                continue;
            }
            let mut filter = Table {
                family,
                name: "filter",
                chains: vec!["ts-input", "ts-forward"],
                hooks: vec![],
                rules: vec![],
            };
            let addr = if v4 {
                Some(routes.self_v4.addr().to_string())
            } else {
                routes.self_v6.map(|ip| ip.addr().to_string())
            };
            let input = "ts-input";
            if let Some(addr) = addr {
                let proto = if v4 { "ip" } else { "ip6" };
                filter.rules.push((
                    input,
                    rule(
                        format!("-i lo -s {addr} -j ACCEPT"),
                        format!("iifname \"lo\" {proto} saddr {addr} accept"),
                    ),
                ));
            }
            filter.rules.push((
                input,
                rule(
                    format!("-i {tun} -j ACCEPT"),
                    format!("iifname \"{tun}\" accept"),
                ),
            ));
            if v4 {
                let mut external = |net, verdict: &str| {
                    filter.rules.push((
                        input,
                        rule(
                            format!("! -i {tun} -s {net} -j {verdict}"),
                            format!(
                                "iifname != \"{tun}\" ip saddr {net} {}",
                                verdict.to_ascii_lowercase()
                            ),
                        ),
                    ))
                };
                if prefs.remove_cgnat_drop_rule {
                    external(CGNAT_RANGE, "RETURN");
                } else {
                    external(CHROMEOS_VM_RANGE, "RETURN");
                    external(CGNAT_RANGE, "DROP");
                }
            }
            let mut forward = |expr| filter.rules.push(("ts-forward", expr));
            forward(rule(
                format!("-i {tun} -j MARK --set-mark 0x40000/0xff0000"),
                format!(
                    "iifname \"{tun}\" counter meta mark set (meta mark & 0xff00ffff) ^ 0x40000"
                ),
            ));
            forward(rule(
                "-m mark --mark 0x40000/0xff0000 -j ACCEPT".into(),
                "meta mark & 0xff0000 == 0x40000 accept".into(),
            ));
            if v4 {
                forward(rule(
                    format!("-o {tun} -s {CGNAT_RANGE} -j DROP"),
                    format!("oifname \"{tun}\" ip saddr {CGNAT_RANGE} drop"),
                ));
            }
            if prefs.stateful_filtering {
                forward(rule(
                    format!("-o {tun} -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP"),
                    format!(
                        "oifname \"{tun}\" ct state != {{ established, related, untracked }} drop"
                    ),
                ));
            }
            forward(rule(
                format!("-o {tun} -j ACCEPT"),
                format!("oifname \"{tun}\" accept"),
            ));
            if divert {
                filter.hooks = vec![("INPUT", jump(input)), ("FORWARD", jump("ts-forward"))];
            }
            tables.push(filter);
            if v4 || self.v6_nat {
                let mut nat = Table {
                    family,
                    name: "nat",
                    chains: vec!["ts-postrouting"],
                    rules: vec![],
                    hooks: vec![],
                };
                if prefs.snat_subnet_routes {
                    nat.rules.push((
                        "ts-postrouting",
                        rule(
                            "-m mark --mark 0x40000/0xff0000 -j MASQUERADE".into(),
                            "meta mark & 0xff0000 == 0x40000 masquerade".into(),
                        ),
                    ));
                }
                if divert {
                    nat.hooks.push(("POSTROUTING", jump("ts-postrouting")));
                }
                tables.push(nat);
            }
            // router_linux.go:555-594. Connmark is independent of subnet SNAT.
            if divert {
                let restore = rule(
                        "-m conntrack --ctstate ESTABLISHED,RELATED -m connmark ! --mark 0x0/0xff0000 -j CONNMARK --restore-mark --nfmask 0xff0000 --ctmask 0xff0000".into(),
                        "ct state established,related ct mark & 0xff0000 != 0 meta mark set ct mark & 0xff0000".into(),
                );
                let save = rule(
                        "-m conntrack --ctstate NEW -m mark ! --mark 0x0/0xff0000 -j CONNMARK --save-mark --nfmask 0xff0000 --ctmask 0xff0000".into(),
                        "ct state new meta mark & 0xff0000 != 0 ct mark set meta mark & 0xff0000".into(),
                );
                tables.push(Table {
                    family,
                    name: "mangle",
                    chains: vec![],
                    rules: vec![],
                    hooks: vec![("PREROUTING", restore), ("OUTPUT", save)],
                });
            }
        }
        Ok(tables)
    }
}

// iptables-restore --noflush commits each table separately. -N must fail
// on collisions, whereas declaring :ts-input would flush someone else's rules.
fn ipt_batch(old: Option<&Table>, new: Option<&Table>) -> String {
    let mut lines = vec![format!("*{}", old.or(new).unwrap().name)];
    if let Some(old) = old {
        for (base, expr) in &old.hooks {
            lines.push(format!("-D {base} {expr}"));
        }
        for chain in &old.chains {
            lines.push(format!("-F {chain}"));
            if new.is_none() {
                lines.push(format!("-X {chain}"));
            }
        }
    }
    if let Some(new) = new {
        if old.is_none() {
            for chain in &new.chains {
                lines.push(format!("-N {chain}"));
            }
        }
        for (base, expr) in &new.hooks {
            lines.push(format!("-I {base} 1 {expr}"));
        }
        for (chain, expr) in &new.rules {
            lines.push(format!("-A {chain} {expr}"));
        }
    }
    lines.push("COMMIT\n".into());
    lines.join("\n")
}

// Go util/linuxfw/nftables_runner.go:931-978,1066-1152,2265-2344.
// Use the conventional tables so accept verdicts work with the host's
// existing chains. Delete only our tagged jumps, by handle in their chain.
fn nft_batch(
    old: Option<&Table>,
    new: Option<&Table>,
    objects: &[Value],
) -> Result<String, HostNetError> {
    let table = old.or(new).unwrap();
    let family = if table.family == Family::V4 {
        "ip"
    } else {
        "ip6"
    };
    let name = table.name;
    let scope = format!("{family} {name}");
    let belongs = |obj: &Value| obj["family"] == family && obj["table"] == name;
    let mut lines = Vec::new();
    if let Some(old) = old {
        for (base, _) in &old.hooks {
            for obj in objects {
                let item = &obj["rule"];
                if belongs(item) && item["chain"] == *base && item["comment"] == "ts-host-net" {
                    let handle = item["handle"]
                        .as_u64()
                        .ok_or_else(|| HostNetError::Route("missing nft rule handle".into()))?;
                    lines.push(format!("delete rule {scope} {base} handle {handle}"));
                }
            }
        }
        for chain in &old.chains {
            lines.push(format!("flush chain {scope} {chain}"));
            if new.is_none() {
                lines.push(format!("delete chain {scope} {chain}"));
            }
        }
    }
    if let Some(new) = new {
        if !objects
            .iter()
            .any(|o| o["table"]["family"] == family && o["table"]["name"] == name)
        {
            lines.push(format!("add table {scope}"));
        }
        if old.is_none() {
            for chain in &new.chains {
                lines.push(format!("create chain {scope} {chain}"));
            }
        }
        // Even nodivert creates conventional base chains for manual jumps.
        let bases: &[&str] = match name {
            "filter" => &["INPUT", "FORWARD"],
            "nat" => &["POSTROUTING"],
            _ => &["PREROUTING", "OUTPUT"],
        };
        for base in bases {
            if !objects
                .iter()
                .any(|o| belongs(&o["chain"]) && o["chain"]["name"] == *base)
            {
                let (kind, priority) = match name {
                    "nat" => ("nat", 100),
                    "mangle" => ("filter", -150),
                    _ => ("filter", 0),
                };
                let hook = base.to_ascii_lowercase();
                lines.push(format!(
                    "create chain {scope} {base} {{ type {kind} hook {hook} priority {priority}; }}"
                ));
            }
        }
        for (base, expr) in &new.hooks {
            lines.push(format!(
                "insert rule {scope} {base} {expr} comment \"ts-host-net\""
            ));
        }
        for (chain, expr) in &new.rules {
            lines.push(format!("add rule {scope} {chain} {expr}"));
        }
    }
    Ok(lines.join("\n") + "\n")
}

#[derive(Default, Clone)]
pub(crate) struct Firewall {
    #[cfg(target_os = "linux")]
    driver: Option<Driver>,
    installed: Vec<Table>,
}

impl Firewall {
    // Track each commit, including successful parts of a failed rollback.
    // Cleanup keeps going if one family/table cannot be removed.
    fn reconcile(
        &mut self,
        target: &[Table],
        cleanup: bool,
        mut commit: impl FnMut(Option<&Table>, Option<&Table>) -> Result<(), HostNetError>,
    ) -> Result<(), HostNetError> {
        let mut failure = None;
        for family in Family::ALL {
            for name in ["filter", "nat", "mangle"] {
                let matches = |t: &Table| t.family == family && t.name == name;
                let old = self.installed.iter().position(matches);
                let was = old.map(|i| &self.installed[i]);
                let want = target.iter().find(|t| matches(t));
                if was == want {
                    continue;
                }
                if let Err(error) = commit(was, want) {
                    if !cleanup {
                        return Err(error);
                    }
                    failure = Some(error);
                    continue;
                }
                if let Some(i) = old {
                    self.installed.remove(i);
                }
                if let Some(t) = want {
                    self.installed.push(t.clone());
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

#[cfg(target_os = "linux")]
mod system {
    use std::{
        io::Write,
        path::Path,
        process::{Command, Stdio},
    };

    use super::*;

    fn nft_objects() -> Result<Vec<Value>, HostNetError> {
        let output = Command::new("nft")
            .args(["-j", "-a", "list", "ruleset"])
            .output()?;
        if !output.status.success() {
            return Err(HostNetError::Route(format!(
                "nft list ruleset: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        let mut json: Value = serde_json::from_slice(&output.stdout)
            .map_err(|e| HostNetError::Route(e.to_string()))?;
        json.get_mut("nftables")
            .and_then(Value::as_array_mut)
            .map(std::mem::take)
            .ok_or_else(|| HostNetError::Route("invalid nft ruleset".into()))
    }

    // Go util/linuxfw/iptables.go:45-82,89-151 and version/distro/distro.go:75-125.
    fn detect() -> Driver {
        let mode = std::env::var("TS_DEBUG_FIREWALL_MODE").unwrap_or_default();
        let nft_only = Path::new("/gokrazy").is_dir()
            || (cfg!(target_arch = "arm")
                && std::fs::read_to_string("/sys/firmware/devicetree/base/model")
                    .is_ok_and(|s| s.trim_matches(['\0', '\r', '\n', '\t', ' ']) == "JetKVM"));
        let backend = if nft_only || mode == "nftables" {
            Backend::Nft
        } else {
            let probe = |bin: &str| Command::new(bin).arg("-S").output();
            let v4 = probe("iptables");
            let v6 = probe("ip6tables");
            let mut results = [&v4, &v6]
                .into_iter()
                .filter_map(|r| r.as_ref().ok().filter(|o| o.status.success()))
                .peekable();
            let ipt = results.peek().is_some().then(|| {
                results.any(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .any(|s| s.trim_start().starts_with("-A "))
                })
            });
            let missing = ipt.is_none()
                && [&v4, &v6].iter().any(|r| {
                    r.as_ref()
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                });
            let nft = if mode == "auto" {
                nft_objects()
                    .ok()
                    .map(|objects| objects.iter().any(|o| o.get("rule").is_some()))
            } else {
                None
            };
            choose(&mode, missing, ipt, nft)
        };
        let available = |table| {
            backend == Backend::Nft
                || Command::new("ip6tables")
                    .args(["-t", table, "-S"])
                    .output()
                    .is_ok_and(|o| o.status.success())
        };
        let v6_filter = available("filter");
        Driver {
            backend,
            v6_filter,
            v6_nat: v6_filter && available("nat"),
        }
    }

    fn commit(
        backend: Backend,
        old: Option<&Table>,
        new: Option<&Table>,
    ) -> Result<(), HostNetError> {
        let (program, args, script) = match backend {
            Backend::Ipt => {
                let bin = match old.or(new).unwrap().family {
                    Family::V4 => "iptables-restore",
                    Family::V6 => "ip6tables-restore",
                };
                (bin, &["--noflush", "--wait", "5"][..], ipt_batch(old, new))
            }
            Backend::Nft => (
                "nft",
                &["-f", "-"][..],
                nft_batch(old, new, &nft_objects()?)?,
            ),
        };
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| HostNetError::Route(format!("{program}: {e}")))?;
        let written = child.stdin.take().unwrap().write_all(script.as_bytes());
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(HostNetError::Route(format!(
                "{program}: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        written?;
        Ok(())
    }

    impl Firewall {
        pub(crate) fn apply(&mut self, routes: &HostRoutes, v6: bool) -> Result<(), HostNetError> {
            // router_linux.go:1929-1943. Do not even probe on Synology or in off mode.
            if routes.netfilter.mode == NetfilterMode::Off || Path::new("/usr/syno").is_dir() {
                return self.replace(&[], false);
            }
            let mut driver = *self.driver.get_or_insert_with(detect);
            driver.v6_filter &= v6;
            let tables = driver.tables(routes)?;
            let enabling = routes.netfilter.mode == NetfilterMode::On
                && !self.installed.iter().any(|t| t.name == "mangle");
            self.replace(&tables, false)?;
            // Go router_linux.go:573-582 leaves the shared sysctl enabled on shutdown.
            if enabling
                && !std::env::var("TS_DEBUG_DISABLE_SRC_VALID_MARK")
                    .is_ok_and(|s| matches!(s.as_str(), "1" | "t" | "T" | "true" | "True" | "TRUE"))
                && let Err(error) =
                    std::fs::write("/proc/sys/net/ipv4/conf/all/src_valid_mark", "1")
            {
                tracing::warn!(%error, "cannot enable src_valid_mark");
            }
            Ok(())
        }

        fn replace(&mut self, target: &[Table], cleanup: bool) -> Result<(), HostNetError> {
            let Some(driver) = self.driver else {
                return Ok(());
            };
            self.reconcile(target, cleanup, |old, new| commit(driver.backend, old, new))
        }

        pub(crate) fn restore(&mut self, previous: &Self) {
            if let Err(error) = self.replace(&previous.installed, true) {
                tracing::warn!(%error, "netfilter cleanup incomplete");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LinuxNetfilter;

    const IPT: Driver = Driver {
        backend: Backend::Ipt,
        v6_filter: true,
        v6_nat: true,
    };
    const NFT: Driver = Driver {
        backend: Backend::Nft,
        ..IPT
    };

    fn routes() -> HostRoutes {
        HostRoutes {
            if_name: "tailscale0".into(),
            self_v4: "100.101.102.104/32".parse().unwrap(),
            netfilter: LinuxNetfilter {
                mode: NetfilterMode::On,
                snat_subnet_routes: true,
                stateful_filtering: true,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn detection_matches_go() {
        use Backend::*;
        assert_eq!(choose("", false, None, None), Ipt);
        assert_eq!(choose("", true, None, None), Nft);
        assert_eq!(choose("iptables", true, None, Some(true)), Ipt);
        assert_eq!(choose("nftables", false, Some(true), None), Nft);
        for (ipt, nft, expected) in [
            (None, None, Ipt),
            (Some(true), Some(false), Ipt),
            (Some(true), Some(true), Nft),
            (Some(false), Some(false), Nft),
            (None, Some(true), Nft),
            (Some(false), None, Ipt),
        ] {
            assert_eq!(choose("auto", false, ipt, nft), expected);
        }
    }

    // wgengine/router/osrouter/router_linux_test.go:104-142 plus the
    // production runner's TUN accepts and nonzero connmark guard
    // (util/linuxfw/iptables_runner.go:228-233,351-359,560-575).
    #[test]
    fn go_subnet_router_rules_in_order() {
        let tables = IPT.tables(&routes()).unwrap();
        assert_eq!(tables.len(), 6);
        assert_eq!(
            ipt_batch(None, Some(&tables[0])),
            "*filter
-N ts-input
-N ts-forward
-I INPUT 1 -j ts-input
-I FORWARD 1 -j ts-forward
-A ts-input -i lo -s 100.101.102.104 -j ACCEPT
-A ts-input -i tailscale0 -j ACCEPT
-A ts-input ! -i tailscale0 -s 100.115.92.0/23 -j RETURN
-A ts-input ! -i tailscale0 -s 100.64.0.0/10 -j DROP
-A ts-forward -i tailscale0 -j MARK --set-mark 0x40000/0xff0000
-A ts-forward -m mark --mark 0x40000/0xff0000 -j ACCEPT
-A ts-forward -o tailscale0 -s 100.64.0.0/10 -j DROP
-A ts-forward -o tailscale0 -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP
-A ts-forward -o tailscale0 -j ACCEPT
COMMIT
"
        );
        assert_eq!(
            ipt_batch(None, Some(&tables[3])),
            "*filter
-N ts-input
-N ts-forward
-I INPUT 1 -j ts-input
-I FORWARD 1 -j ts-forward
-A ts-input -i tailscale0 -j ACCEPT
-A ts-forward -i tailscale0 -j MARK --set-mark 0x40000/0xff0000
-A ts-forward -m mark --mark 0x40000/0xff0000 -j ACCEPT
-A ts-forward -o tailscale0 -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP
-A ts-forward -o tailscale0 -j ACCEPT
COMMIT
"
        );
        for family in tables.chunks_exact(3) {
            assert_eq!(
                ipt_batch(None, Some(&family[1])),
                "*nat
-N ts-postrouting
-I POSTROUTING 1 -j ts-postrouting
-A ts-postrouting -m mark --mark 0x40000/0xff0000 -j MASQUERADE
COMMIT
"
            );
            assert_eq!(ipt_batch(None,Some(&family[2])), "*mangle
-I PREROUTING 1 -m conntrack --ctstate ESTABLISHED,RELATED -m connmark ! --mark 0x0/0xff0000 -j CONNMARK --restore-mark --nfmask 0xff0000 --ctmask 0xff0000
-I OUTPUT 1 -m conntrack --ctstate NEW -m mark ! --mark 0x0/0xff0000 -j CONNMARK --save-mark --nfmask 0xff0000 --ctmask 0xff0000
COMMIT
");
        }
    }

    #[test]
    fn nodivert_preserves_chains_and_off_removes_them() {
        let mut r = routes();
        let on = IPT.tables(&r).unwrap();
        r.netfilter.mode = NetfilterMode::NoDivert;
        r.netfilter.stateful_filtering = false;
        r.netfilter.snat_subnet_routes = false;
        r.netfilter.remove_cgnat_drop_rule = true;
        r.self_v6 = Some("fd7a:115c:a1e0::1/128".parse().unwrap());
        let nd = Driver {
            v6_nat: false,
            ..IPT
        }
        .tables(&r)
        .unwrap();
        assert_eq!(nd.len(), 3);
        assert!(nd.iter().all(|t| t.hooks.is_empty()));
        let filter = ipt_batch(Some(&on[0]), Some(&nd[0]));
        assert!(filter.contains("-D FORWARD -j ts-forward"));
        assert!(filter.contains("! -i tailscale0 -s 100.64.0.0/10 -j RETURN"));
        assert!(!filter.contains("conntrack"));
        assert!(!filter.contains("-X"));
        assert!(ipt_batch(None, Some(&nd[2])).contains("-i lo -s fd7a:115c:a1e0::1 -j ACCEPT"));
        assert_eq!(
            ipt_batch(Some(&on[1]), Some(&nd[1])),
            "*nat\n-D POSTROUTING -j ts-postrouting\n-F ts-postrouting\nCOMMIT\n"
        );
        assert_eq!(
            ipt_batch(Some(&nd[1]), None),
            "*nat\n-F ts-postrouting\n-X ts-postrouting\nCOMMIT\n"
        );
        r.netfilter.mode = NetfilterMode::Off;
        assert!(IPT.tables(&r).unwrap().is_empty());
        assert!(NFT.tables(&r).unwrap().is_empty());
    }

    #[test]
    fn nft_preserves_host_chains_and_removes_only_our_hooks() {
        let tables = NFT.tables(&routes()).unwrap();
        let objects = serde_json::json!([
            {"table":{"family":"ip","name":"filter"}},
            {"chain":{"family":"ip","table":"filter","name":"INPUT"}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","comment":"other","handle":1}},
            {"rule":{"family":"ip6","table":"filter","chain":"INPUT","comment":"ts-host-net","handle":2}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","comment":"ts-host-net","handle":3}}
        ]);
        let objects = objects.as_array().unwrap();
        let script = nft_batch(None, Some(&tables[0]), objects).unwrap();
        assert!(!script.contains("create chain ip filter INPUT"));
        assert!(script.contains("insert rule ip filter INPUT jump ts-input"));
        assert!(script.contains("meta mark set (meta mark & 0xff00ffff) ^ 0x40000"));
        assert!(script.ends_with("oifname \"tailscale0\" ct state != { established, related, untracked } drop\nadd rule ip filter ts-forward oifname \"tailscale0\" accept\n"));
        assert!(nft_batch(None, Some(&tables[4]), &[]).unwrap().ends_with(
            "add rule ip6 nat ts-postrouting meta mark & 0xff0000 == 0x40000 masquerade\n"
        ));
        assert_eq!(
            nft_batch(Some(&tables[0]), None, objects).unwrap(),
            "delete rule ip filter INPUT handle 3
flush chain ip filter ts-input
delete chain ip filter ts-input
flush chain ip filter ts-forward
delete chain ip filter ts-forward
"
        );
    }

    #[test]
    fn reject_interpolated_interface_names() {
        let mut r = routes();
        r.if_name = "tun0\nCOMMIT".into();
        assert!(IPT.tables(&r).is_err());
        assert!(NFT.tables(&r).is_err());
    }

    #[test]
    fn partial_commit_and_failed_cleanup_are_retryable() {
        let tables = IPT.tables(&routes()).unwrap();
        let mut firewall = Firewall::default();
        let fail = || Err(HostNetError::Route("busy".into()));
        assert!(
            firewall
                .reconcile(&tables, false, |_, new| {
                    if new.unwrap().name == "mangle" {
                        fail()
                    } else {
                        Ok(())
                    }
                })
                .is_err()
        );
        assert_eq!(firewall.installed, tables[..2]);
        assert!(
            firewall
                .reconcile(&[], true, |old, _| {
                    if old.unwrap().name == "filter" {
                        fail()
                    } else {
                        Ok(())
                    }
                })
                .is_err()
        );
        assert_eq!(firewall.installed, tables[..1]);
        firewall.reconcile(&[], true, |_, _| Ok(())).unwrap();
        assert!(firewall.installed.is_empty());
        firewall.reconcile(&tables, false, |_, _| Ok(())).unwrap();
        firewall
            .reconcile(&tables, false, |_, _| panic!("redundant write"))
            .unwrap();
    }
}

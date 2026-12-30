//! Go v1.106.0 wgengine/router/osrouter/router_linux.go:748-888,1162-1176,
//! 1813-1856. Commit one table at a time, always from its live state.
//!
//! The ts-* chain names are ours, as they are in Go: chains a crashed process left are reused
//! and refilled. The caller holds the network namespace's router lease, so no live router owns
//! them. Never flush a built-in chain, and remove a rule from one only if it carries [`TAG`].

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
// backend with rules, then nft on a tie. None means a failed probe. With the backend comes the
// name that Go gives to the choice and its reason (`hostinfo.SetFirewallMode`).
fn choose(
    mode: &str,
    missing: bool,
    ipt: Option<bool>,
    nft: Option<bool>,
) -> (Backend, &'static str) {
    match mode {
        "nftables" => (Backend::Nft, "nft-forced"),
        "" if missing => (Backend::Nft, "nft-forced"),
        "iptables" => (Backend::Ipt, "ipt-forced"),
        "auto" => match (ipt, nft) {
            (Some(false) | None, Some(true)) => (Backend::Nft, "nft-inuse"),
            (Some(true), Some(false) | None) => (Backend::Ipt, "ipt-inuse"),
            (_, Some(_)) => (Backend::Nft, "nft"),
            (Some(false), None) => (Backend::Ipt, "ipt"),
            (None, None) => (Backend::Ipt, "ipt-fb"),
        },
        _ => (Backend::Ipt, "ipt-default"),
    }
}

/// What `iptables -S` and `ip6tables -S` say: whether iptables is missing, and whether it has rules if
/// one of them worked (Go v1.106.8 `util/linuxfw/iptables.go:45-93`). Go waits for both without a limit.
/// One that does not end in time is there, so the host is not one without iptables.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn iptables_use(listings: [std::io::Result<std::process::Output>; 2]) -> (bool, Option<bool>) {
    let failed = |kind| {
        let mut errors = listings.iter().filter_map(|l| l.as_ref().err());
        errors.any(|e| e.kind() == kind)
    };
    let mut rules = None;
    for listing in listings.iter().flatten().filter(|o| o.status.success()) {
        let listing = String::from_utf8_lossy(&listing.stdout);
        let has_rules = listing.lines().any(|l| l.trim_start().starts_with("-A "));
        rules = Some(rules == Some(true) || has_rules);
    }
    use std::io::ErrorKind::{NotFound, TimedOut};
    let missing = rules.is_none() && failed(NotFound) && !failed(TimedOut);
    (missing, rules)
}

/// Whether this host has an IPv6 table, from what `ip6tables` said when it had to list it. An error
/// if that says nothing about the host: the program did not end in time, or another one kept the lock.
/// Go waits for both without a limit (go-iptables v0.8.0 `runWithOutput`).
#[cfg(any(target_os = "linux", all(test, unix)))]
fn has_table(listing: std::io::Result<std::process::Output>) -> Result<bool, HostNetError> {
    let unknown = |why: &str| {
        let why = format!("ip6tables: {why}; the IPv6 rules are not in place");
        Err(HostNetError::Route(why))
    };
    match listing {
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => unknown(&e.to_string()),
        Err(_) => Ok(false),
        Ok(o) if o.status.success() => Ok(true),
        Ok(o) => match String::from_utf8_lossy(&o.stderr).trim() {
            why if why.contains("xtables lock") => unknown(why),
            _ => Ok(false),
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Driver {
    backend: Backend,
    /// The choice of `backend` as Go reports it to control.
    mode: &'static str,
    v6_filter: bool,
    v6_nat: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Table {
    family: Family,
    name: &'static str,
    chains: Vec<&'static str>,
    rules: Vec<(&'static str, String)>,
    /// Whether `rules` carry [`TAG`].
    tagged: bool,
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
                tagged: false,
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
            // In front of the CGNAT rules, so that a peer whose own address is in that range reaches
            // the port. WireGuard trusts no source address. At a normal start, Go v1.106.8 has the
            // same order: it knows the port before it writes the rules, and adds the CGNAT rules last
            // (wgengine/router/osrouter/router_linux.go:711-762,861-879,911-917). Here a port that
            // comes or changes later goes to the same place.
            let port = if v4 {
                prefs.udp_port_v4
            } else {
                prefs.udp_port_v6
            };
            // A socket that is not bound yet has port 0.
            if let Some(port) = port.filter(|port| *port != 0) {
                filter.rules.push((
                    input,
                    rule(
                        format!("-p udp --dport {port} -j ACCEPT"),
                        format!("udp dport {port} accept"),
                    ),
                ));
            }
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
                filter.tagged = true;
            }
            tables.push(filter);
            if v4 || self.v6_nat {
                let mut nat = Table {
                    family,
                    name: "nat",
                    chains: vec!["ts-postrouting"],
                    rules: vec![],
                    hooks: vec![],
                    tagged: divert,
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
                    tagged: true,
                });
            }
        }
        Ok(tables)
    }
}

/// The comment on every rule we put in a built-in chain. An administrator may add the same jump
/// by hand, above all in nodivert mode, and only the comment tells the two apart. The rules in our
/// own chains carry it too, so that [`foreign`] can tell them from those of another program that uses
/// the same chain names. Not in nodivert mode, which works on a kernel without comments.
const TAG: &str = "ts-host-net";

/// Every table we use.
const TABLES: [&str; 3] = ["filter", "nat", "mangle"];

/// Our chains in a table, and the built-in chains our hooks go in.
fn layout(table: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match table {
        "filter" => (&["ts-input", "ts-forward"], &["INPUT", "FORWARD"]),
        "nat" => (&["ts-postrouting"], &["POSTROUTING"]),
        _ => (&[], &["PREROUTING", "OUTPUT"]),
    }
}

/// What one table holds now that matters to us, whichever process put it there.
#[derive(Debug, Default, PartialEq, Eq)]
struct Live {
    /// One statement per tagged rule in a built-in chain, each deleting that rule.
    unhook: Vec<String>,
    /// The chains with our names that exist.
    chains: Vec<&'static str>,
    /// Those of `chains` that nothing shows to be ours. See [`foreign`].
    foreign: Vec<&'static str>,
    /// nft only: the table does not exist.
    no_table: bool,
    /// nft only: the built-in chains that do not exist.
    no_bases: Vec<&'static str>,
}

/// The words of a rule as `iptables -S` prints it. A value with a space or another special
/// character stands in double quotes, with a backslash before a quote or backslash inside it, so
/// what an administrator wrote in a comment stays one word.
fn rule_words(rule: &str) -> Vec<String> {
    let mut words = vec![];
    let mut word = None;
    let mut quoted = false;
    let mut chars = rule.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                word.get_or_insert_with(String::new);
            }
            '\\' if quoted => word.get_or_insert_with(String::new).extend(chars.next()),
            c if c.is_whitespace() && !quoted => words.extend(word.take()),
            c => word.get_or_insert_with(String::new).push(c),
        }
    }
    words.extend(word);
    words
}

/// What tells whose a rule is.
struct Mark {
    chain: String,
    tagged: bool,
    /// The chain it jumps to, if any.
    target: Option<String>,
}

/// The chains that another program can have made, although they have our names. A chain is ours if
/// all its rules are, or if our hook is the only rule that jumps to it. The second is for the chains
/// of a version that tagged only its hooks.
fn foreign(chains: &[&'static str], rules: &[Mark]) -> Vec<&'static str> {
    let ours = |chain: &str| {
        let all_tagged = |rules: &mut dyn Iterator<Item = &Mark>| {
            let mut rules = rules.peekable();
            rules.peek().is_some() && rules.all(|r| r.tagged)
        };
        all_tagged(&mut rules.iter().filter(|r| r.chain == chain))
            || all_tagged(&mut rules.iter().filter(|r| r.target.as_deref() == Some(chain)))
    };
    chains.iter().copied().filter(|c| !ours(c)).collect()
}

/// Read `iptables -t <table> -S`.
fn ipt_live(table: &str, listing: &str) -> Live {
    let (chains, bases) = layout(table);
    let mut live = Live::default();
    let mut marks = vec![];
    for line in listing.lines() {
        if let Some(name) = line.strip_prefix("-N ") {
            live.chains
                .extend(chains.iter().filter(|c| **c == name.trim()));
        } else if let Some(rule) = line.strip_prefix("-A ") {
            let words = rule_words(rule);
            let tagged = words.windows(2).any(|w| w[0] == "--comment" && w[1] == TAG);
            if tagged && bases.contains(&words[0].as_str()) {
                live.unhook.push(format!("-D {rule}"));
            }
            marks.push(Mark {
                tagged,
                target: words
                    .windows(2)
                    .find(|w| w[0] == "-j" || w[0] == "-g")
                    .map(|w| w[1].clone()),
                chain: words.into_iter().next().unwrap_or_default(),
            });
        }
    }
    live.foreign = foreign(&live.chains, &marks);
    live
}

/// Where the hooks of [`ipt_live`] are: the built-in chain, how many rules it has, and which of them
/// are ours, counted from 0.
fn ipt_hooks(table: &str, listing: &str) -> Vec<(&'static str, usize, Vec<usize>)> {
    let read = |base: &&'static str| {
        let rules: Vec<_> = listing
            .lines()
            .filter_map(|line| Some(rule_words(line.strip_prefix("-A ")?)))
            .filter(|words| words[0] == **base)
            .collect();
        let ours = rules
            .iter()
            .enumerate()
            .filter(|(_, words)| words.windows(2).any(|w| w[0] == "--comment" && w[1] == TAG));
        (*base, rules.len(), ours.map(|(at, _)| at).collect())
    };
    layout(table).1.iter().map(read).collect()
}

/// The rules of a built-in chain that only have a comment and a jump to one of our chains, and whether
/// the comment is ours. nft shows the same rules, but not the text: [`old_hooks`].
fn ipt_jumps(table: &str, base: &str, listing: &str) -> Vec<bool> {
    let chains = layout(table).0;
    let rules = listing.lines().filter_map(|l| l.strip_prefix("-A "));
    let jump = |rule: &str| match &rule_words(rule)
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()[..]
    {
        [b, "-m", "comment", "--comment", text, "-j", to] if *b == base && chains.contains(to) => {
            Some(*text == TAG)
        }
        _ => None,
    };
    rules.filter_map(jump).collect()
}

fn nft_scope(family: Family, table: &str) -> String {
    let family = if family == Family::V4 { "ip" } else { "ip6" };
    format!("{family} {table}")
}

/// Read the objects of `nft -j -a list ruleset`. A rule is deleted by handle in its chain
/// (Go util/linuxfw/nftables_runner.go:1132-1150).
fn nft_live(family: Family, table: &str, objects: &[Value]) -> Result<Live, HostNetError> {
    let scope = nft_scope(family, table);
    let (chains, bases) = layout(table);
    let is = |o: &Value, key: &str| {
        o["family"]
            .as_str()
            .zip(o[key].as_str())
            .is_some_and(|(f, t)| scope.split_once(' ') == Some((f, t)))
    };
    let has_chain = |name: &str| {
        objects
            .iter()
            .any(|o| is(&o["chain"], "table") && o["chain"]["name"] == name)
    };
    let mut live = Live {
        chains: chains.iter().copied().filter(|c| has_chain(c)).collect(),
        foreign: vec![],
        no_table: !objects.iter().any(|o| is(&o["table"], "name")),
        no_bases: bases.iter().copied().filter(|b| !has_chain(b)).collect(),
        ..Live::default()
    };
    for rule in objects.iter().map(|o| &o["rule"]) {
        let base = bases.iter().find(|b| rule["chain"] == **b);
        if let Some(base) = base
            && is(rule, "table")
            && rule["comment"] == TAG
        {
            let handle = rule["handle"]
                .as_u64()
                .ok_or_else(|| HostNetError::Route("missing nft rule handle".into()))?;
            live.unhook
                .push(format!("delete rule {scope} {base} handle {handle}"));
        }
    }
    live.foreign = foreign(&live.chains, &nft_marks(family, table, objects));
    Ok(live)
}

/// The rules of one table in what nft lists.
fn nft_rules<'a>(
    family: Family,
    table: &str,
    objects: &'a [Value],
) -> impl Iterator<Item = &'a Value> {
    let scope = nft_scope(family, table);
    objects.iter().map(|o| &o["rule"]).filter(move |r| {
        let here = r["family"].as_str().zip(r["table"].as_str());
        here.is_some_and(|here| scope.split_once(' ') == Some(here))
    })
}

fn nft_marks(family: Family, table: &str, objects: &[Value]) -> Vec<Mark> {
    let target = |e: &Value| {
        let mut verbs = ["jump", "goto"].iter();
        verbs.find_map(|verb| e[*verb]["target"].as_str().map(str::to_owned))
    };
    nft_rules(family, table, objects)
        .map(|rule| Mark {
            chain: rule["chain"].as_str().unwrap_or_default().to_owned(),
            tagged: rule["comment"] == TAG,
            target: rule["expr"]
                .as_array()
                .and_then(|e| e.iter().find_map(target)),
        })
        .collect()
}

/// The handles of the rules in one chain, in their order.
fn nft_handles(family: Family, table: &str, chain: &str, objects: &[Value]) -> Vec<u64> {
    nft_rules(family, table, objects)
        .filter(|r| r["chain"] == chain)
        .filter_map(|r| r["handle"].as_u64())
        .collect()
}

/// Read a table that the nf_tables variant of iptables wrote, so that nft can take it over in one
/// transaction. nft shows a comment of iptables without its text, so `listing`, from
/// `iptables -t <table> -S`, says which rules of a built-in chain are ours, and nft gives the handle
/// of the rule at the same place. `before` and `after` are what nft listed around it. If their rules
/// differ, the table changed in between, and the answer is `None`.
///
/// iptables cannot read every rule of nft. It then fails, for which `listing` is empty, or it leaves
/// rules out. For a chain where the numbers differ, only the rules that [`old_hooks`] finds in nft
/// count. If the listing has as many of them, it says which are ours. If not, they all go, but only if
/// this process sets hooks of its own (`divert`).
fn nft_live_over_ipt(
    family: Family,
    table: &str,
    before: &[Value],
    listing: &str,
    after: &[Value],
    divert: bool,
) -> Result<Option<Live>, HostNetError> {
    let mut live = nft_live(family, table, after)?;
    let scope = nft_scope(family, table);
    for (base, rules, ours) in ipt_hooks(table, listing) {
        let handles = nft_handles(family, table, base, after);
        if handles != nft_handles(family, table, base, before) {
            return Ok(None);
        }
        let old = if handles.len() == rules {
            ours.into_iter().map(|at| handles[at]).collect()
        } else {
            let hooks = old_hooks(family, table, base, after);
            let jumps = ipt_jumps(table, base, listing);
            if hooks.len() == jumps.len() {
                let ours = hooks.into_iter().zip(jumps).filter(|(_, ours)| *ours);
                ours.map(|(handle, _)| handle).collect()
            } else if divert {
                hooks
            } else {
                vec![]
            }
        };
        // A rule that is replaced in place keeps its handle.
        let shown = |objects: &[Value], handle: u64| {
            let mut rules = nft_rules(family, table, objects);
            let rule = rules.find(|r| r["handle"] == handle)?;
            let mut expr = rule["expr"].as_array().cloned().unwrap_or_default();
            expr.retain(|e| e.get("counter").is_none());
            Some((rule["comment"].clone(), expr))
        };
        if old.iter().any(|h| shown(before, *h) != shown(after, *h)) {
            return Ok(None);
        }
        for handle in old {
            let delete = format!("delete rule {scope} {base} handle {handle}");
            if !live.unhook.contains(&delete) {
                live.unhook.push(delete);
            }
        }
    }
    // The comments decide whose the chains are, and only iptables reads those here.
    let seen = ipt_live(table, listing);
    live.foreign
        .retain(|c| !seen.chains.contains(c) || seen.foreign.contains(c));
    Ok(Some(live))
}

/// The hooks that iptables wrote in one built-in chain, as far as nft shows them: a comment without
/// its text, a counter, and a jump to one of our chains. Without the text, a jump that the
/// administrator made with iptables and a comment looks the same. It does nothing beside our own hook,
/// so that one can replace it, but in nodivert mode it can be the only jump, and has to stay.
/// The rules in `mangle` do not jump: if they stay, they set the same mark a second time.
fn old_hooks(family: Family, table: &str, base: &str, objects: &[Value]) -> Vec<u64> {
    let is_hook = |rule: &&Value| {
        let expr = rule["expr"].as_array().map_or(&[][..], Vec::as_slice);
        // Older versions of nft give no name.
        let comment = |e: &Value| {
            e.get("xt")
                .is_some_and(|xt| xt["name"].is_null() || xt["name"] == "comment")
        };
        let jump = |e: &Value| {
            let target = e["jump"]["target"].as_str();
            target.is_some_and(|t| layout(table).0.contains(&t))
        };
        expr.iter().any(comment)
            && expr.iter().any(jump)
            && expr
                .iter()
                .all(|e| comment(e) || jump(e) || e.get("counter").is_some())
    };
    nft_rules(family, table, objects)
        .filter(|r| r["chain"] == base)
        .filter(is_hook)
        .filter_map(|r| r["handle"].as_u64())
        .collect()
}

/// One transaction that takes `table` from `live` to `new`, or that withdraws our rules.
/// It replaces the old rules and hooks together, so no packet meets a mix of old and new rules
/// or a table without either.
fn batch(
    backend: Backend,
    family: Family,
    table: &str,
    live: &Live,
    new: Option<&Table>,
) -> String {
    match backend {
        Backend::Ipt => ipt_batch(table, live, new),
        Backend::Nft => nft_batch(family, table, live, new),
    }
}

// iptables-restore --noflush commits each table separately. A `:chain` line creates the chain
// or flushes it if it exists, as Go's AddChains does (util/linuxfw/iptables_runner.go:190-209).
fn ipt_batch(table: &str, live: &Live, new: Option<&Table>) -> String {
    let mut lines = vec![format!("*{table}")];
    let chains = new.map_or(&live.chains, |t| &t.chains);
    lines.extend(chains.iter().map(|c| format!(":{c} - [0:0]")));
    lines.extend(live.unhook.iter().cloned());
    if let Some(new) = new {
        for (base, expr) in &new.hooks {
            lines.push(format!("-I {base} 1 -m comment --comment {TAG} {expr}"));
        }
        for (chain, expr) in &new.rules {
            let tag = match new.tagged {
                true => format!("-m comment --comment {TAG} "),
                false => String::new(),
            };
            lines.push(format!("-A {chain} {tag}{expr}"));
        }
    }
    lines.push("COMMIT\n".into());
    lines.join("\n")
}

// Go util/linuxfw/nftables_runner.go:931-978,1066-1152,2265-2344.
// Use the conventional tables so accept verdicts work with the host's
// existing chains. `add chain` keeps a chain that exists.
fn nft_batch(family: Family, table: &str, live: &Live, new: Option<&Table>) -> String {
    let scope = nft_scope(family, table);
    let mut lines = live.unhook.clone();
    if new.is_some() && live.no_table {
        lines.push(format!("add table {scope}"));
    }
    for chain in new.map_or(&live.chains, |t| &t.chains) {
        lines.push(format!("add chain {scope} {chain}"));
        lines.push(format!("flush chain {scope} {chain}"));
    }
    if let Some(new) = new {
        // Even nodivert creates conventional base chains for manual jumps.
        for base in &live.no_bases {
            // Like the chains iptables makes, or its nf_tables variant could not use them later. Go
            // gives mangle OUTPUT the type `filter` (util/linuxfw/nftables_runner.go:2325).
            // `route` differs only for a packet whose mark changes there, which no rule of ours does.
            let (kind, priority) = match (table, *base) {
                ("nat", _) => ("nat", 100),
                ("mangle", "OUTPUT") => ("route", -150),
                ("mangle", _) => ("filter", -150),
                _ => ("filter", 0),
            };
            let hook = base.to_ascii_lowercase();
            lines.push(format!(
                "create chain {scope} {base} {{ type {kind} hook {hook} priority {priority}; }}"
            ));
        }
        for (base, expr) in &new.hooks {
            lines.push(format!(
                "insert rule {scope} {base} {expr} comment \"{TAG}\""
            ));
        }
        for (chain, expr) in &new.rules {
            let tag = match new.tagged {
                true => format!(" comment \"{TAG}\""),
                false => String::new(),
            };
            lines.push(format!("add rule {scope} {chain} {expr}{tag}"));
        }
    }
    lines.join("\n") + "\n"
}

fn delete_chain(backend: Backend, family: Family, table: &str, chain: &str) -> String {
    match backend {
        Backend::Ipt => format!("*{table}\n-X {chain}\nCOMMIT\n"),
        Backend::Nft => format!("delete chain {} {chain}\n", nft_scope(family, table)),
    }
}

/// The host's packet filter through one backend. The host runs real commands; tests simulate.
trait Kernel {
    fn live(&self, family: Family, table: &str) -> Result<Live, HostNetError>;
    /// Run `script` as one transaction.
    fn run(&self, family: Family, script: &str) -> Result<(), HostNetError>;
}

/// Whether a listing failed because there is nothing to list: the program is not installed, or the
/// host has no such table. Only the text of the program tells this from any other failure.
fn nothing_to_list(error: &HostNetError) -> bool {
    let why = error.to_string();
    [
        // The program is not installed.
        crate::process::MISSING,
        "No such file or directory",
        // iptables: the kernel has no such table, or no iptables at all.
        "Table does not exist",
        "do you need to insmod?",
        // The kernel has no nf_tables, or no IPv6.
        "Protocol not supported",
        "Address family not supported",
    ]
    .iter()
    .any(|text| why.contains(text))
}

/// Bring one table to `new`. `tracked` says that this process has rules in it, so failing to
/// read it is an error; otherwise a table that cannot be read holds nothing of ours to remove.
/// `managed` says that firewall management is on, and then the chain names are ours. Without it, only
/// the chains that are known to be ours go: another program can use the same names.
fn commit(
    kernel: &impl Kernel,
    backend: Backend,
    family: Family,
    table: &str,
    tracked: bool,
    managed: bool,
    new: Option<&Table>,
) -> Result<(), HostNetError> {
    let mut live = match kernel.live(family, table) {
        Err(error) if new.is_none() && !tracked => {
            if nothing_to_list(&error) {
                tracing::debug!(%error, ?family, table, "no netfilter table to clean up");
            } else {
                tracing::warn!(%error, ?family, table, ?backend, "cannot read a netfilter table, so rules of an earlier process can still be there");
            }
            return Ok(());
        }
        live => live?,
    };
    if new.is_none() && !tracked && !managed && !live.foreign.is_empty() {
        tracing::warn!(?family, table, chains = ?live.foreign, "netfilter chains that may not be ours stay");
        live.chains.retain(|c| !live.foreign.contains(c));
    }
    if new.is_none() && live.unhook.is_empty() && live.chains.is_empty() {
        return Ok(());
    }
    kernel.run(family, &batch(backend, family, table, &live, new))?;
    if new.is_none() {
        // The hooks are gone and the chains are empty, so nothing of ours acts on traffic. A chain
        // cannot go while a rule of someone else jumps to it, and then only that chain stays. Go
        // v1.106.0 removes the hooks first too, and ignores a chain it cannot delete
        // (`util/linuxfw/iptables_runner.go:433-449`,
        // `wgengine/router/osrouter/router_linux.go:776-792`).
        for chain in &live.chains {
            let script = delete_chain(backend, family, table, chain);
            if let Err(error) = kernel.run(family, &script) {
                tracing::warn!(%error, ?family, table, chain, "netfilter chain stays, empty");
            }
        }
    }
    Ok(())
}

/// The backends to search for rules of an earlier process once the rules of `used` are in. When
/// iptables is the nf_tables variant, both backends use the same tables, and `Firewall::apply` has
/// looked there before.
fn other_stores(used: Option<Backend>, iptables_is_nft: bool) -> Vec<Backend> {
    [Backend::Ipt, Backend::Nft]
        .into_iter()
        .filter(|b| used.is_none_or(|used| used != *b && !iptables_is_nft))
        .collect()
}

/// The tables of a family where rules of nft have to go before iptables can write: those that iptables
/// cannot read, and those where nft shows a rule with our comment, which iptables does not see as ours.
/// Other tables keep their rules, and with them their drops, until the new ones replace them.
/// If iptables cannot read `filter`, all of them go: nodivert mode sets no comments, but always leaves a
/// rule there that iptables cannot read.
fn tables_to_sweep(
    readable: impl Fn(&str) -> bool,
    ours: impl Fn(&str) -> bool,
) -> Vec<&'static str> {
    if !readable("filter") {
        return TABLES.to_vec();
    }
    let sweep = |table: &&str| ours(table) || !readable(table);
    TABLES.into_iter().filter(sweep).collect()
}

#[derive(Default, Clone)]
pub(crate) struct Firewall {
    #[cfg(target_os = "linux")]
    driver: Option<Driver>,
    /// The mode of the last `driver`. It outlives one that `restore` forgets.
    #[cfg(target_os = "linux")]
    mode: &'static str,
    /// Whether `driver` does not know yet which IPv6 tables there are.
    #[cfg(target_os = "linux")]
    v6_unknown: bool,
    installed: Vec<Table>,
    /// Tables whose last write did not end in time. They can have the old rules or the new ones.
    in_doubt: Vec<(Family, &'static str)>,
    /// Whether the rules an earlier process left have been replaced or removed. Until then every
    /// table is visited, not only the ones this process knows.
    swept: bool,
    /// Whether the last apply could not find out which IPv6 tables there are. It leaves them as they
    /// are then: the rules of an earlier process are better than none. This process has none there itself
    /// then: it gets some only after the answer, and forgets the answer only when it has no rules left.
    leave_v6: bool,
    /// What the last apply left to do after it put its rules in.
    #[cfg(target_os = "linux")]
    late: Option<String>,
    /// Whether `src_valid_mark` was turned on for the rules that need it.
    #[cfg(target_os = "linux")]
    valid_mark: bool,
}

impl Firewall {
    /// Which firewall was chosen and why, empty before it was needed (Go `hostinfo.FirewallMode`).
    #[cfg(target_os = "linux")]
    pub(crate) fn mode(&self) -> &'static str {
        self.mode
    }

    /// Choose a tool as an apply does. Returns whether there was none.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn chooses_for_test(&mut self) -> bool {
        let driver = Driver {
            backend: Backend::Nft,
            mode: "nft",
            v6_filter: true,
            v6_nat: true,
        };
        self.driver.replace(driver).is_none()
    }

    /// Why the caller has to apply again although the last apply worked: the IPv6 rules are not in, or
    /// rules of an earlier process can still act.
    #[cfg(target_os = "linux")]
    pub(crate) fn late(&self) -> Option<&str> {
        self.late.as_deref()
    }

    /// An apply in which a program hung after the new rules were in.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn hangs_in_sweep_for_test(&mut self, hangs: bool) {
        self.late = hangs.then(|| "a program hung".into());
    }

    /// Whether none of our rules are left.
    #[cfg(target_os = "linux")]
    pub(crate) fn is_empty(&self) -> bool {
        self.installed.is_empty() && self.in_doubt.is_empty()
    }

    // Track each commit, including successful parts of a failed rollback.
    // Cleanup keeps going if one family/table cannot be removed.
    fn reconcile(
        &mut self,
        target: &[Table],
        cleanup: bool,
        mut commit: impl FnMut(Family, &str, bool, Option<&Table>) -> Result<(), HostNetError>,
    ) -> Result<(), HostNetError> {
        let mut failure = None;
        for family in Family::ALL {
            if self.leave_v6 && family == Family::V6 {
                let mut ours = self.installed.iter().map(|t| t.family);
                debug_assert!(
                    ours.all(|f| f != family) && self.in_doubt.iter().all(|(f, _)| *f != family),
                    "our own IPv6 rules would stay"
                );
                continue;
            }
            for name in TABLES {
                let matches = |t: &Table| t.family == family && t.name == name;
                let old = self.installed.iter().position(matches);
                let was = old.map(|i| &self.installed[i]);
                let want = target.iter().find(|t| matches(t));
                let in_doubt = self.in_doubt.contains(&(family, name));
                if was == want && self.swept && !in_doubt {
                    continue;
                }
                // A rollback or a teardown takes out what this process put in. Rules of an earlier
                // one that are not replaced yet stay: its spoofing guard is better than none.
                if cleanup && was.is_none() && want.is_none() && !in_doubt {
                    continue;
                }
                if let Err(error) = commit(family, name, was.is_some() || in_doubt, want) {
                    if error.is_timeout() && !in_doubt {
                        self.in_doubt.push((family, name));
                    }
                    if !cleanup {
                        return Err(error);
                    }
                    failure = Some(error);
                    continue;
                }
                self.in_doubt.retain(|table| *table != (family, name));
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

/// Whether the IPv6 tables need our rules. Without IPv6 on the TUN (`on_tun`), the WireGuard socket can
/// still have an IPv6 port to let in. Go looks only at the host for that port too (`getV6FilteringAvailable`,
/// v1.106.8 `wgengine/router/osrouter/router_linux.go:927-934`).
#[cfg(any(target_os = "linux", test))]
fn needs_v6(routes: &HostRoutes, on_tun: bool) -> bool {
    on_tun || routes.netfilter.udp_port_v6.is_some_and(|port| port != 0)
}

#[cfg(target_os = "linux")]
mod system {
    use std::{
        io,
        path::Path,
        process::{Command, Output},
    };

    use super::*;
    use crate::process;

    fn output(program: &str, args: &[&str], input: &str) -> io::Result<Output> {
        process::output(Command::new(program).args(args), input, process::LIMIT)
    }

    pub(super) fn nft_objects() -> Result<Vec<Value>, HostNetError> {
        let output = output("nft", &["-j", "-a", "list", "ruleset"], "")
            .map_err(|e| HostNetError::Route(format!("nft list ruleset: {e}")))?;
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
        let jetkvm = || {
            cfg!(target_arch = "arm")
                && std::fs::read_to_string("/sys/firmware/devicetree/base/model")
                    .is_ok_and(|s| s.trim_matches(['\0', '\r', '\n', '\t', ' ']) == "JetKVM")
        };
        let (backend, mode) = if Path::new("/gokrazy").is_dir() {
            (Backend::Nft, "nft-gokrazy")
        } else if jetkvm() {
            (Backend::Nft, "nft-jetkvm")
        } else if mode == "nftables" {
            choose(&mode, false, None, None)
        } else {
            let probe = |bin: &str| output(bin, &["-S"], "");
            let (missing, ipt) = iptables_use([probe("iptables"), probe("ip6tables")]);
            // With `auto`, a program that hangs counts as one that does not work. Then the rules go in with
            // the other one.
            let nft = if mode == "auto" {
                nft_objects()
                    .ok()
                    .map(|objects| objects.iter().any(|o| o.get("rule").is_some()))
            } else {
                None
            };
            choose(&mode, missing, ipt, nft)
        };
        Driver {
            backend,
            mode,
            v6_filter: false,
            v6_nat: false,
        }
    }

    impl Driver {
        /// Find out which IPv6 tables there are.
        fn probe_v6(&mut self) -> Result<(), HostNetError> {
            let has = |table| match self.backend {
                Backend::Nft => Ok(true),
                Backend::Ipt => {
                    let args = ["--wait", "5", "-t", table, "-S"];
                    has_table(output("ip6tables", &args, ""))
                }
            };
            let filter = has("filter")?;
            let nat = filter && has("nat")?;
            (self.v6_filter, self.v6_nat) = (filter, nat);
            Ok(())
        }
    }

    /// Only a write that does not end in time is a [timeout](HostNetError::is_timeout): a table can
    /// then have changed.
    fn run(program: &str, args: &[&str], script: &str) -> Result<(), HostNetError> {
        let output = output(program, args, script).map_err(|e| match e.kind() {
            io::ErrorKind::TimedOut => HostNetError::Io(e),
            _ => HostNetError::Route(format!("{program}: {e}")),
        })?;
        if !output.status.success() {
            return Err(HostNetError::Route(format!(
                "{program}: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(())
    }

    impl Kernel for Backend {
        fn live(&self, family: Family, table: &str) -> Result<Live, HostNetError> {
            if *self == Backend::Nft {
                return nft_live(family, table, &nft_objects()?);
            }
            Ok(ipt_live(table, &ipt_listing(family, table)?))
        }

        fn run(&self, family: Family, script: &str) -> Result<(), HostNetError> {
            match (self, family) {
                (Backend::Nft, _) => run("nft", &["-f", "-"], script),
                (_, Family::V4) => run("iptables-restore", &["--noflush", "--wait", "5"], script),
                (_, Family::V6) => run("ip6tables-restore", &["--noflush", "--wait", "5"], script),
            }
        }
    }

    /// nft over tables that the nf_tables variant of iptables may have written. It takes the old
    /// rules out in the transaction that puts the new ones in, so the spoofing guard has no gap, and
    /// it stays as it is if that transaction fails.
    pub(super) struct OverIptables {
        /// Whether the new rules of the table have hooks of their own.
        pub(super) divert: bool,
    }

    impl Kernel for OverIptables {
        fn live(&self, family: Family, table: &str) -> Result<Live, HostNetError> {
            let mut before = nft_objects()?;
            // Without the nf_tables variant for this family there is no listing, and no rules of it
            // to find. A host can have `iptables` and not `ip6tables`.
            if iptables_is_nft(family) != Some(true) {
                return nft_live(family, table, &before);
            }
            for _ in 0..5 {
                let listing = ipt_listing(family, table).unwrap_or_else(|error| {
                    tracing::debug!(%error, ?family, table, "iptables cannot list this table");
                    String::new()
                });
                let after = nft_objects()?;
                if let Some(live) =
                    nft_live_over_ipt(family, table, &before, &listing, &after, self.divert)?
                {
                    return Ok(live);
                }
                before = after;
            }
            Err(HostNetError::Route(format!(
                "the rules in {} do not stay the same for long enough to read them",
                nft_scope(family, table)
            )))
        }

        fn run(&self, family: Family, script: &str) -> Result<(), HostNetError> {
            Backend::Nft.run(family, script)
        }
    }

    fn iptables(family: Family) -> &'static str {
        match family {
            Family::V4 => "iptables",
            Family::V6 => "ip6tables",
        }
    }

    pub(super) fn ipt_listing(family: Family, table: &str) -> Result<String, HostNetError> {
        let program = iptables(family);
        let output = output(program, &["--wait", "5", "-t", table, "-S"], "")
            .map_err(|e| HostNetError::Route(format!("{program}: {e}")))?;
        if !output.status.success() {
            return Err(HostNetError::Route(format!(
                "{program} -t {table} -S: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// Remove what an earlier process left where this one does not write. Best effort, as Go's
    /// cleanup of both backends at start (wgengine/router/osrouter/router_linux.go:1944-1955,
    /// util/linuxfw/iptables.go:206-245, nftables_runner.go:2391-2446).
    fn sweep_other_stores(used: Option<Backend>, families: &[Family]) {
        // A host can have the nf_tables variant for one family and the legacy one for the other.
        for &family in families {
            let is_nft = match used {
                // Both stores then, so an iptables that hangs does not keep the rules of nft in.
                None => false,
                // Without an answer, the other store can be the one with the new rules.
                Some(_) => match iptables_is_nft(family) {
                    Some(is_nft) => is_nft,
                    None => continue,
                },
            };
            for backend in other_stores(used, is_nft) {
                sweep(backend, family, &TABLES, used.is_some());
            }
        }
    }

    /// `None` if iptables did not answer in time. A missing one has no rules in the tables of nft.
    fn iptables_is_nft(family: Family) -> Option<bool> {
        match output(iptables(family), &["--version"], "") {
            Ok(o) => Some(String::from_utf8_lossy(&o.stdout).contains("nf_tables")),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => None,
            Err(_) => Some(false),
        }
    }

    /// The nf_tables variant of iptables and nft share their tables, but neither reads all that the
    /// other wrote: iptables refuses a table with rules of nft, and nft shows a comment of iptables
    /// without its text. When this process uses nft, [`OverIptables`] reads with both. When it uses
    /// iptables, the rules of nft have to go first, as Go cleans up before it starts
    /// (wgengine/router/osrouter/router_linux.go:1944-1955). When the earlier process used the same
    /// one, this changes nothing.
    fn sweep_unreadable(used: Backend, families: &[Family]) {
        if used != Backend::Ipt {
            return;
        }
        // Without nft, the sweep could not remove anything either.
        let objects = nft_objects().unwrap_or_default();
        for &family in families {
            if iptables_is_nft(family) == Some(true) {
                let readable = |table: &str| Backend::Ipt.live(family, table).is_ok();
                let ours = |table: &str| {
                    let mut marks = nft_marks(family, table, &objects).into_iter();
                    marks.any(|m| m.tagged)
                };
                let tables = tables_to_sweep(readable, ours);
                // A table is not unreadable because iptables hung. Its old drops stay until the new
                // rules can go in.
                if process::hung() {
                    return;
                }
                sweep(Backend::Nft, family, &tables, true);
            }
        }
    }

    fn sweep(backend: Backend, family: Family, tables: &[&str], managed: bool) {
        for table in tables {
            if let Err(error) = commit(&backend, backend, family, table, false, managed, None) {
                tracing::warn!(%error, ?family, table, "old netfilter rules remain");
            }
        }
    }

    impl Firewall {
        pub(crate) fn apply(&mut self, routes: &HostRoutes, v6: bool) -> Result<(), HostNetError> {
            self.late = None;
            self.leave_v6 = false;
            // router_linux.go:1929-1943. Do not even probe on Synology.
            if Path::new("/usr/syno").is_dir() {
                return Ok(());
            }
            if routes.netfilter.mode == NetfilterMode::Off {
                self.replace(&[], false)?;
                self.valid_mark = false;
                self.finish_sweep(None);
                return Ok(());
            }
            let driver = self.driver.get_or_insert_with(|| {
                self.v6_unknown = true;
                detect()
            });
            let v6 = needs_v6(routes, v6);
            // An answer that did not come must not keep the IPv4 rules out, and must not count as
            // "no IPv6" either. So the rest goes in, and the caller has to try again.
            let mut unknown = None;
            if v6 && self.v6_unknown {
                unknown = driver.probe_v6().err().map(|e| match e {
                    HostNetError::Route(why) => why,
                    e => e.to_string(),
                });
                self.v6_unknown = unknown.is_some();
                self.leave_v6 = self.v6_unknown;
            }
            let mut driver = *driver;
            self.mode = driver.mode;
            driver.v6_filter &= v6;
            let tables = driver.tables(routes)?;
            // Not from the tables: a failed apply can leave `mangle` in without the setting.
            let on = routes.netfilter.mode == NetfilterMode::On;
            self.valid_mark &= on;
            if !self.swept {
                sweep_unreadable(driver.backend, self.families());
            }
            self.replace(&tables, false)?;
            // Only now: the new rules are in, so removing old ones elsewhere opens no gap.
            self.finish_sweep(Some(driver.backend));
            // Go router_linux.go:573-582 leaves the shared sysctl enabled on shutdown.
            if on
                && !std::mem::replace(&mut self.valid_mark, true)
                && !std::env::var("TS_DEBUG_DISABLE_SRC_VALID_MARK")
                    .is_ok_and(|s| matches!(s.as_str(), "1" | "t" | "T" | "true" | "True" | "TRUE"))
                && let Err(error) =
                    std::fs::write("/proc/sys/net/ipv4/conf/all/src_valid_mark", "1")
            {
                tracing::warn!(%error, "cannot enable src_valid_mark");
            }
            self.late = unknown.or(self.late.take());
            Ok(())
        }

        /// The families whose tables this apply may change.
        fn families(&self) -> &'static [Family] {
            match self.leave_v6 {
                true => &[Family::V4],
                false => &Family::ALL,
            }
        }

        /// Remove the rules of an earlier process, once. If a program hung in this change, it is not
        /// known whether they are gone, and the next apply has to look again. Any other failure stays
        /// best effort, as in Go.
        fn finish_sweep(&mut self, used: Option<Backend>) {
            if !self.swept {
                sweep_other_stores(used, self.families());
                self.swept = !self.leave_v6 && !process::hung();
                self.late = (!self.swept).then(|| {
                    "a program did not end in time, so rules of an earlier process can still be there"
                        .into()
                });
            }
        }

        fn replace(&mut self, target: &[Table], cleanup: bool) -> Result<(), HostNetError> {
            let Some(driver) = self.driver else {
                return Ok(());
            };
            let backend = driver.backend;
            let managed = !target.is_empty();
            let shared = backend == Backend::Nft && !self.swept && managed;
            let over = |new: Option<&Table>| OverIptables {
                divert: new.is_some_and(|t| !t.hooks.is_empty()),
            };
            self.reconcile(
                target,
                cleanup,
                |family, table, tracked, new| match shared {
                    true => commit(&over(new), backend, family, table, tracked, managed, new),
                    false => commit(&backend, backend, family, table, tracked, managed, new),
                },
            )
        }

        pub(crate) fn restore(&mut self, previous: &Self) {
            if let Err(error) = self.replace(&previous.installed, true) {
                tracing::warn!(%error, "netfilter cleanup incomplete");
            }
            // Without rules to remove, the next apply looks for the tools again: they may have
            // been installed or changed since.
            if self.is_empty() {
                self.driver = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        collections::{BTreeMap, BTreeSet},
    };

    use super::*;
    use crate::LinuxNetfilter;

    /// A process that starts without `nft` and `iptables` can use the one that is installed later,
    /// but rules that are in need the tool that put them there.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_backend_is_detected_again_once_no_rules_are_left() {
        // `swept` and equal tables keep this from running a command.
        let mut firewall = Firewall {
            driver: Some(NFT),
            mode: NFT.mode,
            swept: true,
            ..Firewall::default()
        };
        let mut with_rules = firewall.clone();
        firewall.restore(&Firewall::default());
        assert_eq!(firewall.driver, None);
        assert_eq!(
            firewall.mode(),
            NFT.mode,
            "control still hears the last one"
        );

        with_rules.installed = vec![Table {
            family: Family::V4,
            name: "filter",
            chains: vec![],
            rules: vec![],
            tagged: false,
            hooks: vec![],
        }];
        let previous = with_rules.clone();
        with_rules.restore(&previous);
        assert_eq!(with_rules.driver, Some(NFT));
    }

    const IPT: Driver = Driver {
        backend: Backend::Ipt,
        mode: "ipt-default",
        v6_filter: true,
        v6_nat: true,
    };
    const NFT: Driver = Driver {
        backend: Backend::Nft,
        ..IPT
    };

    /// What a kernel does with a script of `iptables-restore` or `nft`: apply all of it or none of it.
    #[derive(Default)]
    struct FakeKernel {
        /// Whether it takes the scripts of nft, and not those of iptables.
        nft: bool,
        /// The rules of each chain. An empty name is the table of nft itself.
        chains: RefCell<Chains>,
        /// The state after each transaction.
        history: RefCell<Vec<Chains>>,
        calls: Cell<usize>,
        hang: Cell<Option<Hang>>,
    }

    /// Which call of a program does not end in time.
    #[derive(Clone, Copy)]
    struct Hang {
        /// Counted from 1.
        call: usize,
        /// Whether the later ones hang too.
        all: bool,
        /// Whether the change is in all the same.
        works: bool,
    }

    type ChainKey = (&'static str, String, String);
    type Chains = BTreeMap<ChainKey, Vec<String>>;

    impl FakeKernel {
        fn key(family: Family, table: &str, chain: &str) -> ChainKey {
            (family.flag(), table.into(), chain.into())
        }

        fn new(backend: Backend) -> Self {
            Self {
                nft: backend == Backend::Nft,
                ..Self::default()
            }
        }

        fn backend(&self) -> Backend {
            if self.nft { Backend::Nft } else { Backend::Ipt }
        }

        fn install(&self, tables: &[Table]) {
            let mut firewall = Firewall::default();
            self.reconcile(&mut firewall, tables).unwrap();
        }

        fn reconcile(&self, f: &mut Firewall, to: &[Table]) -> Result<(), HostNetError> {
            f.reconcile(to, false, |family, table, tracked, new| {
                commit(
                    self,
                    self.backend(),
                    family,
                    table,
                    tracked,
                    !to.is_empty(),
                    new,
                )
            })
        }

        fn cleanup(&self, f: &mut Firewall, to: &[Table]) -> Result<(), HostNetError> {
            f.reconcile(to, true, |family, table, tracked, new| {
                let managed = !to.is_empty();
                commit(self, self.backend(), family, table, tracked, managed, new)
            })
        }

        /// If this call hangs, whether its change is in.
        fn hangs(&self) -> Option<bool> {
            let n = self.calls.get() + 1;
            self.calls.set(n);
            let hang = self.hang.get()?;
            (n == hang.call || hang.all && n > hang.call).then_some(hang.works)
        }

        /// The rules without the chains that are empty: those do nothing.
        fn acting(&self) -> Chains {
            let mut chains = self.rules();
            chains.retain(|_, rules| !rules.is_empty());
            chains
        }

        /// Only what is not an empty built-in chain.
        fn rules(&self) -> Chains {
            let mut chains = self.chains.borrow().clone();
            chains.retain(|k, rules| k.2.starts_with("ts-") || !rules.is_empty());
            chains
        }

        /// The rules with the handles that nft shows. They count from 1 and stay until the next change.
        fn handles(chains: &Chains) -> impl Iterator<Item = (u64, &ChainKey, &String)> {
            let rules = chains
                .iter()
                .flat_map(|(key, rules)| rules.iter().map(move |rule| (key, rule)));
            (1..)
                .zip(rules)
                .map(|(handle, (key, rule))| (handle, key, rule))
        }

        /// What `nft -j -a list ruleset` prints, as far as this module reads it.
        fn objects(&self) -> Vec<Value> {
            use serde_json::json;
            let chains = self.chains.borrow();
            let family = |flag: &str| if flag == "-4" { "ip" } else { "ip6" };
            let mut objects = vec![];
            for (flag, table, chain) in chains.keys() {
                objects.push(match chain.as_str() {
                    "" => json!({"table": {"family": family(flag), "name": table}}),
                    _ => {
                        json!({"chain": {"family": family(flag), "table": table, "name": chain}})
                    }
                });
            }
            for (handle, (flag, table, chain), rule) in Self::handles(&chains) {
                let mut object = json!({"rule": {
                    "family": family(flag), "table": table, "chain": chain, "handle": handle,
                    "expr": [],
                }});
                let (text, comment) = match rule.split_once(" comment ") {
                    Some((text, comment)) => (text, Some(comment.trim_matches('"'))),
                    None => (rule.as_str(), None),
                };
                if let Some(comment) = comment {
                    object["rule"]["comment"] = comment.into();
                }
                if let Some(target) = text.strip_prefix("jump ") {
                    object["rule"]["expr"] = json!([{"jump": {"target": target}}]);
                }
                objects.push(object);
            }
            objects
        }

        /// What the script of nft makes of `chains`, or the line that fails.
        fn after_nft(chains: &Chains, family: Family, script: &str) -> Result<Chains, String> {
            let mut next = chains.clone();
            for line in script.lines() {
                let fail = || format!("line failed: {line}");
                let words: Vec<&str> = line.splitn(6, ' ').collect();
                let [verb, kind, scope, table, rest @ ..] = &words[..] else {
                    return Err(fail());
                };
                if *scope != nft_scope(family, "").trim_end() {
                    return Err(fail());
                }
                let chain = rest.first().copied().unwrap_or_default();
                let key = Self::key(family, table, chain);
                let has_table = next.contains_key(&Self::key(family, table, ""));
                let text = rest.get(1).copied().unwrap_or_default();
                match (*verb, *kind) {
                    ("add", "table") => {
                        next.entry(key).or_default();
                    }
                    ("add", "chain") if has_table => {
                        next.entry(key).or_default();
                    }
                    ("create", "chain") if has_table && !next.contains_key(&key) => {
                        next.insert(key, vec![]);
                    }
                    ("flush", "chain") => next.get_mut(&key).ok_or_else(fail)?.clear(),
                    ("insert", "rule") => {
                        next.get_mut(&key).ok_or_else(fail)?.insert(0, text.into());
                    }
                    ("add", "rule") => next.get_mut(&key).ok_or_else(fail)?.push(text.into()),
                    ("delete", "rule") => {
                        let handle = text.strip_prefix("handle ").and_then(|h| h.parse().ok());
                        let (_, _, rule) = Self::handles(chains)
                            .find(|(h, at, _)| Some(*h) == handle && **at == key)
                            .ok_or_else(fail)?;
                        let rules = next.get_mut(&key).ok_or_else(fail)?;
                        let at = rules.iter().position(|r| r == rule).ok_or_else(fail)?;
                        rules.remove(at);
                    }
                    ("delete", "chain") => {
                        let jump = format!("jump {chain}");
                        let used = next.iter().any(|((f, t, _), rules)| {
                            (*f, t) == (key.0, &key.1) && rules.iter().any(|r| r.contains(&jump))
                        });
                        if used || next.remove(&key).is_none_or(|rules| !rules.is_empty()) {
                            return Err(fail());
                        }
                    }
                    _ => return Err(fail()),
                }
            }
            Ok(next)
        }
    }

    impl Kernel for FakeKernel {
        fn live(&self, family: Family, table: &str) -> Result<Live, HostNetError> {
            if self.hangs().is_some() {
                return Err(HostNetError::Route("the listing hangs".into()));
            }
            if self.nft {
                return nft_live(family, table, &self.objects());
            }
            let mut listing = String::new();
            for ((f, t, chain), rules) in self.chains.borrow().iter() {
                if *f != family.flag() || t != table {
                    continue;
                }
                if chain.starts_with("ts-") {
                    listing += &format!("-N {chain}\n");
                }
                for rule in rules {
                    listing += &format!("-A {chain} {rule}\n");
                }
            }
            Ok(ipt_live(table, &listing))
        }

        fn run(&self, family: Family, script: &str) -> Result<(), HostNetError> {
            let hangs = self.hangs();
            let late = || Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
            if hangs == Some(false) {
                return late();
            }
            if self.nft {
                let next = Self::after_nft(&self.chains.borrow(), family, script)
                    .map_err(HostNetError::Route)?;
                self.history.borrow_mut().push(next.clone());
                *self.chains.borrow_mut() = next;
                return hangs.map_or(Ok(()), |_| late());
            }
            let fail = |line: &str| Err(HostNetError::Route(format!("line failed: {line}")));
            let mut next = self.chains.borrow().clone();
            let mut lines = script.lines();
            let table = lines.next().unwrap().strip_prefix('*').unwrap();
            for line in lines {
                let (op, rest) = line.split_at(line.len().min(2));
                let rest = rest.trim_start();
                let (chain, rule) = rest.split_once(' ').unwrap_or((rest, ""));
                let key = FakeKernel::key(family, table, chain);
                let exists = next.contains_key(&key) || !chain.starts_with("ts-");
                match op {
                    "CO" => {}
                    _ if op.starts_with(':') => {
                        let (chain, _) = line[1..].split_once(' ').unwrap();
                        next.insert(FakeKernel::key(family, table, chain), vec![]);
                    }
                    "-N" if !exists => {
                        next.insert(key, vec![]);
                    }
                    "-D" => {
                        let rules = next.entry(key).or_default();
                        let Some(at) = rules.iter().position(|r| r == rule) else {
                            return fail(line);
                        };
                        rules.remove(at);
                    }
                    "-I" | "-A" if exists => {
                        let rules = next.entry(key).or_default();
                        match rule.strip_prefix("1 ").filter(|_| op == "-I") {
                            Some(rule) => rules.insert(0, rule.into()),
                            None => rules.push(rule.into()),
                        }
                    }
                    "-X" if exists && next[&key].is_empty() => {
                        let jump = format!("-j {chain}");
                        let used = next.iter().any(|((f, t, _), rules)| {
                            *f == key.0 && *t == key.1 && rules.iter().any(|r| r.ends_with(&jump))
                        });
                        if used {
                            return fail(line);
                        }
                        next.remove(&key);
                    }
                    _ => return fail(line),
                }
            }
            self.history.borrow_mut().push(next.clone());
            *self.chains.borrow_mut() = next;
            hangs.map_or(Ok(()), |_| late())
        }
    }

    /// An administrator's own rules: one that has nothing to do with us, and a jump to our chain
    /// that differs from our hook only by the comment.
    const ADMIN: [&str; 3] = [
        "-p tcp --dport 22 -j ACCEPT",
        "-j ts-input",
        r#"-m comment --comment "a \" --comment ts-host-net \"" -j ACCEPT"#,
    ];

    fn no_leftover(_: &mut Chains) {}

    fn no_hooks(chains: &mut Chains) {
        for (key, rules) in chains.iter_mut() {
            rules.retain(|r| key.2.starts_with("ts-") || !r.contains(TAG));
        }
    }

    fn a_chain_is_missing(chains: &mut Chains) {
        chains.retain(|k, _| k.2 != "ts-forward");
        for rules in chains.values_mut() {
            rules.retain(|r| !r.ends_with("-j ts-forward"));
        }
    }

    fn doubled_hooks(chains: &mut Chains) {
        for rules in chains.values_mut() {
            let hooks: Vec<_> = rules.iter().filter(|r| r.contains(TAG)).cloned().collect();
            rules.extend(hooks);
        }
    }

    fn only_one_family(chains: &mut Chains) {
        chains.retain(|k, _| k.0 == Family::V6.flag());
    }

    const LEFTOVERS: [fn(&mut Chains); 5] = [
        no_leftover,
        no_hooks,
        a_chain_is_missing,
        doubled_hooks,
        only_one_family,
    ];

    /// What the process before the crash ran with: other interface, other rules.
    fn old_routes() -> HostRoutes {
        let mut old = routes();
        old.if_name = "tailscale9".into();
        old.netfilter.stateful_filtering = false;
        old
    }

    // Go util/linuxfw/iptables_runner.go:151-209: chains and hooks that exist are reused. A new
    // process must end with the same rules as on a clean host, whatever an old one left.
    #[test]
    fn a_restart_ends_as_a_clean_start_from_every_leftover_state() {
        for mode in [
            NetfilterMode::Off,
            NetfilterMode::NoDivert,
            NetfilterMode::On,
        ] {
            let mut new = routes();
            new.netfilter.mode = mode;
            let target = IPT.tables(&new).unwrap();
            let clean = FakeKernel::default();
            clean.install(&target);
            for (n, leftover) in LEFTOVERS.iter().enumerate() {
                let kernel = FakeKernel::default();
                kernel.install(&IPT.tables(&old_routes()).unwrap());
                leftover(&mut kernel.chains.borrow_mut());

                let mut firewall = Firewall::default();
                kernel
                    .reconcile(&mut firewall, &target)
                    .unwrap_or_else(|e| panic!("{mode:?}, leftover {n}: {e}"));
                assert_eq!(kernel.rules(), clean.rules(), "{mode:?}, leftover {n}");
                assert_eq!(firewall.installed, target);
            }
        }
    }

    // The spoofing guard of the old process must stay in force until the new one has its own.
    #[test]
    fn a_restart_never_leaves_the_host_unfiltered() {
        let kernel = FakeKernel::default();
        kernel.install(&IPT.tables(&old_routes()).unwrap());
        kernel.history.borrow_mut().clear();
        let target = IPT.tables(&routes()).unwrap();
        kernel.reconcile(&mut Firewall::default(), &target).unwrap();
        let history = kernel.history.borrow();
        assert_eq!(history.len(), 6, "one transaction for each table");
        for chains in history.iter() {
            let input = &chains[&FakeKernel::key(Family::V4, "filter", "INPUT")];
            let ours = &chains[&FakeKernel::key(Family::V4, "filter", "ts-input")];
            assert!(input[0].ends_with("-j ts-input"), "{input:?}");
            assert!(ours.iter().any(|r| r.ends_with("-j DROP")), "{ours:?}");
            let interfaces: BTreeSet<_> = ours
                .iter()
                .flat_map(|r| r.split(' ').filter(|w| w.starts_with("tailscale")))
                .collect();
            assert_eq!(interfaces.len(), 1, "old and new rules mixed: {ours:?}");
        }
    }

    #[test]
    fn a_restart_keeps_the_rules_of_the_administrator() {
        for mode in [NetfilterMode::NoDivert, NetfilterMode::On] {
            let kernel = FakeKernel::default();
            kernel.install(&IPT.tables(&old_routes()).unwrap());
            let input = FakeKernel::key(Family::V4, "filter", "INPUT");
            let admin = ADMIN.map(String::from);
            kernel
                .chains
                .borrow_mut()
                .get_mut(&input)
                .unwrap()
                .extend(admin.clone());
            let mut new = routes();
            new.netfilter.mode = mode;
            let target = IPT.tables(&new).unwrap();
            kernel.reconcile(&mut Firewall::default(), &target).unwrap();
            let mut rules = kernel.chains.borrow()[&input].clone();
            rules.retain(|r| ADMIN.contains(&r.as_str()) || !r.contains(TAG));
            assert_eq!(rules, admin, "{mode:?}");
        }
    }

    // Go v1.106.0 util/linuxfw/iptables_runner.go:433-449: the hooks go first, on their own.
    #[test]
    fn a_foreign_jump_keeps_only_the_chain_it_needs() {
        let kernel = FakeKernel::default();
        let mut firewall = Firewall::default();
        let target = IPT.tables(&routes()).unwrap();
        kernel.reconcile(&mut firewall, &target).unwrap();
        let input = FakeKernel::key(Family::V4, "filter", "INPUT");
        let rules = |key| kernel.chains.borrow()[key].clone();
        kernel
            .chains
            .borrow_mut()
            .get_mut(&input)
            .unwrap()
            .extend(ADMIN.map(String::from));

        kernel.reconcile(&mut firewall, &[]).unwrap();
        assert!(firewall.installed.is_empty());
        assert_eq!(rules(&input), ADMIN, "our hook is gone, theirs is not");
        let ours = FakeKernel::key(Family::V4, "filter", "ts-input");
        let left: Vec<_> = kernel
            .chains
            .borrow()
            .keys()
            .filter(|k| k.2.starts_with("ts-"))
            .cloned()
            .collect();
        assert_eq!(left, std::slice::from_ref(&ours));
        assert_eq!(rules(&ours), [""; 0], "it holds no rule");

        kernel.reconcile(&mut firewall, &target).unwrap();
        assert!(!rules(&ours).is_empty(), "the chain is used again");
        assert_eq!(rules(&input).len(), ADMIN.len() + 1);
    }

    #[test]
    fn nft_deletes_chains_apart_from_the_hooks() {
        let live = Live {
            unhook: vec!["delete rule ip filter INPUT handle 7".into()],
            chains: vec!["ts-input"],
            ..Default::default()
        };
        assert_eq!(
            nft_batch(Family::V4, "filter", &live, None),
            "delete rule ip filter INPUT handle 7\n\
             add chain ip filter ts-input\n\
             flush chain ip filter ts-input\n"
        );
        assert_eq!(
            delete_chain(Backend::Nft, Family::V4, "filter", "ts-input"),
            "delete chain ip filter ts-input\n"
        );
    }

    // iptables quotes the comment on some versions.
    #[test]
    fn a_hook_is_ours_by_its_comment_only() {
        let listing = "-P INPUT ACCEPT
-N ts-input
-N ts-input-custom
-A INPUT -m comment --comment \"ts-host-net\" -j ts-input
-A INPUT -m comment --comment ts-host-net-other -j ts-input
-A INPUT -j ts-input
-A ts-input -m comment --comment ts-host-net -j ACCEPT
";
        let live = ipt_live("filter", listing);
        assert_eq!(live.chains, ["ts-input"]);
        assert_eq!(
            live.unhook,
            ["-D INPUT -m comment --comment \"ts-host-net\" -j ts-input"]
        );
    }

    /// The chains of another program with the same names, as it makes them.
    const OTHER: &str = "-N ts-input
-N ts-forward
-A INPUT -j ts-input
-A FORWARD -j ts-forward
-A ts-input -i other0 -j ACCEPT
-A ts-forward -o other0 -j ACCEPT
";

    #[test]
    fn a_chain_is_ours_by_its_rules_or_by_our_hook_alone() {
        let hook = "-A INPUT -m comment --comment ts-host-net -j ts-input\n";
        let chain = "-N ts-input\n";
        let ours = "-A ts-input -m comment --comment ts-host-net -i tailscale0 -j ACCEPT\n";
        let other = "-A ts-input -i tailscale0 -j ACCEPT\n";
        let jump = "-A INPUT -j ts-input\n";
        for (listing, is_ours) in [
            (vec![chain, ours], true),
            (vec![chain, ours, jump], true),
            // An older version tagged only its hook.
            (vec![chain, hook, other], true),
            (vec![chain, hook], true),
            (vec![chain], false),
            (vec![chain, other], false),
            (vec![chain, jump, other], false),
            // The other program refilled the chain that a crash of ours left with our hook.
            (vec![chain, hook, jump, other], false),
            (vec![chain, ours, other], false),
        ] {
            let live = ipt_live("filter", &listing.concat());
            assert_eq!(live.foreign.is_empty(), is_ours, "{listing:?}");
        }
        assert_eq!(
            ipt_live("filter", OTHER).foreign,
            ["ts-input", "ts-forward"]
        );
    }

    // Management is off, so another program can own the names that we would use.
    #[test]
    fn off_leaves_the_chains_of_another_program() {
        let kernel = FakeKernel::default();
        for line in OTHER.lines().filter_map(|l| l.strip_prefix("-A ")) {
            let (chain, rule) = line.split_once(' ').unwrap();
            let key = FakeKernel::key(Family::V4, "filter", chain);
            let mut chains = kernel.chains.borrow_mut();
            chains.entry(key).or_default().push(rule.into());
        }
        let before = kernel.rules();
        kernel.reconcile(&mut Firewall::default(), &[]).unwrap();
        assert_eq!(kernel.rules(), before);
        assert!(kernel.history.borrow().is_empty(), "nothing was written");

        // Our hook from before a crash goes. The chain that the other program filled stays.
        let input = FakeKernel::key(Family::V4, "filter", "INPUT");
        let hook = format!("-m comment --comment {TAG} -j ts-input");
        kernel
            .chains
            .borrow_mut()
            .get_mut(&input)
            .unwrap()
            .insert(0, hook);
        kernel.reconcile(&mut Firewall::default(), &[]).unwrap();
        assert_eq!(kernel.rules(), before);
    }

    // A failed first apply, or a teardown before a good one, must not take the old guard out.
    #[test]
    fn a_rollback_leaves_the_rules_of_an_earlier_process() {
        let mut visited = vec![];
        Firewall::default()
            .reconcile(&[], true, |family, table, _, _| {
                visited.push((family, table.to_owned()));
                Ok(())
            })
            .unwrap();
        assert!(visited.is_empty(), "{visited:?}");
    }

    /// What nft lists of a table that iptables wrote: `rules` in INPUT, by handle.
    fn nft_view(handles: &[u64]) -> Vec<Value> {
        let mut objects = vec![
            serde_json::json!({"table":{"family":"ip","name":"filter"}}),
            serde_json::json!({"chain":{"family":"ip","table":"filter","name":"INPUT"}}),
            serde_json::json!({"chain":{"family":"ip","table":"filter","name":"FORWARD"}}),
            serde_json::json!({"chain":{"family":"ip","table":"filter","name":"ts-input"}}),
        ];
        // The same handles in another family do not count.
        for family in ["ip6", "ip"] {
            objects.extend(handles.iter().map(|handle| {
                serde_json::json!({"rule":{"family":family,"table":"filter","chain":"INPUT",
                    "handle":handle,"expr":[{"xt":null},{"jump":{"target":"ts-input"}}]}})
            }));
        }
        objects
    }

    // The old hook of iptables and the new rules of nft change places in one script.
    #[test]
    fn nft_takes_over_from_iptables_in_one_transaction() {
        let listing = "-P INPUT ACCEPT
-N ts-input
-A INPUT -p tcp -j ACCEPT
-A INPUT -m comment --comment ts-host-net -j ts-input
-A INPUT -j DROP
";
        let view = nft_view(&[4, 9, 7]);
        let read = |before: &[Value], listing: &str, after: &[Value]| {
            nft_live_over_ipt(Family::V4, "filter", before, listing, after, true).unwrap()
        };
        let live = read(&view, listing, &view).unwrap();
        assert_eq!(live.unhook, ["delete rule ip filter INPUT handle 9"]);
        assert_eq!(live.chains, ["ts-input"]);
        assert!(live.foreign.is_empty(), "our hook is the only jump to it");
        let tables = NFT.tables(&routes()).unwrap();
        let script = nft_batch(Family::V4, "filter", &live, Some(&tables[0]));
        let at = |what: &str| {
            script
                .find(what)
                .unwrap_or_else(|| panic!("{what}: {script}"))
        };
        assert!(at("handle 9") < at("flush chain ip filter ts-input"));
        assert!(at("flush chain ip filter ts-input") < at("saddr 100.64.0.0/10 drop"));

        // A table that changes while it is read gives no answer, never a wrong handle.
        assert_eq!(read(&nft_view(&[4, 9]), listing, &view), None);
        assert_eq!(read(&nft_view(&[4, 8, 7]), listing, &view), None);

        // A rule that is replaced in place keeps its handle, and its counter changes all the time.
        let with = |expr: Value| {
            let mut view = view.clone();
            let ours = view
                .iter_mut()
                .find(|o| o["rule"]["handle"] == 9 && o["rule"]["family"] == "ip");
            ours.unwrap()["rule"]["expr"] = expr;
            view
        };
        let counted = |packets: u64| {
            with(
                serde_json::json!([{"xt":null},{"counter":{"packets":packets}},
                {"jump":{"target":"ts-input"}}]),
            )
        };
        assert!(read(&counted(1), listing, &counted(2)).is_some());
        let replaced = with(serde_json::json!([{"accept":null}]));
        assert_eq!(read(&view, listing, &replaced), None);
    }

    // iptables fails on a table with some rules of nft, or leaves rules out. The old hooks go all the
    // same, and a rule of the administrator neither goes nor stops the node.
    #[test]
    fn nft_takes_over_hooks_that_iptables_does_not_list() {
        let rule = |handle: u64, chain: &str, expr: Value| {
            serde_json::json!({"rule":{"family":"ip",
            "table":"filter","chain":chain,"handle":handle,"expr":expr}})
        };
        let counter = serde_json::json!({"counter":{"packets":1,"bytes":2}});
        let jump = serde_json::json!({"jump":{"target":"ts-input"}});
        let named = |name: &str| serde_json::json!({"xt":{"type":"match","name":name}});
        let mut view = nft_view(&[4]);
        view.extend([
            rule(
                20,
                "INPUT",
                serde_json::json!([named("comment"), counter, jump]),
            ),
            rule(21, "INPUT", serde_json::json!([counter, jump])),
            rule(
                22,
                "INPUT",
                serde_json::json!([named("limit"), counter, jump]),
            ),
            rule(
                23,
                "INPUT",
                serde_json::json!([{"xt":null}, counter, {"accept":null}]),
            ),
            rule(
                24,
                "INPUT",
                serde_json::json!([{"xt":null}, {"match":{}}, counter, jump]),
            ),
            rule(
                25,
                "INPUT",
                serde_json::json!([{"xt":null}, counter, {"jump":{"target":"other"}}]),
            ),
            rule(27, "INPUT", serde_json::json!([{"xt":null}, counter])),
            rule(26, "other", serde_json::json!([{"xt":null}, counter, jump])),
        ]);
        let partial = "# Table `filter' contains incompatible base-chains\n-A INPUT -j ts-input\n";
        for listing in ["", partial] {
            let read = |divert| {
                nft_live_over_ipt(Family::V4, "filter", &view, listing, &view, divert)
                    .unwrap()
                    .unwrap()
                    .unhook
            };
            assert_eq!(
                read(true),
                [4, 20].map(|h| format!("delete rule ip filter INPUT handle {h}"))
            );
            // In nodivert mode that jump can be the one the administrator made for our chains.
            assert_eq!(read(false), [""; 0]);
            // Unless the listing has the same jumps, and so says which one is ours.
            let ours = "-A INPUT -m comment --comment ts-host-net -j ts-input\n";
            let mine = "-A INPUT -m comment --comment \"my jump\" -j ts-input\n";
            let other = "-A INPUT -i eth0 -m comment --comment ts-host-net -j ts-input\n";
            let read = |listing: &str, divert| {
                nft_live_over_ipt(Family::V4, "filter", &view, listing, &view, divert)
                    .unwrap()
                    .unwrap()
                    .unhook
            };
            for divert in [false, true] {
                assert_eq!(
                    read(&format!("{ours}{mine}"), divert),
                    ["delete rule ip filter INPUT handle 4"]
                );
                assert_eq!(
                    read(&format!("{mine}{other}{ours}"), divert),
                    ["delete rule ip filter INPUT handle 20"]
                );
            }
            assert_eq!(read(&format!("{mine}{other}"), false), [""; 0]);
        }

        // A hook of nft from a move that stopped half-way does not hide the old one.
        view.push(
            serde_json::json!({"rule":{"family":"ip","table":"filter","chain":"INPUT",
            "handle":30,"comment":TAG,"expr":[jump]}}),
        );
        let live = nft_live_over_ipt(Family::V4, "filter", &view, "", &view, true).unwrap();
        let live = live.unwrap();
        assert_eq!(live.unhook.len(), 3);
        assert_eq!(live.foreign, ["ts-input"], "nothing shows that it is ours");
    }

    // An administrator can have a rule of nft in mangle. The drops in filter must not go for that.
    #[test]
    fn a_table_without_rules_of_nft_is_not_swept() {
        let sweep = |unreadable: &[&str], ours: &[&str]| {
            tables_to_sweep(|t| !unreadable.contains(&t), |t| ours.contains(&t))
        };
        assert_eq!(sweep(&[], &[]), [""; 0]);
        assert_eq!(sweep(&["mangle"], &[]), ["mangle"]);
        // An earlier run in nodivert mode.
        assert_eq!(sweep(&["filter"], &[]), TABLES);
        // A teardown that stopped after filter, and a chain that the administrator emptied.
        assert_eq!(sweep(&[], &["nat", "mangle"]), ["nat", "mangle"]);
        assert_eq!(sweep(&["mangle"], &["filter", "nat"]), TABLES);
    }

    #[test]
    fn a_table_that_cannot_be_read_matters_only_if_it_is_ours() {
        struct Broken;
        impl Kernel for Broken {
            fn live(&self, _: Family, _: &str) -> Result<Live, HostNetError> {
                Err(HostNetError::Route("no such table".into()))
            }
            fn run(&self, _: Family, _: &str) -> Result<(), HostNetError> {
                panic!("wrote without reading")
            }
        }
        let table = &IPT.tables(&routes()).unwrap()[0];
        let go = |tracked, new: Option<&Table>| {
            let managed = new.is_some();
            commit(
                &Broken,
                IPT.backend,
                Family::V4,
                "filter",
                tracked,
                managed,
                new,
            )
        };
        assert!(go(false, None).is_ok());
        assert!(go(true, None).is_err());
        assert!(go(false, Some(table)).is_err());
    }

    /// Old rules can let traffic in, so a clean-up that could not look for them must say so. A host
    /// without the table, or without the program, has none.
    #[test]
    #[tracing_test::traced_test]
    fn a_clean_up_that_cannot_read_a_table_gives_a_warning() {
        struct Fails<'a>(&'a str);
        impl Kernel for Fails<'_> {
            fn live(&self, _: Family, _: &str) -> Result<Live, HostNetError> {
                Err(HostNetError::Route(self.0.into()))
            }
            fn run(&self, _: Family, _: &str) -> Result<(), HostNetError> {
                panic!("wrote without reading")
            }
        }
        let clean_up = |why: &str| {
            commit(
                &Fails(why),
                IPT.backend,
                Family::V4,
                "filter",
                false,
                true,
                None,
            )
            .unwrap();
        };
        let warned = || logs_contain("WARN") && logs_contain("cannot read a netfilter table");
        let mut missing = std::process::Command::new("ts-no-such-program");
        let missing = crate::process::output(&mut missing, "", crate::process::LIMIT).unwrap_err();
        for nothing in [
            &*format!("nft list ruleset: {missing}"),
            "nft list ruleset: No such file or directory (os error 2)",
            "iptables -t nat -S: iptables v1.8.10 (legacy): can't initialize iptables table `nat': \
             Table does not exist (do you need to insmod?)",
            "iptables -t nat -S: iptables v1.8.10 (legacy): can't initialize iptables table `nat': \
             iptables who? (do you need to insmod?)",
            "ip6tables -t filter -S: ip6tables v1.8.10 (legacy): can't initialize ip6tables table \
             `filter': Address family not supported by protocol",
        ] {
            clean_up(nothing);
            assert!(!warned(), "{nothing}");
        }
        clean_up("iptables -t filter -S: Another app is currently holding the xtables lock");
        assert!(warned());
    }

    #[test]
    fn the_other_backend_is_swept_only_if_it_holds_other_rules() {
        use Backend::*;
        assert_eq!(other_stores(None, false), [Ipt, Nft]);
        assert_eq!(other_stores(None, true), [Ipt, Nft]);
        assert_eq!(other_stores(Some(Ipt), false), [Nft]);
        assert_eq!(other_stores(Some(Nft), false), [Ipt]);
        assert!(other_stores(Some(Ipt), true).is_empty());
        assert!(other_stores(Some(Nft), true).is_empty());
    }

    fn routes() -> HostRoutes {
        HostRoutes {
            if_name: "tailscale0".into(),
            self_v4: "100.101.102.104/32".parse().unwrap(),
            netfilter: LinuxNetfilter {
                mode: NetfilterMode::On,
                snat_subnet_routes: true,
                udp_port_v4: Some(41641),
                udp_port_v6: Some(41642),
                stateful_filtering: true,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Before the underlay socket has a port, no rule for one goes in (Go v1.106.8
    /// `wgengine/router/osrouter/router_linux.go:710-766`).
    #[test]
    fn port_zero_gets_no_rule() {
        let mut routes = routes();
        let rules = |routes: &HostRoutes| {
            let mut all = String::new();
            for backend in [Backend::Ipt, Backend::Nft] {
                let driver = Driver {
                    backend,
                    mode: "test",
                    v6_filter: true,
                    v6_nat: true,
                };
                for table in driver.tables(routes).unwrap() {
                    all += &install(backend, &table);
                }
            }
            all.matches("dport").count()
        };
        assert_eq!(rules(&routes), 4);
        routes.netfilter.udp_port_v4 = Some(0);
        routes.netfilter.udp_port_v6 = Some(0);
        assert_eq!(rules(&routes), 0);
    }

    /// The script for one table when nothing of ours is there yet.
    fn install(backend: Backend, table: &Table) -> String {
        let live = match backend {
            Backend::Ipt => Live::default(),
            Backend::Nft => nft_live(table.family, table.name, &[]).unwrap(),
        };
        batch(backend, table.family, table.name, &live, Some(table))
    }

    /// Only an answer of the host itself says that it has no IPv6 firewall.
    #[cfg(unix)]
    #[test]
    fn an_ip6tables_without_an_answer_is_asked_again() {
        use std::{
            io::{Error, ErrorKind},
            os::unix::process::ExitStatusExt as _,
            process::{ExitStatus, Output},
        };
        let ended = |code: i32, stderr: &str| {
            Ok(Output {
                status: ExitStatus::from_raw(code << 8),
                stdout: Vec::new(),
                stderr: stderr.into(),
            })
        };
        assert!(has_table(ended(0, "")).unwrap());
        assert!(!has_table(Err(Error::from(ErrorKind::NotFound))).unwrap());
        let no_table = "ip6tables: can't initialize ip6tables table `filter': Table does not exist";
        assert!(!has_table(ended(3, no_table)).unwrap());

        let hangs = Error::new(ErrorKind::TimedOut, "ip6tables did not end in time");
        let error = has_table(Err(hangs)).unwrap_err().to_string();
        assert!(error.contains("did not end in time; the IPv6"), "{error}");
        let busy = "Another app is currently holding the xtables lock; waited 5s";
        let error = has_table(ended(4, busy)).unwrap_err().to_string();
        assert!(error.contains("waited 5s; the IPv6"), "{error}");
    }

    /// iptables is missing only if no program of it is there. One that hangs is.
    #[cfg(unix)]
    #[test]
    fn a_program_that_hangs_is_not_missing() {
        use std::{
            io::{Error, ErrorKind},
            os::unix::process::ExitStatusExt,
            process::{ExitStatus, Output},
        };
        let ended = |code: i32, stdout: &str| {
            Ok(Output {
                status: ExitStatus::from_raw(code << 8),
                stdout: stdout.into(),
                stderr: vec![],
            })
        };
        let missing = || Err(Error::from(ErrorKind::NotFound));
        let hangs = || Err(Error::from(ErrorKind::TimedOut));
        let (empty, rules) = ("-P INPUT ACCEPT\n", "-P INPUT DROP\n-A INPUT -j ACCEPT\n");
        for (listings, expected) in [
            ([missing(), missing()], (true, None)),
            ([missing(), ended(1, "")], (true, None)),
            ([ended(1, ""), ended(1, "")], (false, None)),
            ([hangs(), missing()], (false, None)),
            ([missing(), hangs()], (false, None)),
            ([hangs(), hangs()], (false, None)),
            ([ended(0, empty), missing()], (false, Some(false))),
            ([ended(0, empty), ended(0, rules)], (false, Some(true))),
            ([ended(0, rules), ended(0, empty)], (false, Some(true))),
            ([hangs(), ended(0, rules)], (false, Some(true))),
        ] {
            let case = format!("{listings:?}");
            assert_eq!(iptables_use(listings), expected, "{case}");
        }
        // Go's choice for a host with iptables, and not the one for a host without it.
        let (missing, ipt) = iptables_use([hangs(), missing()]);
        assert_eq!(choose("", missing, ipt, None).0, Backend::Ipt);
    }

    #[test]
    fn detection_matches_go() {
        use Backend::*;
        assert_eq!(choose("", false, None, None), (Ipt, "ipt-default"));
        assert_eq!(choose("other", false, None, None), (Ipt, "ipt-default"));
        assert_eq!(choose("", true, None, None), (Nft, "nft-forced"));
        assert_eq!(
            choose("iptables", true, None, Some(true)),
            (Ipt, "ipt-forced")
        );
        assert_eq!(
            choose("nftables", false, Some(true), None),
            (Nft, "nft-forced")
        );
        for (ipt, nft, expected) in [
            (None, None, (Ipt, "ipt-fb")),
            (Some(true), None, (Ipt, "ipt-inuse")),
            (Some(true), Some(false), (Ipt, "ipt-inuse")),
            (Some(true), Some(true), (Nft, "nft")),
            (Some(false), Some(false), (Nft, "nft")),
            (None, Some(false), (Nft, "nft")),
            (None, Some(true), (Nft, "nft-inuse")),
            (Some(false), Some(true), (Nft, "nft-inuse")),
            (Some(false), None, (Ipt, "ipt")),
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
            install(Backend::Ipt, &tables[0]),
            "*filter
:ts-input - [0:0]
:ts-forward - [0:0]
-I INPUT 1 -m comment --comment ts-host-net -j ts-input
-I FORWARD 1 -m comment --comment ts-host-net -j ts-forward
-A ts-input -m comment --comment ts-host-net -i lo -s 100.101.102.104 -j ACCEPT
-A ts-input -m comment --comment ts-host-net -i tailscale0 -j ACCEPT
-A ts-input -m comment --comment ts-host-net -p udp --dport 41641 -j ACCEPT
-A ts-input -m comment --comment ts-host-net ! -i tailscale0 -s 100.115.92.0/23 -j RETURN
-A ts-input -m comment --comment ts-host-net ! -i tailscale0 -s 100.64.0.0/10 -j DROP
-A ts-forward -m comment --comment ts-host-net -i tailscale0 -j MARK --set-mark 0x40000/0xff0000
-A ts-forward -m comment --comment ts-host-net -m mark --mark 0x40000/0xff0000 -j ACCEPT
-A ts-forward -m comment --comment ts-host-net -o tailscale0 -s 100.64.0.0/10 -j DROP
-A ts-forward -m comment --comment ts-host-net -o tailscale0 -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP
-A ts-forward -m comment --comment ts-host-net -o tailscale0 -j ACCEPT
COMMIT
"
        );
        assert_eq!(
            install(Backend::Ipt, &tables[3]),
            "*filter
:ts-input - [0:0]
:ts-forward - [0:0]
-I INPUT 1 -m comment --comment ts-host-net -j ts-input
-I FORWARD 1 -m comment --comment ts-host-net -j ts-forward
-A ts-input -m comment --comment ts-host-net -i tailscale0 -j ACCEPT
-A ts-input -m comment --comment ts-host-net -p udp --dport 41642 -j ACCEPT
-A ts-forward -m comment --comment ts-host-net -i tailscale0 -j MARK --set-mark 0x40000/0xff0000
-A ts-forward -m comment --comment ts-host-net -m mark --mark 0x40000/0xff0000 -j ACCEPT
-A ts-forward -m comment --comment ts-host-net -o tailscale0 -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP
-A ts-forward -m comment --comment ts-host-net -o tailscale0 -j ACCEPT
COMMIT
"
        );
        for family in tables.chunks_exact(3) {
            assert_eq!(
                install(Backend::Ipt, &family[1]),
                "*nat
:ts-postrouting - [0:0]
-I POSTROUTING 1 -m comment --comment ts-host-net -j ts-postrouting
-A ts-postrouting -m comment --comment ts-host-net -m mark --mark 0x40000/0xff0000 -j MASQUERADE
COMMIT
"
            );
            assert_eq!(install(Backend::Ipt, &family[2]), "*mangle
-I PREROUTING 1 -m comment --comment ts-host-net -m conntrack --ctstate ESTABLISHED,RELATED -m connmark ! --mark 0x0/0xff0000 -j CONNMARK --restore-mark --nfmask 0xff0000 --ctmask 0xff0000
-I OUTPUT 1 -m comment --comment ts-host-net -m conntrack --ctstate NEW -m mark ! --mark 0x0/0xff0000 -j CONNMARK --save-mark --nfmask 0xff0000 --ctmask 0xff0000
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
        let kernel = FakeKernel::default();
        kernel.install(&on);
        let step = |table: &str, new| {
            let live = kernel.live(Family::V4, table).unwrap();
            ipt_batch(table, &live, new)
        };
        let filter = step("filter", Some(&nd[0]));
        assert!(filter.contains("-D FORWARD -m comment --comment ts-host-net -j ts-forward"));
        assert!(filter.contains("! -i tailscale0 -s 100.64.0.0/10 -j RETURN"));
        assert!(!filter.contains("conntrack"));
        assert!(!filter.contains("-X"));
        assert!(install(Backend::Ipt, &nd[2]).contains("-i lo -s fd7a:115c:a1e0::1 -j ACCEPT"));
        assert_eq!(
            step("nat", Some(&nd[1])),
            "*nat\n:ts-postrouting - [0:0]\n-D POSTROUTING -m comment --comment ts-host-net -j ts-postrouting\nCOMMIT\n"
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
        let live = nft_live(Family::V4, "filter", objects).unwrap();
        let script = nft_batch(Family::V4, "filter", &live, Some(&tables[0]));
        assert!(!script.contains("chain ip filter INPUT"));
        assert!(script.contains("insert rule ip filter INPUT jump ts-input"));
        assert!(script.contains("meta mark set (meta mark & 0xff00ffff) ^ 0x40000"));
        assert!(script.ends_with("oifname \"tailscale0\" ct state != { established, related, untracked } drop comment \"ts-host-net\"\nadd rule ip filter ts-forward oifname \"tailscale0\" accept comment \"ts-host-net\"\n"));
        assert!(install(Backend::Nft, &tables[4]).ends_with(
            "add rule ip6 nat ts-postrouting meta mark & 0xff0000 == 0x40000 masquerade comment \"ts-host-net\"\n"
        ));
    }

    // What a crash left: our tagged hook, a jump of the administrator's, one of our two chains
    // with an old rule. The new rules replace all of it in one script; withdrawing empties it.
    #[test]
    fn nft_takes_over_leftover_chains() {
        let objects = serde_json::json!([
            {"table":{"family":"ip","name":"filter"}},
            {"chain":{"family":"ip","table":"filter","name":"INPUT"}},
            {"chain":{"family":"ip","table":"filter","name":"ts-input"}},
            {"chain":{"family":"ip6","table":"filter","name":"ts-forward"}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","comment":"ts-host-net","handle":7}},
            {"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":8,"expr":[{"jump":{"target":"ts-input"}}]}},
            {"rule":{"family":"ip","table":"filter","chain":"ts-input","handle":9,"expr":[{"accept":null}]}}
        ]);
        let live = nft_live(Family::V4, "filter", objects.as_array().unwrap()).unwrap();
        assert_eq!(
            live,
            Live {
                unhook: vec!["delete rule ip filter INPUT handle 7".into()],
                chains: vec!["ts-input"],
                foreign: vec!["ts-input"],
                no_table: false,
                no_bases: vec!["FORWARD"],
            }
        );
        let tables = NFT.tables(&routes()).unwrap();
        let script = nft_batch(Family::V4, "filter", &live, Some(&tables[0]));
        assert!(
            script.starts_with(
                "delete rule ip filter INPUT handle 7
add chain ip filter ts-input
flush chain ip filter ts-input
add chain ip filter ts-forward
flush chain ip filter ts-forward
create chain ip filter FORWARD { type filter hook forward priority 0; }
insert rule ip filter INPUT jump ts-input comment \"ts-host-net\"
"
            ),
            "{script}"
        );
        assert!(!script.contains("handle 8"));
        assert!(nft_batch(Family::V4, "filter", &live, None).starts_with(
            "delete rule ip filter INPUT handle 7
add chain ip filter ts-input
flush chain ip filter ts-input
"
        ));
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
                .reconcile(&tables, false, |_, _, _, new| {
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
                .reconcile(&[], true, |_, table, tracked, _| {
                    if tracked && table == "filter" {
                        fail()
                    } else {
                        Ok(())
                    }
                })
                .is_err()
        );
        assert_eq!(firewall.installed, tables[..1]);
        firewall.reconcile(&[], true, |_, _, _, _| Ok(())).unwrap();
        assert!(firewall.installed.is_empty());
        firewall
            .reconcile(&tables, false, |_, _, _, _| Ok(()))
            .unwrap();
        firewall.swept = true;
        firewall
            .reconcile(&tables, false, |_, _, _, _| panic!("redundant write"))
            .unwrap();
    }

    #[test]
    fn an_ipv6_port_needs_the_ipv6_tables_without_ipv6_on_the_tun() {
        let mut routes = routes();
        for (port, on_tun, want) in [
            (Some(41641), false, true),
            (Some(0), false, false),
            (None, false, false),
            (None, true, true),
        ] {
            routes.netfilter.udp_port_v6 = port;
            assert_eq!(needs_v6(&routes, on_tun), want, "{port:?} {on_tun}");
        }
    }

    /// A program that was stopped can have done its work. So nobody takes the table for unchanged: not
    /// the rollback, not the next try, and not the stop of the node.
    #[test]
    fn a_table_that_changes_after_its_time_is_written_again() {
        let late = || Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
        let old = IPT.tables(&routes()).unwrap();
        let mut new = old.clone();
        new[0].rules.pop();
        let mut firewall = Firewall::default();
        firewall
            .reconcile(&old, false, |_, _, _, _| Ok(()))
            .unwrap();
        firewall.swept = true;
        assert!(
            firewall
                .reconcile(&new, false, |_, _, _, _| late())
                .is_err()
        );
        // The rollback does not end in time either.
        for cleanup in [true, false] {
            let mut written = vec![];
            let result = firewall.reconcile(&old, cleanup, |family, table, _, _| {
                written.push((family, table.to_owned()));
                if cleanup { late() } else { Ok(()) }
            });
            assert_eq!(result.is_err(), cleanup);
            assert_eq!(written, [(Family::V4, "filter".to_owned())]);
        }
        firewall
            .reconcile(&old, false, |_, _, _, _| panic!("redundant write"))
            .unwrap();

        // The first table of a new node, which stops before the next try.
        let mut firewall = Firewall::default();
        assert!(
            firewall
                .reconcile(&old, false, |_, _, _, _| late())
                .is_err()
        );
        let mut taken_out = vec![];
        firewall
            .reconcile(&[], true, |family, table, tracked, _| {
                taken_out.push((family, table.to_owned(), tracked));
                Ok(())
            })
            .unwrap();
        assert_eq!(taken_out, [(Family::V4, "filter".to_owned(), true)]);
    }

    /// Each program of an update hangs once, and also all that follow. The change can be in or not. Then
    /// comes the rollback or not, and the next update or the stop. In the end the rules are the wanted
    /// ones, and an update that says it worked has them too.
    #[test]
    fn the_rules_are_right_after_any_program_that_hangs() {
        check_every_hang(IPT);
    }

    #[test]
    fn the_rules_are_right_after_nft_hangs() {
        check_every_hang(NFT);
    }

    fn check_every_hang(driver: Driver) {
        let backend = driver.backend;
        let mut other = routes();
        other.netfilter.udp_port_v4 = Some(5000);
        other.netfilter.udp_port_v6 = None;
        let mut no_divert = routes();
        no_divert.netfilter.mode = NetfilterMode::NoDivert;
        let mut targets = vec![vec![]];
        targets.extend([routes(), other, no_divert].map(|r| driver.tables(&r).unwrap()));
        let want = |target: &[Table]| {
            let kernel = FakeKernel::new(backend);
            kernel.install(target);
            kernel.acting()
        };
        let hanging = |from: &[Table], to: &[Table], swept, hang| {
            let kernel = FakeKernel::new(backend);
            let mut firewall = Firewall::default();
            kernel.reconcile(&mut firewall, from).unwrap();
            firewall.swept = swept;
            kernel.calls.set(0);
            kernel.hang.set(Some(hang));
            let result = kernel.reconcile(&mut firewall, to);
            (kernel, firewall, result)
        };
        let mut hangs = 0;
        for (from, to) in targets
            .iter()
            .flat_map(|a| targets.iter().map(move |b| (a, b)))
        {
            for (swept, all, works) in (0..8).map(|n| (n & 1 == 0, n & 2 == 0, n & 4 == 0)) {
                for call in 1.. {
                    let hang = Hang { call, all, works };
                    let (kernel, _, result) = hanging(from, to, swept, hang);
                    if kernel.calls.get() < call {
                        break;
                    }
                    hangs += 1;
                    if result.is_ok() {
                        assert_eq!(
                            kernel.acting(),
                            want(to),
                            "{backend:?} {call} {all} {works}"
                        );
                    }
                    for (rollback, next) in [false, true]
                        .iter()
                        .flat_map(|r| targets.iter().map(move |t| (*r, t)))
                    {
                        let (kernel, mut firewall, _) = hanging(from, to, swept, hang);
                        if rollback {
                            drop(kernel.cleanup(&mut firewall, from));
                        }
                        kernel.hang.set(None);
                        // An empty target is the stop.
                        match next.is_empty() {
                            true => kernel.cleanup(&mut firewall, next).unwrap(),
                            false => kernel.reconcile(&mut firewall, next).unwrap(),
                        }
                        assert_eq!(
                            kernel.acting(),
                            want(next),
                            "{backend:?} {call} {all} {works} rollback: {rollback}"
                        );
                    }
                }
            }
        }
        assert!(hangs > 500, "{backend:?} {hangs}");
    }

    /// `ip6tables` did not say which tables there are. The IPv6 rules of an earlier process stay until
    /// it does. Then they are replaced, or go if the host has no use for them.
    #[test]
    fn ipv6_rules_stay_until_it_is_known_what_the_host_has() {
        let all = IPT.tables(&routes()).unwrap();
        let v4: Vec<Table> = (all.iter().filter(|t| t.family == Family::V4))
            .cloned()
            .collect();
        let old = {
            let mut old = routes();
            old.netfilter.udp_port_v6 = Some(4999);
            IPT.tables(&old).unwrap()
        };
        let v6_of = |mut chains: Chains| {
            chains.retain(|key, _| key.0 == Family::V6.flag());
            chains
        };
        for next in [&all, &v4] {
            let kernel = FakeKernel::default();
            kernel.install(&old);
            let before = v6_of(kernel.acting());
            assert!(!before.is_empty());
            let mut firewall = Firewall {
                leave_v6: true,
                ..Firewall::default()
            };
            kernel.reconcile(&mut firewall, &v4).unwrap();
            assert_eq!(v6_of(kernel.acting()), before);

            firewall.leave_v6 = false;
            kernel.reconcile(&mut firewall, next).unwrap();
            let clean = FakeKernel::default();
            clean.install(next);
            assert_eq!(kernel.acting(), clean.acting());
        }
    }

    /// Tests against the packet filter of the running kernel. They need root and a network
    /// namespace of their own, because they rewrite every table in it:
    /// `sudo unshare -n <test binary> --ignored --test-threads=1 on_a_real_kernel`.
    #[cfg(target_os = "linux")]
    mod on_a_real_kernel {
        use std::process::Command;

        use super::{
            super::system::{OverIptables, ipt_listing, nft_objects},
            *,
        };
        use crate::process;

        fn sh(script: &str) -> String {
            let out = Command::new("sh").args(["-ec", script]).output().unwrap();
            assert!(out.status.success(), "{script}: {out:?}");
            String::from_utf8(out.stdout).unwrap()
        }

        /// Empty every table, after checking that this is not the namespace of the host.
        fn reset() {
            let ns = |pid| std::fs::read_link(format!("/proc/{pid}/ns/net")).unwrap();
            assert_ne!(ns("self"), ns("1"), "run this under `unshare -n`");
            sh("nft flush ruleset
                for t in filter nat mangle; do for i in iptables ip6tables; do
                    $i -t $t -F; $i -t $t -X; done; done
                nft flush ruleset");
        }

        /// The rules in every table, and our chains, in a form that two runs can compare.
        fn rules(backend: Backend) -> Vec<String> {
            if backend == Backend::Ipt {
                let all = sh(
                    "for t in filter nat mangle; do for i in iptables ip6tables; do
                    $i -t $t -S | sed \"s/^/$i $t /\"; done; done",
                );
                return all
                    .lines()
                    .filter(|l| !l.contains(" -P "))
                    .map(str::to_owned)
                    .collect();
            }
            let json: Value = serde_json::from_str(&sh("nft -s -j list ruleset")).unwrap();
            let mut rules = Vec::new();
            for object in json["nftables"].as_array().unwrap() {
                let ours = object["chain"]["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("ts-"));
                if ours || object.get("rule").is_some() {
                    let mut object = object.clone();
                    for kind in ["chain", "rule"] {
                        if let Some(o) = object.get_mut(kind).and_then(Value::as_object_mut) {
                            o.remove("handle");
                        }
                    }
                    rules.push(object.to_string());
                }
            }
            // The order inside one chain matters; the order in which chains were made does not.
            rules.sort_by_key(|r| {
                let v: Value = serde_json::from_str(r).unwrap();
                ["family", "table", "chain"].map(|k| v["rule"][k].to_string())
            });
            rules
        }

        fn firewall(backend: Backend) -> Firewall {
            Firewall {
                driver: Some(Driver { backend, ..IPT }),
                ..Default::default()
            }
        }

        fn with_mode(mode: NetfilterMode) -> HostRoutes {
            let mut routes = routes();
            routes.self_v6 = Some("fd7a:115c:a1e0::1/128".parse().unwrap());
            routes.netfilter.mode = mode;
            routes
        }

        /// Run statements on one table of one family, in the syntax of `backend`.
        fn edit(backend: Backend, family: Family, table: &str, statements: &[String]) {
            let body = statements.join("\n");
            let script = match backend {
                Backend::Ipt => format!("*{table}\n{body}\nCOMMIT\n"),
                Backend::Nft => body + "\n",
            };
            backend.run(family, &script).unwrap();
        }

        fn unhook_all(backend: Backend) {
            for family in Family::ALL {
                for table in TABLES {
                    let live = backend.live(family, table).unwrap();
                    edit(backend, family, table, &live.unhook);
                }
            }
        }

        fn lose_a_chain(backend: Backend) {
            for family in Family::ALL {
                let scope = nft_scope(family, "filter");
                let hook = backend.live(family, "filter").unwrap().unhook.remove(1);
                assert!(
                    backend == Backend::Nft || hook.contains("FORWARD"),
                    "{hook}"
                );
                let delete = match backend {
                    Backend::Ipt => ["-F ts-forward".into(), "-X ts-forward".into()],
                    Backend::Nft => {
                        ["flush", "delete"].map(|verb| format!("{verb} chain {scope} ts-forward"))
                    }
                };
                edit(backend, family, "filter", &[&[hook][..], &delete].concat());
            }
        }

        fn add_an_old_rule(backend: Backend) {
            for (family, address) in [(Family::V4, "192.0.2.1"), (Family::V6, "2001:db8::1")] {
                let scope = nft_scope(family, "filter");
                let proto = &scope[..scope.find(' ').unwrap()];
                let rule = match backend {
                    Backend::Ipt => format!("-I ts-input 1 -s {address} -j ACCEPT"),
                    Backend::Nft => {
                        format!("insert rule {scope} ts-input {proto} saddr {address} accept")
                    }
                };
                edit(backend, family, "filter", &[rule]);
            }
        }

        /// Take the rule for the UDP port out by hand, with the commands of `docs/caveats.md`.
        fn close_the_port_by_hand(backend: Backend) {
            let before = rules(backend);
            let port = |rule: &String| rule.contains("dport");
            assert_eq!(before.iter().filter(|r| port(r)).count(), 2, "{before:?}");
            sh(match backend {
                Backend::Ipt => {
                    "for i in iptables ip6tables; do
                         $i $($i -S ts-input | grep -e '--dport' | sed 's/^-A/-D/'); done"
                }
                Backend::Nft => {
                    "nft -a list ruleset | awk '/^table/ { f = $2 } / dport / { print f, $NF }' |
                         while read f n; do nft delete rule $f filter ts-input handle $n; done"
                }
            });
            let mut left = before;
            left.retain(|r| !port(r));
            assert_eq!(rules(backend), left, "{backend:?}");
        }

        #[test]
        #[ignore = "needs root in its own network namespace"]
        fn a_restart_ends_as_a_clean_start() {
            let leftovers: [fn(Backend); 4] = [|_| {}, unhook_all, lose_a_chain, add_an_old_rule];
            for backend in [Backend::Ipt, Backend::Nft] {
                for mode in [
                    NetfilterMode::Off,
                    NetfilterMode::NoDivert,
                    NetfilterMode::On,
                ] {
                    let new = with_mode(mode);
                    reset();
                    firewall(backend).apply(&new, true).unwrap();
                    let clean = rules(backend);
                    assert_eq!(clean.is_empty(), mode == NetfilterMode::Off, "{clean:?}");
                    if mode != NetfilterMode::Off {
                        close_the_port_by_hand(backend);
                    }
                    for (n, leftover) in leftovers.iter().enumerate() {
                        reset();
                        let mut old = old_routes();
                        old.self_v6 = new.self_v6;
                        firewall(backend).apply(&old, true).unwrap();
                        leftover(backend);
                        assert_ne!(rules(backend), clean);

                        let mut restarted = firewall(backend);
                        restarted
                            .apply(&new, true)
                            .unwrap_or_else(|e| panic!("{backend:?} {mode:?} {n}: {e}"));
                        assert_eq!(rules(backend), clean, "{backend:?} {mode:?} {n}");

                        restarted.restore(&Firewall::default());
                        assert!(restarted.is_empty());
                        assert_eq!(rules(backend), [""; 0], "{backend:?} {mode:?} {n}");
                    }
                }
            }
        }

        /// Who sends to [`HERE`] in [`only_the_udp_port_is_open_to_cgnat_sources`]. All of them are
        /// addresses of `lo`, which is as little the TUN interface as a network card.
        const HERE: &str = "192.0.2.1";
        const NODE: &str = "100.101.102.104";
        const CGNAT: &str = "100.64.1.1";
        const CHROMEOS: &str = "100.115.92.5";

        /// A host with these addresses that drops what no rule accepts, until the end of the test.
        struct ClosedHost;

        impl ClosedHost {
            /// `INPUT` has to exist, so apply a firewall first.
            fn new(backend: Backend) -> Self {
                let host = Self;
                sh(&format!(
                    "ip link set lo up
                     for a in {HERE} {NODE} {CGNAT} {CHROMEOS}; do ip addr add $a/32 dev lo; done"
                ));
                // The answers of TCP come from this address, over `lo` and `INPUT` too.
                sh(&match backend {
                    Backend::Ipt => {
                        format!("iptables -A INPUT -s {HERE} -j ACCEPT; iptables -P INPUT DROP")
                    }
                    Backend::Nft => format!(
                        "nft add rule ip filter INPUT ip saddr {HERE} accept
                         nft 'add chain ip filter INPUT {{ policy drop; }}'"
                    ),
                });
                host
            }
        }

        impl Drop for ClosedHost {
            fn drop(&mut self) {
                let script = format!(
                    "iptables -P INPUT ACCEPT; nft flush ruleset
                     for a in {HERE} {NODE} {CGNAT} {CHROMEOS}; do ip addr del $a/32 dev lo; done"
                );
                drop(Command::new("sh").args(["-c", &script]).output());
            }
        }

        /// Whether a UDP packet from `source` gets to `port`. The packet of the node itself always does,
        /// so its arrival says that the one before it was dropped, and that the listener works. The short
        /// second wait is for packets that change places.
        fn udp_is_open(source: &str, port: u16) -> bool {
            use std::{net::UdpSocket, time::Duration};
            let server = UdpSocket::bind((HERE, port)).unwrap();
            for (from, text) in [(source, b"?"), (NODE, b"!")] {
                let client = UdpSocket::bind((from, 0)).unwrap();
                client.send_to(text, (HERE, port)).unwrap();
            }
            let mut got = Vec::new();
            for wait in [5000, 20] {
                let wait = Duration::from_millis(wait);
                server.set_read_timeout(Some(wait)).unwrap();
                let mut text = [0; 1];
                if server.recv(&mut text).is_ok() {
                    got.push(text[0]);
                }
            }
            assert!(got.contains(&b'!'), "{source} {port}: {got:?}");
            got.contains(&b'?')
        }

        /// Whether `source` can connect to the TCP `port`.
        fn tcp_is_open(source: &str, port: u16) -> bool {
            use std::net::{SocketAddr, TcpListener};
            let _server = TcpListener::bind((HERE, port)).unwrap();
            let client =
                socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
            let address = |ip: &str, port| SocketAddr::new(ip.parse().unwrap(), port).into();
            client.bind(&address(source, 0)).unwrap();
            match client
                .connect_timeout(&address(HERE, port), std::time::Duration::from_millis(500))
            {
                Ok(()) => true,
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => false,
                Err(e) => panic!("{source} {port}: {e}"),
            }
        }

        // Real packets, on a host that drops what no rule accepts. A peer can have a CGNAT address of its
        // provider, and a ChromeOS VM has one too. They reach the UDP port of the node and nothing else.
        #[test]
        #[ignore = "needs root in its own network namespace"]
        fn only_the_udp_port_is_open_to_cgnat_sources() {
            const PORT: u16 = 41641;
            const NEXT: u16 = 41642;
            const OTHER: u16 = 5353;
            for (backend, exempt) in [Backend::Ipt, Backend::Nft]
                .into_iter()
                .flat_map(|backend| [(backend, false), (backend, true)])
            {
                let case = format!("{backend:?}, without the CGNAT drop: {exempt}");
                let on = |port| {
                    let mut on = with_mode(NetfilterMode::On);
                    on.netfilter.remove_cgnat_drop_rule = exempt;
                    on.netfilter.udp_port_v4 = port;
                    on
                };
                let assert_only = |open: Option<u16>| {
                    for source in [CGNAT, CHROMEOS] {
                        for port in [PORT, NEXT, OTHER] {
                            let is_open = udp_is_open(source, port);
                            assert_eq!(is_open, open == Some(port), "{case}: {source} {port}");
                        }
                    }
                    if let Some(port) = open {
                        assert!(!tcp_is_open(CGNAT, port), "{case}: TCP {port}");
                    }
                };
                reset();
                let mut node = firewall(backend);
                node.apply(&on(None), true).unwrap();
                let _host = ClosedHost::new(backend);
                assert!(tcp_is_open(NODE, PORT), "{case}: the probe itself");
                assert_only(None);
                // The port comes when the firewall is on already, and then it changes.
                node.apply(&on(Some(PORT)), true).unwrap();
                assert_only(Some(PORT));
                node.apply(&on(Some(NEXT)), true).unwrap();
                assert_only(Some(NEXT));

                // The order of version 0.73.0, which kept these sources out. A new start corrects it.
                let right = rules(backend);
                close_the_port_by_hand(backend);
                let behind = match backend {
                    Backend::Ipt => format!("-A ts-input -p udp --dport {NEXT} -j ACCEPT"),
                    Backend::Nft => format!("add rule ip filter ts-input udp dport {NEXT} accept"),
                };
                edit(backend, Family::V4, "filter", &[behind]);
                assert_only(None);
                firewall(backend).apply(&on(Some(NEXT)), true).unwrap();
                assert_eq!(rules(backend), right, "{case}");
                assert_only(Some(NEXT));

                // A rule that is too wide would not pass above.
                for proto in ["udp", "tcp"] {
                    let wide = match backend {
                        Backend::Ipt => format!("-I ts-input 1 -p {proto} -j ACCEPT"),
                        Backend::Nft => {
                            format!("insert rule ip filter ts-input meta l4proto {proto} accept")
                        }
                    };
                    edit(backend, Family::V4, "filter", &[wide]);
                }
                assert!(udp_is_open(CGNAT, OTHER), "{case}");
                assert!(tcp_is_open(CGNAT, NEXT), "{case}");
            }
        }

        // A rule that is not ours and jumps to one of our chains keeps that chain, and nothing else.
        #[test]
        #[ignore = "needs root in its own network namespace"]
        fn a_foreign_jump_keeps_only_an_empty_chain() {
            for backend in [Backend::Ipt, Backend::Nft] {
                reset();
                let mut firewall = firewall(backend);
                firewall.apply(&with_mode(NetfilterMode::On), true).unwrap();
                for family in Family::ALL {
                    let scope = nft_scope(family, "filter");
                    let rule = match backend {
                        Backend::Ipt => "-A INPUT -j ts-input".to_owned(),
                        Backend::Nft => format!("add rule {scope} INPUT jump ts-input"),
                    };
                    edit(backend, family, "filter", &[rule]);
                }
                firewall
                    .apply(&with_mode(NetfilterMode::Off), true)
                    .unwrap();
                let left = rules(backend);
                // For each family, the chain and the rule that jumps to it.
                assert_eq!(left.len(), 4, "{backend:?}: {left:?}");
                assert!(
                    left.iter()
                        .all(|r| r.contains("ts-input") && !r.contains(TAG))
                );

                firewall.apply(&with_mode(NetfilterMode::On), true).unwrap();
                assert!(rules(backend).len() > left.len());
            }
        }

        // Management is off, and another program uses the same chain names.
        #[test]
        #[ignore = "needs root in its own network namespace"]
        fn off_leaves_the_chains_of_another_program() {
            for backend in [Backend::Ipt, Backend::Nft] {
                reset();
                for i in ["iptables", "ip6tables"] {
                    if backend == Backend::Ipt {
                        sh(&"$i -N ts-input; $i -A INPUT -j ts-input
                             $i -A ts-input -i other0 -j ACCEPT"
                            .replace("$i", i));
                    } else {
                        let family = if i == "iptables" { "ip" } else { "ip6" };
                        sh(&"nft add table $f filter; nft add chain $f filter ts-input
                             nft 'add chain $f filter INPUT { type filter hook input priority 0; }'
                             nft add rule $f filter INPUT jump ts-input
                             nft add rule $f filter ts-input iifname other0 accept"
                            .replace("$f", family));
                    }
                }
                let before = rules(backend);
                assert!(before.len() >= 4, "{before:?}");
                let off = with_mode(NetfilterMode::Off);
                Firewall::default().apply(&off, true).unwrap();
                assert_eq!(rules(backend), before, "{backend:?}");
            }
        }

        // The nf_tables variant of iptables and nft share their tables. The script that
        // takes the old hook out also puts the new guard in, and it does all of that or nothing.
        #[test]
        #[ignore = "needs root in its own network namespace"]
        fn nft_takes_over_from_iptables_without_a_gap() {
            if !sh("iptables --version").contains("nf_tables") {
                return;
            }
            reset();
            let on = with_mode(NetfilterMode::On);
            firewall(Backend::Ipt).apply(&on, true).unwrap();
            // Rules of the administrator around the hook, so that its place matters.
            sh(
                "iptables -I INPUT 1 -p tcp --dport 22 -j ACCEPT; iptables -A INPUT -p udp -j ACCEPT",
            );
            let over = OverIptables { divert: true };
            let live = over.live(Family::V4, "filter").unwrap();
            assert_eq!(live.unhook.len(), 2, "{live:?}");

            // Without a listing, nft alone finds the same hooks.
            let objects = nft_objects().unwrap();
            for (family, table) in [(Family::V4, "filter"), (Family::V6, "nat")] {
                let unlisted =
                    nft_live_over_ipt(family, table, &objects, "", &objects, true).unwrap();
                assert_eq!(
                    unlisted.unwrap().unhook,
                    over.live(family, table).unwrap().unhook,
                    "{table}: {objects:?}"
                );
            }

            // A transaction that fails leaves the old rules as they are.
            let before = sh("nft -a list ruleset");
            let tables = Driver {
                backend: Backend::Nft,
                ..IPT
            }
            .tables(&on)
            .unwrap();
            let script = nft_batch(Family::V4, "filter", &live, Some(&tables[0]));
            let broken = format!("{script}add rule ip filter no-such-chain accept\n");
            assert!(over.run(Family::V4, &broken).is_err());
            assert_eq!(sh("nft -a list ruleset"), before);

            over.run(Family::V4, &script).unwrap();
            let after = sh("nft list table ip filter");
            assert_eq!(after.matches("jump ts-input").count(), 1, "{after}");
            assert_eq!(after.matches("jump ts-forward").count(), 1, "{after}");
            assert!(after.contains("ip saddr 100.64.0.0/10 drop"), "{after}");
            assert!(after.contains("dport 22"), "{after}");
        }

        // iptables cannot list these tables: the administrator has a rule there that only nft reads.
        #[test]
        #[ignore = "needs root in its own network namespace"]
        fn nft_works_on_tables_that_iptables_cannot_list() {
            if !sh("iptables --version").contains("nf_tables") {
                return;
            }
            let only_nft = "for f in ip ip6; do nft add rule $f filter FORWARD \
                meta mark set 'meta mark & 0xff00ffff ^ 0x40000'; done";
            let jumps = || {
                ["ip", "ip6"].map(|family| {
                    let table = sh(&format!("nft list table {family} filter"));
                    ["ts-input", "ts-forward"]
                        .map(|chain| table.matches(&format!("jump {chain}")).count())
                })
            };
            let unlisted = |family| {
                let listing = ipt_listing(family, "filter").unwrap_or_default();
                let nft = nft_handles(family, "filter", "FORWARD", &nft_objects().unwrap());
                assert_ne!(ipt_hooks("filter", &listing)[1].1, nft.len(), "{listing}");
            };
            let on = with_mode(NetfilterMode::On);
            reset();
            firewall(Backend::Ipt).apply(&on, true).unwrap();
            sh(only_nft);
            unlisted(Family::V4);
            unlisted(Family::V6);
            for _ in 0..2 {
                firewall(Backend::Nft).apply(&on, true).unwrap();
                assert_eq!(jumps(), [[1, 1]; 2], "{}", sh("nft -j list ruleset"));
            }

            // In nodivert mode the jump is the administrator's own, and it stays over restarts.
            reset();
            sh("iptables -N ts-input
                iptables -A INPUT -m comment --comment mine -j ts-input
                iptables -S FORWARD; ip6tables -S FORWARD");
            let nodivert = with_mode(NetfilterMode::NoDivert);
            firewall(Backend::Nft).apply(&nodivert, true).unwrap();
            sh(only_nft);
            unlisted(Family::V4);
            for _ in 0..2 {
                firewall(Backend::Nft).apply(&nodivert, true).unwrap();
                assert_eq!(jumps(), [[1, 0], [0, 0]], "{}", sh("nft -j list ruleset"));
            }
        }

        // A host can have iptables and not ip6tables. A rule of the administrator for IPv6 must not
        // make every apply fail there. The test runs itself again with a PATH that has no ip6tables.
        #[test]
        #[ignore = "needs root in its own network namespace"]
        fn nft_works_without_ip6tables() {
            const CHILD: &str = "TS_TEST_WITHOUT_IP6TABLES";
            if std::env::var_os(CHILD).is_none() {
                reset();
                let dir = sh("mktemp -d").trim().to_owned();
                sh(&format!(
                    "for i in sh nft iptables iptables-restore; do ln -s \"$(command -v $i)\" {dir}/$i; done"
                ));
                let name = std::thread::current().name().unwrap().to_owned();
                let out = Command::new(std::env::current_exe().unwrap())
                    .args(["--ignored", "--exact", "--test-threads=1", &name])
                    .env("PATH", &dir)
                    .env(CHILD, "1")
                    .output()
                    .unwrap();
                sh(&format!("rm -r {dir}"));
                let text = String::from_utf8_lossy(&out.stdout);
                assert!(text.contains("1 passed; 0 failed"), "{out:?}");
                return;
            }
            let missing = ipt_listing(Family::V6, "filter").unwrap_err();
            sh("nft add table ip6 filter
                nft 'add chain ip6 filter INPUT { type filter hook input priority 0; }'
                nft add rule ip6 filter INPUT tcp dport 22 accept");
            firewall(Backend::Nft)
                .apply(&with_mode(NetfilterMode::On), true)
                .unwrap_or_else(|e| panic!("{e}, after {missing}"));
            let after = sh("nft list chain ip6 filter INPUT");
            assert!(
                after.contains("jump ts-input") && after.contains("dport 22"),
                "{after}"
            );
        }

        // `iptables` can be the nf_tables variant and `ip6tables` the legacy one. The rules that an
        // earlier process left in the legacy store have to go, or its drops stay in force.
        #[test]
        #[ignore = "needs root in its own network namespace"]
        fn each_family_can_have_its_own_iptables_variant() {
            const CHILD: &str = "TS_TEST_MIXED_IPTABLES";
            if std::env::var_os(CHILD).is_none() {
                for [v4, v6] in [["nft", "legacy"], ["legacy", "nft"]] {
                    reset();
                    let dir = sh("mktemp -d").trim().to_owned();
                    sh(&format!(
                        "for i in sh nft; do ln -s \"$(command -v $i)\" {dir}/$i; done
                        for i in '' -restore -save; do
                            ln -s \"$(command -v iptables-{v4}$i)\" {dir}/iptables$i
                            ln -s \"$(command -v ip6tables-{v6}$i)\" {dir}/ip6tables$i
                        done"
                    ));
                    let name = std::thread::current().name().unwrap().to_owned();
                    let out = Command::new(std::env::current_exe().unwrap())
                        .args(["--ignored", "--exact", "--test-threads=1", &name])
                        .env("PATH", &dir)
                        .env(CHILD, "1")
                        .output()
                        .unwrap();
                    sh(&format!(
                        "for i in iptables ip6tables; do for t in filter nat mangle; do
                            {dir}/$i -t $t -F; {dir}/$i -t $t -X; done; done; rm -r {dir}"
                    ));
                    let text = String::from_utf8_lossy(&out.stdout);
                    assert!(text.contains("1 passed; 0 failed"), "{v4} {v6}: {out:?}");
                }
                return;
            }
            let on = with_mode(NetfilterMode::On);
            let nft_is_v4 = sh("iptables --version").contains("nf_tables");
            let nft_is_v6 = sh("ip6tables --version").contains("nf_tables");
            assert_ne!(nft_is_v4, nft_is_v6);
            let legacy = if nft_is_v4 { "ip6tables" } else { "iptables" };

            firewall(Backend::Ipt).apply(&on, true).unwrap();
            let list = format!("{legacy} -t filter -S; {legacy} -t nat -S; {legacy} -t mangle -S");
            assert!(sh(&list).contains("ts-forward"));
            firewall(Backend::Nft).apply(&on, true).unwrap();
            let left = sh(&list);
            assert!(!left.contains("ts-"), "{left}");
            let hooks = || {
                ["ip", "ip6"].map(|family| {
                    let table = sh(&format!("nft list table {family} filter"));
                    table.matches("jump ts-input").count()
                })
            };
            assert_eq!(hooks(), [1, 1]);

            // To iptables without IPv6 and without an IPv6 port: its old rules go as well.
            let mut without_v6 = on.clone();
            without_v6.netfilter.udp_port_v6 = None;
            firewall(Backend::Ipt).apply(&without_v6, false).unwrap();
            assert_eq!(hooks(), if nft_is_v4 { [1, 0] } else { [0, 0] });
            let ip6 = sh("nft list ruleset ip6; ip6tables-save");
            assert!(!ip6.contains("ts-"), "{ip6}");
            firewall(Backend::Nft).apply(&on, true).unwrap();
            assert_eq!(hooks(), [1, 1]);

            // And back: nothing of nft stays beside the rules of iptables.
            firewall(Backend::Ipt).apply(&on, true).unwrap();
            assert!(sh(&list).contains("ts-forward"));
            assert_eq!(hooks(), if nft_is_v4 { [1, 0] } else { [0, 1] });
        }

        // The first apply gets the IPv4 rules in, but not the IPv6 ones. Without `src_valid_mark`, a
        // host with a strict `rp_filter` drops the replies to the marked traffic of the node.
        #[test]
        #[ignore = "needs root in its own network namespace"]
        fn a_retry_after_half_of_the_rules_sets_src_valid_mark() {
            const CHILD: &str = "TS_TEST_SRC_VALID_MARK";
            const MARK: &str = "/proc/sys/net/ipv4/conf/all/src_valid_mark";
            let Some(dir) = std::env::var_os(CHILD) else {
                reset();
                let dir = sh("mktemp -d").trim().to_owned();
                sh(&format!(
                    "for i in sh mv nft iptables iptables-restore ip6tables; do
                        ln -s \"$(command -v $i)\" {dir}/$i; done
                    ln -s \"$(command -v ip6tables-restore)\" {dir}/later"
                ));
                let name = std::thread::current().name().unwrap().to_owned();
                let out = Command::new(std::env::current_exe().unwrap())
                    .args(["--ignored", "--exact", "--test-threads=1", &name])
                    .env("PATH", &dir)
                    .env(CHILD, &dir)
                    .output()
                    .unwrap();
                sh(&format!("rm -r {dir}"));
                let text = String::from_utf8_lossy(&out.stdout);
                assert!(text.contains("1 passed; 0 failed"), "{out:?}");
                return;
            };
            let dir = dir.into_string().unwrap();
            std::fs::write(MARK, "0").unwrap();
            let on = with_mode(NetfilterMode::On);
            let mut firewall = firewall(Backend::Ipt);
            firewall.apply(&on, true).unwrap_err();
            assert!(sh("iptables -t mangle -S").contains("CONNMARK"));

            sh(&format!("mv {dir}/later {dir}/ip6tables-restore"));
            firewall.apply(&on, true).unwrap();
            assert_eq!(std::fs::read_to_string(MARK).unwrap().trim(), "1");
        }

        // The clean-up hangs after the new rules are in. The next apply has to do it, or the old drops
        // stay in force until the node restarts.
        #[test]
        #[ignore = "needs root in its own network namespace"]
        fn a_sweep_that_hangs_is_done_by_the_next_apply() {
            const CHILD: &str = "TS_TEST_SWEEP_HANGS";
            let Some(dir) = std::env::var_os(CHILD) else {
                for variant in ["legacy", "nft"] {
                    reset();
                    let dir = sh("mktemp -d").trim().to_owned();
                    sh(&format!(
                        "for i in sh nft sleep mv; do ln -s \"$(command -v $i)\" {dir}/$i; done
                        for i in '' -restore -save; do
                            ln -s \"$(command -v iptables-{variant}$i)\" {dir}/iptables$i
                            ln -s \"$(command -v ip6tables-{variant}$i)\" {dir}/ip6tables$i
                        done
                        printf '#!/bin/sh\nexec sleep 98765\n' > {dir}/hangs
                        chmod +x {dir}/hangs"
                    ));
                    let name = std::thread::current().name().unwrap().to_owned();
                    let out = Command::new(std::env::current_exe().unwrap())
                        .args(["--ignored", "--exact", "--test-threads=1", &name])
                        .env("PATH", &dir)
                        .env(CHILD, &dir)
                        .output()
                        .unwrap();
                    sh(&format!(
                        "for i in iptables ip6tables; do for t in filter nat mangle; do
                            {dir}/$i -t $t -F; {dir}/$i -t $t -X; done; done; rm -r {dir}"
                    ));
                    let text = String::from_utf8_lossy(&out.stdout);
                    assert!(text.contains("1 passed; 0 failed"), "{variant}: {out:?}");
                }
                return;
            };
            let dir = dir.into_string().unwrap();
            let on = with_mode(NetfilterMode::On);
            let legacy = !sh("ip6tables --version").contains("nf_tables");
            let old = || sh("ip6tables -t filter -S").contains("ts-forward");
            let hooks = || {
                ["ip", "ip6"].map(|family| {
                    let table = sh(&format!("nft list table {family} filter"));
                    table.matches("jump ts-input").count()
                })
            };

            firewall(Backend::Ipt).apply(&on, true).unwrap();
            assert!(old());
            sh(&format!(
                "mv {dir}/ip6tables {dir}/works; mv {dir}/hangs {dir}/ip6tables"
            ));
            let mut nft = firewall(Backend::Nft);
            process::change(process::REST_LIMIT, || nft.apply(&on, true)).unwrap();
            // Beside the old ones, if iptables could not tell what they are.
            assert!(hooks().iter().all(|n| *n > 0), "the new rules are in");
            let late = nft.late().is_some();

            sh(&format!(
                "mv {dir}/ip6tables {dir}/hangs; mv {dir}/works {dir}/ip6tables"
            ));
            assert!(!legacy || old(), "nothing removed them yet");
            process::change(process::REST_LIMIT, || nft.apply(&on, true)).unwrap();
            assert!(!legacy || !old(), "the old rules stay");
            assert_eq!(hooks(), [1, 1]);
            assert!(late, "the caller has to know that it must try again");
            assert_eq!(nft.late(), None);

            // Without firewall management, the rules of nft go although ip6tables hangs.
            sh(&format!(
                "mv {dir}/ip6tables {dir}/works; mv {dir}/hangs {dir}/ip6tables"
            ));
            let mut off = Firewall::default();
            process::change(process::REST_LIMIT, || {
                off.apply(&with_mode(NetfilterMode::Off), true)
            })
            .unwrap();
            assert_eq!(hooks(), [0, 0]);
            assert!(off.late().is_some(), "ip6tables can still have some");
            sh(&format!(
                "mv {dir}/ip6tables {dir}/hangs; mv {dir}/works {dir}/ip6tables"
            ));
        }

        // One hang of ip6tables, at the first question of the new process. All later calls work, so it
        // could take the old IPv6 rules out.
        #[test]
        #[ignore = "needs root in its own network namespace"]
        fn a_probe_that_hangs_leaves_the_ipv6_rules_of_an_earlier_process() {
            const CHILD: &str = "TS_TEST_V6_PROBE_HANGS";
            let Some(dir) = std::env::var_os(CHILD) else {
                reset();
                let dir = sh("mktemp -d").trim().to_owned();
                sh(&format!(
                    "for i in sh nft sleep mv iptables iptables-restore ip6tables-restore; do
                        ln -s \"$(command -v $i)\" {dir}/$i; done
                    mkdir {dir}/real
                    ln -s \"$(command -v ip6tables)\" {dir}/real/ip6tables
                    printf '#!/bin/sh\nif [ -e {dir}/once ]; then mv {dir}/once {dir}/done; exec sleep 98765; fi\nexec {dir}/real/ip6tables \"$@\"\n' > {dir}/ip6tables
                    chmod +x {dir}/ip6tables"
                ));
                let name = std::thread::current().name().unwrap().to_owned();
                let out = Command::new(std::env::current_exe().unwrap())
                    .args(["--ignored", "--exact", "--test-threads=1", &name])
                    .env("PATH", &dir)
                    .env(CHILD, &dir)
                    .output()
                    .unwrap();
                sh(&format!("rm -r {dir}"));
                let text = String::from_utf8_lossy(&out.stdout);
                assert!(text.contains("1 passed; 0 failed"), "{out:?}");
                return;
            };
            let dir = dir.into_string().unwrap();
            let mut on = with_mode(NetfilterMode::On);
            firewall(Backend::Ipt).apply(&on, true).unwrap();
            let v6 = || sh("for t in filter nat mangle; do ip6tables -t $t -S; done");
            let old = v6();
            assert!(old.contains("ts-forward"));

            sh(&format!(": > {dir}/once"));
            on.netfilter.udp_port_v4 = Some(5001);
            on.netfilter.udp_port_v6 = Some(5002);
            let mut new = firewall(Backend::Ipt);
            new.v6_unknown = true;
            process::change(process::REST_LIMIT, || new.apply(&on, true)).unwrap();
            assert!(new.late().unwrap().contains("ip6tables"));
            assert_eq!(v6(), old);
            assert!(sh("iptables -S").contains("--dport 5001"));

            process::change(process::REST_LIMIT, || new.apply(&on, true)).unwrap();
            assert_eq!(new.late(), None);
            assert!(v6().contains("--dport 5002"));
            assert_eq!(v6().matches("-j ts-input").count(), 1);
        }

        // With legacy iptables the two backends hold separate rules, and the kernel applies both.
        // The nf_tables variant shares the tables with nft, and cannot read rules that nft wrote.
        #[test]
        #[ignore = "needs root in its own network namespace"]
        fn a_restart_on_the_other_backend_removes_the_old_rules() {
            let shared = sh("iptables --version").contains("nf_tables");
            for (old, new) in [(Backend::Ipt, Backend::Nft), (Backend::Nft, Backend::Ipt)] {
                reset();
                firewall(new)
                    .apply(&with_mode(NetfilterMode::On), true)
                    .unwrap();
                let clean = rules(new);
                assert!(!clean.is_empty());
                reset();
                firewall(old)
                    .apply(&with_mode(NetfilterMode::On), true)
                    .unwrap();
                firewall(new)
                    .apply(&with_mode(NetfilterMode::On), true)
                    .unwrap();
                assert_eq!(rules(new), clean, "{old:?} to {new:?}");
                if !shared {
                    assert_eq!(rules(old), [""; 0], "{old:?} to {new:?}");
                }
            }
        }
    }
}

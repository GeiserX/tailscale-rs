//! Differential tests: [`BartFilter`] and the reference map filter ([`BTreeFilter`], which runs
//! [`Rule::matches`]) against a direct port of Go's rule matching.
//!
//! The model below is tailscale v1.106.0 `wgengine/filter`, restricted to the part a [`Filter`]
//! owns: the rule match `runIn4`/`runIn6` run after their carve-outs (`filter.go:502-560` and its
//! v6 twin). The carve-outs themselves (the local-destination check, TCP non-SYN, ICMP
//! responses, the UDP flow cache and TSMP) run in the data plane before the filter is asked, so
//! they are out of scope here.
//!
//! - TCP, UDP and SCTP use `matches.match` (`match.go:17`): protocol, then source (prefix or
//!   capability), then a destination whose prefix and port range both match.
//! - ICMPv4 on an IPv4 packet and ICMPv6 on an IPv6 packet use `matches.matchIPsOnly`
//!   (`match.go:62`): the rule's protocol list is not consulted ("if any port is open to an IP,
//!   allow ICMP to it"); a source prefix needs a covering destination prefix, and a held source
//!   capability matches any rule of the packet's family on its own.
//! - Every other protocol uses `matches.matchProtoAndIPsOnlyIfAllPorts` (`match.go:89`): protocol,
//!   source *prefix* (capabilities are not consulted) and an all-ports destination.
//! - Rules are first split by family (`filter.go:267` `matchesFamily`): a rule takes part in the
//!   IPv4 match only if it has an IPv4 destination and an IPv4 source or a source capability, and
//!   likewise for IPv6.
//!
//! Rulesets are a key/value overlay over one rule list (tailcfg.go `MapResponse.PacketFilters`),
//! so a packet is accepted when any rule of any live ruleset accepts it.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::RangeInclusive,
};

use ipnet::IpNet;
use proptest::prelude::*;
use ts_bart_packetfilter::BartFilter;
use ts_packetfilter::{
    BTreeFilter, DstMatch, Filter, FilterExt, FilterStorage, FilterStorageExt, IpProto, L4Header,
    PacketInfo, Rule, Ruleset, SrcMatch, apply_update,
};

const ALL_PORTS: RangeInclusive<u16> = 0..=u16::MAX;

/// One rule after Go's `matchesFamily` split.
struct FamilyMatch<'r> {
    rule: &'r Rule,
    srcs: Vec<IpNet>,
    dsts: Vec<(IpNet, RangeInclusive<u16>)>,
}

fn same_family(net: &IpNet, ip: &IpAddr) -> bool {
    matches!(
        (net, ip),
        (IpNet::V4(_), IpAddr::V4(_)) | (IpNet::V6(_), IpAddr::V6(_))
    )
}

/// Go `matchesFamily` (`filter.go:267`) for the family of `probe`.
fn matches_family<'r>(
    rules: impl Iterator<Item = &'r Rule>,
    probe: &IpAddr,
) -> Vec<FamilyMatch<'r>> {
    rules
        .filter_map(|rule| {
            let srcs = rule
                .src
                .pfxs
                .iter()
                .filter(|p| same_family(p, probe))
                .copied()
                .collect::<Vec<_>>();
            let dsts = rule
                .dst
                .iter()
                .flat_map(|d| d.ips.iter().map(move |ip| (*ip, d.ports.clone())))
                .filter(|(ip, _)| same_family(ip, probe))
                .collect::<Vec<_>>();
            ((!srcs.is_empty() || !rule.src.caps.is_empty()) && !dsts.is_empty())
                .then_some(FamilyMatch { rule, srcs, dsts })
        })
        .collect()
}

/// Go's verdict for `info` from the filter's rules, ignoring the carve-outs the data plane runs
/// first.
fn go_accepts<'r>(rules: impl Iterator<Item = &'r Rule>, info: &PacketInfo, caps: &[&str]) -> bool {
    // A synthetic check selects the source family (filter.go:377-399). No rule in
    // that family can cover a destination in the other family (filter.go:267-289).
    if info.src.is_ipv4() != info.dst.is_ipv4() {
        return false;
    }
    let ms = matches_family(rules, &info.dst);
    let has_cap = |m: &FamilyMatch| m.rule.src.caps.iter().any(|c| caps.contains(&c.as_str()));
    let srcs_contains = |m: &FamilyMatch| m.srcs.iter().any(|p| p.contains(&info.src));

    let icmp_for_family = match info.dst {
        IpAddr::V4(_) => IpProto::ICMP,
        IpAddr::V6(_) => IpProto::ICMPV6,
    };

    if info.ip_proto == IpProto::TCP
        || info.ip_proto == IpProto::UDP
        || info.ip_proto == IpProto::SCTP
    {
        // match.go:17 `match`.
        ms.iter().any(|m| {
            m.rule.protos.contains(&info.ip_proto)
                && (srcs_contains(m) || has_cap(m))
                && m.dsts
                    .iter()
                    .any(|(net, ports)| net.contains(&info.dst) && ports.contains(&info.port))
        })
    } else if info.ip_proto == icmp_for_family {
        // match.go:62 `matchIPsOnly`.
        ms.iter()
            .any(|m| srcs_contains(m) && m.dsts.iter().any(|(net, _)| net.contains(&info.dst)))
            || ms.iter().any(has_cap)
    } else {
        // match.go:89 `matchProtoAndIPsOnlyIfAllPorts`.
        ms.iter().any(|m| {
            m.rule.protos.contains(&info.ip_proto)
                && srcs_contains(m)
                && m.dsts
                    .iter()
                    .any(|(net, ports)| *ports == ALL_PORTS && net.contains(&info.dst))
        })
    }
}

// --- generators ----------------------------------------------------------------------------

const CAPS: [&str; 3] = ["cap/a", "cap/b", "cap/c"];
const NAMES: [&str; 3] = ["base", "grant-1", "grant-2"];
/// TSMP (99) is left out: the data plane accepts it before the filter is consulted.
const PROTOS: [i64; 8] = [1, 6, 17, 58, 132, 47, 0, 4];

fn any_addr(v6: bool) -> impl Strategy<Value = IpAddr> {
    // Few distinct high bits so rules and packets collide often.
    if v6 {
        (0u128..4, 0u128..4, any::<u16>())
            .prop_map(|(a, b, c)| {
                Ipv6Addr::from((0xfd7a_u128 << 112) | (a << 64) | (b << 16) | c as u128).into()
            })
            .boxed()
    } else {
        (0u32..4, 0u32..4, any::<u8>())
            .prop_map(|(a, b, c)| {
                Ipv4Addr::from((100u32 << 24) | (a << 16) | (b << 8) | c as u32).into()
            })
            .boxed()
    }
}

fn any_net() -> impl Strategy<Value = IpNet> {
    any::<bool>().prop_flat_map(|v6| {
        let max = if v6 { 128u8 } else { 32 };
        let lens = if v6 {
            vec![0u8, 64, 110, 112, 120, 127, 128]
        } else {
            vec![0u8, 8, 14, 16, 22, 24, 31, 32]
        };
        (
            any_addr(v6),
            prop_oneof![proptest::sample::select(lens), 0..=max],
            any::<bool>(),
        )
            .prop_map(|(a, l, dirty)| {
                let n = IpNet::new_assert(a, l);
                if dirty { n } else { n.trunc() }
            })
    })
}

fn any_ports() -> impl Strategy<Value = RangeInclusive<u16>> {
    prop_oneof![
        2 => Just(ALL_PORTS),
        1 => Just(0..=0),
        1 => Just(22..=22),
        1 => Just(1..=u16::MAX),
        1 => Just(0..=1024),
        1 => (any::<u16>(), any::<u16>()).prop_map(|(a, b)| a.min(b)..=a.max(b)),
    ]
}

fn any_rule() -> impl Strategy<Value = Rule> {
    (
        proptest::collection::vec(proptest::sample::select(PROTOS.to_vec()), 0..4),
        proptest::collection::vec(any_net(), 0..3),
        proptest::collection::vec(proptest::sample::select(CAPS.to_vec()), 0..2),
        proptest::collection::vec(
            (any_ports(), proptest::collection::vec(any_net(), 0..3)),
            0..3,
        ),
    )
        .prop_map(|(protos, pfxs, caps, dsts)| Rule {
            protos: protos.into_iter().map(IpProto::new).collect(),
            src: SrcMatch {
                pfxs,
                caps: caps.into_iter().map(String::from).collect(),
            },
            dst: dsts
                .into_iter()
                .map(|(ports, ips)| DstMatch { ports, ips })
                .collect(),
        })
}

fn any_ruleset() -> impl Strategy<Value = Ruleset> {
    proptest::collection::vec(any_rule(), 0..4)
}

#[derive(Debug, Clone)]
enum Op {
    Insert(&'static str, Ruleset),
    Remove(&'static str),
    Clear,
    /// A `MapResponse`-style update (tailcfg.go `PacketFilter` / `PacketFilters`).
    Update {
        packet_filter: Option<Ruleset>,
        clear: bool,
        packet_filters: Vec<(&'static str, Option<Ruleset>)>,
    },
}

fn any_name() -> impl Strategy<Value = &'static str> {
    proptest::sample::select(NAMES.to_vec())
}

fn any_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        5 => (any_name(), any_ruleset()).prop_map(|(n, r)| Op::Insert(n, r)),
        2 => any_name().prop_map(Op::Remove),
        1 => Just(Op::Clear),
        2 => (
            proptest::option::of(any_ruleset()),
            proptest::bool::weighted(0.2),
            proptest::collection::vec(
                (
                    prop_oneof![4 => any_name(), 1 => Just("*")],
                    proptest::option::of(any_ruleset()),
                ),
                0..3,
            ),
        )
            .prop_map(|(packet_filter, clear, packet_filters)| Op::Update {
                packet_filter,
                clear,
                packet_filters,
            }),
    ]
}

fn any_packet() -> impl Strategy<Value = (PacketInfo, Vec<&'static str>)> {
    (
        any::<bool>(),
        proptest::bool::weighted(0.1),
        proptest::sample::select(PROTOS.to_vec()),
        prop_oneof![Just(0u16), Just(22), Just(u16::MAX), any::<u16>()],
        proptest::sample::subsequence(CAPS.to_vec(), 0..=CAPS.len()),
    )
        .prop_flat_map(|(v6, mixed, proto, port, caps)| {
            (any_addr(v6), any_addr(v6 != mixed)).prop_map(move |(src, dst)| {
                (
                    PacketInfo {
                        src,
                        dst,
                        ip_proto: IpProto::new(proto),
                        port,
                        l4: L4Header::Unknown,
                    },
                    caps.clone(),
                )
            })
        })
}

// --- driver --------------------------------------------------------------------------------

/// Probe packets aimed at the addresses the live rules name, plus the random ones.
fn probes(
    state: &BTreeMap<String, Ruleset>,
    random: &[(PacketInfo, Vec<&'static str>)],
) -> Vec<(PacketInfo, Vec<&'static str>)> {
    let mut out = random.to_vec();
    for rule in state.values().flatten() {
        for d in &rule.dst {
            for dst in &d.ips {
                for src in rule.src.pfxs.iter().filter(|s| same_family(s, &dst.addr())) {
                    for &proto in &PROTOS {
                        for port in [*d.ports.start(), *d.ports.end()] {
                            for caps in [
                                vec![],
                                rule.src
                                    .caps
                                    .iter()
                                    .map(|c| *CAPS.iter().find(|k| **k == c.as_str()).unwrap())
                                    .collect(),
                            ] {
                                out.push((
                                    PacketInfo {
                                        src: src.addr(),
                                        dst: dst.addr(),
                                        ip_proto: IpProto::new(proto),
                                        port,
                                        l4: L4Header::Unknown,
                                    },
                                    caps,
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn apply(op: &Op, filter: &mut dyn FilterStorage, state: &mut BTreeMap<String, Ruleset>) {
    match op {
        Op::Insert(name, rules) => {
            filter.insert(name, rules.iter().cloned());
            state.insert(name.to_string(), rules.clone());
        }
        Op::Remove(name) => {
            filter.remove(name);
            state.remove(*name);
        }
        Op::Clear => {
            filter.clear();
            state.clear();
        }
        Op::Update {
            packet_filter,
            clear,
            packet_filters,
        } => {
            apply_update(
                filter,
                packet_filter.clone(),
                *clear,
                &mut packet_filters.iter().map(|(k, v)| (*k, v.clone())),
            );
        }
    }
}

/// The ruleset overlay tailcfg.go `MapResponse` describes, written independently of
/// `apply_update`: a cleared map first (or the legacy `PacketFilter` under "base"), then each
/// ordinary `PacketFilters` key. An empty list grants nothing, so we omit it. Go skips
/// the reserved "*" key after acting on the clear marker (control/controlclient/map.go:454-468).
fn reference_update(
    state: &mut BTreeMap<String, Ruleset>,
    packet_filter: &Option<Ruleset>,
    clear: bool,
    packet_filters: &[(&str, Option<Ruleset>)],
) {
    if clear {
        state.clear();
    } else if let Some(pf) = packet_filter {
        state.insert(
            ts_packetfilter::DEFAULT_RULESET_NAME.to_string(),
            pf.clone(),
        );
    }
    for (k, v) in packet_filters {
        match v {
            _ if *k == "*" => {}
            Some(r) if !r.is_empty() => {
                state.insert(k.to_string(), r.clone());
            }
            _ => {
                state.remove(*k);
            }
        }
    }
}

fn check(
    subject: &str,
    filter: &dyn Filter,
    state: &BTreeMap<String, Ruleset>,
    packets: &[(PacketInfo, Vec<&'static str>)],
) -> Result<(), TestCaseError> {
    for (info, caps) in packets {
        let want = go_accepts(state.values().flatten(), info, caps);
        let got = filter.can_access(info, caps.iter().copied());
        prop_assert_eq!(
            want,
            got,
            "{}: {:?} caps {:?} rules {:#?}",
            subject,
            info,
            caps,
            state
        );

        // The ruleset a match is attributed to must accept the packet on its own.
        let name = filter.match_for(info, &mut caps.iter().copied());
        prop_assert_eq!(want, name.is_some(), "{}: match_for {:?}", subject, info);
        if let Some(name) = name {
            let rules = state.get(name);
            prop_assert!(
                rules.is_some(),
                "{}: match_for named a dead ruleset {}",
                subject,
                name
            );
            prop_assert!(
                go_accepts(rules.unwrap().iter(), info, caps),
                "{}: ruleset {} alone does not accept {:?}",
                subject,
                name,
                info
            );
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn filters_match_go_rule_semantics(
        ops in proptest::collection::vec(any_op(), 1..10),
        random in proptest::collection::vec(any_packet(), 16),
    ) {
        let mut bart = BartFilter::default();
        let mut map = BTreeFilter::default();
        let mut state = BTreeMap::<String, Ruleset>::new();

        for op in &ops {
            let mut map_state = state.clone();
            apply(op, &mut map, &mut map_state);
            apply(op, &mut bart, &mut state);
            if let Op::Update { packet_filter, clear, packet_filters } = op {
                reference_update(&mut state, packet_filter, *clear, packet_filters);
            }

            // `apply_update` must leave the map filter holding exactly the reference overlay.
            prop_assert_eq!(&state, &map, "ruleset overlay after {:?}", op);

            let packets = probes(&state, &random);
            check("bart", &bart, &state, &packets)?;
            check("map", &map, &state, &packets)?;
        }
    }
}

// --- fixed cases: the shapes the Go functions single out -----------------------------------

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn packet(proto: IpProto, src: &str, dst: &str, port: u16) -> PacketInfo {
    PacketInfo {
        src: src.parse().unwrap(),
        dst: dst.parse().unwrap(),
        ip_proto: proto,
        port,
        l4: L4Header::Unknown,
    }
}

fn both(rules: Ruleset) -> [Box<dyn Filter>; 2] {
    let mut bart = BartFilter::default();
    FilterStorageExt::insert(&mut bart, "acl", rules.clone());
    let mut map = BTreeFilter::default();
    FilterStorageExt::insert(&mut map, "acl", rules);
    [Box::new(bart), Box::new(map)]
}

/// match.go:62: ICMP is admitted to any destination a rule opens to the source, whatever
/// protocols that rule lists ("If any port is open to an IP, allow ICMP to it", filter.go:520).
#[test]
fn icmp_follows_any_open_port_whatever_the_rule_protocols() {
    let rules = vec![Rule {
        protos: vec![IpProto::TCP],
        src: SrcMatch {
            pfxs: vec![net("100.64.0.0/10"), net("fd7a::/16")],
            caps: vec![],
        },
        dst: vec![DstMatch {
            ports: 22..=22,
            ips: vec![net("100.100.1.1/32"), net("fd7a::1/128")],
        }],
    }];
    for f in both(rules) {
        assert!(f.can_access(&packet(IpProto::TCP, "100.64.0.9", "100.100.1.1", 22), []));
        assert!(f.can_access(&packet(IpProto::ICMP, "100.64.0.9", "100.100.1.1", 0), []));
        assert!(f.can_access(&packet(IpProto::ICMPV6, "fd7a::9", "fd7a::1", 0), []));
        assert!(!f.can_access(&packet(IpProto::ICMP, "100.64.0.9", "100.100.1.2", 0), []));
        assert!(!f.can_access(&packet(IpProto::ICMP, "1.1.1.1", "100.100.1.1", 0), []));
    }
}

/// Go Filter.Check (filter.go:377-399) and matchesFamily (filter.go:267-289)
/// keep a synthetic query within one address family, even for capability sources.
#[test]
fn synthetic_checks_cannot_mix_address_families() {
    let rules = vec![Rule {
        protos: vec![IpProto::TCP],
        src: SrcMatch {
            pfxs: vec![net("0.0.0.0/0"), net("::/0")],
            caps: vec!["cap/a".into()],
        },
        dst: vec![DstMatch {
            ips: vec![net("0.0.0.0/0"), net("::/0")],
            ports: 22..=22,
        }],
    }];
    for f in both(rules) {
        for (src, dst, proto) in [
            ("100.64.0.9", "fd7a::1", IpProto::ICMPV6),
            ("fd7a::9", "100.100.1.1", IpProto::ICMP),
        ] {
            assert!(!f.can_access(&packet(proto, src, dst, 0), []));
            assert!(!f.can_access(&packet(proto, src, dst, 0), ["cap/a"]));
            assert!(!f.can_access(&packet(IpProto::TCP, src, dst, 22), ["cap/a"]));
        }
    }
}

/// runIn4 only treats protocol 1 as ICMP and runIn6 only protocol 58 (filter.go:511, :573);
/// the other number takes the `default` arm, which needs the protocol listed and all ports open.
#[test]
fn icmp_numbers_are_per_family() {
    let rules = vec![Rule {
        protos: vec![IpProto::ICMP, IpProto::ICMPV6, IpProto::TCP],
        src: SrcMatch {
            pfxs: vec![net("0.0.0.0/0"), net("::/0")],
            caps: vec![],
        },
        dst: vec![DstMatch {
            ports: 22..=22,
            ips: vec![net("0.0.0.0/0"), net("::/0")],
        }],
    }];
    for f in both(rules) {
        assert!(f.can_access(&packet(IpProto::ICMP, "1.1.1.1", "2.2.2.2", 0), []));
        assert!(!f.can_access(&packet(IpProto::ICMPV6, "1.1.1.1", "2.2.2.2", 0), []));
        assert!(f.can_access(&packet(IpProto::ICMPV6, "::1", "::2", 0), []));
        assert!(!f.can_access(&packet(IpProto::ICMP, "::1", "::2", 0), []));
    }
}

/// match.go:89: the portless-protocol match tests source prefixes only, so a source capability
/// never opens GRE and friends, even under an all-ports rule.
#[test]
fn source_capability_does_not_open_other_protocols() {
    let gre = IpProto::new(47);
    let rules = vec![Rule {
        protos: vec![gre, IpProto::TCP],
        src: SrcMatch {
            pfxs: vec![],
            caps: vec!["cap/a".into()],
        },
        dst: vec![DstMatch {
            ports: ALL_PORTS,
            ips: vec![net("100.100.1.1/32")],
        }],
    }];
    for f in both(rules) {
        assert!(f.can_access(
            &packet(IpProto::TCP, "100.64.0.9", "100.100.1.1", 80),
            ["cap/a"]
        ));
        assert!(!f.can_access(&packet(gre, "100.64.0.9", "100.100.1.1", 0), ["cap/a"]));
    }
}

/// match.go:74-82: for ICMP a held source capability matches on its own, once the rule has a
/// destination of the packet's family (filter.go:267 `matchesFamily`).
#[test]
fn source_capability_opens_icmp_within_the_rule_family() {
    let rules = vec![Rule {
        protos: vec![IpProto::TCP],
        src: SrcMatch {
            pfxs: vec![],
            caps: vec!["cap/a".into()],
        },
        dst: vec![DstMatch {
            ports: 22..=22,
            ips: vec![net("100.100.1.1/32")],
        }],
    }];
    for f in both(rules) {
        assert!(f.can_access(
            &packet(IpProto::ICMP, "100.64.0.9", "100.100.1.1", 0),
            ["cap/a"]
        ));
        assert!(f.can_access(
            &packet(IpProto::ICMP, "100.64.0.9", "100.100.9.9", 0),
            ["cap/a"]
        ));
        assert!(!f.can_access(
            &packet(IpProto::ICMP, "100.64.0.9", "100.100.1.1", 0),
            ["cap/b"]
        ));
        // No IPv6 destination: the rule is not in the IPv6 match set at all.
        assert!(!f.can_access(&packet(IpProto::ICMPV6, "fd7a::9", "fd7a::1", 0), ["cap/a"]));
    }
}

/// Go control/controlclient/map.go:456-462 skips "*" even when its value is non-null.
#[test]
fn reserved_clear_key_never_installs_a_ruleset() {
    let rule = Rule {
        protos: vec![IpProto::TCP],
        src: SrcMatch {
            pfxs: vec![net("0.0.0.0/0")],
            caps: vec![],
        },
        dst: vec![DstMatch {
            ips: vec![net("100.100.1.1/32")],
            ports: 22..=22,
        }],
    };
    let mut bart = BartFilter::default();
    let mut map = BTreeFilter::default();
    for f in [&mut bart as &mut dyn FilterStorage, &mut map] {
        let mut updates = [("*", Some(vec![rule.clone()]))].into_iter();
        apply_update(f, None, false, &mut updates);
    }
    for f in [&bart as &dyn Filter, &map] {
        assert!(!f.can_access(&packet(IpProto::ICMP, "100.64.0.9", "100.100.1.1", 0), []));
    }
}

/// Inserting a ruleset under a live name replaces it; nothing of the old rules survives.
#[test]
fn ruleset_replacement_drops_the_old_rules() {
    let rule = |dst: &str| Rule {
        protos: vec![IpProto::TCP],
        src: SrcMatch {
            pfxs: vec![net("0.0.0.0/0")],
            caps: vec!["cap/a".into()],
        },
        dst: vec![DstMatch {
            ports: 80..=80,
            ips: vec![net(dst)],
        }],
    };
    let mut bart = BartFilter::default();
    let mut map = BTreeFilter::default();
    for f in [&mut bart as &mut dyn FilterStorage, &mut map] {
        f.insert("acl", [rule("10.0.0.1/32")]);
        f.insert("acl", [rule("10.0.0.2/32")]);
    }
    for f in [&bart as &dyn Filter, &map] {
        assert!(!f.can_access(&packet(IpProto::TCP, "1.1.1.1", "10.0.0.1", 80), ["cap/a"]));
        assert!(f.can_access(&packet(IpProto::TCP, "1.1.1.1", "10.0.0.2", 80), ["cap/a"]));
    }
}

/// Replacing a ruleset also replaces the destination families its capability rules cover: once
/// the only IPv4 destination is swapped for an IPv6 one, the capability opens ICMPv6 and no longer
/// opens IPv4 ICMP (match.go:74-82, filter.go:267 `matchesFamily`).
#[test]
fn ruleset_replacement_moves_the_capability_icmp_family() {
    let rule = |dst: &str| Rule {
        protos: vec![IpProto::TCP],
        src: SrcMatch {
            pfxs: vec![],
            caps: vec!["cap/a".into()],
        },
        dst: vec![DstMatch {
            ports: 22..=22,
            ips: vec![net(dst)],
        }],
    };
    let mut bart = BartFilter::default();
    let mut map = BTreeFilter::default();
    for f in [&mut bart as &mut dyn FilterStorage, &mut map] {
        f.insert("acl", [rule("100.100.1.1/32")]);
    }
    for f in [&bart as &dyn Filter, &map] {
        assert!(f.can_access(
            &packet(IpProto::ICMP, "100.64.0.9", "100.100.1.1", 0),
            ["cap/a"]
        ));
        assert!(!f.can_access(&packet(IpProto::ICMPV6, "fd7a::9", "fd7a::1", 0), ["cap/a"]));
    }
    for f in [&mut bart as &mut dyn FilterStorage, &mut map] {
        f.insert("acl", [rule("fd7a::1/128")]);
    }
    for f in [&bart as &dyn Filter, &map] {
        assert!(!f.can_access(
            &packet(IpProto::ICMP, "100.64.0.9", "100.100.1.1", 0),
            ["cap/a"]
        ));
        assert!(f.can_access(&packet(IpProto::ICMPV6, "fd7a::9", "fd7a::1", 0), ["cap/a"]));
    }
}

/// Rules are independent: a packet from inside one rule's narrow source prefix is still matched
/// by another rule whose broader source prefix also covers it (match.go:23 tests each rule's own
/// `SrcsContains`).
#[test]
fn nested_source_prefixes_of_different_rules_both_match() {
    let rule = |src: &str, port: u16| Rule {
        protos: vec![IpProto::TCP],
        src: SrcMatch {
            pfxs: vec![net(src)],
            caps: vec![],
        },
        dst: vec![DstMatch {
            ports: port..=port,
            ips: vec![net("100.100.1.1/32")],
        }],
    };
    for f in both(vec![rule("100.64.0.0/10", 22), rule("0.0.0.0/0", 80)]) {
        assert!(f.can_access(&packet(IpProto::TCP, "100.64.0.9", "100.100.1.1", 22), []));
        assert!(f.can_access(&packet(IpProto::TCP, "100.64.0.9", "100.100.1.1", 80), []));
        assert!(f.can_access(&packet(IpProto::TCP, "1.1.1.1", "100.100.1.1", 80), []));
        assert!(!f.can_access(&packet(IpProto::TCP, "1.1.1.1", "100.100.1.1", 22), []));
    }
}

/// Go `PortRange.Contains` is `First <= port && port <= Last` and `AllPorts` is exactly
/// `{0, 0xffff}` (filtertype.go): a range one port short of that neither opens the missing port
/// nor counts as all ports for a portless protocol.
#[test]
fn ranges_one_short_of_all_ports_are_not_all_ports() {
    let gre = IpProto::new(47);
    let rule = |dst: &str, ports: RangeInclusive<u16>| Rule {
        protos: vec![IpProto::TCP, gre],
        src: SrcMatch {
            pfxs: vec![net("0.0.0.0/0")],
            caps: vec![],
        },
        dst: vec![DstMatch {
            ports,
            ips: vec![net(dst)],
        }],
    };
    let rules = vec![
        rule("100.100.1.1/32", 1..=u16::MAX),
        rule("100.100.1.2/32", 0..=u16::MAX - 1),
    ];
    for f in both(rules) {
        assert!(f.can_access(&packet(IpProto::TCP, "1.1.1.1", "100.100.1.1", 80), []));
        assert!(!f.can_access(&packet(IpProto::TCP, "1.1.1.1", "100.100.1.1", 0), []));
        assert!(!f.can_access(&packet(gre, "1.1.1.1", "100.100.1.1", 0), []));
        assert!(f.can_access(&packet(IpProto::TCP, "1.1.1.1", "100.100.1.2", 0), []));
        assert!(!f.can_access(
            &packet(IpProto::TCP, "1.1.1.1", "100.100.1.2", u16::MAX),
            []
        ));
        assert!(!f.can_access(&packet(gre, "1.1.1.1", "100.100.1.2", 0), []));
    }
}

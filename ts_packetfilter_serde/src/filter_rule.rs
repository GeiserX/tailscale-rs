use alloc::vec::Vec;

use serde::de::Error;

use crate::{CapGrant, DstPort, IpProto, SrcIp, dst_port::WireDstPort};

/// A filter rule delivered in `MapResponse::packet_filters`.
///
/// The type name is somewhat of a misnomer because application-level capabilities (peer
/// caps) are shoved into this type as well, which have nothing to do with _packets_ (at
/// L3) or filtering, necessarily.
///
/// This implementation deviates from the Go codebase by categorically separating the two
/// kinds at parse time.
#[derive(Debug, Clone, PartialEq, Hash, serde::Serialize)]
#[serde(untagged)]
pub enum FilterRule<'a> {
    /// A rule that grants network access from certain IPs and node caps to a set of
    /// IPs and ports on selected IP protocol numbers.
    Network(NetworkRule<'a>),

    /// A separate kind of rule that indicates that application traffic from the specified
    /// sources should be granted an arbitrary set of user-defined capabilities (peercaps).
    /// Has no impact on layer 3 or 4 networking operation.
    #[serde(borrow)]
    Application(AppRule<'a>),

    /// A rule with the deprecated `SrcBits` or `DstPorts[].Bits`, which change what the addresses
    /// beside them mean. Go gives up on the whole packet filter then, every named ruleset included,
    /// and lets nothing in (`MatchesFromFilterRules`, `wgengine/filter/tailcfg.go`). A consumer must
    /// do the same: without the bits the other rules may say more than control meant.
    ///
    /// The addresses and bits as sent are not kept. It serializes as a rule that has `SrcBits` and
    /// no addresses, which this crate refuses again.
    #[serde(serialize_with = "serialize_refused")]
    Refused,
}

/// The wire form of [`FilterRule::Refused`]. The derived one is `null`, which a reader skips.
fn serialize_refused<S: serde::Serializer>(serializer: S) -> Result<S::Ok, S::Error> {
    #[derive(serde::Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Refused {
        #[serde(rename = "SrcIPs")]
        src_ips: [&'static str; 0],
        src_bits: [i64; 1],
        dst_ports: [DstPort; 0],
    }
    serde::Serialize::serialize(
        &Refused {
            src_ips: [],
            src_bits: [0],
            dst_ports: [],
        },
        serializer,
    )
}

/// Go `tailcfg.FilterRule` as it is on the wire, with the members of both kinds of rule.
#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct WireRule<'a> {
    #[serde(
        rename = "SrcIPs",
        borrow,
        default,
        deserialize_with = "crate::srcip::deserialize_skipping_invalid"
    )]
    src_ips: Vec<SrcIp<'a>>,
    #[serde(default)]
    src_bits: Option<Vec<Option<i64>>>,

    // network fields:
    #[serde(rename = "IPProto", default)]
    ip_proto: Option<Vec<Option<IpProto>>>,
    #[serde(borrow, default)]
    dst_ports: Option<Vec<Option<WireDstPort<'a>>>>,

    // app field:
    #[serde(borrow, default)]
    cap_grant: Option<Vec<Option<CapGrant<'a>>>>,
}

impl<'a> WireRule<'a> {
    /// Append what this rule says to `rules`: one rule, or two when it has both kinds of member.
    pub(crate) fn push_onto(self, rules: &mut Vec<FilterRule<'a>>) {
        let bits = self.src_bits.is_some_and(|bits| !bits.is_empty())
            || self
                .dst_ports
                .iter()
                .flatten()
                .flatten()
                .any(WireDstPort::has_bits);
        if bits {
            rules.push(FilterRule::Refused);
            return;
        }
        let dst_ports = self.dst_ports.unwrap_or_default();
        if self.cap_grant.is_none() || !dst_ports.is_empty() {
            let mut ip_proto: Vec<IpProto> = self
                .ip_proto
                .into_iter()
                .flatten()
                .map(|proto| proto.unwrap_or(IpProto::new(0)))
                .collect();
            if ip_proto.is_empty() {
                ip_proto = IpProto::null_defaults();
            }
            rules.push(FilterRule::Network(NetworkRule {
                src_ips: self.src_ips.clone(),
                ip_proto,
                dst_ports: crate::dst_port::skip_invalid(dst_ports),
            }));
        }
        if let Some(cap_grant) = self.cap_grant {
            rules.push(FilterRule::Application(AppRule {
                src_ips: self.src_ips,
                cap_grant: cap_grant.into_iter().flatten().collect(),
            }));
        }
    }
}

// Provide a custom deserialize to avoid the hard-to-predict guessing behavior from
// #[serde(untagged)]
impl<'a, 'de: 'a> serde::Deserialize<'de> for FilterRule<'a> {
    /// One wire rule. A rule with both `DstPorts` and `CapGrant` is an error here, because it is
    /// two of these: decode a list with [`deserialize_unnamed`](crate::deserialize_unnamed).
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let mut rules = Vec::with_capacity(1);
        WireRule::deserialize(deserializer)?.push_onto(&mut rules);
        match rules.pop() {
            Some(rule) if rules.is_empty() => Ok(rule),
            _ => Err(D::Error::custom("ambiguous filter rule")),
        }
    }
}

impl<'a> From<AppRule<'a>> for FilterRule<'a> {
    #[inline]
    fn from(value: AppRule<'a>) -> Self {
        FilterRule::Application(value)
    }
}

impl<'a> From<NetworkRule<'a>> for FilterRule<'a> {
    #[inline]
    fn from(value: NetworkRule<'a>) -> Self {
        FilterRule::Network(value)
    }
}

/// A network packet filter rule. Permits tailnet peers to access specific IPs and ports.
#[derive(Debug, Clone, PartialEq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct NetworkRule<'a> {
    /// The traffic sources which match for this rule.
    #[serde(
        rename = "SrcIPs",
        borrow,
        default,
        deserialize_with = "crate::srcip::deserialize_skipping_invalid"
    )]
    pub src_ips: Vec<SrcIp<'a>>,

    /// The [`IpProto`]s that match for this rule.
    #[serde(
        rename = "IPProto",
        skip_serializing_if = "IpProto::is_default_set",
        deserialize_with = "IpProto::deserialize_vec",
        default = "IpProto::null_defaults"
    )]
    pub ip_proto: Vec<IpProto>,

    /// IP ranges and ports that match for this rule.
    #[serde(deserialize_with = "crate::dst_port::deserialize_list_skipping_invalid")]
    pub dst_ports: Vec<DstPort>,
}

impl Default for NetworkRule<'_> {
    #[inline]
    fn default() -> Self {
        Self {
            src_ips: Default::default(),
            ip_proto: IpProto::NULL_DEFAULTS.to_vec(),
            dst_ports: Default::default(),
        }
    }
}

/// A packet filter rule that describes application capabilities between Tailscale-aware
/// peers.
///
/// No effect at the network layer, does not affect routing or packet filtering.
#[derive(Debug, Clone, PartialEq, Hash, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AppRule<'a> {
    /// Principals to which to grant the caps in `cap_grant`.
    #[serde(
        rename = "SrcIPs",
        borrow,
        default,
        deserialize_with = "crate::srcip::deserialize_skipping_invalid"
    )]
    pub src_ips: Vec<SrcIp<'a>>,

    /// Capability names and values
    #[serde(borrow, default, deserialize_with = "crate::null_to_default")]
    pub cap_grant: Vec<CapGrant<'a>>,
}

impl<'a> FilterRule<'a> {
    /// Get a reference to the contained [`NetworkRule`] if this is one.
    #[inline]
    pub const fn as_network(&self) -> Option<&NetworkRule<'a>> {
        match self {
            FilterRule::Network(r) => Some(r),
            _ => None,
        }
    }

    /// Convert this into a [`NetworkRule`] if it is one.
    #[inline]
    pub fn into_network(self) -> Option<NetworkRule<'a>> {
        match self {
            FilterRule::Network(r) => Some(r),
            _ => None,
        }
    }

    /// Get a reference to the contained [`AppRule`] if this is one.
    #[inline]
    pub const fn as_app(&self) -> Option<&AppRule<'a>> {
        match self {
            FilterRule::Application(r) => Some(r),
            _ => None,
        }
    }

    /// Convert this into an [`AppRule`] if it is one.
    #[inline]
    pub fn into_app(self) -> Option<AppRule<'a>> {
        match self {
            FilterRule::Application(r) => Some(r),
            _ => None,
        }
    }

    /// Report whether this is a [`NetworkRule`].
    #[inline]
    pub const fn is_network(&self) -> bool {
        matches!(self, FilterRule::Network(_))
    }

    /// Report whether this is an [`AppRule`].
    #[inline]
    pub const fn is_app(&self) -> bool {
        matches!(self, FilterRule::Application(_))
    }

    /// Report whether this rule makes the whole packet filter empty ([`FilterRule::Refused`]).
    #[inline]
    pub const fn is_refused(&self) -> bool {
        matches!(self, FilterRule::Refused)
    }
}

#[cfg(test)]
mod test {
    use core::net::IpAddr;

    use ipnet::IpNet;

    use crate::{
        CapGrant, DstPort, IpProto, IpRange, SrcIp,
        filter_rule::{AppRule, FilterRule, NetworkRule},
    };

    type BoxResult<T> = Result<T, alloc::boxed::Box<dyn core::error::Error>>;

    const TEST_EMPTY_CAPGRANT: &str = r#"{
        "SrcIPs": [],
        "CapGrant": []
    }"#;

    const TEST_EMPTY_DST_PORTS: &str = r#"{
        "SrcIPs": [],
        "DstPorts": []
    }"#;

    const TEST_CAP_GRANT: &str = r#"{
        "SrcIPs": [
            "*",
            "100.100.100.100",
            "ffff::",
            "100.0.0.0/8",
            "ffff::/16",
            "ffef::-ffff::",
            "100.100.100.100-100.100.100.101",
            "cap:tailscale.com/zzz"
        ],
        "CapGrant": [
            {
                "Dsts": [
                    "123.123.0.0/16",
                    "ffef::/24"
                ],
                "CapMap": {
                    "tailscale.com/abc": [{}, [], "abc"]
                }
            },
            {
                "Dsts": [
                    "123.123.0.0/16",
                    "ffef::/24"
                ],
                "CapMap": {
                    "tailscale.com/xyz": []
                }
            }
        ]
    }"#;

    const TEST_DST_PORTS: &str = r#"{
        "SrcIPs": [
            "*",
            "100.100.100.100",
            "ffff::",
            "100.0.0.0/8",
            "ffff::/16",
            "ffef::-ffff::",
            "100.100.100.100-100.100.100.101",
            "cap:tailscale.com/zzz"
        ],
        "IPProto": [
            1, 3, 12, 32, 128, -41239, 103845812, 0
        ],
        "DstPorts": [
            {
                "IP": "1.2.3.4",
                "Ports": {
                    "First": 32,
                    "Last": 128
                }
            },
            {
                "IP": "0.0.0.0/0",
                "Ports": {
                    "First": 80,
                    "Last": 80
                }
            },
            {
                "IP": "1::-2::",
                "Ports": {
                    "First": 1,
                    "Last": 65535
                }
            },
            {
                "IP": "*",
                "Ports": {
                    "First": 312,
                    "Last": 4000
                }
            }
        ]
    }"#;

    fn test_roundtrip<'a, 'j>(json: &'j str, expected: FilterRule<'a>) -> BoxResult<()>
    where
        'j: 'a,
    {
        let raw_json = serde_json::from_str::<serde_json::Value>(json)?;
        let parsed = serde_json::from_str::<FilterRule>(json)?;

        std::println!("parsed: {parsed:#?}");

        assert_eq!(expected, parsed);

        let reencoded = serde_json::to_value(&parsed)?;
        assert_eq!(raw_json, reencoded);

        Ok(())
    }

    #[test]
    fn empty_net_rule() -> BoxResult<()> {
        test_roundtrip(
            TEST_EMPTY_DST_PORTS,
            FilterRule::Network(NetworkRule::default()),
        )
    }

    /// A refused rule must stay refused when it is written and read again: as `null` a reader would
    /// skip it and apply the other rules.
    #[test]
    fn refused_rule_round_trips() -> BoxResult<()> {
        test_roundtrip(
            r#"{ "SrcIPs": [], "SrcBits": [0], "DstPorts": [] }"#,
            FilterRule::Refused,
        )
    }

    /// `packet_filter`/`packet_filters` ship on essentially every full `MapResponse`. Go marshals
    /// an empty `omitempty` slice as `null`, so a control plane can send `"SrcIPs": null` (and
    /// `"Dsts": null` inside a cap grant) — which previously failed the decode with `invalid type:
    /// null, expected a sequence`, the highest-probability re-trigger of the map-poll loop.
    #[test]
    fn null_src_ips_and_dsts_decode_as_empty() {
        // Network rule: null SrcIPs.
        let rule = serde_json::from_str::<FilterRule>(r#"{ "SrcIPs": null, "DstPorts": [] }"#)
            .expect("network FilterRule with null SrcIPs must decode");
        assert!(rule.as_network().unwrap().src_ips.is_empty());

        // App rule: null SrcIPs + a cap grant with null Dsts.
        let app = serde_json::from_str::<FilterRule>(
            r#"{ "SrcIPs": null, "CapGrant": [{ "Dsts": null, "CapMap": {} }] }"#,
        )
        .expect("app FilterRule with null SrcIPs and null Dsts must decode");
        let app = app.as_app().unwrap();
        assert!(app.src_ips.is_empty());
        assert_eq!(app.cap_grant.len(), 1);
        assert!(app.cap_grant[0].dsts.is_empty());
    }

    /// Go `MatchesFromFilterRules` (`wgengine/filter/tailcfg.go:62-94`): an entry `parseIPSet`
    /// refuses is skipped, and the rest of the rule stays. Nothing is widened: `10.0.0.1/8` is
    /// dropped, not masked to `10.0.0.0/8`.
    #[test]
    fn network_rule_skips_entries_go_refuses() {
        let rule = serde_json::from_str::<FilterRule>(
            r#"{
                "SrcIPs": ["10.0.0.1/8", "100.64.0.1", null, "*foo", "010.0.0.0/8", "cap:x", "2001:db8::1/64", "fd7a::/48"],
                "IPProto": [6],
                "DstPorts": [
                    { "IP": "10.0.0.1/8", "Ports": { "First": 22, "Last": 22 } },
                    { "IP": "cap:tailscale.com/x", "Ports": { "First": 1, "Last": 2 } },
                    { "IP": null, "Ports": { "First": 3, "Last": 4 } },
                    { "IP": "10.0.0.9-10.0.0.1", "Ports": { "First": 5, "Last": 6 } },
                    { "IP": "100.64.0.2", "Ports": { "First": 80, "Last": 80 } },
                    { "IP": "2001:db8::/64", "Ports": { "First": 443, "Last": 443 } }
                ]
            }"#,
        )
        .expect("a rule with bad entries must still decode");
        let rule = rule.into_network().expect("still a network rule");

        assert_eq!(
            rule.src_ips,
            alloc::vec![
                SrcIp::from("100.64.0.1".parse::<IpAddr>().unwrap()),
                SrcIp::from_cap("x"),
                SrcIp::from("fd7a::/48".parse::<IpNet>().unwrap()),
            ]
        );
        assert_eq!(rule.ip_proto, alloc::vec![IpProto::from(6isize)]);
        assert_eq!(
            rule.dst_ports,
            alloc::vec![
                DstPort {
                    ip: "100.64.0.2".try_into().unwrap(),
                    ports: 80..=80,
                },
                DstPort {
                    ip: "2001:db8::/64".try_into().unwrap(),
                    ports: 443..=443,
                },
            ]
        );
    }

    /// Every `DstPorts` entry refused leaves a network rule with no destinations, which matches
    /// nothing (Go keeps the `Match` with empty `Dsts`). It must not turn into an application
    /// rule or an "ambiguous" decode error.
    #[test]
    fn network_rule_with_every_dst_refused_stays_network() {
        let rule = serde_json::from_str::<FilterRule>(
            r#"{ "SrcIPs": ["*"], "DstPorts": [{ "IP": "10.0.0.1/8", "Ports": { "First": 0, "Last": 65535 } }] }"#,
        )
        .expect("decodes");
        let rule = rule.into_network().expect("network rule");
        assert!(rule.dst_ports.is_empty());
        assert_eq!(rule.src_ips, alloc::vec![SrcIp::from(IpRange::Wildcard)]);
    }

    #[test]
    fn app_rule_skips_src_entries_go_refuses() {
        let rule = serde_json::from_str::<FilterRule>(
            r#"{ "SrcIPs": ["10.0.0.1/8", "100.64.0.0/10"], "CapGrant": [{ "Dsts": ["100.99.0.0/16"], "CapMap": { "tailscale.com/cap/x": null } }] }"#,
        )
        .expect("decodes");
        let rule = rule.into_app().expect("application rule");
        assert_eq!(
            rule.src_ips,
            alloc::vec![SrcIp::from("100.64.0.0/10".parse::<IpNet>().unwrap())]
        );
        assert_eq!(rule.cap_grant.len(), 1);
    }

    /// The typed rules decode the same way as the wire rule.
    #[test]
    fn typed_rules_skip_entries_go_refuses() {
        let net = serde_json::from_str::<NetworkRule>(
            r#"{ "SrcIPs": ["*foo", "1.2.3.4"], "DstPorts": [{ "IP": "10.0.0.0/08", "Ports": { "First": 1, "Last": 1 } }, { "IP": "*", "Ports": { "First": 2, "Last": 2 } }] }"#,
        )
        .expect("decodes");
        assert_eq!(
            net.src_ips,
            alloc::vec![SrcIp::from("1.2.3.4".parse::<IpAddr>().unwrap())]
        );
        assert_eq!(
            net.dst_ports,
            alloc::vec![DstPort {
                ip: IpRange::Wildcard,
                ports: 2..=2,
            }]
        );

        let app =
            serde_json::from_str::<AppRule>(r#"{ "SrcIPs": ["10.0.0.1/8"], "CapGrant": [] }"#)
                .expect("decodes");
        assert!(app.src_ips.is_empty());
    }

    /// What Go's JSON decode itself refuses still fails: a `SrcIPs` entry that is not a string,
    /// and a `DstPorts` entry whose `Ports` is malformed.
    #[test]
    fn non_string_entries_still_fail() {
        assert!(
            serde_json::from_str::<FilterRule>(r#"{ "SrcIPs": [1], "DstPorts": [] }"#).is_err()
        );
        assert!(
            serde_json::from_str::<FilterRule>(
                r#"{ "SrcIPs": [], "DstPorts": [{ "IP": "*", "Ports": "all" }] }"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<FilterRule>(
                r#"{ "SrcIPs": [], "DstPorts": [{ "IP": 123, "Ports": { "First": 80, "Last": 80 } }] }"#
            )
            .is_err()
        );
    }

    /// Go `encoding/json` decodes `null` elements of `[]tailcfg.NetPortRange` (`tailcfg/tailcfg.go:1776`)
    /// as the zero struct (`IP == ""`), which `MatchesFromFilterRules` (`wgengine/filter/tailcfg.go:75-83`)
    /// then skips via `parseIPSet("")`. A null list stays `None` (so an app rule with `"DstPorts": null`
    /// still decodes as `Application`), while a list of only `null` elements stays `Some(empty)` (a
    /// network rule with no destinations).
    #[test]
    fn dst_ports_skips_null_entries() {
        let rule = serde_json::from_str::<FilterRule>(
            r#"{ "SrcIPs": ["*"], "DstPorts": [null, { "IP": "100.64.0.2", "Ports": { "First": 80, "Last": 80 } }] }"#,
        )
        .expect("null DstPorts element must be skipped");
        let rule = rule.into_network().expect("network rule");
        assert_eq!(
            rule.dst_ports,
            alloc::vec![DstPort {
                ip: "100.64.0.2".try_into().unwrap(),
                ports: 80..=80,
            }]
        );

        let all_null =
            serde_json::from_str::<FilterRule>(r#"{ "SrcIPs": ["*"], "DstPorts": [null] }"#)
                .expect("all-null DstPorts must stay a network rule with empty destinations");
        let all_null = all_null.into_network().expect("network rule");
        assert!(all_null.dst_ports.is_empty());

        let app_with_null_list = serde_json::from_str::<FilterRule>(
            r#"{ "SrcIPs": ["*"], "DstPorts": null, "CapGrant": [] }"#,
        )
        .expect("null DstPorts list must stay None for app rules");
        assert!(app_with_null_list.is_app());

        assert!(
            serde_json::from_str::<FilterRule>(
                r#"{ "SrcIPs": [], "DstPorts": [null, { "IP": "*", "Ports": "all" }] }"#
            )
            .is_err()
        );
    }

    /// Go `encoding/json` unescapes JSON strings in `FilterRule.SrcIPs` (`tailcfg/tailcfg.go:1753`)
    /// and `NetPortRange.IP` (`tailcfg/tailcfg.go:1600`) before `MatchesFromFilterRules`
    /// (`wgengine/filter/tailcfg.go:62-97`) calls `parseIPSet`. Escaped invalid strings must be
    /// skipped rather than failing borrowed-string deserialization, and escaped valid IPs must parse.
    #[test]
    fn escaped_strings_in_src_ips_and_dst_ports() {
        let rule = serde_json::from_str::<FilterRule>(
            r#"{
                "SrcIPs": ["bad\nentry", "a\u0041", "100.64.0.1", "100.64.0.\u0032", "cap:tailscale.com/x"],
                "DstPorts": [
                    { "IP": "bad\nentry", "Ports": { "First": 80, "Last": 80 } },
                    { "IP": "a\u0041", "Ports": { "First": 80, "Last": 80 } },
                    { "IP": "100.64.0.\u0032", "Ports": { "First": 443, "Last": 443 } }
                ]
            }"#,
        )
        .expect("escaped invalid strings must be skipped and escaped valid IPs must parse");
        let rule = rule.into_network().expect("network rule");
        assert_eq!(
            rule.src_ips,
            alloc::vec![
                SrcIp::from("100.64.0.1".parse::<IpAddr>().unwrap()),
                SrcIp::from("100.64.0.2".parse::<IpAddr>().unwrap()),
                SrcIp::from_cap("tailscale.com/x"),
            ]
        );
        assert_eq!(
            rule.dst_ports,
            alloc::vec![DstPort {
                ip: "100.64.0.2".try_into().unwrap(),
                ports: 443..=443,
            }]
        );

        // An escaped capability is unescaped and kept, as Go's `encoding/json` does before
        // `parseIPSet`; an escaped entry that is neither an IP nor a capability is still skipped.
        let rule = serde_json::from_str::<FilterRule>(
            r#"{ "SrcIPs": ["c\u0061p:a\u0041", "cap:\u0062", "c\u0061t:x", "100.64.0.1"], "DstPorts": [] }"#,
        )
        .expect("an escaped capability must not fail the frame");
        let rule = rule.into_network().expect("network rule");
        assert_eq!(
            rule.src_ips,
            alloc::vec![
                SrcIp::from_cap("aA"),
                SrcIp::from_cap("b"),
                SrcIp::from("100.64.0.1".parse::<IpAddr>().unwrap()),
            ]
        );
    }

    /// A whole filter (`MapResponse.PacketFilter`, and a `PacketFilters` chunk): one bad entry
    /// costs that entry only; every rule survives.
    #[test]
    fn whole_filter_survives_a_bad_entry() {
        const FILTER: &str = r#"[
            { "SrcIPs": ["10.0.0.1/8"], "DstPorts": [{ "IP": "*", "Ports": { "First": 22, "Last": 22 } }] },
            { "SrcIPs": ["100.64.0.0/10"], "DstPorts": [{ "IP": "10.0.0.1/8", "Ports": { "First": 80, "Last": 80 } }, { "IP": "100.64.0.1", "Ports": { "First": 80, "Last": 80 } }] },
            { "SrcIPs": ["*"], "CapGrant": [{ "Dsts": ["100.64.0.1/32"], "CapMap": {} }] }
        ]"#;

        let rules = serde_json::from_str::<crate::Ruleset>(FILTER).expect("filter decodes");
        assert_eq!(rules.len(), 3);
        assert!(rules[0].as_network().unwrap().src_ips.is_empty());
        assert_eq!(rules[1].as_network().unwrap().dst_ports.len(), 1);
        assert!(rules[2].is_app());

        let map_json = std::format!(r#"{{ "base": {FILTER}, "gone": null }}"#);
        let map = serde_json::from_str::<crate::Map>(&map_json).expect("filter map decodes");
        assert_eq!(map["base"].as_ref().unwrap().len(), 3);
        assert!(map["gone"].is_none());
    }

    #[test]
    fn empty_app_rule() -> BoxResult<()> {
        test_roundtrip(
            TEST_EMPTY_CAPGRANT,
            FilterRule::Application(AppRule::default()),
        )
    }

    #[test]
    #[allow(deprecated)]
    fn cap_grant() -> BoxResult<()> {
        let expected = FilterRule::Application(AppRule {
            src_ips: alloc::vec![
                IpRange::Wildcard.into(),
                SrcIp::from("100.100.100.100".parse::<IpAddr>()?),
                SrcIp::from("ffff::".parse::<IpAddr>()?),
                SrcIp::from("100.0.0.0/8".parse::<IpNet>()?),
                SrcIp::from("ffff::/16".parse::<IpNet>()?),
                IpRange::Range("ffef::".parse()?..="ffff::".parse()?).into(),
                IpRange::Range("100.100.100.100".parse()?..="100.100.100.101".parse()?).into(),
                SrcIp::from_cap("tailscale.com/zzz"),
            ],
            cap_grant: alloc::vec![
                CapGrant {
                    dsts: alloc::vec!["123.123.0.0/16".parse()?, "ffef::/24".parse()?],
                    peer_caps: ts_peercapability::Map::from([(
                        "tailscale.com/abc".into(),
                        (&["{}", "[]", r#""abc""#]).into(),
                    )]),
                },
                CapGrant {
                    dsts: alloc::vec!["123.123.0.0/16".parse()?, "ffef::/24".parse()?],
                    peer_caps: ts_peercapability::Map::from([(
                        "tailscale.com/xyz".into(),
                        (&[]).into()
                    )]),
                },
            ],
        });

        test_roundtrip(TEST_CAP_GRANT, expected)
    }

    #[test]
    #[allow(deprecated)]
    fn dst_ports() -> BoxResult<()> {
        let expected = FilterRule::Network(NetworkRule {
            src_ips: alloc::vec![
                IpRange::Wildcard.into(),
                SrcIp::from("100.100.100.100".parse::<IpAddr>()?),
                SrcIp::from("ffff::".parse::<IpAddr>()?),
                SrcIp::from("100.0.0.0/8".parse::<IpNet>()?),
                SrcIp::from("ffff::/16".parse::<IpNet>()?),
                IpRange::Range("ffef::".parse()?..="ffff::".parse()?).into(),
                IpRange::Range("100.100.100.100".parse()?..="100.100.100.101".parse()?).into(),
                SrcIp::from_cap("tailscale.com/zzz"),
            ],

            ip_proto: [1isize, 3, 12, 32, 128, -41239, 103845812, 0]
                .into_iter()
                .map(IpProto::from)
                .collect(),

            dst_ports: alloc::vec![
                DstPort {
                    ip: "1.2.3.4".try_into()?,
                    ports: 32..=128,
                },
                DstPort {
                    ip: "0.0.0.0/0".try_into()?,
                    ports: 80..=80,
                },
                DstPort {
                    ip: "1::-2::".try_into()?,
                    ports: 1..=65535,
                },
                DstPort {
                    ip: "*".try_into()?,
                    ports: 312..=4000,
                },
            ],
        });

        test_roundtrip(TEST_DST_PORTS, expected)
    }
}

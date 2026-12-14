use core::ops::RangeInclusive;

use crate::IpRange;

/// A range of ports allowed for one or more IPs.
///
/// The IP protocols the permission applies to are specified in
/// [`NetworkRule`][crate::NetworkRule].
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DstPort {
    /// IPs on which access to `ports` is permitted.
    #[serde(rename = "IP")]
    pub ip: IpRange,

    /// Ports that may be accessed on the given `ip`s.
    #[serde(with = "port_range")]
    pub ports: RangeInclusive<u16>,
}

/// Deserialize a rule's `DstPorts`, skipping each entry whose `IP` does not parse.
///
/// Go `MatchesFromFilterRules` (`wgengine/filter/tailcfg.go:75-97`) skips a `DstPorts` entry whose
/// `IP` `parseIPSet` refuses, or that names a capability, and keeps the rest of the rule. A
/// skipped entry only ever narrows the rule. A `null` list element or `null` `IP` is skipped too
/// (Go `encoding/json` leaves a `null` `NetPortRange` struct element or `IP` string as `""`).
/// Escaped `IP` strings are unescaped before parsing. A malformed `Ports` still fails the decode,
/// as it does in Go. `None` when the list is absent or `null`, so [`FilterRule`][crate::FilterRule]
/// can still tell a network rule from an application rule.
pub(crate) fn deserialize_skipping_invalid<'de, D>(
    deserializer: D,
) -> Result<Option<alloc::vec::Vec<DstPort>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct RawDstPort<'a> {
        #[serde(rename = "IP", borrow, default)]
        ip: Option<crate::CowStr<'a>>,
        #[serde(with = "port_range")]
        ports: RangeInclusive<u16>,
    }

    use serde::Deserialize as _;

    let Some(entries) =
        Option::<alloc::vec::Vec<Option<RawDstPort<'de>>>>::deserialize(deserializer)?
    else {
        return Ok(None);
    };
    Ok(Some(
        entries
            .into_iter()
            .filter_map(|entry| {
                let Some(RawDstPort { ip, ports }) = entry else {
                    tracing::warn!(
                        entry = "null",
                        "packet filter: skipping a null DstPorts entry"
                    );
                    return None;
                };
                match ip.as_deref().and_then(|s| IpRange::try_from(s).ok()) {
                    Some(ip) => Some(DstPort { ip, ports }),
                    None => {
                        tracing::warn!(
                            entry = ip.as_deref().unwrap_or("null"),
                            "packet filter: skipping a DstPorts entry whose IP does not parse"
                        );
                        None
                    }
                }
            })
            .collect(),
    ))
}

/// [`deserialize_skipping_invalid`] for a required list; `null` is empty.
pub(crate) fn deserialize_list_skipping_invalid<'de, D>(
    deserializer: D,
) -> Result<alloc::vec::Vec<DstPort>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_skipping_invalid(deserializer).map(Option::unwrap_or_default)
}

mod port_range {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::*;

    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct PortRange {
        first: u16,
        last: u16,
    }

    #[inline]
    pub fn serialize<S>(t: &RangeInclusive<u16>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        PortRange {
            first: *t.start(),
            last: *t.end(),
        }
        .serialize(s)
    }

    #[inline]
    pub fn deserialize<'de, D>(de: D) -> Result<RangeInclusive<u16>, D::Error>
    where
        D: Deserializer<'de>,
    {
        PortRange::deserialize(de).map(|r| r.first..=r.last)
    }
}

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

/// Go `tailcfg.NetPortRange` as it is on the wire.
#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct WireDstPort<'a> {
    #[serde(rename = "IP", borrow, default)]
    ip: crate::CowStr<'a>,
    #[serde(default)]
    bits: Option<i64>,
    #[serde(with = "port_range", default = "port_range::zero")]
    ports: RangeInclusive<u16>,
}

impl WireDstPort<'_> {
    /// Whether the entry has the deprecated `Bits`, `0` included.
    pub(crate) fn has_bits(&self) -> bool {
        self.bits.is_some()
    }
}

/// The entries of a rule's `DstPorts` whose `IP` parses.
///
/// Go `MatchesFromFilterRules` (`wgengine/filter/tailcfg.go:75-97`) skips a `DstPorts` entry whose
/// `IP` `parseIPSet` refuses, or that names a capability, and keeps the rest of the rule. A
/// skipped entry only ever narrows the rule. A `null` list element or `null` `IP` is skipped too
/// (Go `encoding/json` leaves a `null` `NetPortRange` struct element or `IP` string as `""`).
pub(crate) fn skip_invalid(
    entries: alloc::vec::Vec<Option<WireDstPort<'_>>>,
) -> alloc::vec::Vec<DstPort> {
    entries
        .into_iter()
        .filter_map(|entry| {
            let Some(WireDstPort { ip, ports, .. }) = entry else {
                tracing::warn!(
                    entry = "null",
                    "packet filter: skipping a null DstPorts entry"
                );
                return None;
            };
            match IpRange::try_from(&*ip) {
                Ok(ip) => Some(DstPort { ip, ports }),
                Err(_) => {
                    tracing::warn!(
                        entry = &*ip,
                        "packet filter: skipping a DstPorts entry whose IP does not parse"
                    );
                    None
                }
            }
        })
        .collect()
}

/// Deserialize the `DstPorts` of a [`NetworkRule`](crate::NetworkRule), with [`skip_invalid`].
/// `null` is the empty list, and an entry with `Bits`, which this type cannot tell, is an error.
pub(crate) fn deserialize_list_skipping_invalid<'de, D>(
    deserializer: D,
) -> Result<alloc::vec::Vec<DstPort>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::{Deserialize as _, de::Error as _};

    let entries = Option::<alloc::vec::Vec<Option<WireDstPort<'de>>>>::deserialize(deserializer)?
        .unwrap_or_default();
    if entries.iter().flatten().any(WireDstPort::has_bits) {
        return Err(D::Error::custom("DstPorts entry with Bits"));
    }
    Ok(skip_invalid(entries))
}

mod port_range {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::*;

    #[derive(Default, serde::Serialize, serde::Deserialize)]
    #[serde(rename_all = "PascalCase", default)]
    struct PortRange {
        #[serde(deserialize_with = "crate::null_to_default")]
        first: u16,
        #[serde(deserialize_with = "crate::null_to_default")]
        last: u16,
    }

    /// Go's zero `PortRange`, which an absent or `null` member is.
    pub fn zero() -> RangeInclusive<u16> {
        0..=0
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
        let r = Option::<PortRange>::deserialize(de)?.unwrap_or_default();
        Ok(r.first..=r.last)
    }
}

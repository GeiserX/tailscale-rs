#![doc = include_str!("../README.md")]
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod cap_grant;
mod dst_port;
mod filter_rule;
mod ip_proto;
mod ip_range;
mod list;
mod ruleset;
mod srcip;

pub use cap_grant::CapGrant;
pub use dst_port::DstPort;
pub use filter_rule::{AppRule, FilterRule, NetworkRule};
pub use ip_proto::IpProto;
pub use ip_range::{IpRange, deserialize_prefixes, parse_go_prefix};
pub use list::{deserialize_list, deserialize_map};
pub use ruleset::{deserialize_named, deserialize_unnamed};
pub use srcip::SrcIp;

/// A set of packet filtering rules that is named by a specific key.
pub type Ruleset<'a> = alloc::vec::Vec<FilterRule<'a>>;

/// A map of named rulesets, typically transmitted in a `MapResponse`.
pub type Map<'a> = alloc::collections::BTreeMap<alloc::borrow::Cow<'a, str>, Option<Ruleset<'a>>>;

/// Deserialize a field as `T`, treating a wire `null` as `T::default()`.
///
/// Go marshals empty slices/maps as JSON `null` (not `[]`/`{}`) for `omitempty`-tagged fields, so a
/// control plane (notably an IPv6-off Headscale) sends `null` for `SrcIPs`/`Dsts` — fields modeled
/// here as required sequences. A plain `#[serde(default)]` covers an *omitted* field but NOT an
/// explicit `null`. This mirrors `ts_control_serde::util::null_to_default`, duplicated locally so
/// this crate keeps its minimal dependency set (no `ts_control_serde` / `serde_with`).
pub(crate) fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de> + Default,
{
    use serde::Deserialize as _;
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// A JSON string that borrows when unescaped and allocates when unescaping is required.
///
/// A field, list element or map key of type `&'de str` fails to decode on any escape, and Go's
/// encoder writes `&`, `<` and `>` as escapes. Other tokens than a string are refused, except
/// `null`, which is the empty string, as Go leaves a string at its zero value. Decode
/// `Option<CowStr>` to tell the two apart.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CowStr<'de>(pub alloc::borrow::Cow<'de, str>);

impl core::ops::Deref for CowStr<'_> {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<'de, 'a> serde::Deserialize<'de> for CowStr<'a>
where
    'de: 'a,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = CowStr<'de>;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a string or null")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(CowStr::default())
            }

            fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(CowStr(alloc::borrow::Cow::Borrowed(v)))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(CowStr(alloc::borrow::Cow::Owned(
                    alloc::string::String::from(v),
                )))
            }

            fn visit_string<E>(self, v: alloc::string::String) -> Result<Self::Value, E> {
                Ok(CowStr(alloc::borrow::Cow::Owned(v)))
            }
        }

        // Not `deserialize_str`, which refuses `null`. JSON says what a value is.
        deserializer.deserialize_any(Visitor)
    }
}

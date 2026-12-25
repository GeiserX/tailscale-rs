use alloc::borrow::Cow;
use core::{
    fmt::{Display, Formatter},
    net::IpAddr,
};

use ipnet::IpNet;
use nom::{
    Finish, IResult, Parser,
    branch::alt,
    bytes::tag,
    combinator::{all_consuming, rest},
    sequence::preceded,
};

use crate::IpRange;

/// A traffic source for a [`FilterRule`][crate::FilterRule].
///
/// The type name is a misnomer: the source may not be an IP at all, it might be a
/// [`NodeCap`][ts_nodecapability::NodeCap]. The name is maintained as it is for conceptual
/// parity with the Go codebase, in which these values are a single string field.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SrcIp<'a> {
    /// Satisfied if the incoming traffic is in the given range of IP addresses.
    IpRange(IpRange),
    /// Satisfied if the peer associated with the incoming traffic (discovered via
    /// `Node::capabilities` in the netmap) has the specified capability.
    ///
    /// Borrowed from the frame when the wire string has no JSON escapes, owned when it had to be
    /// unescaped.
    NodeCap(Cow<'a, str>),
}

impl<'a> SrcIp<'a> {
    /// Return a [`nom::Parser`] that can parse a `SrcIp` from a string, as it would appear
    /// in the netmap.
    #[inline]
    pub fn parser() -> impl Parser<&'a str, Output = Self, Error = nom::error::Error<&'a str>> {
        alt((IpRange::parser().map(Self::from), parse_cap))
    }

    /// Construct a new `SrcIp` from the given capability string.
    #[inline]
    pub const fn from_cap(cap: &'a str) -> Self {
        Self::NodeCap(Cow::Borrowed(cap))
    }

    /// Parse an owned `SrcIp` string, as [`SrcIp::try_from`] parses a borrowed one. Used for an
    /// entry the wire wrote with JSON escapes, which cannot borrow from the frame.
    fn parse_owned(s: &str) -> Option<SrcIp<'static>> {
        if let Ok(range) = IpRange::try_from(s) {
            return Some(SrcIp::IpRange(range));
        }
        s.strip_prefix("cap:")
            .map(|cap| SrcIp::NodeCap(Cow::Owned(cap.into())))
    }
}

impl Display for SrcIp<'_> {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::IpRange(r) => Display::fmt(r, f),
            SrcIp::NodeCap(cap) => write!(f, "cap:{cap}"),
        }
    }
}

impl From<IpRange> for SrcIp<'_> {
    #[inline]
    fn from(value: IpRange) -> Self {
        Self::IpRange(value)
    }
}

impl From<IpAddr> for SrcIp<'_> {
    #[inline]
    fn from(value: IpAddr) -> Self {
        IpRange::from(value).into()
    }
}

impl From<IpNet> for SrcIp<'_> {
    #[inline]
    fn from(value: IpNet) -> Self {
        IpRange::from(value).into()
    }
}

impl<'a> TryFrom<&'a str> for SrcIp<'a> {
    type Error = nom::error::Error<&'a str>;

    #[inline]
    fn try_from(s: &'a str) -> Result<Self, Self::Error> {
        all_consuming(Self::parser())
            .parse_complete(s)
            .finish()
            .map(|(_, val)| val)
    }
}

#[inline]
fn parse_cap(s: &str) -> IResult<&str, SrcIp<'_>> {
    preceded(tag("cap:"), rest)
        .map(SrcIp::from_cap)
        .parse_complete(s)
}

impl serde::Serialize for SrcIp<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use alloc::string::ToString;
        self.to_string().serialize(serializer)
    }
}

impl<'de, 'a> serde::Deserialize<'de> for SrcIp<'a>
where
    'de: 'a,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        match crate::CowStr::deserialize(deserializer)?.0 {
            Cow::Borrowed(s) => SrcIp::try_from(s).ok(),
            Cow::Owned(s) => SrcIp::parse_owned(&s),
        }
        .ok_or_else(|| serde::de::Error::custom("invalid packet filter source"))
    }
}

/// Deserialize a rule's `SrcIPs`, skipping each entry that does not parse.
///
/// Go `MatchesFromFilterRules` (`wgengine/filter/tailcfg.go:62-71`) skips a `SrcIPs` entry that
/// `parseIPSet` refuses and keeps the rest of the rule and every other rule; the map session logs
/// the error (`control/controlclient/map.go:477-480`). Failing the whole rule here would fail the
/// whole `MapResponse`, and with it the map poll. A skipped entry only ever narrows the rule.
///
/// A `null` list is empty. A `null` entry is skipped: Go decodes it as `""`, which `parseIPSet`
/// refuses. An entry that is not a string at all still fails the decode, as it does in Go.
///
/// An entry written with JSON escapes is unescaped and parsed the same way, as Go's
/// `encoding/json` does before `parseIPSet` sees it (`tailcfg/tailcfg.go:1753`).
pub(crate) fn deserialize_skipping_invalid<'de, 'a, D>(
    deserializer: D,
) -> Result<alloc::vec::Vec<SrcIp<'a>>, D::Error>
where
    'de: 'a,
    D: serde::Deserializer<'de>,
{
    use alloc::borrow::Cow;
    use serde::Deserialize as _;

    let entries = Option::<alloc::vec::Vec<Option<crate::CowStr<'de>>>>::deserialize(deserializer)?
        .unwrap_or_default();
    let mut out = alloc::vec::Vec::with_capacity(entries.len());
    for entry in entries {
        match entry {
            Some(crate::CowStr(Cow::Borrowed(s))) => match SrcIp::try_from(s) {
                Ok(parsed) => out.push(parsed),
                Err(_) => {
                    tracing::warn!(
                        entry = s,
                        "packet filter: skipping a SrcIPs entry that does not parse"
                    );
                }
            },
            Some(crate::CowStr(Cow::Owned(s))) => match SrcIp::parse_owned(&s) {
                Some(parsed) => out.push(parsed),
                None => {
                    tracing::warn!(
                        entry = s.as_str(),
                        "packet filter: skipping a SrcIPs entry that does not parse"
                    );
                }
            },
            None => {
                tracing::warn!(
                    entry = "null",
                    "packet filter: skipping a SrcIPs entry that does not parse"
                );
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn valid_cap() {
        assert_eq!(SrcIp::from_cap("abc"), SrcIp::try_from("cap:abc").unwrap());
    }

    #[test]
    fn rejects_trailing_input() {
        assert!(SrcIp::try_from("*foo").is_err());
        assert!(SrcIp::try_from("10.0.0.1/8").is_err());
    }

    #[should_panic]
    #[test]
    fn invalid_src_ip() {
        SrcIp::try_from("abcdef").unwrap();
    }
}

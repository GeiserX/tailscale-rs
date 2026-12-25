use alloc::boxed::Box;
use core::{
    fmt::{Display, Formatter},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::RangeInclusive,
    str::FromStr,
};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use nom::{
    Finish, IResult, Parser,
    branch::alt,
    bytes::is_not,
    character::char,
    combinator::{all_consuming, rest, value},
    sequence::separated_pair,
};

/// A range of IPs in the various formats in which they might appear.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IpRange {
    /// Match all addresses. `*` in serialized form.
    Wildcard,
    /// A subnet defined by an address with a mask of a given length.
    Prefix(IpNet),
    /// A range of IP addresses defined by a start and end address.
    Range(RangeInclusive<IpAddr>),
}

impl IpRange {
    /// Report whether this IP range contains the given address.
    pub fn contains(&self, ip: &IpAddr) -> bool {
        match self {
            Self::Wildcard => true,
            Self::Prefix(pfx) => pfx.contains(ip),
            Self::Range(range) => range.contains(ip),
        }
    }

    /// Return a [`nom::Parser`] for an `IpRange`, which can parse it from a string in
    /// the format in which it appears in a `MapResponse`.
    ///
    /// The [`Display`] impl for this type roundtrips with the parser.
    #[inline]
    pub fn parser<'a>()
    -> impl Parser<&'a str, Output = Self, Error = nom::error::Error<&'a str>> + 'static {
        alt((parse_wildcard, parse_range, parse_prefix))
    }

    /// Iterate all prefixes covered by this `IpRange`.
    ///
    /// The iterator is well-behaved even in the [`IpRange::Range`] case: it selects the
    /// largest subnets possible, so the maximum number of elements yielded is in
    /// `O(log(n))` for `n` the number of addresses in the range. (Thanks to [`ipnet`]!)
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use ts_packetfilter_serde::IpRange;
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// // Small ranges have a trivial prefix representation.
    /// let tiny_range = IpRange::Range("127.0.0.1".parse()?..="127.0.0.1".parse()?);
    /// let pfxs = tiny_range.iter_prefixes().collect::<Vec<_>>();
    /// assert_eq!(pfxs.len(), 1);
    /// assert_eq!(pfxs[0], "127.0.0.1/32".parse()?);
    ///
    /// // Likewise with large ranges.
    /// let big_range = IpRange::Range("0.0.0.0".parse()?..="255.255.255.255".parse()?);
    /// let pfxs = big_range.iter_prefixes().collect::<Vec<_>>();
    /// assert_eq!(pfxs.len(), 1);
    /// assert_eq!(pfxs[0], "0.0.0.0/0".parse()?);
    ///
    /// // Even a range between addresses that differ in all octets has a relatively compact
    /// // set of prefixes.
    /// let weird_range = IpRange::Range("1.2.3.4".parse()?..="2.3.4.5".parse()?);
    /// let pfxs = weird_range.iter_prefixes().collect::<Vec<_>>();
    /// assert_eq!(pfxs.len(), 24);
    ///
    /// // Wildcard expands to both the complete IPv4 and IPv6 ranges.
    /// let pfxs = IpRange::Wildcard.iter_prefixes().collect::<Vec<_>>();
    /// assert_eq!(pfxs, vec!["0.0.0.0/0".parse()?, "::/0".parse()?]);
    /// # Ok(())
    /// # }
    /// ```
    pub fn iter_prefixes(&self) -> impl Iterator<Item = IpNet> {
        match self {
            Self::Wildcard => Box::new(
                [
                    Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 0).into(),
                    Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 0).into(),
                ]
                .into_iter(),
            ) as Box<dyn Iterator<Item = IpNet>>,
            &Self::Prefix(pfx) => Box::new(core::iter::once(pfx)),
            Self::Range(range) => Box::new(match (*range.start(), *range.end()) {
                (IpAddr::V4(start), IpAddr::V4(end)) => {
                    Box::new(ipnet::Ipv4Subnets::new(start, end, 0).map(IpNet::from))
                        as Box<dyn Iterator<Item = IpNet>>
                }
                (IpAddr::V6(start), IpAddr::V6(end)) => {
                    Box::new(ipnet::Ipv6Subnets::new(start, end, 0).map(IpNet::from))
                }
                // A mixed-family range (one v4 endpoint, one v6) is impossible from the wire: the
                // only deserialize constructor (`parse_range`) rejects mismatched families. Return an
                // empty iterator rather than `unreachable!()` so this stays a total, panic-free
                // function even if a future internal caller builds an `IpRange::Range` by hand —
                // packet-filter compile data must never be able to panic the netmap-apply path.
                _ => Box::new(core::iter::empty()),
            }),
        }
    }
}

impl Display for IpRange {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Wildcard => write!(f, "*"),
            Self::Range(range) => write!(f, "{}-{}", range.start(), range.end()),
            Self::Prefix(net) if net.prefix_len() == net.max_prefix_len() => {
                write!(f, "{}", net.addr())
            }
            Self::Prefix(net) => write!(f, "{net}"),
        }
    }
}

impl From<IpAddr> for IpRange {
    #[inline]
    fn from(value: IpAddr) -> Self {
        Self::Prefix(value.into())
    }
}

impl From<IpNet> for IpRange {
    #[inline]
    fn from(value: IpNet) -> Self {
        Self::Prefix(value.trunc())
    }
}

impl<'a> TryFrom<&'a str> for IpRange {
    type Error = nom::error::Error<&'a str>;

    fn try_from(s: &'a str) -> Result<Self, Self::Error> {
        all_consuming(Self::parser())
            .parse_complete(s)
            .finish()
            .map(|(_, val)| val)
    }
}

/// Go `parseIPSet` (`wgengine/filter/tailcfg.go:139-145`) takes the wildcard only when the whole
/// entry is `*`. Anything after it (`*foo`) must fail, never widen to every address.
#[inline]
fn parse_wildcard(s: &str) -> IResult<&str, IpRange> {
    value(IpRange::Wildcard, all_consuming(char('*'))).parse_complete(s)
}

fn parse_range(s: &str) -> IResult<&str, IpRange> {
    separated_pair(
        is_not("-").map_res(IpAddr::from_str),
        char('-'),
        rest.map_res(IpAddr::from_str),
    )
    // Go `netipx.IPRange.IsValid` (`wgengine/filter/tailcfg.go:173-176`): both ends of one
    // family, and the start not after the end.
    .map_opt(|(x, y)| (x.is_ipv4() == y.is_ipv4() && x <= y).then_some((x, y)))
    .map(|(x, y)| IpRange::Range(RangeInclusive::new(x, y)))
    .parse_complete(s)
}

fn parse_prefix(s: &str) -> IResult<&str, IpRange> {
    rest.map_opt(prefix_from_str)
        .map(IpRange::Prefix)
        .parse_complete(s)
}

/// Go `parseIPSet` for a CIDR or a bare address (`wgengine/filter/tailcfg.go:147-157` and
/// `:179-183`).
///
/// A CIDR goes through `netip.ParsePrefix`, so the address is a strict one (no IPv4 octet with a
/// leading zero, no IPv6 zone) and the length is plain decimal with no sign and no leading zero.
/// `ipnet`'s own parser accepts `010.0.0.0/8` and `10.0.0.0/08`, so it is not used here. A CIDR
/// with host bits set (`10.0.0.1/8`) is refused, never masked: masking would widen the entry to
/// the whole network.
fn prefix_from_str(s: &str) -> Option<IpNet> {
    if !s.contains('/') {
        return IpAddr::from_str(s).ok().map(IpNet::from);
    }
    parse_go_prefix(s).filter(|net| *net == net.trunc())
}

/// Go `netip.ParsePrefix`: an address, `/`, and a length in decimal without a sign or a leading
/// zero. Bits past the length are kept.
pub fn parse_go_prefix(s: &str) -> Option<IpNet> {
    let (addr, len) = s.split_once('/')?;
    let addr = IpAddr::from_str(addr).ok()?;
    if len.is_empty()
        || !len.bytes().all(|b| b.is_ascii_digit())
        || (len.len() > 1 && len.starts_with('0'))
    {
        return None;
    }
    IpNet::new(addr, len.parse().ok()?).ok()
}

/// Deserialize a list of prefixes as Go decodes a `[]netip.Prefix`: `null` is the empty list, and
/// text that is no prefix is an error. A `null` or empty element is Go's zero prefix, which
/// contains no address, so it is left out.
pub fn deserialize_prefixes<'de, D>(deserializer: D) -> Result<alloc::vec::Vec<IpNet>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let prefixes = crate::deserialize_list(deserializer, |entry: crate::CowStr<'de>| {
        if entry.is_empty() {
            return Ok(None);
        }
        parse_go_prefix(&entry).map(Some).ok_or("invalid IP prefix")
    })?;
    Ok(prefixes.unwrap_or_default())
}

impl serde::Serialize for IpRange {
    #[inline]
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use alloc::string::ToString;
        self.to_string().serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for IpRange {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use alloc::string::ToString;

        use serde::de::Error;

        let s = crate::CowStr::deserialize(deserializer)?;
        IpRange::try_from(&*s).map_err(|e| Error::custom(e.to_string()))
    }
}

#[cfg(test)]
mod test {
    use alloc::string::ToString;
    use core::net::{Ipv4Addr, Ipv6Addr};

    use ipnet::IpNet;
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn rejects_prefixes_with_host_bits() {
        // Go's parseIPSet rejects these instead of masking them.
        assert!(IpRange::try_from("10.0.0.1/8").is_err());
        assert!(IpRange::try_from("2001:db8::1/64").is_err());
    }

    /// Everything Go's `parseIPSet` refuses (`wgengine/filter/tailcfg.go:134-184`), checked
    /// against `netip.ParsePrefix`/`ParseAddr` and `netipx.IPRange.IsValid`. Each of these used to
    /// parse here, most of them into a range wider than the entry.
    #[test]
    fn rejects_what_go_parse_ip_set_rejects() {
        for input in [
            "*foo",
            "**",
            "010.0.0.0/8",
            "10.0.0.0/08",
            "10.0.0.0/+8",
            "10.0.0.0/",
            "10.0.0.0/33",
            "2001:db8::/064",
            "2001:db8::/129",
            "fe80::%eth0/64",
            "010.0.0.1",
            "10.0.0.9-10.0.0.1",
            "2001:db8::9-2001:db8::1",
            "1.2.3.4-1.2.3.5/32",
            "cap:tailscale.com/x",
            "",
        ] {
            assert!(
                IpRange::try_from(input).is_err(),
                "{input:?} must not parse"
            );
        }
    }

    #[test]
    fn accepts_single_address_ranges() {
        assert_eq!(
            IpRange::try_from("10.0.0.1-10.0.0.1").unwrap(),
            IpRange::Range("10.0.0.1".parse().unwrap()..="10.0.0.1".parse().unwrap())
        );
    }

    #[test]
    fn accepts_masked_prefixes_and_bare_ips() {
        let cases = [
            ("10.0.0.0/8", "10.0.0.0/8"),
            ("10.0.0.1", "10.0.0.1/32"),
            ("2001:db8::/64", "2001:db8::/64"),
            ("2001:db8::1", "2001:db8::1/128"),
            ("0.0.0.0/0", "0.0.0.0/0"),
            ("::/0", "::/0"),
            ("10.0.0.1/32", "10.0.0.1/32"),
            ("::ffff:10.0.0.0/104", "::ffff:10.0.0.0/104"),
        ];

        for (input, expected) in cases {
            assert_eq!(
                IpRange::try_from(input).unwrap(),
                IpRange::Prefix(expected.parse().unwrap())
            );
        }
    }

    #[test]
    fn valid_src_ip() {
        assert_eq!(
            IpRange::Prefix(IpNet::new_assert(Ipv4Addr::new(127, 0, 0, 1).into(), 32)),
            IpRange::try_from("127.0.0.1").unwrap()
        );

        assert_eq!(
            IpRange::Prefix(IpNet::new_assert(Ipv4Addr::new(1, 0, 0, 0).into(), 8)),
            IpRange::try_from("1.0.0.0/8").unwrap()
        );

        assert_eq!(IpRange::Wildcard, IpRange::try_from("*").unwrap());
    }

    #[should_panic]
    #[test]
    fn invalid_src_ip() {
        IpRange::try_from("abcdef").unwrap();
    }

    #[test]
    #[should_panic]
    fn mismatched_ip_kinds() {
        IpRange::try_from("127.0.0.1-ffef::").unwrap();
    }

    #[test]
    fn sanity_check_weird_range() {
        let weird_range = IpRange::Range("1.2.3.4".parse().unwrap()..="2.3.4.5".parse().unwrap());
        let pfxs = weird_range.iter_prefixes().collect::<alloc::vec::Vec<_>>();
        assert_eq!(pfxs.len(), 24);
        std::println!("{pfxs:#?}");
    }

    fn any_prefix() -> impl Strategy<Value = IpNet> {
        (any::<IpAddr>(), any::<u8>()).prop_map(|(addr, len)| {
            let max_prefix_len = if addr.is_ipv4() { 32 } else { 128 };
            let len = len % max_prefix_len;

            IpNet::new_assert(addr, len).trunc()
        })
    }

    fn any_range() -> impl Strategy<Value = IpRange> {
        prop_oneof![
            (any::<Ipv4Addr>(), any::<Ipv4Addr>()).prop_map(|(mut x, mut y)| {
                if x > y {
                    core::mem::swap(&mut x, &mut y);
                }

                IpRange::Range(x.into()..=y.into())
            }),
            (any::<Ipv6Addr>(), any::<Ipv6Addr>()).prop_map(|(mut x, mut y)| {
                if x > y {
                    core::mem::swap(&mut x, &mut y);
                }

                IpRange::Range(x.into()..=y.into())
            }),
        ]
    }

    fn any_iprange() -> impl Strategy<Value = IpRange> {
        prop_oneof![
            any_prefix().prop_map(IpRange::Prefix),
            any_range(),
            Just(IpRange::Wildcard),
        ]
    }

    proptest! {
        #[test]
        fn roundtrip(range in any_iprange()) {
            let formatted = range.to_string();
            let reparsed = IpRange::try_from(formatted.as_str()).unwrap();

            assert_eq!(range, reparsed);
        }
    }
}

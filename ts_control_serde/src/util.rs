//! Serde helpers for control types.

use alloc::{borrow::Cow, collections::BTreeMap, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    time::Duration,
};

use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, value::SeqDeserializer},
};
use ts_packetfilter_serde::{CowStr, deserialize_list, deserialize_map, deserialize_prefixes};

/// Deserialize a comma-delimited string field as `Vec<T>`.
pub fn deserialize_string_list<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let str = CowStr::deserialize(deserializer)?;
    if str.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(Vec::<T>::deserialize(SeqDeserializer::new(str.split(',')))?)
    }
}

/// Produce a deserializer for an optional value of type `$value`. The deserializer for the
/// `$repr` type is run first, then the `$filter_map` fn is used to produce an optional
/// value for the inner `$value` type.
///
/// Intended to be used with types where some range of values is used to indicate
/// optionality, e.g. the empty string, zero, negative numbers, or an explicit sentinel.
///
/// # Examples
///
/// ```rust
/// # use ts_control_serde::mk_option_deserializer;
///
/// mk_option_deserializer!(usize_gt_2, usize, Inner, |val| (val > 2).then_some(Inner(val)));
///
/// #[derive(serde::Deserialize)]
/// struct MyStruct {
///     #[serde(deserialize_with = "usize_gt_2")]
///     value: Option<Inner>
/// }
///
/// #[derive(Debug, PartialEq, serde::Deserialize)]
/// struct Inner(usize);
///
/// let deserialized = serde_json::from_str::<MyStruct>(r#"{"value": 1}"#).unwrap();
/// assert_eq!(deserialized.value, None);
///
/// let deserialized = serde_json::from_str::<MyStruct>(r#"{"value": 4}"#).unwrap();
/// assert_eq!(deserialized.value, Some(Inner(4)));
/// ```
#[macro_export]
macro_rules! mk_option_deserializer {
    ($(#[$meta:meta])* $vis:vis $name:ident, $repr:ty, $value:ty, $filter_map:expr) => {
        $(#[$meta])*
        $vis fn $name<'de, D>(d: D) -> core::result::Result<core::option::Option<$value>, D::Error>
        where
            D: ::serde::Deserializer<'de>,
        {
            use ::serde::Deserialize;

            let v = <$repr>::deserialize(d)?;
            Ok($filter_map(v))
        }
    }
}

crate::mk_option_deserializer!(
    /// Deserialize a derp region id into an optional
    /// [`DerpRegionId`][crate::DerpRegionId]. Zero and `null` are treated as `None`: Go's
    /// `encoding/json` leaves an integer at zero for `null`, and zero means no region. So is an id
    /// that [`region_id`] cannot hold.
    pub derp_region_id, Option<i64>, crate::DerpRegionId, |id: Option<i64>| id.and_then(region_id));

/// Deserialize a `PeerChange.Cap` capability version into an optional
/// [`CapabilityVersion`][ts_capabilityversion::CapabilityVersion], with Go's patch semantics: Go
/// applies `pc.Cap` only `if pc.Cap != 0` (`control/controlclient/map.go`), so a wire `0` (or
/// `null`, which Go's `encoding/json` leaves at zero) is `None` ("no change"), and every nonzero
/// integer is the new version, as [`cap_version_or_zero`] holds it. Without the zero rule a wire `"Cap":0` would clobber the
/// peer's real capability version.
///
/// This deliberately does not go through
/// [`CapabilityVersion::new`][ts_capabilityversion::CapabilityVersion::new], which rejects the
/// undefined versions 1, 2 and 35: Go applies those, and a full node's `Cap` already carries them
/// verbatim.
pub fn cap_version<'de, D>(
    d: D,
) -> Result<Option<ts_capabilityversion::CapabilityVersion>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<i64>::deserialize(d)?
        .filter(|cap| *cap != 0)
        .map(nearest_cap_version)
        .transpose()
}

/// Deserialize a Go `tailcfg.CapabilityVersion`, an `int`. `null` is zero, and a number this
/// client's type cannot hold is the nearest one that it can.
pub fn cap_version_or_zero<'de, D>(
    d: D,
) -> Result<ts_capabilityversion::CapabilityVersion, D::Error>
where
    D: serde::Deserializer<'de>,
{
    nearest_cap_version(Option::<i64>::deserialize(d)?.unwrap_or_default())
}

/// The capability version `cap`, or the nearest one that the type can hold. A negative number is
/// version 1 and not zero: zero means "not reported" and keeps the version of a known peer, while
/// Go applies a negative number. Version 1 is below the minimum of every capability, as it is.
fn nearest_cap_version<E: serde::de::Error>(
    cap: i64,
) -> Result<ts_capabilityversion::CapabilityVersion, E> {
    use serde::de::value::SeqDeserializer;

    let cap = if cap < 0 {
        1
    } else {
        cap.min(u16::MAX.into()) as u16
    };
    // `CapabilityVersion::new` refuses the numbers before the first capability version. The type's
    // own decoder takes them, and takes a tuple struct as the sequence of its fields.
    ts_capabilityversion::CapabilityVersion::deserialize(SeqDeserializer::new([cap].into_iter()))
}

/// Report whether the value is the default for its type.
///
/// Avoid using this function to check large types, as it must actually construct the empty
/// value to perform the check.
pub fn is_default<T>(t: &T) -> bool
where
    T: Default + PartialEq,
{
    t == &T::default()
}

/// Deserialize a field as `T`, treating a wire `null` as `T::default()`.
///
/// Go marshals empty slices/maps as JSON `null` (not `[]`/`{}`) for `omitempty`-tagged fields, and
/// control planes vary in whether they send `null`, `[]`, or omit the field entirely. A plain
/// `#[serde(default)]` covers an *omitted* field but NOT an explicit `null` — serde still tries to
/// deserialize `null` as a sequence/map and fails (`invalid type: null, expected a sequence`). This
/// helper deserializes through `Option<T>` (so `null` → `None`) and unwraps to the default,
/// accepting `null`, the empty container, or a populated one interchangeably.
///
/// Generic over `Deserialize<'de>` (not `DeserializeOwned`) so it works for borrow-bound fields
/// (e.g. `Vec<NodeCap<'a>>`, `ts_nodecapability::Map<'a>`) as well as owned ones. Pair with
/// `#[serde(default, deserialize_with = "crate::util::null_to_default")]` so an omitted field also
/// defaults.
pub fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Deserialize a Go `string`: `null` is the empty string. The text borrows from the input unless it
/// holds an escape.
///
/// Every text field and list control sends goes through this or one of the functions beside it. A
/// `&str` fails to decode on any escape, and Go's encoder writes `&`, `<` and `>` as escapes.
pub fn text<'de: 'a, 'a, D>(deserializer: D) -> Result<Cow<'a, str>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(CowStr::deserialize(deserializer)?.0)
}

/// [`text`], with `null` as `None`.
pub fn text_option<'de: 'a, 'a, D>(deserializer: D) -> Result<Option<Cow<'a, str>>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<CowStr<'de>>::deserialize(deserializer)?.map(|text| text.0))
}

/// Deserialize a Go `[]string`: `null` is the empty list, and a `null` element the empty string.
pub fn texts<'de: 'a, 'a, D>(deserializer: D) -> Result<Vec<Cow<'a, str>>, D::Error>
where
    D: Deserializer<'de>,
{
    texts_option(deserializer).map(Option::unwrap_or_default)
}

/// [`texts`], with a `null` list as `None`.
pub fn texts_option<'de: 'a, 'a, D>(deserializer: D) -> Result<Option<Vec<Cow<'a, str>>>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_list(deserializer, |text: CowStr<'de>| Ok(Some(text.0)))
}

/// Deserialize a Go map with text keys: `null` is the empty map, and a `null` value `V`'s default.
pub fn text_map<'de: 'a, 'a, D, V>(deserializer: D) -> Result<BTreeMap<Cow<'a, str>, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de> + Default,
{
    text_map_option(deserializer).map(Option::unwrap_or_default)
}

/// [`text_map`], with a `null` map as `None`.
pub fn text_map_option<'de: 'a, 'a, D, V>(
    deserializer: D,
) -> Result<Option<BTreeMap<Cow<'a, str>, V>>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de> + Default,
{
    deserialize_map(deserializer, |key: CowStr<'de>, value: Option<V>| {
        Some((key.0, value.unwrap_or_default()))
    })
}

/// Deserialize a Go `map[string]string`: [`text_map`], with text values.
pub fn text_to_text<'de: 'a, 'a, D>(
    deserializer: D,
) -> Result<BTreeMap<Cow<'a, str>, Cow<'a, str>>, D::Error>
where
    D: Deserializer<'de>,
{
    let map = deserialize_map(deserializer, |key: CowStr<'de>, value: CowStr<'de>| {
        Some((key.0, value.0))
    })?;
    Ok(map.unwrap_or_default())
}

/// Deserialize a list, leaving out its `null` elements. `null` is the empty list.
///
/// For a Go `[]*T`, whose `nil` elements Go skips, and for a `[]T` whose zero `T` says nothing.
pub fn without_nulls<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    without_nulls_option(deserializer).map(Option::unwrap_or_default)
}

/// [`without_nulls`], with a `null` list as `None`.
pub fn without_nulls_option<'de, D, T>(deserializer: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    deserialize_list(deserializer, Ok)
}

/// Deserialize a list whose `null` elements are `T`'s default (Go's zero value). `null` is the empty
/// list.
pub fn null_elements_to_default<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    null_elements_to_default_option(deserializer).map(Option::unwrap_or_default)
}

/// [`null_elements_to_default`], with a `null` list as `None`.
pub fn null_elements_to_default_option<'de, D, T>(
    deserializer: D,
) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    deserialize_list(deserializer, |element: Option<T>| {
        Ok(Some(element.unwrap_or_default()))
    })
}

/// Deserialize a map whose `null` values are `V`'s default (Go's zero value). `null` is the empty
/// map.
pub fn null_values_to_default<'de, D, K, V>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de> + Default,
{
    let map = deserialize_map(deserializer, |key: K, value: Option<V>| {
        Some((key, value.unwrap_or_default()))
    })?;
    Ok(map.unwrap_or_default())
}

/// Deserialize a Go `[][]byte`, each element as `hwattest::go_bytes` does. `null` is the empty list.
pub fn byte_strings<'de, D>(deserializer: D) -> Result<Vec<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct Bytes(#[serde(deserialize_with = "crate::hwattest::go_bytes::deserialize")] Vec<u8>);

    let list = deserialize_list(deserializer, |bytes: Bytes| Ok(Some(bytes.0)))?;
    Ok(list.unwrap_or_default())
}

/// [`deserialize_prefixes`], with a `null` list as `None`.
pub fn prefixes_option<'de, D>(deserializer: D) -> Result<Option<Vec<ipnet::IpNet>>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct Prefixes(#[serde(deserialize_with = "deserialize_prefixes")] Vec<ipnet::IpNet>);

    Ok(Option::<Prefixes>::deserialize(deserializer)?.map(|prefixes| prefixes.0))
}

/// Deserialize a Go `tailcfg.NodeCapMap`. `null` is the empty map.
pub fn cap_map<'de, D>(deserializer: D) -> Result<ts_nodecapability::Map<'de>, D::Error>
where
    D: Deserializer<'de>,
{
    ts_nodecapability::deserialize_map(deserializer).map(Option::unwrap_or_default)
}

/// The region id Go's `int` stands for. Zero is no region, and the ids this client cannot hold,
/// negative or past 32 bits, name none that it can reach.
pub fn region_id(id: i64) -> Option<crate::DerpRegionId> {
    let id = core::num::NonZeroU32::new(u32::try_from(id).ok()?)?;
    Some(id.into())
}

/// Deserialize a Go `netip.Addr`. `null` and the empty string are `None`, Go's zero address, and
/// so is an address with an IPv6 zone, which Go takes and [`IpAddr`] cannot hold.
pub fn addr<'de, D>(deserializer: D) -> Result<Option<IpAddr>, D::Error>
where
    D: Deserializer<'de>,
{
    go_addr(&CowStr::deserialize(deserializer)?).map_err(serde::de::Error::custom)
}

/// Deserialize a Go `[]netip.Addr`, leaving out each element that [`addr`] reads as `None`.
pub fn addrs<'de, D>(deserializer: D) -> Result<Vec<IpAddr>, D::Error>
where
    D: Deserializer<'de>,
{
    let list = deserialize_list(deserializer, |text: CowStr<'de>| go_addr(&text))?;
    Ok(list.unwrap_or_default())
}

/// Deserialize a Go `[]netip.AddrPort` of places to send to. `null` is empty. Left out are the zero
/// value (`null` or the empty string) and an address with an IPv6 zone, which names a link of the
/// host that wrote it.
pub fn addr_ports<'de, D>(deserializer: D) -> Result<Vec<SocketAddr>, D::Error>
where
    D: Deserializer<'de>,
{
    addr_ports_option(deserializer).map(Option::unwrap_or_default)
}

/// [`addr_ports`], with a `null` list as `None`.
pub fn addr_ports_option<'de, D>(deserializer: D) -> Result<Option<Vec<SocketAddr>>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_list(deserializer, |text: CowStr<'de>| {
        if text.is_empty() {
            return Ok(None);
        }
        let (addr, zoned) = go_addr_port(&text)?;
        Ok((!zoned).then_some(addr))
    })
}

/// Deserialize a Go `[]netip.AddrPort` whose length matters, so that no element is left out: the
/// zero value is `0.0.0.0:0`, and an IPv6 zone is dropped from its address. `null` is empty.
pub fn addr_ports_in_place<'de, D>(deserializer: D) -> Result<Vec<SocketAddr>, D::Error>
where
    D: Deserializer<'de>,
{
    let list = deserialize_list(deserializer, |text: CowStr<'de>| match text.is_empty() {
        true => Ok(Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))),
        false => go_addr_port(&text).map(|(addr, _)| Some(addr)),
    })?;
    Ok(list.unwrap_or_default())
}

/// Go `netip.Addr.UnmarshalText`, with `None` for the zero address and for one with a zone.
fn go_addr(text: &str) -> Result<Option<IpAddr>, &'static str> {
    const INVALID: &str = "invalid IP address";
    if text.is_empty() {
        return Ok(None);
    }
    if let Some((ip, zone)) = text.split_once('%') {
        return match ip.parse::<Ipv6Addr>() {
            Ok(_) if !zone.is_empty() => Ok(None),
            _ => Err(INVALID),
        };
    }
    text.parse().map(Some).map_err(|_| INVALID)
}

/// Go `netip.ParseAddrPort`: the address without its IPv6 zone, and whether it had one.
fn go_addr_port(text: &str) -> Result<(SocketAddr, bool), &'static str> {
    const INVALID: &str = "invalid IP address and port";
    let Some((ip, rest)) = text.split_once('%') else {
        return text.parse().map(|addr| (addr, false)).map_err(|_| INVALID);
    };
    match rest.rsplit_once("]:") {
        Some((zone, port)) if !zone.is_empty() => alloc::format!("{ip}]:{port}")
            .parse::<SocketAddrV6>()
            .map(|addr| (addr.into(), true))
            .map_err(|_| INVALID),
        _ => Err(INVALID),
    }
}

/// Deserialize a Go `float64` of seconds. What is no time to wait, a negative number or `null`, is
/// zero, and more than Go's `time.Duration` holds is the most it holds, about 292 years.
pub fn seconds<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    const MAX: Duration = Duration::from_nanos(i64::MAX as u64);
    let secs = Option::<f64>::deserialize(deserializer)?.unwrap_or_default();
    if secs.is_nan() || secs <= 0.0 {
        return Ok(Duration::ZERO);
    }
    Ok(Duration::try_from_secs_f64(secs).map_or(MAX, |d| d.min(MAX)))
}

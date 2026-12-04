//! Serde helpers for control types.

use alloc::{string::ToString, vec::Vec};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{
    Deserialize, Deserializer,
    de::{
        DeserializeOwned,
        value::{BytesDeserializer, SeqDeserializer, StrDeserializer},
    },
};

/// Deserialize from a string field containing base64 by first decoding the base64, then
/// invoking a [`BytesDeserializer`] to produce a `T`.
pub fn deserialize_base64_string<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let str = <&'de str>::deserialize(deserializer)?;

    if str.is_empty() {
        Ok(None)
    } else {
        let bytes = STANDARD
            .decode(str.as_bytes())
            .map_err(|e| serde::de::Error::custom(e.to_string()))?;
        Ok(Some(T::deserialize(BytesDeserializer::new(&bytes))?))
    }
}

/// Deserialize a comma-delimited string field as `Vec<T>`.
pub fn deserialize_string_list<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let str = <&'de str>::deserialize(deserializer)?;
    if str.is_empty() {
        Ok(Vec::new())
    } else {
        Ok(Vec::<T>::deserialize(SeqDeserializer::new(str.split(',')))?)
    }
}

/// Deserialize a string field as `Option<T>` by treating the empty string as `None`.
pub fn deserialize_string_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let str = <&'de str>::deserialize(deserializer)?;
    if str.is_empty() {
        Ok(None)
    } else {
        Ok(Some(T::deserialize(StrDeserializer::new(str))?))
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
    /// `encoding/json` leaves an integer at zero for `null`, and zero means no region.
    pub derp_region_id, Option<u32>, crate::DerpRegionId, |id: Option<u32>| {
    id.and_then(core::num::NonZeroU32::new).map(crate::DerpRegionId::from)
});

/// Deserialize a `PeerChange.Cap` capability version into an optional
/// [`CapabilityVersion`][ts_capabilityversion::CapabilityVersion], with Go's patch semantics: Go
/// applies `pc.Cap` only `if pc.Cap != 0` (`control/controlclient/map.go`), so a wire `0` (or
/// `null`, which Go's `encoding/json` leaves at zero) is `None` ("no change"), and every nonzero
/// integer is the new version, verbatim. Without the zero rule a wire `"Cap":0` would clobber the
/// peer's real capability version.
///
/// This deliberately does not go through
/// [`CapabilityVersion::new`][ts_capabilityversion::CapabilityVersion::new], which rejects the
/// undefined versions 1, 2 and 35: Go applies those, and a full node's `Cap` already carries them
/// verbatim (see `cap_or_zero`).
pub fn cap_version<'de, D>(
    d: D,
) -> Result<Option<ts_capabilityversion::CapabilityVersion>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(
        Option::<ts_capabilityversion::CapabilityVersion>::deserialize(d)?
            .filter(|cap| *cap != ts_capabilityversion::CapabilityVersion::ZERO),
    )
}

/// The value a node's `Cap` takes when control did not send one: Go's zero value,
/// [`CapabilityVersion::ZERO`][ts_capabilityversion::CapabilityVersion::ZERO].
pub(crate) const fn cap_absent() -> ts_capabilityversion::CapabilityVersion {
    ts_capabilityversion::CapabilityVersion::ZERO
}

/// Report whether a node's `Cap` is the "not reported" zero value (Go `omitzero`).
#[allow(clippy::trivially_copy_pass_by_ref)] // serde's `skip_serializing_if` passes a reference
pub(crate) fn cap_is_absent(cap: &ts_capabilityversion::CapabilityVersion) -> bool {
    *cap == ts_capabilityversion::CapabilityVersion::ZERO
}

/// Deserialize a node's `Cap`, reading a wire `null` as
/// [`CapabilityVersion::ZERO`][ts_capabilityversion::CapabilityVersion::ZERO] the way Go's
/// `encoding/json` leaves an integer field at zero for `null`. A number is taken as-is, `0`
/// included: unlike a `PeerChange.Cap` patch (see [`cap_version`]), a full node's `Cap` of `0`
/// is the value, not "no change".
pub(crate) fn cap_or_zero<'de, D>(d: D) -> Result<ts_capabilityversion::CapabilityVersion, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(
        Option::<ts_capabilityversion::CapabilityVersion>::deserialize(d)?
            .unwrap_or(ts_capabilityversion::CapabilityVersion::ZERO),
    )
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

/// Deserialize a map whose values may be `null`, dropping those entries; a `null` or absent map is
/// empty.
///
/// Go's `controlclient` guards against a control server sending a `nil` value in a map of pointers
/// and deletes such entries before using the map (`DERPMap.Regions`, which at least Headscale was
/// observed to send, `control/controlclient/map.go:389-399`). Decoding the value type directly
/// would instead fail the whole `MapResponse`.
pub fn null_values_dropped<'de, D, K, V>(
    deserializer: D,
) -> Result<alloc::collections::BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    let map = Option::<alloc::collections::BTreeMap<K, Option<V>>>::deserialize(deserializer)?;
    Ok(map
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| v.map(|v| (k, v)))
        .collect())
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

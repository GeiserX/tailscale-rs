use alloc::borrow::Cow;

/// Represents geographical location data about a Tailscale node. Location is optional and only set
/// if explicitly declared by a node.
///
/// A name can hold a JSON escape (Go writes `&` as `\u0026`), which a `&str` could not decode.
#[serde_with::apply(
    Cow<'a, str> => #[serde(borrow, deserialize_with = "crate::util::text")] #[serde(skip_serializing_if = "str::is_empty")],
    Option => #[serde(skip_serializing_if = "Option::is_none")],
     _ => #[serde(default)],
)]
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Location<'a> {
    /// User friendly country name, with proper capitalization (e.g. "Canada").
    pub country: Cow<'a, str>,
    /// ISO 3166-1 alpha-2 in upper case (e.g. "CA").
    pub country_code: Cow<'a, str>,
    /// User friendly city name, with proper capitalization (e.g. "Squamish").
    pub city: Cow<'a, str>,
    /// A short code representing the city in upper case. Used to disambiguate a city from
    /// another location with the same city name. It uniquely identifies a particular
    /// geographical location within the same Tailnet.
    ///
    /// IATA, ICAO or ISO 3166-2 codes (e.g. "YSE") are recommended.
    pub city_code: Cow<'a, str>,
    /// The optional geographical latitude coordinate of the node, in degrees. No particular
    /// accuracy level is promised; the coordinates may simply be the center of the city or
    /// country.
    pub latitude: Option<f64>,
    /// The optional geographical longitude coordinate of the node, in degrees. No particular
    /// accuracy level is promised; the coordinates may simply be the center of the city or
    /// country.
    pub longitude: Option<f64>,
    /// Determines the order of use of an exit node when a location-based preference matches
    /// more than one exit node. The exit node with the highest-priority location wins. Nodes of
    /// equal probability may be selected arbitrarily.
    ///
    /// A value of 0 means the exit node does not have a priority preference. Negative values are
    /// valid and rank below 0 (used by traffic steering).
    #[serde(
        deserialize_with = "crate::util::null_to_default",
        skip_serializing_if = "crate::util::is_default"
    )]
    pub priority: i64,
}

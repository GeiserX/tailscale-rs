use alloc::{borrow::Cow, collections::BTreeMap, vec::Vec};
use core::{
    fmt,
    fmt::Display,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::{NonZero, NonZeroU32},
    str::FromStr,
};

use serde::{Deserialize, Deserializer, Serializer};
use ts_packetfilter_serde::deserialize_map;

/// The default port to use to perform STUN with a DERP server.
pub const DEFAULT_STUN_PORT: u16 = 3478;

/// A unique integer ID representing a geographical DERP region. Must be positive, non-zero, and
/// guaranteed to fit in a Javascript number.
///
/// IDs in the range 900-999 are reserved for end users to run their own DERP nodes.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct RegionId(NonZero<u32>);

impl Display for RegionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.get())
    }
}

impl From<NonZero<u32>> for RegionId {
    fn from(value: NonZero<u32>) -> Self {
        Self(value)
    }
}

impl From<RegionId> for NonZeroU32 {
    fn from(value: RegionId) -> Self {
        value.0
    }
}

impl From<RegionId> for u32 {
    fn from(value: RegionId) -> Self {
        value.0.get()
    }
}

/// Describes a DERP packet relay server running within a [`Region`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct DerpServer<'a> {
    /// A unique server name (across all regions). It is NOT a host name. Typically of the form
    /// `<region ID><suffix>`, e.g. "1b", "2a", "3b".
    pub name: Cow<'a, str>,
    /// The [`RegionId`] of the [`Region`] that this [`DerpServer`] is running in. If control sent none
    /// that this client can hold, it is the ID of the region that lists the server.
    #[serde(rename = "RegionID")]
    pub region_id: RegionId,
    /// The hostname of this [`DerpServer`]. This field is required to be present, but may not be
    /// unique; multiple servers may have the same [`DerpServer::hostname`] but otherwise vary in
    /// configuration.
    #[serde(rename = "HostName")]
    pub hostname: Cow<'a, str>,

    /// If populated, specifies this [`DerpServer`]'s expected TLS certificate common name. When
    /// populated, a Tailscale node should use this field to validate the DERP server's TLS
    /// certificate, and only use the [`DerpServer::hostname`] field for the initial TLS
    /// `ClientHello` packet, and the initial TCP connection if the [`DerpServer::ipv4`] and
    /// [`DerpServer::ipv6`] fields are `None`.
    ///
    /// If this field starts with `"sha256-raw:"`, the remainder of the string is a hex-encoded
    /// SHA256 of the certificate to expect; this format is used for validating self-signed
    /// certificates. In this case, the [`DerpServer::hostname`] field will typically be an IPv4 or
    /// IPv6 address literal.
    ///
    /// If `None`, the Tailscale node should use [`DerpServer::hostname`] instead.
    pub cert_name: Option<Cow<'a, str>>,

    /// How a Tailscale node should resolve this server's IPv4 address.
    #[serde(rename = "IPv4")]
    pub ipv4: IpUsage<Ipv4Addr>,

    /// How a Tailscale node should resolve this server's IPv6 address.
    #[serde(rename = "IPv6")]
    pub ipv6: IpUsage<Ipv6Addr>,

    /// The port on the [`DerpServer`] listening for STUN binding requests. If not provided,
    /// defaults to `StunPort::Port(3478)`. If `StunPort::Disabled`, STUN is disabled on the
    /// server.
    #[serde(rename = "STUNPort")]
    pub stun_port: StunPort,
    /// Indicates this server is only a STUN server, and not a DERP server capable of relaying
    /// packets.
    #[serde(rename = "STUNOnly")]
    pub stun_only: bool,
    /// Optionally provides an alternate TLS port number for the DERP HTTPS server. If zero, port
    /// 443 is used. A server with a number that is no port cannot be reached, so [`Region::nodes`]
    /// leaves it out. With [`DerpServer::stun_only`] the server stays, because no one connects to this
    /// port, and the number becomes zero.
    #[serde(rename = "DERPPort")]
    pub derp_port: u16,

    /// Used by unit tests to disable TLS verification. Do NOT set this on production servers or
    /// custom/private DERP servers. It should not be set by users.
    pub insecure_for_tests: bool,
    /// Used in tests to override the STUN server's IP address. If empty, it's assumed to be the
    /// same IP address as the DERP server.
    #[serde(rename = "STUNTestIP")]
    pub stun_test_ip: Option<IpAddr>,
    /// Indicates whether this DERP node is accessible over HTTP on TCP port 80. This is used for
    /// captive portal checks.
    pub can_port_80: bool,
}

/// The port on the DERP server listening for STUN binding requests, or if STUN is disabled on this
/// DERP server. Defaults to [`StunPort::Port`]`(3478)`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum StunPort {
    /// STUN is disabled on the DERP server. Do not attempt to STUN with it.
    Disabled,
    /// Port on the DERP server listening for STUN binding requests.
    Port(u16),
}

/// A Go `string` read as an IP address where it is used: text that is no address is no address.
fn any_text_as_ip<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<IpAddr>, D::Error> {
    Ok(crate::util::text(deserializer)?.parse().ok())
}

impl Default for StunPort {
    fn default() -> Self {
        StunPort::Port(DEFAULT_STUN_PORT)
    }
}

impl From<StunPort> for Option<u16> {
    fn from(value: StunPort) -> Self {
        (&value).into()
    }
}

impl From<&StunPort> for Option<u16> {
    fn from(value: &StunPort) -> Self {
        match value {
            StunPort::Disabled => None,
            StunPort::Port(x) => Some(*x),
        }
    }
}

impl<'de> serde::Deserialize<'de> for StunPort {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // Go does not STUN with a server whose port is negative or past 65535
        // (`net/netcheck/netcheck.go`, `nodeAddrPort`).
        Ok(
            match Option::<i64>::deserialize(deserializer)?.unwrap_or_default() {
                0 => Self::default(),
                port => u16::try_from(port).map_or(Self::Disabled, Self::Port),
            },
        )
    }
}

impl serde::Serialize for StunPort {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Disabled => serializer.serialize_i32(-1),
            Self::Port(DEFAULT_STUN_PORT) => serializer.serialize_i32(0),
            Self::Port(p) => serializer.serialize_i32(*p as i32),
        }
    }
}

/// IP usage mode for a [`DerpServer`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub enum IpUsage<T> {
    /// Do not use this IP addressing mode.
    Disable,
    /// Use DNS with the hostname field to resolve the IP for this addressing mode.
    #[default]
    UseDns,
    /// Use this IP address for this addressing mode.
    FixedAddr(T),
}

impl<'de, T> serde::Deserialize<'de> for IpUsage<T>
where
    T: FromStr,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = crate::util::text(deserializer)?;
        if s.is_empty() {
            return Ok(IpUsage::UseDns);
        }

        match s.parse::<T>() {
            Ok(ip) => Ok(IpUsage::FixedAddr(ip)),
            Err(_) => Ok(IpUsage::Disable),
        }
    }
}

impl<T> serde::Serialize for IpUsage<T>
where
    T: Display,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Disable => serializer.serialize_str("none"),
            Self::UseDns => serializer.serialize_str(""),
            Self::FixedAddr(t) => serializer.serialize_str(&alloc::format!("{t}")),
        }
    }
}

/// Contains parameters from the control server related to selecting a DERP home region (sometimes
/// referred to as the "preferred DERP").
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct HomeParams {
    /// Scales latencies of DERP regions by a given scaling factor when determining which region to
    /// use as the home ("preferred") DERP. Scores in the range `(0, 1)` will cause this region to
    /// be proportionally more preferred, and scores in the range `(1, ∞)` will penalize a region.
    ///
    /// If a region is not present in this map, it is treated as having a score of `1.0`. Scores
    /// should not be 0 or negative; such scores must be ignored. A completely empty map indicates
    /// all scores should be reset to `1.0`.
    ///
    /// `None` when `RegionScore` is `null` or absent: Go's `nil`, which keeps the previous scores
    /// (`map.go:433-441`), unlike an empty map.
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "by_region"
    )]
    pub region_score: Option<BTreeMap<RegionId, f64>>,
}

/// A geographic region running DERP relay node(s).
///
/// Tailscale nodes discover which region they're closest to, advertise that "home" DERP region to
/// the control server, and maintain a persistent connection to one of the DERP servers in that
/// home region as long as it's the closest.
///
/// Tailscale nodes will further connect to other regions as necessary to communicate with peer
/// nodes advertising other regions as their homes.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Region<'a> {
    /// A unique integer ID for a geographic region. Corresponds to the legacy
    /// `derpN.tailscale.com` hostnames used by older versions of Tailscale nodes. Must be
    /// positive, non-zero, and guaranteed to fit in a Javascript number.
    ///
    /// IDs in the range 900-999 are reserved for end users to run their own DERP nodes.
    ///
    /// If control sent none that this client can hold, it is the key in [`DerpMap::regions`].
    #[serde(rename = "RegionID")]
    pub id: RegionId,

    /// A short name for the region. It's usually a popular city or airport code in the region:
    /// "nyc", "sf", "sin", "fra", etc.
    #[serde(rename = "RegionCode")]
    pub code: Cow<'a, str>,
    /// A long English name for the region: "New York City", "San Francisco", "Singapore",
    /// "Frankfurt", etc.
    #[serde(rename = "RegionName")]
    pub name: Cow<'a, str>,

    /// The geographical latitude coordinate of the DERP region's city center, in degrees. Note
    /// that this is the rough center of the city, not the datacenter.
    pub latitude: f64,
    /// The geographical longitude coordinate of the DERP region's city center, in degrees. Note
    /// that this is the center of the city, not the datacenter.
    pub longitude: f64,

    /// Deprecated. Use [`Region::no_measure_no_home`] instead.
    ///
    /// Whether or not the Tailscale node should avoid picking this [`Region`] as its home
    /// region. The region should only be used if a peer is there. Tailscale nodes already using
    /// this region as their home should migrate away to the next-best region (without
    /// [`Region::avoid`] set).
    ///
    /// Due to bugs in past implementations combined with unclear docs that caused people to think
    /// the bugs were intentional, this field is deprecated. It was never supposed to cause
    /// STUN/DERP measurement probes, but due to bugs in the Go client, it sometimes did. And then
    /// some parts of the Go client code began to rely on that property. But then this field
    /// couldn't be used for its original purpose, nor its later imagined purpose, because various
    /// parts of the Go codebase thought it meant one thing and others thought it meant another.
    /// Therefore, it was deprecated/retired in favor of [`Region::no_measure_no_home`].
    #[deprecated = "use no_measure_no_home instead"]
    pub avoid: bool,
    /// Indicates this [`Region`] should not be measured for its latency distance (STUN, HTTPS,
    /// etc) or availability (e.g. captive portal checks), and should never be selected as the
    /// Tailscale node's home region. However, if a peer Tailscale node declares this region as its
    /// home, then this Tailscale node is allowed to connect to it for the purpose of communicating
    /// with that peer node.
    ///
    /// This is what the deprecated [`Region::avoid`] flag was originally meant for, but had
    /// implementation bugs and documentation omissions.
    pub no_measure_no_home: bool,

    /// The DERP servers running in this region, sorted in priority order for this Tailscale node.
    /// TLS connections from this node should ideally only go to the first server in the list,
    /// falling back to the second server if necessary. STUN packets should go to the first server
    /// or both first and second server in the list.
    ///
    /// DERP servers within a region are meshed to each other (route packets amongst themselves),
    /// but are not meshed with servers in other regions. That said, each node in a Tailnet should
    /// get the same preferred node order, so if all Tailscale nodes in a Tailnet pick the first
    /// server (as they should, when things are healthy), the inter-cluster routing is minimal to
    /// zero.
    pub nodes: Vec<DerpServer<'a>>,
}

/// [`DerpServer`] as Go decodes it: every field may be absent or `null`, and a number has Go's width.
#[serde_with::apply(
    bool => #[serde(deserialize_with = "crate::util::null_to_default")],
    i64 => #[serde(deserialize_with = "crate::util::null_to_default")],
    Cow<'a, str> => #[serde(borrow, deserialize_with = "crate::util::text")],
    Option<Cow<'a, str>> => #[serde(borrow, deserialize_with = "crate::util::text_option")],
)]
#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct WireServer<'a> {
    name: Cow<'a, str>,
    #[serde(rename = "RegionID")]
    region_id: i64,
    #[serde(rename = "HostName")]
    hostname: Cow<'a, str>,
    cert_name: Option<Cow<'a, str>>,
    #[serde(rename = "IPv4")]
    ipv4: IpUsage<Ipv4Addr>,
    #[serde(rename = "IPv6")]
    ipv6: IpUsage<Ipv6Addr>,
    #[serde(rename = "STUNPort")]
    stun_port: StunPort,
    #[serde(rename = "STUNOnly")]
    stun_only: bool,
    #[serde(rename = "DERPPort")]
    derp_port: i64,
    insecure_for_tests: bool,
    #[serde(rename = "STUNTestIP", deserialize_with = "any_text_as_ip")]
    stun_test_ip: Option<IpAddr>,
    can_port_80: bool,
}

impl<'a> WireServer<'a> {
    /// The server, listed by region `listed_in`.
    fn into_server(self, listed_in: Option<RegionId>) -> Result<DerpServer<'a>, &'static str> {
        Ok(DerpServer {
            name: self.name,
            region_id: crate::util::region_id(self.region_id)
                .or(listed_in)
                .ok_or("DERP server without a region ID")?,
            hostname: self.hostname,
            cert_name: self.cert_name,
            ipv4: self.ipv4,
            ipv6: self.ipv6,
            stun_port: self.stun_port,
            stun_only: self.stun_only,
            derp_port: match self.derp_port.try_into() {
                Ok(port) => port,
                Err(_) if self.stun_only => 0,
                Err(_) => return Err("DERP server without a valid port"),
            },
            insecure_for_tests: self.insecure_for_tests,
            stun_test_ip: self.stun_test_ip,
            can_port_80: self.can_port_80,
        })
    }
}

impl<'a, 'de: 'a> Deserialize<'de> for DerpServer<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let server = WireServer::deserialize(deserializer)?;
        server.into_server(None).map_err(serde::de::Error::custom)
    }
}

/// [`Region`] as Go decodes it, like [`WireServer`].
#[serde_with::apply(
    bool => #[serde(deserialize_with = "crate::util::null_to_default")],
    i64 => #[serde(deserialize_with = "crate::util::null_to_default")],
    f64 => #[serde(deserialize_with = "crate::util::null_to_default")],
    Cow<'a, str> => #[serde(borrow, deserialize_with = "crate::util::text")],
)]
#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct WireRegion<'a> {
    #[serde(rename = "RegionID")]
    id: i64,
    #[serde(rename = "RegionCode")]
    code: Cow<'a, str>,
    #[serde(rename = "RegionName")]
    name: Cow<'a, str>,
    latitude: f64,
    longitude: f64,
    avoid: bool,
    no_measure_no_home: bool,
    #[serde(borrow, deserialize_with = "crate::util::without_nulls")]
    nodes: Vec<WireServer<'a>>,
}

impl<'a> WireRegion<'a> {
    /// The region, held under `key` in its map.
    fn into_region(self, key: Option<RegionId>) -> Result<Region<'a>, &'static str> {
        let id = crate::util::region_id(self.id)
            .or(key)
            .ok_or("DERP region without an ID")?;
        let server = |node: WireServer<'a>| {
            node.into_server(Some(id))
                .inspect_err(|error| tracing::warn!(error, region = %id, "ignoring a DERP server"))
                .ok()
        };
        #[allow(deprecated)]
        Ok(Region {
            id,
            code: self.code,
            name: self.name,
            latitude: self.latitude,
            longitude: self.longitude,
            avoid: self.avoid,
            no_measure_no_home: self.no_measure_no_home,
            nodes: self.nodes.into_iter().filter_map(server).collect(),
        })
    }
}

impl<'a, 'de: 'a> Deserialize<'de> for Region<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let region = WireRegion::deserialize(deserializer)?;
        region.into_region(None).map_err(serde::de::Error::custom)
    }
}

/// Describes the set of DERP packet relay servers that are available, sent from the control server
/// to a Tailscale node.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DerpMap<'a> {
    /// If populated, contains the new home parameters that this Tailscale node should use when
    /// selecting a home region (aka "preferred DERP server"). If `None`, indicates no change from
    /// the previous values, if any was provided.
    pub home_params: Option<HomeParams>,
    /// The set of geographic regions running DERP node(s), keyed by [`RegionId`]. Note that the
    /// keys may not be contiguous; do not attempt to iterate over this field's keys using integer
    /// ranges.
    ///
    /// A region whose value is `null` is dropped, as Go does (`control/controlclient/map.go:392-399`:
    /// "Guard against the control server accidentally sending a nil region definition, which at
    /// least Headscale was observed to send").
    ///
    /// `None` when `Regions` is `null` or absent: Go's `nil`, which keeps the previous regions
    /// (`map.go:427-431`). A region whose key this client cannot hold (see
    /// [`region_id`][crate::util::region_id]) is left out.
    #[serde(borrow, deserialize_with = "regions")]
    pub regions: Option<BTreeMap<RegionId, Region<'a>>>,
    /// If `true`, indicates this Tailscale node should not use Tailscale's DERP servers, and only
    /// use those specified in [`DerpMap::regions`].
    ///
    /// If there aren't any non-default DERP servers in [`DerpMap::regions`], this field is
    /// ignored. This field is only meaningful if [`DerpMap::regions`] is also populated, which
    /// indicates a change in the set of DERP regions/servers.
    ///
    /// Wire key `omitDefaultRegions` — **lowerCamel**: Go gives this field an EXPLICIT
    /// `json:"omitDefaultRegions,omitempty"` tag (the only non-empty-name tag in `DERPMap`), so it is
    /// NOT the `PascalCase` default `OmitDefaultRegions`. Without the rename the fork would never read
    /// a control-sent `omitDefaultRegions:true` and would keep using Tailscale's default DERP servers
    /// against the operator's intent.
    #[serde(
        rename = "omitDefaultRegions",
        deserialize_with = "crate::util::null_to_default"
    )]
    pub omit_default_regions: bool,
}

/// Deserialize [`DerpMap::regions`].
fn regions<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BTreeMap<RegionId, Region<'de>>>, D::Error> {
    deserialize_map(deserializer, |key: i64, region: Option<WireRegion<'de>>| {
        let key = crate::util::region_id(key)?;
        Some((key, region?.into_region(Some(key)).ok()?))
    })
}

/// Deserialize a Go `map[int]float64` keyed by region. A `null` value is 0, and the entry of a region
/// this client cannot hold is left out.
fn by_region<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BTreeMap<RegionId, f64>>, D::Error> {
    deserialize_map(deserializer, |id: i64, score: Option<f64>| {
        Some((crate::util::region_id(id)?, score.unwrap_or_default()))
    })
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn ip_usage() {
        fn d<T>(s: &str) -> IpUsage<T>
        where
            T: FromStr,
        {
            serde_json::from_str::<IpUsage<T>>(s).unwrap()
        }

        assert_eq!(d::<Ipv4Addr>(r#""""#), IpUsage::UseDns);
        assert_eq!(d::<Ipv4Addr>(r#""none""#), IpUsage::Disable);
        assert_eq!(
            d::<Ipv4Addr>(r#""1.2.3.4""#),
            IpUsage::FixedAddr(Ipv4Addr::new(1, 2, 3, 4))
        );
    }

    /// A DERP map ships in the first `MapResponse`. Go marshals empty `omitempty` slices/maps as
    /// `null`, so an IPv6-off control plane can send `null` for `Regions`, `Nodes`, or
    /// `RegionScore` — which previously failed the decode with `invalid type: null, expected a
    /// map`/`sequence` and looped the map-poll stream forever.
    #[test]
    fn null_collections_decode_as_empty() {
        let dm = serde_json::from_str::<DerpMap>(
            r#"{ "HomeParams": { "RegionScore": null }, "Regions": null }"#,
        )
        .expect("DerpMap with null Regions/RegionScore must decode");
        assert!(dm.regions.is_none());
        assert!(dm.home_params.unwrap().region_score.is_none());
        let empty: DerpMap = serde_json::from_str(r#"{ "HomeParams": { "RegionScore": {} } }"#)
            .expect("an empty score map decodes");
        assert_eq!(
            empty.home_params.unwrap().region_score.map(|s| s.len()),
            Some(0)
        );

        let region = serde_json::from_str::<Region>(
            r#"{ "RegionID": 1, "RegionCode": "sf", "RegionName": "San Francisco", "Nodes": null }"#,
        )
        .expect("Region with null Nodes must decode");
        assert!(region.nodes.is_empty());
    }

    /// Go drops a `nil` region definition before using the DERP map (`map.go:392-399`), so a
    /// `null` region is dropped here rather than failing the map, and a `null` or absent
    /// `Regions` is empty.
    #[test]
    fn null_regions_are_dropped_like_go() {
        let map: DerpMap = serde_json::from_str(
            r#"{"Regions": {"1": null, "2": {"RegionID": 2, "RegionCode": "two",
                "RegionName": "Two", "Nodes": []}}}"#,
        )
        .expect("a null region must not fail the map");
        let regions = map.regions.expect("present");
        assert_eq!(regions.len(), 1);
        assert!(regions.values().all(|r| r.code == "two"));

        let all_null: DerpMap = serde_json::from_str(r#"{"Regions": {"1": null}}"#).unwrap();
        assert_eq!(all_null.regions.map(|r| r.len()), Some(0));
        let null: DerpMap = serde_json::from_str(r#"{"Regions": null}"#).unwrap();
        assert!(null.regions.is_none());
        let absent: DerpMap = serde_json::from_str("{}").unwrap();
        assert!(absent.regions.is_none());
    }
}

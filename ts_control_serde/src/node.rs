use alloc::{borrow::Cow, vec::Vec};
use core::net::{IpAddr, SocketAddr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_capabilityversion::CapabilityVersion;
use ts_keys::{DiscoPublicKey, MachinePublicKey, NodePublicKey};

use crate::{DnsResolver, derp_map::RegionId, host_info::HostInfo, user::UserId};

/// A serialized (marshalled) node key signature. If valid, authorizes a specific Tailscale node to
/// join a Tailnet protected with Tailnet Lock. The Tailnet Key Authority (TKA) for a Tailnet can
/// verify if a signature is valid.
///
/// These are the signature's CBOR bytes (Go `tkatype.MarshaledSignature`, a `[]byte`). On the wire
/// they are what Go's `encoding/json` makes of a `[]byte`: a standard base64 string, decoded here
/// once, when the JSON is parsed.
///
/// For more info, see `tka.NodeKeySignature` in the Golang codebase.
pub type MarshaledSignature = Vec<u8>;

/// A unique integer ID for a Tailscale node.
///
/// It's global within a control plane URL (`tailscale up --login-server`) and is (as of
/// 2025-01-06) never re-used even after a node is deleted.
///
/// To be nice, control plane servers should not use int64s that are too large to fit in a
/// JavaScript number (see JavaScript's `Number.MAX_SAFE_INTEGER`). The Tailscale-hosted control
/// plane stopped allocating large integers in March 2023, but nodes prior to that may have node
/// IDs larger than `MAX_SAFE_INTEGER` (2^53 – 1).
///
/// [`NodeId`]s are not stable across control plane URLs. For more stable URLs, see [`StableNodeId`].
pub type NodeId = i64;

/// A string representation of a Tailscale node's [`NodeId`].
///
/// Different control plane servers should ideally have different [`StableNodeId`] suffixes for
/// different sites or regions.
///
/// Being a string, it's safer to use in JavaScript without worrying about the size of the integer,
/// as documented on [`NodeId`]. But in general, Tailscale APIs can accept either a [`NodeId`]
/// integer or a [`StableNodeId`] string when referring to a node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct StableNodeId<'a>(#[serde(borrow)] pub &'a str);

/// A Tailscale device in a Tailnet.
///
/// The struct-level `#[serde_with::apply]` block makes **every** `Vec`/map field tolerate a wire
/// `null` (Go marshals empty `omitempty` slices/maps as `null`; see
/// [`crate::util::null_to_default`]). Applying it at the struct level — rather than annotating each
/// field — means any `Vec`/map field added later is covered automatically, closing the recurring
/// "forgot a field" gap that broke decoding against IPv6-off control planes. `Option<Vec<…>>` fields
/// (e.g. `allowed_ips`, `tags`) are written as `Option<Vec<…>>`, matched by none of the rules below
/// (the `apply` macro matches the type **exactly as written**), so they keep their `null` → `None`
/// semantics untouched. The path-qualified `ts_nodecapability::Map` rule is required because the
/// `cap_map` field is written with that full path — a bare `Map` token would not match it.
#[serde_with::apply(
    Vec      => #[serde(default, deserialize_with = "crate::util::null_to_default")],
    ts_nodecapability::Map => #[serde(default, deserialize_with = "crate::util::null_to_default")],
)]
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Node<'a> {
    /// A unique integer ID for the Tailscale node.
    #[serde(rename = "ID")]
    pub id: NodeId,
    /// A string representation of the Tailscale node's [`Node::id`] field.
    #[serde(rename = "StableID", borrow)]
    pub stable_id: StableNodeId<'a>,

    /// The fully-qualified domain name (FQDN) of this node, as well as the MagicDNS name for the
    /// node. Ends with a trailing dot, e.g. "host.tail-scale.ts.net."
    #[serde(borrow)]
    pub name: Cow<'a, str>,

    /// Unique ID of the [`User`][crate::User] who created the node.
    ///
    /// If ACL tags are in use for the node, this field doesn't reflect the ACL identity that the
    /// node is running as.
    pub user: UserId,
    /// Unique ID of the user who shared this node, if non-zero and different from [`Node::user`].
    pub sharer: UserId,

    /// If populated, the public key of the Tailscale node's [`NodeKeyPair`][ts_keys::NodeKeyPair].
    pub key: NodePublicKey,
    /// The date and time that the Tailscale node's [`NodeKeyPair`][ts_keys::NodeKeyPair] will expire.
    pub key_expiry: Option<DateTime<Utc>>,
    /// If populated, a signature of the Tailnet Key Authority (TKA) key authorizing the Tailscale
    /// node to join the Tailnet. Base64 on the wire, decoded here as Go's `encoding/json` decodes a
    /// `[]byte`; a value Go refuses fails the whole decode, as it fails Go's `json.Unmarshal`.
    /// Omitted when empty, as Go's `omitempty` omits a nil or empty `[]byte` (`tailcfg.go:405`).
    #[serde(
        with = "crate::hwattest::go_bytes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub key_signature: MarshaledSignature,
    /// If populated, the public key of the Tailscale node's [`MachineKeyPair`][ts_keys::MachineKeyPair].
    pub machine: Option<MachinePublicKey>,
    /// If populated, the public key of the Tailscale node's [`DiscoKeyPair`][ts_keys::DiscoKeyPair].
    pub disco_key: Option<DiscoPublicKey>,

    /// The IP addresses (CIDR prefixes) assigned to this node in the tailnet (Go `tailcfg.Node`'s
    /// `Addresses []netip.Prefix`).
    ///
    /// A **variable-length** list, NOT a fixed `(v4, v6)` pair: a node on an IPv4-only tailnet
    /// (e.g. an IPv6-off control plane / Headscale) is assigned **only** an IPv4 prefix, so this
    /// has length 1. Modeling it as a 2-tuple broke deserialization against such control planes
    /// ("invalid length 1, expected a tuple of size 2"). The domain [`Node`] picks the first IPv4
    /// and (optionally) the first IPv6 prefix out of this list.
    ///
    /// `null` tolerance is supplied by the struct-level `#[serde_with::apply]` block.
    pub addresses: Vec<ipnet::IpNet>,
    /// IP ranges to route to this node.
    ///
    /// As of [`CapabilityVersion::V112`], this may be null/undefined on the wire to indicate the
    /// value is the same as [`Node::addresses`]. Once deserialized, it must always be populated,
    /// even if those values are identical to [`Node::addresses`].
    #[serde(rename = "AllowedIPs")]
    pub allowed_ips: Option<Vec<ipnet::IpNet>>,
    /// IP addresses/ports that this node can be reached directly on.
    ///
    /// Examples include public IP addresses/ports discovered via disco/STUN, or LAN-local IP
    /// addresses/ports.
    pub endpoints: Vec<SocketAddr>,

    /// Deprecated. This node's home DERP region ID, but shoved into an IP:port string for legacy
    /// reasons. The IP address is always `127.3.3.40` (a loopback address (127) followed by the
    /// number keys over the letters DERP on a QWERTY keyboard (`3.3.40`)). The "port number" is
    /// the home DERP region ID.
    ///
    /// The [`Node::home_derp`] field has replaced this since capability version 111, but old
    /// servers might still send this field (see tailscale/tailscale#14636). Do not use this field
    /// in code other than to upgrade/canonicalize the value to use [`Node::home_derp`] if a
    /// `"LegacyDERPString"` field arrives on the wire.
    #[serde(rename = "DERP", with = "legacy_derp_string")]
    #[deprecated = "use Node::home_derp field instead"]
    pub legacy_derp_string: Option<RegionId>,

    /// Unique ID of this node's home DERP region.
    ///
    /// May be zero if not yet known, but will ideally always be non-zero for normal connectivity;
    /// as DERP is used to discover direct connections, a home DERP region ID of zero prevents
    /// direct connection types from being discovered until its home DERP region ID is populated.
    ///
    /// Preferred over the [`Node::legacy_derp_string`] field and supported by clients as of
    /// [`CapabilityVersion`] 111.
    #[serde(rename = "HomeDERP", deserialize_with = "crate::util::derp_region_id")]
    pub home_derp: Option<RegionId>,

    /// A summary of the host that a Tailscale node is running on. Includes information about the
    /// version of Tailscale running on the host, the operating system, running services, and
    /// various diagnostic/logging and configuration values.
    ///
    /// Wire key `Hostinfo` — Go names the field `Hostinfo` (lowercase `i`, tailcfg.go:406), so serde
    /// `PascalCase` (`HostInfo`) is wrong and a strict Go decoder drops it.
    ///
    /// Decoded with the member as sent kept in [`HostInfo::raw`], which is `None` for a node with
    /// no Hostinfo, and encoded from it again.
    #[serde(rename = "Hostinfo")]
    #[serde(
        borrow,
        deserialize_with = "crate::host_info::deserialize_in_node",
        serialize_with = "crate::host_info::serialize_in_node"
    )]
    pub host_info: HostInfo<'a>,
    /// The date/time this Tailscale node was created (added to the Tailnet for the first time).
    pub created: DateTime<Utc>,
    /// The node's [`CapabilityVersion`] (Go `tailcfg.Node.Cap`, `json:",omitzero"`).
    ///
    /// Absent, `0` or `null` on the wire all read as [`CapabilityVersion::ZERO`], as in Go: control
    /// omits it for WireGuard-only peers (e.g. Mullvad exit nodes) and old control servers never
    /// send it. It must **not** fall back to this node's own [`CapabilityVersion::CURRENT`]: every
    /// peer-capability gate (`capVerIsRelayCapable`, `peerCanProxyDNS`, the hybrid-handshake
    /// predicate) would then say yes for a peer that reported nothing. [`CapabilityVersion`]'s
    /// `Default` is `ZERO`, so the shared default helpers give Go's rules. Serialized only when
    /// non-zero, like Go's `omitzero`.
    #[serde(
        default,
        deserialize_with = "crate::util::null_to_default",
        skip_serializing_if = "crate::util::is_default"
    )]
    pub cap: CapabilityVersion,

    /// The list of ACL tags applied to this node. Tags take the form of `tag:<value>` where
    /// `<value>` starts with a letter and only contains alphanumerics and dashes (`-`).
    ///
    /// Some valid tag examples:
    /// - `tag:prod`
    /// - `tag:database`
    /// - `tag:lab-1`
    #[serde(borrow)]
    pub tags: Option<Vec<&'a str>>,

    /// The routes from [`Node::allowed_ips`] that this node is currently the primary subnet router
    /// for, as determined by the control plane. It does not include the self address values from
    /// [`Node::addresses`] that are in [`Node::allowed_ips`].
    pub primary_routes: Vec<ipnet::IpNet>,

    /// When the node was last online. Only updated when [`Node::online`] is `false`. It is
    /// `None` if the current node doesn't have permission to know, or the node has never been
    /// online.
    pub last_seen: Option<DateTime<Utc>>,

    /// Whether the node is currently connected to the control plane. A value of `None` means:
    /// 1. The online status of the node is unknown
    /// 2. The current node doesn't have permission to know whether this node is online
    /// 3. The node has never been online
    pub online: Option<bool>,

    /// Whether or not the Tailscale node is authorized to be part of the Tailnet.
    pub machine_authorized: bool,

    /// Deprecated. Capabilities of this node.
    ///
    /// They're free-form strings, but should be in the form of URLs/URIs
    /// such as:
    /// - `https://tailscale.com/cap/is-admin`
    /// - `https://tailscale.com/cap/file-sharing`
    ///
    /// Replaced by the [`Node::cap_map`] field since capability version 89; use that field instead
    /// (see [tailscale/tailscale#11508](https://github.com/tailscale/tailscale/issues/11508)).
    #[deprecated = "use Node::cap_map instead"]
    #[serde(borrow)]
    pub capabilities: Vec<ts_nodecapability::NodeCap<'a>>,

    /// Map of capabilities to their optional argument/data values.
    ///
    /// It is valid for a capability to not have any argument/data values. These type of
    /// capabilities indicate that a node has a capability, but there is no additional data
    /// associated with it. These were previously represented by the `capabilities` field,
    /// but can now be represented by an entry in [`Node::cap_map`] with an empty value.
    ///
    /// See [`NodeCap`][ts_nodecapability::NodeCap] for more information on keys.
    ///
    /// Metadata about nodes can be transmitted in 3 ways:
    /// 1. [`MapResponse::node::cap_map`][Node::cap_map] describes attributes that affect behavior
    ///    for this node, such as which features have been enabled through the admin panel and any
    ///    associated configuration details.
    /// 2. [`MapResponse::packet_filters`][crate::MapResponse::packet_filters] describes
    ///    access (both IP- and application-based) that should be granted to peers.
    /// 3. [`MapResponse::peers::cap_map`][Node::cap_map] describes attributes regarding a peer node, such as
    ///    which features the peer supports or if that peer is preferred for a particular task vs
    ///    other peers that could also be chosen.
    #[serde(borrow)]
    pub cap_map: ts_nodecapability::Map<'a>,

    /// Indicates this node is not signed nor subject to Tailnet Key Authority (TKA) restrictions.
    /// However, in exchange for that privilege, it does not get network access.It can only access
    /// this node's peerapi, which may not let it do anything. It is the Tailscale client's job to
    /// double-check the [`MapResponse::packet_filter`][crate::MapResponse::packet_filter] field to
    /// verify that its [`Node::allowed_ips`] will not be accepted by the packet filter.
    #[serde(rename = "UnsignedPeerAPIOnly")]
    pub unsigned_peer_api_only: bool,

    /// The per-node logtail ID used for data plane audit logging.
    #[serde(rename = "DataPlaneAuditLogID", borrow)]
    pub data_plane_audit_log_id: &'a str,

    /// Whether or not this node's key has expired.
    ///
    /// Control may send this; clients are only allowed to set this from `false` to `true`. On the
    /// client, this is calculated client-side based on a timestamp sent from control to avoid
    /// clock skew issues.
    pub expired: bool,

    /// The IPv4 address that this peer knows the current node as. It may be `None` if the peer
    /// knows the current node by its native IPv4 address.
    ///
    /// This field is only populated in [`MapResponse::peers`][crate::MapResponse::peers], and will not be populated for the
    /// current node. If set, it should be used to masquerade traffic originating from the current
    /// node to this peer. The masquerade address is only relevant for this peer and not for other
    /// peers. This only applies to traffic originating from the current node to the peer or any of
    /// its subnets. Traffic originating from subnet routes will not be masqueraded (e.g. in case
    /// of `--snat-subnet-routes`).
    pub self_node_v4_masq_addr_for_this_peer: Option<IpAddr>,
    /// The IPv6 address that this peer knows the current node as. It may be `None` if the peer
    /// knows the current node by its native IPv6 address.
    ///
    /// This field is only populated in [`MapResponse::peers`][crate::MapResponse::peers], and will not be populated for the
    /// current node. If set, it should be used to masquerade traffic originating from the current
    /// node to this peer. The masquerade address is only relevant for this peer and not for other
    /// peers. This only applies to traffic originating from the current node to the peer or any of
    /// its subnets. Traffic originating from subnet routes will not be masqueraded (e.g. in case
    /// of `--snat-subnet-routes`).
    pub self_node_v6_masq_addr_for_this_peer: Option<IpAddr>,

    /// Indicates that this is a non-Tailscale WireGuard peer.
    ///
    /// WireGuard-only peers are not expected to speak Disco or DERP, and must have valid values in
    /// [`Node::endpoints`] to be reachable.
    #[serde(rename = "IsWireGuardOnly")]
    pub is_wireguard_only: bool,

    /// Indicates that this node is jailed and should not be allowed initiate connections, but
    /// should be allowed to accept inbound connections.
    pub is_jailed: bool,

    /// The list of DNS servers that should be used when this node is WireGuard-only and being used
    /// as an exit node.
    #[serde(rename = "ExitNodeDNSResolvers", borrow)]
    pub exit_node_dns_resolvers: Vec<DnsResolver<'a>>,

    /// The stable, opaque identifier of the tailnet this node is a member of, as the Tailscale API
    /// names it (Go `tailcfg.Node.StableTailnetID`, capability version 148).
    ///
    /// Control only populates it on the self node (`MapResponse.Node`); it is empty for peers.
    /// Absent, `""` and `null` all read as empty, as Go's `string` field does, and the empty value
    /// is not serialized (Go `omitzero`). Like every field of this struct, it is decoded strictly:
    /// two inputs Go's `encoding/json` tolerates fail the whole node here, an unpaired UTF-16
    /// surrogate escape (Go substitutes U+FFFD) and a duplicated key (Go keeps the first value when
    /// the repeat is `null`). No Go encoder produces either.
    #[serde(
        rename = "StableTailnetID",
        default,
        deserialize_with = "crate::util::null_to_default",
        skip_serializing_if = "str::is_empty"
    )]
    pub stable_tailnet_id: Cow<'a, str>,
}

pub mod legacy_derp_string {
    use core::num::NonZeroU32;

    use serde::{Deserialize, Serialize};

    use crate::DerpRegionId;

    const PREFIX: &str = "127.3.3.40:";

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<DerpRegionId>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = <&'de str>::deserialize(deserializer)?;
        if !s.starts_with(PREFIX) {
            return Ok(None);
        }

        let Some((_pfx, port)) = s.split_at_checked(PREFIX.len()) else {
            return Ok(None);
        };

        let port = match port.parse::<u16>() {
            Ok(port) => port,
            Err(e) => return Err(serde::de::Error::custom(e)),
        };

        let Some(region) = NonZeroU32::new(port as _) else {
            return Ok(None);
        };

        Ok(Some(DerpRegionId::from(region)))
    }

    pub fn serialize<S>(val: &Option<DerpRegionId>, s: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match val {
            &Some(x) => {
                let val: u32 = x.into();
                alloc::format!("{PREFIX}{val}").serialize(s)
            }
            None => "".serialize(s),
        }
    }
}

#[cfg(test)]
mod tests {
    use ts_capabilityversion::CapabilityVersion;

    use super::Node;

    fn decode(json: &str) -> Node<'_> {
        serde_json::from_str::<Node>(json).expect("node decodes")
    }

    /// A node control sends without `Cap` (a WireGuard-only peer such as a Mullvad exit node, or any
    /// node from an old control server) reads as Go's zero value, not as this node's own
    /// `CapabilityVersion::CURRENT`. Go `tailcfg.Node.Cap` is `omitzero`, so absent and `0` are the
    /// same thing on the wire, and `null` leaves a Go integer at zero.
    #[test]
    fn absent_zero_or_null_cap_reads_as_zero() {
        let wireguard_only = decode(r#"{"ID": 7, "IsWireGuardOnly": true}"#);
        assert_eq!(wireguard_only.cap, CapabilityVersion::ZERO);
        assert_ne!(wireguard_only.cap, CapabilityVersion::CURRENT);

        assert_eq!(decode(r#"{"ID": 7}"#).cap, CapabilityVersion::ZERO);
        assert_eq!(
            decode(r#"{"ID": 7, "Cap": 0}"#).cap,
            CapabilityVersion::ZERO
        );
        assert_eq!(
            decode(r#"{"ID": 7, "Cap": null}"#).cap,
            CapabilityVersion::ZERO
        );
    }

    /// A reported `Cap` is carried verbatim, including versions above this node's own declaration.
    #[test]
    fn reported_cap_is_carried_verbatim() {
        assert_eq!(
            decode(r#"{"ID": 7, "Cap": 120}"#).cap,
            CapabilityVersion::V120
        );
        assert_eq!(
            decode(r#"{"ID": 7, "Cap": 121}"#).cap,
            CapabilityVersion::V121
        );
        assert_eq!(
            decode(r#"{"ID": 7, "Cap": 152}"#).cap,
            CapabilityVersion::V152
        );
    }

    /// The derived `Default` (used by fixtures and by the container-level `#[serde(default)]`)
    /// agrees with the wire: a node built without a `Cap` has none.
    #[test]
    fn default_node_has_no_cap() {
        assert_eq!(Node::default().cap, CapabilityVersion::ZERO);
    }

    /// Serialization follows Go's `omitzero`: no `Cap` key for the zero value, the number
    /// otherwise.
    #[test]
    fn cap_serializes_like_go_omitzero() {
        let absent = serde_json::to_value(Node::default()).unwrap();
        assert!(absent.get("Cap").is_none(), "zero Cap must be omitted");

        let node = Node {
            cap: CapabilityVersion::V152,
            ..Default::default()
        };
        let present = serde_json::to_value(&node).unwrap();
        assert_eq!(present["Cap"], 152);
    }

    /// `StableTailnetID` (capability version 148) is a Go `string` with `omitzero`: absent, `""` and
    /// `null` are the empty value, a value (JSON escapes included) is decoded, and only a
    /// non-empty one is serialized.
    #[test]
    fn stable_tailnet_id_decodes_and_serializes_like_go() {
        for json in [
            r#"{"ID": 7}"#,
            r#"{"ID": 7, "StableTailnetID": ""}"#,
            r#"{"ID": 7, "StableTailnetID": null}"#,
        ] {
            assert_eq!(decode(json).stable_tailnet_id, "", "{json}");
        }
        assert_eq!(
            decode(r#"{"ID": 7, "StableTailnetID": "tailnet-abcd"}"#).stable_tailnet_id,
            "tailnet-abcd"
        );
        // A JSON escape (here `\u0061`, "a") must not fail the whole node: serde can only borrow
        // an unescaped string, so a `&str` field would reject this valid spelling of the same id.
        assert_eq!(
            decode(r#"{"ID": 7, "StableTailnetID": "tailnet-\u0061bcd"}"#).stable_tailnet_id,
            "tailnet-abcd"
        );

        let absent = serde_json::to_value(Node::default()).unwrap();
        assert!(
            absent.get("StableTailnetID").is_none(),
            "empty StableTailnetID must be omitted"
        );
        let node = Node {
            stable_tailnet_id: "tailnet-abcd".into(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&node).unwrap()["StableTailnetID"],
            "tailnet-abcd"
        );
    }

    /// `KeySignature` is a Go `[]byte` with `omitempty` (`tailcfg.go:405`): an unsigned node has
    /// no `KeySignature` key, and a signed one writes it as Go does, padded standard base64, which
    /// decodes back.
    #[test]
    fn key_signature_serializes_like_go_omitempty() {
        let absent = serde_json::to_value(Node::default()).unwrap();
        assert!(
            absent.get("KeySignature").is_none(),
            "an empty KeySignature must be omitted: {absent}"
        );

        // Go: json.Marshal(struct{ KeySignature []byte }{[]byte{1, 2, 3, 251}}).
        let node = Node {
            key_signature: alloc::vec![1, 2, 3, 251],
            ..Default::default()
        };
        let json = serde_json::to_string(&node).unwrap();
        assert!(json.contains(r#""KeySignature":"AQID+w==""#), "{json}");
        assert_eq!(decode(&json).key_signature, [1, 2, 3, 251]);
    }
}

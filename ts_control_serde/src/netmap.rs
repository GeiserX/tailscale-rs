use alloc::{borrow::Cow, collections::BTreeMap, vec::Vec};
use core::net::SocketAddr;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use ts_capabilityversion::CapabilityVersion;
use ts_keys::{DiscoPublicKey, NodePublicKey};

use crate::{
    DerpRegionId, DnsConfig, MarshaledSignature,
    client_version::ClientVersion,
    debug::Debug,
    derp_map::DerpMap,
    dial_plan::ControlDialPlan,
    host_info::HostInfo,
    hwattest::HardwareAttestationPublic,
    node::{Node, NodeId},
    ping::PingRequest,
    ssh_policy::SSHPolicy,
    tka_info::TkaInfo,
    user::UserProfile,
};

/// Sent by a Tailscale node to the control server to either update the control plane about its
/// current state, or to start a long-poll of network map updates. Includes a copy of the node's
/// current set of WireGuard endpoints and general host information.
///
/// The request is JSON-encoded and sent to the control server via an HTTP POST to
/// `https://<control-server>/machine/map`.
#[serde_with::apply(
    bool => #[serde(skip_serializing_if = "crate::util::is_default")],
    &str => #[serde(borrow)] #[serde(skip_serializing_if = "str::is_empty")],
    Option => #[serde(skip_serializing_if = "Option::is_none")],
    Vec => #[serde(skip_serializing_if = "Vec::is_empty")],
     _ => #[serde(default)],
)]
#[derive(Debug, Default, Clone, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MapRequest<'a> {
    /// The capability version of this Tailscale node. Incremented whenever the client code
    /// (in any client, Go/Rust/etc) changes enough that we want to signal to the control server
    /// that we're capable of something different.
    ///
    /// See the [`CapabilityVersion`] enum for info the changes introduced with each version.
    pub version: CapabilityVersion,

    /// Either "zstd" to receive [`MapResponse`]s compressed with `zstd`, or "" to receive
    /// [`MapResponse`]s with no compression.
    pub compress: &'a str,
    /// Whether the control server should periodically send application-level keep-alives back to
    /// this Tailscale node.
    pub keep_alive: bool,

    /// The public key of this Tailscale node.
    pub node_key: NodePublicKey,
    /// The public key this Tailscale node will use with the Disco protocol to establish direct
    /// connections with peer nodes in the Tailnet.
    pub disco_key: DiscoPublicKey,

    /// The public key of the node's hardware-backed identity attestation key, if any (capability
    /// version 130). `hwattestpub:<hex>` on the wire, omitted when zero (Go `omitzero`). This client
    /// has no hardware key and never sets it.
    #[serde(skip_serializing_if = "HardwareAttestationPublic::is_zero")]
    pub hardware_attestation_key: HardwareAttestationPublic,
    /// The signature of the SHA-256 digest of `"$UNIX_TIMESTAMP|$NODE_KEY"` by the hardware
    /// attestation key, if any. Standard base64 on the wire, omitted when empty (Go `[]byte`,
    /// `omitempty`).
    #[serde(with = "crate::hwattest::go_bytes")]
    pub hardware_attestation_key_signature: Vec<u8>,
    /// When [`MapRequest::hardware_attestation_key_signature`] was made, if it was. RFC 3339 on
    /// the wire, as Go's `time.Time`, and omitted when `None` or Go's zero time (Go `omitzero`).
    #[serde_with(skip_apply)]
    #[serde(
        default,
        with = "crate::hwattest::go_time",
        skip_serializing_if = "crate::hwattest::go_time::is_unset"
    )]
    pub hardware_attestation_key_signature_timestamp: Option<DateTime<Utc>>,

    /// Whether or not this Tailscale node wants to receive multiple [`MapResponse`]s over the same
    /// HTTP connection, referred to as "long-polling" or a "map poll".
    ///
    /// If `false`, the control server will send a single [`MapResponse`] and then close the
    /// connection. If `true` and [`MapRequest::version`] >= 68, the server will treat this as a
    /// read-only request and ignore [`MapRequest::host_info`] and any other fields that might be
    /// set.
    pub stream: bool,

    /// Current information about this Tailscale node's host. Although it is always included in a
    /// [`MapRequest`], a control server may choose to ignore it when [`MapRequest::stream`] is
    /// `true` and [`MapRequest::version`] >= 68.
    ///
    /// Wire key `Hostinfo` — Go names the field `Hostinfo` (lowercase `i`), so serde `PascalCase` of
    /// `host_info` (`HostInfo`, capital `I`) is wrong and a strict Go decoder drops it. Not an acronym
    /// case, an exact-casing one, but the same silent-drop consequence.
    #[serde(rename = "Hostinfo")]
    #[serde(borrow)]
    pub host_info: Option<HostInfo<'a>>,

    /// If non-empty, indicates a request to reattach to a previous map session after a previous
    /// map session was interrupted for whatever reason. Its value is an opaque string.
    ///
    /// When set, the Tailscale node must also send [`MapRequest::map_session_seq`] to specify the
    /// last processed message in that prior session. The control server may choose to ignore the
    /// request for any reason and start a new map session. This is only applicable when
    /// [`MapRequest::stream`] is `true`.
    pub map_session_handle: &'a str,
    /// The sequence number in the map session (identified by [`MapRequest::map_session_handle`]
    /// that was most recently processed by this Tailscale node. It is only applicable when
    /// [`MapRequest::map_session_handle`] is specified. If the control server chooses to honor the
    /// [`MapRequest::map_session_handle`] request, only sequence numbers greater than this value
    /// will be returned.
    #[serde(skip_serializing_if = "crate::util::is_default")]
    pub map_session_seq: i64,

    /// The client's magicsock UDP ip:port endpoints (IPv4 or IPv6).
    ///
    /// These can be ignored if `stream` is true and `version` >= 68.
    #[serde(flatten, with = "endpoint_serde")]
    pub endpoints: Vec<Endpoint>,

    /// Describes the hash of the latest AUM applied to the local Tailnet Key Authority, if one is
    /// operating.
    #[serde(rename = "TKAHead")]
    pub tka_head: &'a str,

    /// Deprecated. In the past, was set by Tailscale nodes when they wanted to fetch the full
    /// [`MapResponse`] from the control server without updating their [`MapRequest::endpoints`].
    /// The intended use was for clients to discover the DERP map at start-up before their first
    /// real endpoint update.
    ///
    /// This value must always be omitted or set to `false` as of [`MapRequest::version`] >= 68.
    #[deprecated = "do not use; must always be omitted/false"]
    pub read_only: Option<bool>,

    /// Whether the Tailscale node is okay with the [`MapResponse::peers`] list being omitted in the
    /// [`MapResponse`]. If `true`, the behavior of the control server varies based on the
    /// [`MapRequest::stream`] and [`MapRequest::read_only`] flags:
    ///
    /// - If [`MapRequest::omit_peers`] is `true`, [`MapRequest::stream`] is `false`, and
    ///   [`MapRequest::read_only`] is `false`: the control server will let Tailscale nodes update
    ///   their endpoints without breaking existing long-polling connections. In this case, the
    ///   server can omit the entire response; the Tailscale node only needs to check the HTTP
    ///   response status code.
    /// - If [`MapRequest::omit_peers`] is `true`, [`MapRequest::stream`] is `false`, and
    ///   [`MapRequest::read_only`] is `true`: the control server includes all fields in the
    ///   [`MapResponse`], as if the Tailscale node is fetching data from the control server for
    ///   the first time.
    pub omit_peers: bool,

    /// A list of strings specifying debugging and development features to enable in handling this
    /// [`MapRequest`]. The values are deliberately unspecified, as they get added and removed all
    /// the time during development, and offer no compatibility promise. To roll out semantic
    /// changes, bump the [`CapabilityVersion`] instead.
    ///
    /// Current valid values are:
    /// - `"warn-ip-forwarding-off"`: node is trying to be a subnet router, but their IP forwarding
    ///   is broken.
    /// - `"warn-router-unhealthy"`: node's subnet router implementation is having problems.
    pub debug_flags: Vec<&'a str>,

    /// If non-empty, an opaque string sent by the Tailscale node that identifies this specific
    /// connection to the control server. The server may choose to use this handle to identify
    /// the connection for debugging or testing purposes. It has no semantic meaning.
    pub connection_handle_for_test: &'a str,
}

/// An endpoint (address + port) on which a peer can be reached.
#[derive(Debug, Copy, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Endpoint {
    /// The address of this endpoint.
    pub endpoint: SocketAddr,

    /// The type of this endpoint.
    pub ty: EndpointType,
}

/// Distinguishes different sources of [`MapRequest::endpoints`] values.
#[derive(
    Debug, Copy, Clone, PartialEq, Eq, serde_repr::Serialize_repr, serde_repr::Deserialize_repr,
)]
#[repr(isize)]
pub enum EndpointType {
    /// Unknown endpoint type.
    Unknown = 0,

    /// Endpoint is a LAN address.
    Local = 1,

    /// Endpoint is a STUN address.
    Stun = 2,

    /// Endpoint is a router port-mapping.
    PortMapped = 3,

    /// Hard NAT: STUNed IPv4 with local fixed port.
    Stun4LocalPort = 4,

    /// Explicitly configured (routing to be done by client).
    ExplicitConf = 5,
}

mod endpoint_serde {
    use core::net::SocketAddr;

    use serde::{Deserialize, Serialize};

    use super::*;

    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct EndpointSerde {
        pub endpoints: Vec<SocketAddr>,
        pub endpoint_types: Vec<EndpointType>,
    }

    pub fn deserialize<'de, D>(de: D) -> Result<Vec<Endpoint>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let result = EndpointSerde::deserialize(de)?;

        let eps = result
            .endpoints
            .into_iter()
            .zip(result.endpoint_types)
            .map(|(endpoint, ty)| Endpoint { endpoint, ty })
            .collect();

        Ok(eps)
    }

    pub fn serialize<S>(t: &[Endpoint], s: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let tys = t.iter().map(|x| x.ty).collect();
        let addrs = t.iter().map(|x| x.endpoint).collect();

        EndpointSerde {
            endpoint_types: tys,
            endpoints: addrs,
        }
        .serialize(s)
    }
}

/// The response to a [`MapRequest`]. It describes the state of the local Tailscale node, the peer
/// nodes in the Tailnet, the DNS configuration, the packet filter, and more. A [`MapRequest`],
/// depending on its parameters, may result in the control plane coordination server sending 0, 1,
/// or a stream of multiple [`MapResponse`] values.
///
/// When a node sends a [`MapRequest`] to the control server with the [`MapRequest::stream`] flag
/// set to `true`, the server will respond with a stream of [`MapResponse`]s. The long-lived HTTP
/// transaction delivering the stream is called a "map poll". In a map poll, the first
/// [`MapResponse`] will be complete; subsequent [`MapResponse`]s will be incremental updates with
/// only changed information.
///
/// In general, fields omitted in the [`MapResponse`] JSON (or `None` in the deserialized struct
/// instance) indicate the field's value is unchanged from the previous value. However, several
/// older slice-like fields have different semantics; this is noted in the doc comments for the
/// relevant fields. For background, see the [doc comment for `MapResponse`] in the Go client.
///
/// [doc comment for MapResponse]: <https://github.com/tailscale/tailscale/blob/e2233b794247bf20d022d0ebefa99ad39bbad591/tailcfg/tailcfg.go#L1927-L1936>
///
/// The struct-level `#[serde_with::apply]` block, with the attributes on single fields, gives each
/// field the decoder that takes what Go takes for it, `null` and escaped text included (see
/// [`crate::util`]). A field Go would decode and this struct would not costs the whole response. In
/// an `Option` field `null` and absence stay `None`, "unchanged from the prior poll".
#[serde_with::apply(
    Cow<'a, str> => #[serde(borrow, deserialize_with = "crate::util::text")],
    Option<Cow<'a, str>> => #[serde(borrow, deserialize_with = "crate::util::text_option")],
    Option<Vec<Node<'a>>> => #[serde(borrow, deserialize_with = "crate::util::without_nulls_option")],
    BTreeMap<NodeId, bool> => #[serde(deserialize_with = "crate::util::null_values_to_default")],
)]
#[derive(Default, Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MapResponse<'a> {
    /// Optionally specifies a unique opaque handle for this stateful [`MapResponse`] session.
    /// Servers may choose not to send it, and it's only sent on the first [`MapResponse`] in a
    /// stream. The client can determine whether it's reattaching to a prior stream by seeing
    /// whether this value matches the requested [`MapResponse::map_session_handle`].
    pub map_session_handle: Cow<'a, str>,
    /// Sequence number within a named map session (a response where the first message contains a
    /// [`MapResponse::map_session_handle`]). The sequence number may be omitted on responses that
    /// don't change the state of the stream, such as KeepAlive or certain types of PingRequests.
    /// This is the value to be sent in [`MapRequest::map_session_seq`] to resume after this
    /// message.
    #[serde(deserialize_with = "crate::util::null_to_default")]
    pub seq: i64,
    /// If set, represents an empty message just to keep the connection alive. When `true`, all
    /// other fields except [`MapResponse::ping_request`], [`MapResponse::control_time`], and
    /// [`MapResponse::pop_browser_url`] are ignored.
    pub keep_alive: Option<bool>,
    /// If non-`None`, a request to the client to prove it's still there by sending an HTTP
    /// request to the provided URL. No auth headers are necessary. [`MapResponse::ping_request`]
    /// may be sent on any [`MapResponse`] (ones with [`MapResponse::keep_alive`] set to either
    /// `true` or `false`).
    ///
    /// `None` too for a request whose URL is empty or no URL: Go reports such a request and does
    /// nothing with it (`control/controlclient/direct.go`, `answerPing`).
    #[serde(deserialize_with = "crate::ping::deserialize_answerable")]
    pub ping_request: Option<PingRequest>,
    /// If non-`None`, a URL for the client to open to complete an action. The client should
    /// debounce identical URLs and only open it once for the same URL.
    ///
    /// A `Cow` because a URL legitimately carries `&` in its query string, which Go's `json.Marshal`
    /// escapes to `&` by default — a borrowed `&str` cannot decode that escaped form and would
    /// fail the whole `MapResponse` decode.
    ///
    /// Wire key `PopBrowserURL` (Go's `URL` acronym), not the `PascalCase` default `PopBrowserUrl`.
    #[serde(rename = "PopBrowserURL")]
    pub pop_browser_url: Option<Cow<'a, str>>,

    /// Describes the Tailscale node making the map request (ie, the "self" node). Starting with
    /// capability version 18, a value of `None` means unchanged.
    pub node: Option<Node<'a>>,

    /// Describes the set of available DERP regions and servers. If `None`, the set of servers is
    /// unchanged from the last set sent from the control plane to this client.
    #[serde(rename = "DERPMap")]
    pub derp_map: Option<DerpMap<'a>>,

    /// The complete list of peer Tailscale nodes in the same Tailnet as this node. This field will
    /// always be populated in the first [`MapResponse`] in a long-polled stream sent to this node.
    /// Subsequent [`MapResponse`]s in the stream will usually provide delta-encoded updates on
    /// nodes that have been added, removed, or changed since the previous [`MapResponse`] via the
    /// [`MapResponse::peers_changed`] and [`MapResponse::peers_removed`] fields.
    ///
    /// If this field is populated, it takes precedence over the other two fields; in other words,
    /// if [`MapResponse::peers`] is populated, you must ignore both the
    /// [`MapResponse::peers_changed`] and [`MapResponse::peers_removed`] fields and use only the
    /// values in this field.
    ///
    /// This list will always be sorted by [`Node::id`] in ascending order.
    pub peers: Option<Vec<Node<'a>>>,
    /// The Tailscale nodes in the Tailnet that have changed or been added since the last
    /// [`MapResponse`] sent to this node. Do not use this field if [`MapResponse::peers`] is
    /// populated.
    ///
    /// This list will always be sorted by [`Node::id`] in ascending order.
    pub peers_changed: Option<Vec<Node<'a>>>,
    /// IDs of Tailscale nodes that are no longer in the peer list for the Tailnet.
    #[serde(deserialize_with = "crate::util::null_elements_to_default_option")]
    pub peers_removed: Option<Vec<NodeId>>,

    /// If present, the indicated nodes have changed.
    ///
    /// This is a lighter version of `peers_changed` that only supports certain types of
    /// updates.
    ///
    /// These are applied after `peers*`, but in practice, the control server should only
    /// send these on their own, without the `peers*` fields also set.
    #[serde(borrow, deserialize_with = "crate::util::null_to_default")]
    pub peers_changed_patch: Vec<Option<PeerChange<'a>>>,

    /// How to update peers' [`last_seen`][crate::Node::last_seen] times (Go `PeerSeenChange`).
    ///
    /// This is the SOLE driver of `last_seen`, and it never touches `online`: `true` ⇒ set
    /// `last_seen` to now; `false` ⇒ clear `last_seen` (its value is unknown), NOT "mark offline".
    /// A peer's online state is driven exclusively by [`online_change`](Self::online_change) —
    /// conflating the two wrongly reports a peer offline merely because its last-seen is unknown.
    pub peer_seen_change: BTreeMap<NodeId, bool>,

    /// Updates to peers' [`online`][crate::Node::online] states.
    pub online_change: BTreeMap<NodeId, bool>,

    /// The DNS settings for the client to use.
    ///
    /// A `None` value means no change.
    #[serde(borrow, rename = "DNSConfig")]
    pub dns_config: Option<DnsConfig<'a>>,

    /// The name of the network that this node is in. It's either of the form:
    /// - "example.com" (for user foo@example.com, for multi-user networks)
    /// - "foo@gmail.com" (for siloed users on shared email providers)
    ///
    /// Do not depend on the exact format of this field; more forms will be added in the future. If
    /// empty, the value is unchanged. A `null` reads as empty, as Go's `encoding/json` leaves a
    /// string at its zero value for `null`.
    pub domain: Cow<'a, str>,

    /// Indicates whether this node's tailnet has requested that info about services be included in
    /// [`Node::host_info`]. If `None`, the most recent non-empty MapResponse value in the HTTP
    /// response stream is used.
    pub collect_services: Option<bool>,

    /// `packet_filter` are the firewall rules.
    ///
    /// For [`MapRequest::version`] >= 6, a `None` value means the most
    /// previously streamed non-`None` [`MapResponse::packet_filter`] within
    /// the same HTTP response. A present (`Some`) but empty list always means
    /// no `packet_filter` (that is, to block everything).
    ///
    /// See [`packet_filters`][MapResponse::packet_filters] for the newer way to send
    /// `packet_filter` updates.
    #[serde(
        borrow,
        deserialize_with = "ts_packetfilter_serde::deserialize_unnamed"
    )]
    pub packet_filter: Option<ts_packetfilter_serde::Ruleset<'a>>,

    /// `packet_filters` encodes incremental packet filter updates to the client
    /// without having to send the entire packet filter on any changes as
    /// required by the older `packet_filter` (singular) field above. The map keys
    /// are server-assigned arbitrary strings. The map values are the new rules
    /// for that key, or nil to delete it. The client then concatenates all the
    /// rules together to generate the final packet filter. Because the
    /// [`FilterRule`][ts_packetfilter_serde::FilterRule]s can only match or not match, the
    /// ordering of filter rules doesn't matter.
    ///
    /// If the server sends a non-nil [`packet_filter`][MapResponse::packet_filter]
    /// (above), that is equivalent to a named packet filter with the key "base". It is
    /// valid for the server to send both `packet_filter` and `packet_filters` in the same
    /// MapResponse or alternate between them within a session. `packet_filter` is applied
    /// first (if set), and then `packet_filters`.
    ///
    /// As a special case, the map key "*" with a value of `None` means to clear all
    /// prior named packet filters (including any implicit "base") before
    /// processing the other map entries.
    #[serde(borrow, deserialize_with = "ts_packetfilter_serde::deserialize_named")]
    pub packet_filters: ts_packetfilter_serde::Map<'a>,

    // --------------------------------------------------------------------------------------------
    /// The [`UserProfile`]s associated with Tailscale nodes in the Tailnet. As of
    /// [`CapabilityVersion::V5`], contains only new or updated profiles.
    #[serde(borrow, deserialize_with = "crate::util::without_nulls")]
    pub user_profiles: Vec<UserProfile<'a>>,

    // --------------------------------------------------------------------------------------------
    /// Sets the health state of the node from the control plane's perspective (Go capver 24).
    ///
    /// In Go, a `nil` slice means "no change from the previous `MapResponse`", a non-`nil`
    /// zero-length slice restores health to good (no known problems), and a non-empty slice is the
    /// list of problems the control plane sees. Either this or
    /// [`display_messages`][MapResponse::display_messages] is set, but not both.
    ///
    /// `None` for a `null` or absent value (Go's `nil`, "no change"); `Some` of an empty list
    /// restores health to good.
    #[serde(borrow, deserialize_with = "crate::util::texts_option")]
    pub health: Option<Vec<Cow<'a, str>>>,

    /// Structured health/display messages from the control plane (Go capver 117).
    ///
    /// The map keys are opaque `DisplayMessageID` strings; a value of `None` (Go `nil`, JSON
    /// `null`) deletes that id. Go treats a populated map as a PATCH: new entries are added, `null`
    /// values delete, and existing entries with new values are updated. As a special case, the key
    /// `"*"` with a `None` value clears all prior display messages before the other entries are
    /// processed. A `nil`/absent map (and, in Go, an empty map) means no change.
    ///
    /// Either this or [`health`][MapResponse::health] is set, but not both.
    ///
    /// This type only decodes the map.
    /// The netmap fold in `ts_control` applies the patch, the `"*"` clear and the `null` delete.
    #[serde(borrow, deserialize_with = "crate::util::text_map")]
    pub display_messages: BTreeMap<Cow<'a, str>, Option<DisplayMessage<'a>>>,

    /// If non-`None`, updates the SSH policy for how incoming SSH connections should be handled.
    /// A `None` value means no change from the previous value.
    #[serde(default, rename = "SSHPolicy")]
    pub ssh_policy: Option<SSHPolicy<'a>>,

    // --------------------------------------------------------------------------------------------
    /// The current timestamp according to the control server; otherwise, `None`.
    #[serde(deserialize_with = "crate::hwattest::go_time::deserialize_pointer")]
    pub control_time: Option<DateTime<Utc>>,

    /// Encodes the control plane's view of Tailnet Key Authority (TKA) state.
    ///
    /// If populated for an initial [`MapResponse`] (not a delta update), the control plane
    /// believes TKA should be enabled for this node. If `None` in an initial [`MapResponse`], the
    /// control plane believes TKA should be disabled for this node.
    ///
    /// If `None` in subsequent [`MapResponse`] updates in a long-polling map stream (i.e., delta
    /// updates), there are no changes to TKA state since the previous value.
    #[serde(rename = "TKAInfo")]
    pub tka_info: Option<TkaInfo<'a>>,

    /// If populated, the per-tailnet log ID to be used when writing data plane audit logs.
    #[serde(rename = "DomainDataPlaneAuditLogID")]
    pub domain_data_plane_audit_log_id: Option<Cow<'a, str>>,

    /// Deprecated. If populated, contains debug settings from the control server that this
    /// Tailscale node should set.
    #[deprecated = "use Node::capabilities or c2n requests instead"]
    pub debug: Option<Debug>,

    /// If populated, tells this Tailscale node how to connect to the control server. If `None`,
    /// the node should use DNS to look up the IP address of the control server.
    ///
    /// Used to maintain connection if the node's network state changes after the initial
    /// connection, or if the control server pushes other changes to the node (such as DNS config
    /// updates) that break connectivity.
    pub control_dial_plan: Option<ControlDialPlan<'a>>,

    /// If populated, describes the latest Tailscale version that's available for download for this
    /// node's platform and package type. If `None`, the latest version hasn't changed since the
    /// previous value.
    pub client_version: Option<ClientVersion<'a>>,

    /// The default node auto-update setting for this tailnet. The node is free to opt-in or out
    /// locally regardless of this value. This value is only used on first [`MapResponse`] from
    /// control; the auto-update setting doesn't change if the tailnet admin flips the default
    /// after the node registered.
    pub default_auto_update: Option<bool>,
}

/// A structured health/display message pushed by the control plane (Go `tailcfg.DisplayMessage`,
/// capver 117), surfaced to the user as a warning/notice about node or tailnet state.
///
/// `#[serde(default)]` makes every field optional (Go marshals `Title`/`Text`/`Severity` with no
/// `omitempty`, but a tolerant decode shouldn't fail on a sparse message), and there is
/// deliberately no `deny_unknown_fields`: Go adds fields to this struct over time, and an unknown
/// field must not fail the whole netmap decode.
#[serde_with::apply(
    bool => #[serde(deserialize_with = "crate::util::null_to_default")],
    Cow<'a, str> => #[serde(borrow, deserialize_with = "crate::util::text")],
)]
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DisplayMessage<'a> {
    /// Short, human-readable title summarizing the message.
    ///
    /// `Cow` because admin/control-authored prose can contain a JSON escape (a literal `"`, `\`, or
    /// — since Go's `json.Marshal` escapes `&`/`<`/`>` by default — an `&`); a borrowed `&str`
    /// cannot decode an escaped string and would fail the whole `MapResponse` decode.
    pub title: Cow<'a, str>,
    /// Longer, human-readable body text describing the message. `Cow` for the same escape-tolerance
    /// reason as [`title`][Self::title] (and body prose is the most likely to contain a newline).
    pub text: Cow<'a, str>,
    /// Severity of the message. Go's `DisplayMessageSeverity` is a string with known values
    /// `"high"`, `"medium"`, and `"low"`; this is kept as an open `Cow<'a, str>` (rather than a
    /// closed enum) so an unrecognized future severity decodes rather than failing the netmap.
    pub severity: Cow<'a, str>,
    /// Whether the condition this message describes impacts the node's connectivity.
    pub impacts_connectivity: bool,
    /// Optional primary call-to-action (e.g. a "learn more"/"fix it" link) for this message.
    #[serde(borrow)]
    pub primary_action: Option<DisplayMessageAction<'a>>,
}

/// A call-to-action attached to a [`DisplayMessage`] (Go `tailcfg.DisplayMessageAction`): a label
/// and a URL the client may surface as a button/link.
#[serde_with::apply(
    Cow<'a, str> => #[serde(borrow, deserialize_with = "crate::util::text")],
)]
#[derive(Default, Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DisplayMessageAction<'a> {
    /// The URL to open when the user activates the action. `Cow` because a URL's query string
    /// carries `&` (which Go's `json.Marshal` escapes to `&`), which a borrowed `&str` cannot
    /// decode.
    #[serde(rename = "URL")]
    pub url: Cow<'a, str>,
    /// The human-readable label for the action (e.g. button text). `Cow` for escape tolerance.
    pub label: Cow<'a, str>,
}

/// An update to a node.
#[derive(Default, Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PeerChange<'a> {
    /// The ID of the node being mutated.
    ///
    /// If not known in the current netmap, this change should be ignored.
    #[serde(rename = "NodeID", deserialize_with = "crate::util::null_to_default")]
    pub node_id: NodeId,

    /// If present, the node's home derp region is updated to the new value. A wire `0` or `null`
    /// is `None` ("no change"), as Go applies `pc.DERPRegion` only `if pc.DERPRegion != 0`.
    #[serde(
        rename = "DERPRegion",
        deserialize_with = "crate::util::derp_region_id"
    )]
    pub derp_region: Option<DerpRegionId>,

    /// If present (non-zero), the node's capability version is the new value. A wire `Cap` of `0`
    /// (or `null`) deserializes to `None` ("no change") via `cap_version`, matching Go's
    /// `if pc.Cap != 0` guard (`control/controlclient/map.go`); without it a `0` would clobber the
    /// peer's real capability version. Every nonzero value is applied verbatim, as in Go. Mirrors
    /// the `DERPRegion` zero-is-absent treatment above.
    #[serde(deserialize_with = "crate::util::cap_version")]
    pub cap: Option<CapabilityVersion>,

    /// If present, the node's capability map has changed.
    #[serde(borrow, deserialize_with = "ts_nodecapability::deserialize_map")]
    pub cap_map: Option<ts_nodecapability::Map<'a>>,

    /// If present, the node's UDP endpoints have changed to the new value.
    #[serde(deserialize_with = "crate::util::addr_ports_option")]
    pub endpoints: Option<Vec<SocketAddr>>,

    /// If present, the node's wireguard public key has changed.
    pub key: Option<NodePublicKey>,

    /// If present, the signature of the node's wireguard public key has changed. As Go applies it
    /// `if pc.KeySignature != nil` (`map.go:660`), `null` or an absent field is `None` (no change)
    /// while `""` and `[]` are `Some` of an empty signature (cleared). Decoded as
    /// [`Node::key_signature`](crate::Node::key_signature) is.
    #[serde(deserialize_with = "crate::hwattest::go_bytes::deserialize_option")]
    pub key_signature: Option<MarshaledSignature>,

    /// If present, the node's disco key has changed.
    pub disco_key: Option<DiscoPublicKey>,
    /// If present, the node's online status changed.
    pub online: Option<bool>,
    /// If present, the node's last seen time changed.
    #[serde(deserialize_with = "crate::hwattest::go_time::deserialize_pointer")]
    pub last_seen: Option<DateTime<Utc>>,

    /// If present, the node's key expiry has changed to the new value.
    #[serde(deserialize_with = "crate::hwattest::go_time::deserialize_pointer")]
    pub key_expiry: Option<DateTime<Utc>>,
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn endpoint() {
        const TEST: &str = r#"{
            "Version": 130,
            
            "Compress": "",
            "KeepAlive": false,
            "Stream": false,
            "ReadOnly": false,
            "OmitPeers": false,
            "DebugFlags": [],
            "ConnectionHandleForTest": "",
            "NodeKey": "nodekey:0000000000000000000000000000000000000000000000000000000000000000",
            "DiscoKey": "discokey:0000000000000000000000000000000000000000000000000000000000000000",
            "MapSessionHandle": "",
            "MapSessionSeq": 0,
            "TKAHead": "",
            
            "Endpoints": [
                "1.2.3.4:80"
            ],
            "EndpointTypes": [
                1
            ]
        }"#;

        let req = serde_json::from_str::<MapRequest>(TEST).unwrap();

        assert_eq!(
            req.endpoints,
            &[Endpoint {
                endpoint: "1.2.3.4:80".parse().unwrap(),
                ty: EndpointType::Local,
            }]
        );

        let serialized = serde_json::to_string_pretty(&req).unwrap();
        std::println!("{serialized}");
    }

    #[test]
    fn ssh_policy_present() {
        const TEST: &str = r#"{
            "Seq": 1,
            "SSHPolicy": {
                "rules": [
                    {
                        "principals": [{ "any": true }],
                        "sshUsers": { "*": "=" },
                        "action": { "accept": true }
                    }
                ]
            }
        }"#;

        let resp = serde_json::from_str::<MapResponse>(TEST).unwrap();
        let policy = resp.ssh_policy.expect("ssh_policy should be Some");
        assert_eq!(policy.rules.len(), 1);
        assert!(policy.rules[0].principals[0].any);
        assert!(policy.rules[0].action.as_ref().unwrap().accept);
    }

    #[test]
    fn ssh_policy_absent() {
        const TEST: &str = r#"{ "Seq": 1 }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST).unwrap();
        assert!(resp.ssh_policy.is_none());
    }

    /// Go marshals empty slices/maps as JSON `null` for omitempty fields, so a control plane (esp.
    /// an IPv6-off Headscale) sends `null` for array/map fields the client modeled as required
    /// sequences. This used to fail the netmap decode with `invalid type: null, expected a
    /// sequence`. A `MapResponse` (and its nested peer `Node` + `DNSConfig`) with `null` everywhere
    /// a sequence/map is expected must now deserialize, treating `null` as the empty container.
    #[test]
    fn null_sequences_decode_as_empty() {
        const TEST: &str = r#"{
            "Seq": 1,
            "PeersChangedPatch": null,
            "PeerSeenChange": null,
            "OnlineChange": null,
            "PacketFilters": null,
            "UserProfiles": null,
            "Peers": [
                {
                    "ID": 2,
                    "StableID": "n2",
                    "Name": "peer.tail.ts.net.",
                    "User": 1,
                    "Addresses": ["100.64.0.2/32"],
                    "AllowedIPs": null,
                    "Endpoints": null,
                    "PrimaryRoutes": null,
                    "Capabilities": null,
                    "CapMap": null,
                    "Tags": null,
                    "ExitNodeDNSResolvers": null,
                    "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000000"
                }
            ],
            "DNSConfig": {
                "Resolvers": [
                    { "Addr": "1.1.1.1", "BootstrapResolution": null }
                ],
                "Routes": null,
                "FallbackResolvers": null,
                "Domains": null,
                "Nameservers": null,
                "CertDomains": null,
                "ExtraRecords": null,
                "ExitNodeFilteredSet": null
            }
        }"#;

        let resp = serde_json::from_str::<MapResponse>(TEST)
            .expect("MapResponse with null sequences must decode");
        let peers = resp.peers.expect("peers present");
        assert_eq!(peers.len(), 1);
        let peer = &peers[0];
        // Every null array on the peer Node decoded as empty (not a parse error).
        assert!(peer.endpoints.is_empty());
        assert!(peer.primary_routes.is_empty());
        assert!(peer.exit_node_dns_resolvers.is_empty());
        assert_eq!(peer.addresses.len(), 1);
        // MapResponse-level null containers are empty too.
        assert!(resp.peers_changed_patch.is_empty());
        assert!(resp.peer_seen_change.is_empty());
        assert!(resp.user_profiles.is_empty());
        // DNSConfig null arrays decoded as empty.
        let dns = resp.dns_config.expect("dns_config present");
        assert!(dns.search_domains.is_empty());
        assert!(dns.extra_records.is_empty());
        // A present resolver whose `BootstrapResolution` is `null` decodes with an empty list
        // (Resolver carries its own apply block) rather than failing the whole netmap decode.
        assert_eq!(dns.resolvers.len(), 1);
        let resolver = dns.resolvers[0].as_ref().expect("resolver present");
        assert!(resolver.bootstrap_resolution.is_empty());
    }

    /// A packet filter entry Go's `parseIPSet` refuses (here a CIDR with host bits set) costs that
    /// entry only. Go skips it and keeps the rest (`wgengine/filter/tailcfg.go:62-94`); failing the
    /// decode here would reject the whole frame and restart the map poll on every netmap.
    #[test]
    fn bad_packet_filter_entry_keeps_the_frame() {
        const TEST: &str = r#"{
            "Seq": 1,
            "PacketFilter": [
                {
                    "SrcIPs": ["10.0.0.1/8", "100.64.0.1"],
                    "DstPorts": [
                        { "IP": "10.0.0.1/8", "Ports": { "First": 22, "Last": 22 } },
                        { "IP": "*", "Ports": { "First": 80, "Last": 80 } }
                    ]
                }
            ],
            "PacketFilters": {
                "acl": [
                    { "SrcIPs": ["*foo"], "DstPorts": [{ "IP": "*", "Ports": { "First": 0, "Last": 65535 } }] },
                    { "SrcIPs": ["100.64.0.0/10"], "IPProto": [6], "DstPorts": [{ "IP": "100.64.0.2", "Ports": { "First": 443, "Last": 443 } }] }
                ]
            }
        }"#;

        let resp = serde_json::from_str::<MapResponse>(TEST).expect("frame must decode");
        let base = resp.packet_filter.expect("PacketFilter present");
        assert_eq!(base.len(), 1);
        let base = base[0].as_network().unwrap();
        assert_eq!(base.src_ips.len(), 1);
        assert_eq!(base.dst_ports.len(), 1);

        let acl = resp.packet_filters["acl"].as_ref().expect("chunk present");
        assert_eq!(acl.len(), 2);
        assert!(acl[0].as_network().unwrap().src_ips.is_empty());
        assert_eq!(acl[1].as_network().unwrap().src_ips.len(), 1);
    }

    /// `MapResponse.Health` (Go capver 24) must decode into the `health` vec. Control sends this as
    /// a JSON array of strings; previously the field didn't exist and the warnings were dropped.
    #[test]
    fn health_decodes() {
        const TEST: &str = r#"{
            "Seq": 1,
            "Health": ["control says hello", "second warning"]
        }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST).expect("must decode");
        assert_eq!(
            resp.health.as_deref(),
            Some(&["control says hello".into(), "second warning".into()][..])
        );
    }

    /// `MapResponse.DisplayMessages` (Go capver 117) must decode into the typed map without error,
    /// retaining the typed `DisplayMessage` values, the `null`-valued delete sentinel, and the
    /// `"*"` clear-all key.
    #[test]
    fn display_messages_decode() {
        const TEST: &str = r#"{
            "Seq": 1,
            "DisplayMessages": {
                "warning-id": {
                    "Title": "Update available",
                    "Text": "A new version is available.",
                    "Severity": "high",
                    "ImpactsConnectivity": true,
                    "PrimaryAction": {
                        "URL": "https://example.com/update",
                        "Label": "Update now"
                    }
                },
                "stale-id": null,
                "*": null
            }
        }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST).expect("must decode");
        assert_eq!(resp.display_messages.len(), 3);

        // The typed message is retained with all fields.
        let msg = resp
            .display_messages
            .get("warning-id")
            .expect("warning-id present")
            .as_ref()
            .expect("warning-id has a message body");
        assert_eq!(msg.title, "Update available");
        assert_eq!(msg.text, "A new version is available.");
        assert_eq!(msg.severity, "high");
        assert!(msg.impacts_connectivity);
        let action = msg.primary_action.as_ref().expect("primary action present");
        assert_eq!(action.url, "https://example.com/update");
        assert_eq!(action.label, "Update now");

        // The `null` value (Go's `nil` *DisplayMessage`) is the delete sentinel and decodes to
        // `None`, not an error.
        assert!(
            resp.display_messages
                .get("stale-id")
                .expect("present")
                .is_none()
        );
        // The `"*"` clear-all key is carried (its patch semantics are applied downstream later).
        assert!(resp.display_messages.contains_key("*"));
        assert!(resp.display_messages.get("*").expect("present").is_none());
    }

    /// A sparse `DisplayMessage` (only some fields) and one carrying an unknown field must both
    /// decode — Go marshals `Title`/`Text`/`Severity` unconditionally but adds fields over time, so
    /// the struct is `default` + has no `deny_unknown_fields`.
    #[test]
    fn display_message_tolerant_of_sparse_and_unknown_fields() {
        const TEST: &str = r#"{
            "Seq": 1,
            "DisplayMessages": {
                "sparse": { "Title": "Just a title" },
                "future": {
                    "Title": "t",
                    "Text": "x",
                    "Severity": "low",
                    "SomeFutureFieldGoAdded": { "nested": true }
                }
            }
        }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST).expect("must decode");
        let sparse = resp
            .display_messages
            .get("sparse")
            .expect("sparse present")
            .as_ref()
            .expect("has body");
        assert_eq!(sparse.title, "Just a title");
        assert_eq!(sparse.text, "");
        assert!(sparse.primary_action.is_none());

        let future = resp
            .display_messages
            .get("future")
            .expect("future present")
            .as_ref()
            .expect("has body");
        assert_eq!(future.severity, "low");
    }

    /// A `DisplayMessage` whose admin-authored `Title`/`Text` and the action `URL`/`Label` contain
    /// JSON escapes must decode (the fields are `Cow<'a, str>`). A borrowed `&str` could not decode
    /// the escaped form and would fail the whole `MapResponse` decode, dropping the netmap. Covers
    /// the Go-default HTML escaping (`&`→`&`) in the URL query string, plus `\n`/`\"`/`\\` in the
    /// body prose.
    #[test]
    fn display_message_with_escapes_decodes() {
        const TEST: &str = r#"{
            "Seq": 1,
            "DisplayMessages": {
                "warn": {
                    "Title": "Update \"now\"",
                    "Text": "Line1\nLine2: A & B \\ C",
                    "Severity": "high",
                    "PrimaryAction": {
                        "URL": "https://example.com/fix?a=1&b=2",
                        "Label": "Fix & continue"
                    }
                }
            }
        }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST)
            .expect("DisplayMessage with escaped text/url must decode");
        let msg = resp
            .display_messages
            .get("warn")
            .expect("present")
            .as_ref()
            .expect("has body");
        assert_eq!(msg.title, r#"Update "now""#);
        assert_eq!(msg.text, "Line1\nLine2: A & B \\ C");
        let action = msg.primary_action.as_ref().expect("action present");
        assert_eq!(action.url, "https://example.com/fix?a=1&b=2");
        assert_eq!(action.label, "Fix & continue");
    }

    /// `null` `Health` decodes as Go's `nil` (no change) and `null` `DisplayMessages` as empty, not
    /// as a parse error; an empty `Health` is a present, empty list.
    #[test]
    fn health_and_display_messages_null_decode_as_empty() {
        const TEST: &str = r#"{
            "Seq": 1,
            "Health": null,
            "DisplayMessages": null
        }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST).expect("null must decode as empty");
        assert!(resp.health.is_none());
        assert!(resp.display_messages.is_empty());
        let empty = serde_json::from_str::<MapResponse>(r#"{"Health": []}"#).unwrap();
        assert_eq!(empty.health.as_deref(), Some(&[][..]));
    }

    /// `MapResponse::domain` is admin/tenant-authored text typed `Cow<'a, str>` so it tolerates JSON
    /// escapes. A bare `&'a str` cannot zero-copy-borrow a string serde must unescape and fails the
    /// WHOLE `MapResponse` decode (`invalid type: string "...", expected a borrowed string`) — which
    /// silently drops the netmap. With `Cow`, serde owns the unescaped value and the decode succeeds.
    #[test]
    fn domain_with_escape_sequence_decodes() {
        const TEST: &str = r#"{ "Seq": 1, "Domain": "ex\n\"a\\mple.com" }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST)
            .expect("MapResponse with an escaped Domain must decode");
        assert_eq!(resp.domain, "ex\n\"a\\mple.com");
    }

    /// The no-escape fast path still decodes (and borrows zero-copy, though that is not observable
    /// from outside): a plain `Domain` yields its value unchanged.
    #[test]
    fn domain_without_escape_decodes() {
        const TEST: &str = r#"{ "Seq": 1, "Domain": "example.com" }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST)
            .expect("MapResponse with a plain Domain must decode");
        assert_eq!(resp.domain, "example.com");
    }

    /// A single peer whose `Node::name` carries a JSON escape must NOT drop the whole netmap.
    /// `Node::name` is `Cow<'a, str>`, so an escaped peer name (here `ho\nst`, i.e. a control name
    /// arriving with a newline) is owned-and-unescaped by serde rather than failing the peer's
    /// `Node` decode. Before the `Cow` conversion a bare `&'a str` failed that decode with `invalid
    /// type: string "...", expected a borrowed string`, which bubbled up and silently dropped the
    /// ENTIRE `MapResponse` (and thus every peer) from the netmap. This proves one escaped name no
    /// longer poisons the whole map. The peer `Node` shape mirrors `null_sequences_decode_as_empty`.
    #[test]
    fn peer_name_with_escape_does_not_drop_netmap() {
        const TEST: &str = r#"{
            "Seq": 1,
            "Peers": [
                {
                    "ID": 2,
                    "StableID": "n2",
                    "Name": "ho\nst.tail.ts.net.",
                    "User": 1,
                    "Addresses": ["100.64.0.2/32"],
                    "AllowedIPs": null,
                    "Endpoints": null,
                    "PrimaryRoutes": null,
                    "Capabilities": null,
                    "CapMap": null,
                    "Tags": null,
                    "ExitNodeDNSResolvers": null,
                    "Key": "nodekey:0000000000000000000000000000000000000000000000000000000000000000"
                }
            ]
        }"#;
        let resp = serde_json::from_str::<MapResponse>(TEST)
            .expect("MapResponse with an escaped peer Name must decode (not drop the netmap)");
        let peers = resp
            .peers
            .expect("peers present — the escaped name must not drop the netmap");
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].name, "ho\nst.tail.ts.net.");
    }

    /// `PeerChange.Cap` must follow Go's `if pc.Cap != 0` semantics: a wire `Cap` of `0` means "no
    /// change" and MUST decode to `None`, not `Some(CapabilityVersion(0))` — otherwise it would
    /// clobber the peer's real capability version. A non-zero `Cap` decodes to that version, and an
    /// absent `Cap` is `None`. Mirrors the established `DERPRegion` zero-is-absent treatment.
    #[test]
    fn peer_change_cap_zero_is_no_change() {
        // Cap: 0 ⇒ None (the bug this guards: 0 used to decode as Some(0) and clobber the version).
        let zero = serde_json::from_str::<PeerChange>(r#"{ "NodeID": 1, "Cap": 0 }"#)
            .expect("PeerChange with Cap:0 must decode");
        assert_eq!(zero.cap, None, "Cap:0 must be treated as no-change (None)");

        // A defined non-zero Cap decodes to that version.
        let some = serde_json::from_str::<PeerChange>(r#"{ "NodeID": 1, "Cap": 90 }"#)
            .expect("PeerChange with Cap:90 must decode");
        assert_eq!(some.cap, ts_capabilityversion::CapabilityVersion::new(90));

        // Absent Cap is None (container `default`).
        let absent = serde_json::from_str::<PeerChange>(r#"{ "NodeID": 1 }"#)
            .expect("PeerChange without Cap must decode");
        assert_eq!(absent.cap, None);

        // A null Cap is Go's zero value, so it is also no change, and it must not fail the
        // decode of the whole patch.
        let null = serde_json::from_str::<PeerChange>(r#"{ "NodeID": 1, "Cap": null }"#)
            .expect("PeerChange with Cap:null must decode");
        assert_eq!(null.cap, None);
    }

    /// `PeerChange.DERPRegion` follows the same zero rule as `Cap` (Go `if pc.DERPRegion != 0`,
    /// `control/controlclient/map.go`): `0`, `null` and an absent value are "no change", and a
    /// `null` must not fail the decode of the whole patch.
    #[test]
    fn peer_change_derp_region_zero_or_null_is_no_change() {
        for json in [
            r#"{ "NodeID": 1, "DERPRegion": 0 }"#,
            r#"{ "NodeID": 1, "DERPRegion": null }"#,
            r#"{ "NodeID": 1 }"#,
        ] {
            let change = serde_json::from_str::<PeerChange>(json).expect("PeerChange must decode");
            assert_eq!(change.derp_region, None, "{json}");
        }
        let set = serde_json::from_str::<PeerChange>(r#"{ "NodeID": 1, "DERPRegion": 7 }"#)
            .expect("PeerChange must decode");
        assert_eq!(set.derp_region.map(u32::from), Some(7));
    }

    /// Go applies every nonzero `PeerChange.Cap` (`if pc.Cap != 0`), including the versions
    /// `CapabilityVersion::new` rejects as undefined (1, 2, 35). A patch lowering a peer to one of
    /// them must lower it, not read as "no change" and leave the old (possibly higher) version.
    #[test]
    fn peer_change_cap_applies_every_nonzero_value() {
        for v in [1u16, 2, 35, 121, 152, u16::MAX] {
            let json = alloc::format!(r#"{{ "NodeID": 1, "Cap": {v} }}"#);
            let change = serde_json::from_str::<PeerChange>(&json).expect("PeerChange must decode");
            assert_eq!(
                change.cap.map(u16::from),
                Some(v),
                "Cap {v} must be applied"
            );
        }
        // Go's version is an `int`. This client holds the nearest version it can.
        for (v, held) in [(-1i64, 1u16), (i64::from(u16::MAX) + 1, u16::MAX)] {
            let json = alloc::format!(r#"{{ "NodeID": 1, "Cap": {v} }}"#);
            let change = serde_json::from_str::<PeerChange>(&json).expect("PeerChange must decode");
            assert_eq!(change.cap.map(u16::from), Some(held), "Cap {v}");
        }
    }

    /// Go's `encoding/json` leaves a string at its zero value for `null`, and an empty `Domain`
    /// means "unchanged"; a `null` must not fail the whole response.
    #[test]
    fn null_domain_reads_as_empty_like_go() {
        let resp: MapResponse = serde_json::from_str(r#"{"Domain": null, "PeersRemoved": [2]}"#)
            .expect("a null Domain must not fail the response");
        assert_eq!(resp.domain, "");
        assert_eq!(resp.peers_removed, Some(alloc::vec![2]));
        let set: MapResponse = serde_json::from_str(r#"{"Domain": "example.com"}"#).unwrap();
        assert_eq!(set.domain, "example.com");
    }

    /// Both `KeySignature` fields against what Go's `encoding/json` makes of each value for a
    /// `tkatype.MarshaledSignature` (a `[]byte`; every row checked with go1.27.2's `json.Unmarshal`
    /// into `struct{ KeySignature []byte }`): `base64.StdEncoding`, which wants padding, refuses the URL
    /// alphabet and surplus padding, skips `\r` and `\n` and allows nonzero unused bits; or an
    /// array of numbers from 0 to 255, a `null` element being 0. A value Go refuses fails the
    /// decode, as it fails Go's `json.Unmarshal` of the whole `MapResponse`. A node's `null` or
    /// absent signature is empty; a patch keeps Go's nil (`null`, absent: no change, `map.go:660`)
    /// apart from an empty one (`""`, `[]`: the signature is cleared).
    #[test]
    fn key_signature_decodes_every_wire_shape_as_go() {
        let cases: &[(&str, Option<&[u8]>)] = &[
            (r#""+/8=""#, Some(&[0xfb, 0xff])),
            (r#""-_8=""#, None),
            (r#""AQID""#, Some(&[1, 2, 3])),
            (r#""AQ==""#, Some(&[1])),
            (r#""AQI""#, None),
            (r#""AQ""#, None),
            (r#""AQ=""#, None),
            (r#""AQI==""#, None),
            (r#""AQID=""#, None),
            (r#""AQ==AQ==""#, None),
            (r#""AQ\r\nID""#, Some(&[1, 2, 3])),
            (r#""A\rQID""#, Some(&[1, 2, 3])),
            (r#""AQ ID""#, None),
            (r#""AQJ=""#, Some(&[1, 2])),
            (r#""AR==""#, Some(&[1])),
            (r#""""#, Some(&[])),
            ("[1,2,3]", Some(&[1, 2, 3])),
            ("[null,255]", Some(&[0, 255])),
            ("[0]", Some(&[0])),
            ("[]", Some(&[])),
            ("[256]", None),
            ("[-1]", None),
            ("[1.5]", None),
            (r#"["1"]"#, None),
            ("{}", None),
            ("true", None),
            ("1", None),
        ];
        for (wire, want) in cases {
            let json = alloc::format!(r#"{{"KeySignature":{wire}}}"#);
            let node = serde_json::from_str::<crate::Node>(&json).map(|n| n.key_signature);
            let patch = serde_json::from_str::<PeerChange>(&json).map(|p| p.key_signature);
            match want {
                Some(bytes) => {
                    assert_eq!(node.as_deref().ok(), Some(*bytes), "Node {wire}");
                    assert_eq!(
                        patch.ok().flatten().as_deref(),
                        Some(*bytes),
                        "patch {wire}"
                    );
                }
                None => {
                    assert!(node.is_err(), "Node {wire}");
                    assert!(patch.is_err(), "patch {wire}");
                }
            }
        }

        // Go's nil: a node has no signature, a patch leaves the signature alone.
        for json in [r#"{"KeySignature":null}"#, "{}"] {
            let node = serde_json::from_str::<crate::Node>(json).unwrap();
            assert!(node.key_signature.is_empty(), "Node {json}");
            let patch = serde_json::from_str::<PeerChange>(json).unwrap();
            assert_eq!(patch.key_signature, None, "patch {json}");
        }
    }
}

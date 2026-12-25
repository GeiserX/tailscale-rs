use alloc::{borrow::Cow, string::String, vec::Vec};
use core::{fmt, net::IpAddr};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::util::deserialize_string_list;

/// Represents the kind of ping to perform.
///
/// Serializes to the same wire names it decodes from, so a [`PingResponse`] carries Go's
/// `tailcfg.PingType` strings (`tailcfg/tailcfg.go:1900-1912`; `c2n` is the literal of
/// `control/controlclient/direct.go:1648`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub enum PingType {
    /// Control-to-Node (C2N). Special type of ping sent from the control plane to the local node.
    #[serde(rename = "c2n")]
    C2N,
    /// Ping across DERP servers with disco ping/pong, without involving IP at either end.
    #[serde(rename = "disco")]
    Disco,
    /// Ping using the IP layer, but avoiding the OS IP stack.
    #[serde(rename = "TSMP")]
    Tsmp,
    /// Ping between two Tailscale nodes using ICMP that is received by the target system's IP
    /// stack.
    #[serde(rename = "ICMP")]
    Icmp,
    /// Ping between two Tailscale nodes using PeerAPI via HTTP requests to the target system's
    /// Peer API endpoint.
    #[serde(rename = "peerapi")]
    PeerApi,
    /// A ping type this client does not know. Go ignores these without rejecting the request
    /// (`control/controlclient/direct.go:1661-1667`), so decoding must preserve the map poll.
    #[serde(other)]
    Unknown,
}

/// Request from the control plane to the local node to probe something.
///
/// A [`PingRequest`] with empty [`PingRequest::ip`] and [`PingRequest::types`] fields is a request
/// from the control plane to the local node to send an HTTP request to a URL to prove the long-
/// polling client is still connected.
///
/// A [`PingRequest`] with populated [`PingRequest::ip`] and [`PingRequest::types`] fields will
/// send a ping to the IP and send a `POST` request containing a [`PingResponse`] to the URL
/// containing results.
#[derive(Clone, PartialEq, Eq)]
pub struct PingRequest {
    /// The URL to reply to the [`PingRequest`] to.
    ///
    /// It will be a unique URL each time. No auth headers are necessary. If the client receives
    /// multiple [`PingRequest`]s with the same URL, subsequent ones should be ignored.
    ///
    /// The HTTP method that the node should make back to URL depends on the other fields of the
    /// [`PingRequest`]. If [`PingRequest::types`] is defined, then [`PingRequest::url`] is the URL
    /// to send a `POST` request to. Otherwise, the node should just make a `HEAD` request to
    /// [`PingRequest::url`].
    pub url: Url,
    /// If `true`, indicates the client should connect to [`PingRequest::url`] over the Noise
    /// transport instead of TLS.
    pub url_is_noise: bool,
    /// If `true`, the client should log this ping in the success case. The client should log
    /// failures regardless of this flag's value.
    pub log: bool,
    /// A comma-separated list of [`PingType`]s to initiate, e.g. "disco,TSMP". Can be any
    /// [`PingType`].
    ///
    /// As a special case, if `types` is `"c2n"`, then this [`PingRequest`] is a control-to-node
    /// HTTP request. The HTTP request should be handled by this node's c2n handler and the HTTP
    /// response sent in a `POST` to `url`. For c2n, the value of the `url_is_noise` field should
    /// be ignored and only the Noise transport (back to the control plane) should be used, as if
    /// `url_is_noise` were set to `true`.
    pub types: Vec<PingType>,
    /// The ping target IP, if required by the [`PingType`(s)][PingType] given in [`PingRequest::types`].
    pub ip: Option<IpAddr>,
    /// The ping payload.
    ///
    /// Only used for c2n requests, in which case it's an HTTP/1.0 or HTTP/1.1-formatted HTTP
    /// request. `None` too for bytes that are not UTF-8.
    pub payload: Option<String>,
}

/// Go `tailcfg.PingRequest`. Go tags every field but `URL` `omitzero`, so control leaves out each one
/// that is false or empty; a field without a default here would fail the whole map response.
#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct WirePingRequest<'a> {
    #[serde(rename = "URL", borrow, deserialize_with = "crate::util::text")]
    url: Cow<'a, str>,
    #[serde(
        rename = "URLIsNoise",
        deserialize_with = "crate::util::null_to_default"
    )]
    url_is_noise: bool,
    #[serde(deserialize_with = "crate::util::null_to_default")]
    log: bool,
    #[serde(deserialize_with = "deserialize_string_list")]
    types: Vec<PingType>,
    #[serde(rename = "IP", deserialize_with = "crate::util::addr")]
    ip: Option<IpAddr>,
    #[serde(deserialize_with = "crate::hwattest::go_bytes::deserialize")]
    payload: Vec<u8>,
}

impl TryFrom<WirePingRequest<'_>> for PingRequest {
    type Error = url::ParseError;

    fn try_from(wire: WirePingRequest<'_>) -> Result<Self, Self::Error> {
        Ok(Self {
            url: wire.url.parse()?,
            url_is_noise: wire.url_is_noise,
            log: wire.log,
            types: wire.types,
            ip: wire.ip,
            payload: String::from_utf8(wire.payload)
                .ok()
                .filter(|payload| !payload.is_empty()),
        })
    }
}

impl<'de> Deserialize<'de> for PingRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        WirePingRequest::deserialize(deserializer)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}

/// Deserialize a Go `*tailcfg.PingRequest`: `null` is `None`, and so is a request that has no URL to
/// answer to. Go decodes the URL as text, so a bad one does not fail the map response around it.
pub(crate) fn deserialize_answerable<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<PingRequest>, D::Error> {
    let wire = Option::<WirePingRequest<'de>>::deserialize(deserializer)?;
    Ok(wire.and_then(|wire| wire.try_into().ok()))
}

impl fmt::Debug for PingRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PingRequest")
            .field("url", &self.url.as_str())
            .field("url_is_noise", &self.url_is_noise)
            .field("log", &self.log)
            .field("types", &self.types)
            .field("ip", &self.ip)
            .field("payload", &self.payload)
            .finish()
    }
}

/// The result of a disco, TSMP, ICMP or PeerAPI [`PingRequest`], posted back to
/// [`PingRequest::url`] as JSON (Go `tailcfg.PingResponse`, `tailcfg/tailcfg.go:1966-2008`).
///
/// Every field but [`ping_type`](Self::ping_type) is `omitempty` in Go, so a zero value is left
/// off the wire here too.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct PingResponse {
    /// The ping type this result is for, such as `TSMP` or `disco`.
    #[serde(rename = "Type")]
    pub ping_type: PingType,
    /// The ping destination.
    #[serde(rename = "IP", skip_serializing_if = "String::is_empty")]
    pub ip: String,
    /// The Tailscale IP of the node handling [`ip`](Self::ip); differs for subnet routers.
    #[serde(rename = "NodeIP", skip_serializing_if = "String::is_empty")]
    pub node_ip: String,
    /// The DNS name base or (possibly not unique) hostname of the node.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_name: String,
    /// A short description of why the ping could not be done, such as
    /// `100.1.2.3 is local Tailscale IP`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub err: String,
    /// The measured round-trip time in seconds, if one was measured.
    #[serde(skip_serializing_if = "is_zero_f64")]
    pub latency_seconds: f64,
    /// `{ip}:{port}` when direct UDP was used. Not set for TSMP.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    /// `{ip}:{port}:vni:{vni}` when a peer relay was used. Not set for TSMP.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub peer_relay: String,
    /// The DERP region ID when DERP was used, or zero. Not set for TSMP.
    #[serde(rename = "DERPRegionID", skip_serializing_if = "is_zero_u32")]
    pub derp_region_id: u32,
    /// The three-letter code of [`derp_region_id`](Self::derp_region_id).
    #[serde(rename = "DERPRegionCode", skip_serializing_if = "String::is_empty")]
    pub derp_region_code: String,
    /// The peer's PeerAPI port, as a TSMP pong reports it.
    #[serde(rename = "PeerAPIPort", skip_serializing_if = "is_zero_u16")]
    pub peer_api_port: u16,
    /// Whether the ping failed because its target is this node's own address.
    #[serde(rename = "IsLocalIP", skip_serializing_if = "core::ops::Not::not")]
    pub is_local_ip: bool,
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_c2n_ping_request_deserialize() {
        let request_json = r#"{
            "URL": "https://unused/c2n/s1/nLzY4qgWws11CNTRL/f84a9d4d06bc5c09fb9806e78f73d6fa",
            "URLIsNoise": true,
            "Types": "c2n",
            "IP": "",
            "Payload": "UE9TVCAvZWNobyBIVFRQLzEuMQ0KSG9zdDogDQpVc2VyLUFnZW50OiBHby1odHRwLWNsaWVudC8xLjENClRyYW5zZmVyLUVuY29kaW5nOiBjaHVua2VkDQpDb250ZW50LVR5cGU6IGFwcGxpY2F0aW9uL3gtd3d3LWZvcm0tdXJsZW5jb2RlZA0KDQphDQpwaW5nPWhlbGxvDQowDQoNCg=="
        }"#;
        let req: PingRequest =
            serde_json::from_str(request_json).expect("could deserialize valid C2N PingRequest");
        assert_eq!(
            req.url,
            Url::parse("https://unused/c2n/s1/nLzY4qgWws11CNTRL/f84a9d4d06bc5c09fb9806e78f73d6fa")
                .expect("could parse valid C2N URL")
        );
        assert!(req.url_is_noise);
        assert_eq!(req.types.len(), 1);
        assert_eq!(req.types[0], PingType::C2N);
        assert!(req.ip.is_none());
        assert_eq!(req.payload, Some("POST /echo HTTP/1.1\r\nHost: \r\nUser-Agent: Go-http-client/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\na\r\nping=hello\r\n0\r\n\r\n".into()));
    }

    /// The liveness ping — `tailcfg.PingRequest`'s documented "no IP and no Types" shape, sent by
    /// control to prove the long-polling client is still connected — arrives as `{"URL": …}` and
    /// NOTHING else: Go tags `URLIsNoise`, `Types`, `IP` and `Payload` so that a false/empty value
    /// is omitted from the wire (`json:",omitzero"` at upstream `1e69418c2`; `,omitempty"` for
    /// `URLIsNoise`/`Types`/`Payload` before `5b0c57f49`, which omits the same values). Every one of
    /// those keys must therefore be optional here. Before this was fixed, `URLIsNoise` and `Types`
    /// had no `#[serde(default)]` and this decode failed with `missing field \`URLIsNoise\``.
    #[test]
    fn liveness_ping_request_carries_url_only() {
        const WIRE: &str = r#"{"URL":"https://controlplane.example.com/ping/abc123"}"#;

        let req: PingRequest =
            serde_json::from_str(WIRE).expect("a URL-only liveness PingRequest must decode");

        assert_eq!(
            req.url,
            Url::parse("https://controlplane.example.com/ping/abc123").unwrap()
        );
        // Each omitted key falls back to the Go zero value it stands for.
        assert!(!req.url_is_noise, "an omitted URLIsNoise means false (TLS)");
        assert!(req.types.is_empty(), "an omitted Types means no ping types");
        assert!(req.ip.is_none(), "an omitted IP means no ping target");
        assert!(req.payload.is_none(), "an omitted Payload means no payload");
    }

    /// A `PingRequest` is nested inside a [`MapResponse`][crate::MapResponse], so a failed field
    /// decode is not contained: it fails the WHOLE map response, and the map-poll reader treats a
    /// `MapResponse` deserialize error as end-of-stream. A netmap frame carrying the URL-only
    /// liveness ping must therefore decode, ping and all.
    #[test]
    fn map_response_carrying_a_liveness_ping_decodes() {
        const WIRE: &str = r#"{
            "Seq": 7,
            "PingRequest": { "URL": "https://controlplane.example.com/ping/abc123" }
        }"#;

        let resp: crate::MapResponse = serde_json::from_str(WIRE)
            .expect("a MapResponse carrying a URL-only PingRequest must decode");

        assert_eq!(resp.seq, 7);
        let ping = resp.ping_request.expect("the ping request must be present");
        assert!(ping.types.is_empty());
        assert!(!ping.url_is_noise);
    }

    /// A non-c2n ping (`disco`/`TSMP`) names its types and target but leaves `URLIsNoise` false, so
    /// control omits that key while sending the others. The remaining fields must still land.
    #[test]
    fn disco_ping_request_without_url_is_noise_decodes() {
        const WIRE: &str = r#"{
            "URL": "https://controlplane.example.com/ping/def456",
            "Types": "disco,TSMP",
            "IP": "100.64.0.9"
        }"#;

        let req: PingRequest =
            serde_json::from_str(WIRE).expect("a disco PingRequest without URLIsNoise must decode");

        assert!(!req.url_is_noise);
        assert_eq!(req.types, [PingType::Disco, PingType::Tsmp]);
        assert_eq!(req.ip, Some("100.64.0.9".parse().unwrap()));
    }

    /// Go keeps `Types` as one comma-separated string and splits it when it handles the ping
    /// (`tailcfg/tailcfg.go:1944-1952`, `control/controlclient/direct.go:1661-1667`). An entry this
    /// client does not know, an empty entry included, decodes as [`PingType::Unknown`] in place, so
    /// the request still decodes and the known entries keep their order.
    #[test]
    fn ping_types_decode_from_the_comma_separated_string() {
        use PingType::{C2N, Disco, Icmp, PeerApi, Tsmp, Unknown};

        let cases: [(&str, &[PingType]); 7] = [
            ("", &[]),
            ("c2n", &[C2N]),
            ("disco,TSMP,ICMP,peerapi", &[Disco, Tsmp, Icmp, PeerApi]),
            ("future", &[Unknown]),
            ("disco,future,TSMP", &[Disco, Unknown, Tsmp]),
            ("disco,", &[Disco, Unknown]),
            ("tsmp", &[Unknown]),
        ];
        for (types, want) in cases {
            let wire = alloc::format!(r#"{{"URL":"https://control.example/p","Types":"{types}"}}"#);
            let req: PingRequest = serde_json::from_str(&wire)
                .unwrap_or_else(|e| panic!("Types {types:?} must decode: {e}"));
            assert_eq!(req.types, want, "Types {types:?}");
        }
    }

    /// Go marshals `tailcfg.PingResponse` with every field but `Type` as `omitempty`, so a
    /// failed ping is just its type, target and error, and a successful one carries no `Err`.
    #[test]
    fn ping_response_serializes_like_go() {
        let failed = PingResponse {
            ping_type: PingType::Disco,
            ip: "100.64.0.9".into(),
            node_ip: String::new(),
            node_name: String::new(),
            err: "no matching peer".into(),
            latency_seconds: 0.0,
            endpoint: String::new(),
            peer_relay: String::new(),
            derp_region_id: 0,
            derp_region_code: String::new(),
            peer_api_port: 0,
            is_local_ip: false,
        };
        assert_eq!(
            serde_json::to_string(&failed).unwrap(),
            r#"{"Type":"disco","IP":"100.64.0.9","Err":"no matching peer"}"#
        );

        let full = PingResponse {
            ping_type: PingType::Tsmp,
            ip: "100.64.0.9".into(),
            node_ip: "100.64.0.9".into(),
            node_name: "peer".into(),
            err: String::new(),
            latency_seconds: 0.25,
            endpoint: "192.0.2.1:41641".into(),
            peer_relay: "192.0.2.2:7777:vni:5".into(),
            derp_region_id: 1,
            derp_region_code: "nyc".into(),
            peer_api_port: 12345,
            is_local_ip: true,
        };
        assert_eq!(
            serde_json::to_string(&full).unwrap(),
            r#"{"Type":"TSMP","IP":"100.64.0.9","NodeIP":"100.64.0.9","NodeName":"peer","LatencySeconds":0.25,"Endpoint":"192.0.2.1:41641","PeerRelay":"192.0.2.2:7777:vni:5","DERPRegionID":1,"DERPRegionCode":"nyc","PeerAPIPort":12345,"IsLocalIP":true}"#
        );
    }

    /// The type names a response carries are Go's `tailcfg.PingType` constants
    /// (`tailcfg/tailcfg.go:1900-1912`, and `c2n` as `direct.go:1648` spells it), the same
    /// strings a request decodes from.
    #[test]
    fn ping_type_serializes_to_its_wire_name() {
        for (ty, wire) in [
            (PingType::C2N, "\"c2n\""),
            (PingType::Disco, "\"disco\""),
            (PingType::Tsmp, "\"TSMP\""),
            (PingType::Icmp, "\"ICMP\""),
            (PingType::PeerApi, "\"peerapi\""),
        ] {
            assert_eq!(serde_json::to_string(&ty).unwrap(), wire);
        }
    }
}

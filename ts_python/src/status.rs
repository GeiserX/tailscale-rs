//! Python marshaling for `status()`, `whois()`, and netmap snapshots.
//!
//! Mirrors `node_info.rs`: each returned struct derives [`IntoPyObject`] and exposes plain,
//! Python-friendly fields (`IpAddr`/`SocketAddr` become strings, `online` becomes `None`/`bool`,
//! routes become a list of CIDR strings, capabilities become a list of `(str, list[str])` tuples).

use std::collections::HashMap;

use pyo3::{prelude::*, types::PyDict};

use crate::node_info::NodeInfo;

/// A node, as `netmap()` and the IPN bus give it (mirrors `tailscale::StatusNode`). They do not
/// measure traffic, so it is left out: a [`Status`] has it, see [`StatusEntry`].
///
/// Turned into a `dict` on the Python side via `IntoPyObject`.
#[derive(Debug, IntoPyObject)]
pub struct StatusNode {
    /// The node's stable id (stable across re-registration).
    pub stable_id: String,
    /// Display name: fqdn if a tailnet component is known, else the bare hostname.
    pub display_name: String,
    /// The node's tailnet IPv4 address, as a string.
    pub ipv4: String,
    /// The node's tailnet IPv6 address, as a string.
    pub ipv6: String,
    /// Whether the node is online, if known (`ipnstate.PeerStatus.Online`). Tri-state: `Some(true)`
    /// online, `Some(false)` offline, `None` unknown (control sent no status). Reflects control's
    /// liveness state; `None` is never fabricated to `false`.
    pub online: Option<bool>,
    /// When control last saw the node online, as Unix seconds, or `None` when unknown (Go
    /// `LastSeen`). It means something only while the node is not online.
    pub last_seen: Option<i64>,
    /// The routes this node accepts traffic for, as a list of CIDR strings.
    pub allowed_routes: Vec<String>,
    /// Whether this node advertises a default route, making it eligible as an exit node.
    pub is_exit_node: bool,
}

/// The traffic of a node in a [`Status`].
#[derive(Debug, IntoPyObject)]
pub struct NodeTraffic {
    /// WireGuard bytes received from this peer (Go `RxBytes`).
    pub rx_bytes: u64,
    /// WireGuard bytes sent to this peer (Go `TxBytes`).
    pub tx_bytes: u64,
    /// When the last WireGuard handshake completed, as Unix seconds, or `None` (Go `LastHandshake`).
    pub last_handshake: Option<i64>,
    /// Whether the peer is currently installed in the WireGuard engine (Go `InEngine`).
    pub in_engine: bool,
    /// The protocol of the current WireGuard session, `"wg-v1"` or `"wg-v1-ts-pqh-v1"` (hybrid
    /// post-quantum), or `None` (Go `Protocol`).
    pub protocol: Option<&'static str>,
    /// The protocol of the last session, which stays after the session ends (Go `LastProtocol`).
    pub last_protocol: Option<&'static str>,
}

impl From<&tailscale::StatusNode> for StatusNode {
    fn from(value: &tailscale::StatusNode) -> Self {
        Self {
            stable_id: value.stable_id.0.clone(),
            display_name: value.display_name.clone(),
            ipv4: value.ipv4.to_string(),
            ipv6: value.ipv6.to_string(),
            online: value.online,
            last_seen: value.last_seen.map(|at| at.timestamp()),
            allowed_routes: value.allowed_routes.iter().map(|r| r.to_string()).collect(),
            is_exit_node: value.is_exit_node,
        }
    }
}

impl From<&tailscale::StatusNode> for NodeTraffic {
    fn from(value: &tailscale::StatusNode) -> Self {
        Self {
            rx_bytes: value.rx_bytes,
            tx_bytes: value.tx_bytes,
            last_handshake: value.last_handshake.map(|at| at.timestamp()),
            in_engine: value.in_engine,
            protocol: value.protocol.map(tailscale::SessionProtocol::as_str),
            last_protocol: value.last_protocol.map(tailscale::SessionProtocol::as_str),
        }
    }
}

/// A node in a [`Status`]: one `dict` with the fields of [`StatusNode`] and [`NodeTraffic`].
#[derive(Debug)]
pub struct StatusEntry {
    node: StatusNode,
    traffic: NodeTraffic,
}

impl From<&tailscale::StatusNode> for StatusEntry {
    fn from(value: &tailscale::StatusNode) -> Self {
        Self {
            node: value.into(),
            traffic: value.into(),
        }
    }
}

impl<'py> IntoPyObject<'py> for StatusEntry {
    type Target = PyDict;
    type Output = Bound<'py, PyDict>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> PyResult<Self::Output> {
        let dict = self.node.into_pyobject(py)?;
        dict.update(self.traffic.into_pyobject(py)?.as_mapping())?;
        Ok(dict)
    }
}

/// The Tailscale client version offered by control (mirrors `tailscale::ClientVersion`, Go
/// `tailcfg.ClientVersion`).
///
/// Turned into a `dict` on the Python side via `IntoPyObject`.
#[derive(Debug, Clone, PartialEq, Eq, IntoPyObject)]
pub struct ClientVersion {
    /// Whether this node is already running the latest version (Go `RunningLatest`).
    pub running_latest: bool,
    /// The newest version available, e.g. `"1.106.0"` (Go `LatestVersion`).
    pub latest_version: String,
    /// Whether this node is missing an urgent security update (Go `UrgentSecurityUpdate`).
    pub urgent_security_update: bool,
    /// Whether the client should notify the user about the update (Go `Notify`).
    pub notify: bool,
    /// URL to open when the user clicks the notification (Go `NotifyURL`).
    pub notify_url: String,
    /// Text of the update notification (Go `NotifyText`).
    pub notify_text: String,
}

impl From<&tailscale::ClientVersion> for ClientVersion {
    fn from(value: &tailscale::ClientVersion) -> Self {
        Self {
            running_latest: value.running_latest,
            latest_version: value.latest_version.clone(),
            urgent_security_update: value.urgent_security_update,
            notify: value.notify,
            notify_url: value.notify_url.clone(),
            notify_text: value.notify_text.clone(),
        }
    }
}

/// WireGuard traffic and handshake counters for one peer (mirrors `tailscale::PeerTraffic`, Go
/// `ipnstate.PeerStatusLite`).
#[derive(Debug, Clone, PartialEq, Eq, IntoPyObject)]
pub struct PeerTraffic {
    /// Bytes received from this peer (Go `RxBytes`).
    pub rx_bytes: u64,
    /// Bytes sent to this peer (Go `TxBytes`).
    pub tx_bytes: u64,
    /// When the last handshake completed, as Unix seconds, or `None` (Go `LastHandshake`).
    pub last_handshake: Option<i64>,
}

impl From<&tailscale::PeerTraffic> for PeerTraffic {
    fn from(value: &tailscale::PeerTraffic) -> Self {
        Self {
            rx_bytes: value.rx_bytes,
            tx_bytes: value.tx_bytes,
            last_handshake: value.last_handshake.map(|at| at.timestamp()),
        }
    }
}

/// Snapshot of the WireGuard engine's traffic and handshake counters (mirrors
/// `tailscale::EngineStatus`, Go `ipn.EngineStatus`).
#[derive(Debug, Clone, PartialEq, Eq, IntoPyObject)]
pub struct EngineStatus {
    /// Total bytes received across active peers (Go `RBytes`).
    pub rx_bytes: u64,
    /// Total bytes sent across active peers (Go `WBytes`).
    pub tx_bytes: u64,
    /// Number of live DERP connections (Go `LiveDERPs`).
    pub live_derps: usize,
    /// Active peers with a completed handshake, keyed by node public key (Go `LivePeers`).
    pub live_peers: HashMap<String, PeerTraffic>,
}

impl From<&tailscale::EngineStatus> for EngineStatus {
    fn from(value: &tailscale::EngineStatus) -> Self {
        Self {
            rx_bytes: value.rx_bytes,
            tx_bytes: value.tx_bytes,
            live_derps: value.live_derps,
            live_peers: value
                .live_peers
                .iter()
                .map(|(k, v)| (k.to_string(), PeerTraffic::from(v)))
                .collect(),
        }
    }
}

/// WireGuard session state of one peer in an IPN bus notification (mirrors `tailscale::PeerState`,
/// Go `ipn.PeerState`).
#[derive(Debug, Clone, PartialEq, Eq, IntoPyObject)]
pub struct PeerState {
    /// `"none"`, `"handshake"`, `"established"`, or `"expired"` (Go `PeerWireGuardState`).
    pub state: String,
    /// When the peer entered this state, as Unix milliseconds (Go `PeerWireGuardStateAt`).
    pub at_ms: i64,
    /// The protocol of an established session, `"wg-v1"` or `"wg-v1-ts-pqh-v1"` (hybrid post-quantum),
    /// or `None` (Go `Protocol`).
    pub protocol: Option<&'static str>,
}

impl From<&tailscale::PeerState> for PeerState {
    fn from(value: &tailscale::PeerState) -> Self {
        Self {
            state: value.state.to_string(),
            at_ms: value.at.timestamp_millis(),
            protocol: value.protocol.map(tailscale::SessionProtocol::as_str),
        }
    }
}

/// Result of a typed ping (mirrors `tailscale::PingResult`, Go `ipnstate.PingResult`).
#[derive(Debug, Clone, PartialEq, IntoPyObject)]
pub struct PingResult {
    /// The ping destination IP (Go `IP`).
    pub ip: String,
    /// Tailscale IP of the node handling `ip` (Go `NodeIP`).
    pub node_ip: String,
    /// DNS name base or hostname of the answering node (Go `NodeName`).
    pub node_name: String,
    /// Error description if the ping failed at the peer/target level (Go `Err`).
    pub err: String,
    /// Measured round-trip time in seconds, or 0.0 (Go `LatencySeconds`).
    pub latency_seconds: f64,
    /// Direct UDP endpoint `ip:port` when direct UDP was used (Go `Endpoint`).
    pub endpoint: String,
    /// Peer relay endpoint `{ip}:{port}:vni:{vni}` when a peer relay was used (Go `PeerRelay`).
    pub peer_relay: String,
    /// DERP region ID when DERP was used, or 0 (Go `DERPRegionID`).
    pub derp_region_id: u32,
    /// Three-letter DERP region code (Go `DERPRegionCode`).
    pub derp_region_code: String,
    /// Peer's PeerAPI port as reported by a TSMP pong, or 0 (Go `PeerAPIPort`).
    pub peer_api_port: u16,
    /// The URL a `"peerapi"` ping reached, or empty (Go `PeerAPIURL`).
    pub peer_api_url: String,
    /// Whether `ip` is this node's own address (Go `IsLocalIP`).
    pub is_local_ip: bool,
}

impl From<&tailscale::PingResult> for PingResult {
    fn from(value: &tailscale::PingResult) -> Self {
        Self {
            ip: value.ip.clone(),
            node_ip: value.node_ip.clone(),
            node_name: value.node_name.clone(),
            err: value.err.clone(),
            latency_seconds: value.latency_seconds,
            endpoint: value.endpoint.clone(),
            peer_relay: value.peer_relay.clone(),
            derp_region_id: value.derp_region_id,
            derp_region_code: value.derp_region_code.clone(),
            peer_api_port: value.peer_api_port,
            peer_api_url: value.peer_api_url.clone(),
            is_local_ip: value.is_local_ip,
        }
    }
}

/// A snapshot of the local netmap: this node plus every known peer (mirrors `tailscale::Status`).
///
/// Turned into a `dict` on the Python side via `IntoPyObject`.
#[derive(Debug, IntoPyObject)]
pub struct Status {
    /// This node, if a netmap has been received from control yet.
    pub self_node: Option<StatusEntry>,
    /// Every peer currently known in the netmap.
    pub peers: Vec<StatusEntry>,
    /// The tailnet's MagicDNS suffix (e.g. `"tail0123.ts.net"`), or `None` before the first netmap.
    pub magic_dns_suffix: Option<String>,
    /// The tailnet this node is in (mirrors `tailscale::TailnetStatus`), or `None` before the
    /// first netmap.
    pub current_tailnet: Option<TailnetStatus>,
    /// The client version control offers (Go `ClientVersion`). `None` unless the device was
    /// connected with `auto_update_check=True`, which is not the default.
    pub client_version: Option<ClientVersion>,
}

/// The tailnet this node is in (mirrors `tailscale::TailnetStatus`, Go `ipnstate.TailnetStatus`).
///
/// Turned into a `dict` on the Python side via `IntoPyObject`.
#[derive(Debug, PartialEq, Eq, IntoPyObject)]
pub struct TailnetStatus {
    /// The tailnet's stable id (Go `TailnetStatus.StableID`), or `None` when control sent none.
    pub stable_id: Option<String>,
}

impl From<&tailscale::TailnetStatus> for TailnetStatus {
    fn from(value: &tailscale::TailnetStatus) -> Self {
        Self {
            stable_id: value.stable_id.as_ref().map(|id| id.0.clone()),
        }
    }
}

impl From<&tailscale::Status> for Status {
    fn from(value: &tailscale::Status) -> Self {
        Self {
            self_node: value.self_node.as_ref().map(StatusEntry::from),
            peers: value.peers.iter().map(StatusEntry::from).collect(),
            magic_dns_suffix: value.magic_dns_suffix.clone(),
            current_tailnet: value.current_tailnet.as_ref().map(TailnetStatus::from),
            client_version: value.client_version.as_ref().map(ClientVersion::from),
        }
    }
}

/// The result of a `whois()` lookup (mirrors `tailscale::WhoIs`).
///
/// Turned into a `dict` on the Python side via `IntoPyObject`.
#[derive(Debug, IntoPyObject)]
pub struct WhoIs {
    /// The node that owns the queried source IP.
    pub node: NodeInfo,
    /// The login/email of the user that owns the node, if control sent a profile for it.
    pub user: Option<String>,
    /// The groups control reported for the owning user (SCIM groups such as
    /// `engineering@example.com`, or policy-document names such as `group:eng`). Empty when
    /// control reported none — which is not a proof of non-membership, so fail closed on it.
    pub groups: Vec<String>,
    /// The node's capability map, as a list of `(capability, args)` tuples.
    pub capabilities: Vec<(String, Vec<String>)>,
}

impl From<&tailscale::WhoIs> for WhoIs {
    fn from(value: &tailscale::WhoIs) -> Self {
        Self {
            node: NodeInfo::from(&value.node),
            user: value.user(),
            groups: value.user_groups().to_vec(),
            capabilities: value.capabilities.clone(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn status(current_tailnet: Option<tailscale::TailnetStatus>) -> tailscale::Status {
        tailscale::Status {
            self_node: None,
            peers: vec![],
            active_exit_node: None,
            magic_dns_suffix: None,
            current_tailnet,
            health: vec![],
            ..Default::default()
        }
    }

    /// `status()["current_tailnet"]["stable_id"]` mirrors `tailscale::Status::current_tailnet`
    /// (Go `CurrentTailnet.StableID`): the id, `None` when control sent none, and no
    /// `current_tailnet` before the first netmap.
    #[test]
    fn status_mirrors_the_current_tailnet_stable_id() {
        let populated = Status::from(&status(Some(tailscale::TailnetStatus {
            stable_id: Some(tailscale::StableTailnetId("tailnet-abcd".to_string())),
            ..Default::default()
        })));
        assert_eq!(
            populated.current_tailnet,
            Some(TailnetStatus {
                stable_id: Some("tailnet-abcd".to_string())
            })
        );

        let missing = Status::from(&status(Some(tailscale::TailnetStatus::default())));
        assert_eq!(
            missing.current_tailnet,
            Some(TailnetStatus { stable_id: None })
        );

        assert_eq!(Status::from(&status(None)).current_tailnet, None);
    }

    #[test]
    fn status_and_engine_status_carry_counters_client_version_and_ping_result() {
        let hs = "2026-02-03T04:05:06Z".parse().unwrap();
        let key = tailscale::Config::default().key_state.node_key.public_key();
        let mut engine = tailscale::EngineStatus::default();
        engine.rx_bytes = 1024;
        engine.tx_bytes = 2048;
        engine.live_derps = 1;
        let mut traffic = tailscale::PeerTraffic::default();
        traffic.rx_bytes = 1024;
        traffic.tx_bytes = 2048;
        traffic.last_handshake = Some(hs);
        engine.live_peers.insert(key, traffic);

        let py_engine = EngineStatus::from(&engine);
        assert_eq!(py_engine.rx_bytes, 1024);
        assert_eq!(py_engine.tx_bytes, 2048);
        assert_eq!(py_engine.live_derps, 1);
        assert_eq!(
            py_engine.live_peers.get(&key.to_string()),
            Some(&PeerTraffic {
                rx_bytes: 1024,
                tx_bytes: 2048,
                last_handshake: Some(hs.timestamp()),
            })
        );

        let mut cv = tailscale::ClientVersion::default();
        cv.latest_version = "1.110.0".to_owned();
        cv.urgent_security_update = true;
        cv.notify = true;
        cv.notify_url = "https://example.com/u".to_owned();
        cv.notify_text = "Update".to_owned();

        let mut s = status(None);
        s.client_version = Some(cv);
        let py_status = Status::from(&s);
        assert_eq!(
            py_status.client_version,
            Some(ClientVersion {
                running_latest: false,
                latest_version: "1.110.0".to_owned(),
                urgent_security_update: true,
                notify: true,
                notify_url: "https://example.com/u".to_owned(),
                notify_text: "Update".to_owned(),
            })
        );

        let ping = tailscale::PingResult {
            ip: "10.0.0.7".to_owned(),
            node_ip: "100.64.0.2".to_owned(),
            node_name: "peer".to_owned(),
            err: "why".to_owned(),
            latency_seconds: 0.025,
            endpoint: "192.0.2.1:41641".to_owned(),
            peer_relay: "192.0.2.2:7777:vni:3".to_owned(),
            derp_region_id: 1,
            derp_region_code: "nyc".to_owned(),
            peer_api_port: 4242,
            peer_api_url: "http://100.64.0.2:4242".to_owned(),
            is_local_ip: true,
        };
        assert_eq!(
            PingResult::from(&ping),
            PingResult {
                ip: ping.ip.clone(),
                node_ip: ping.node_ip.clone(),
                node_name: ping.node_name.clone(),
                err: ping.err.clone(),
                latency_seconds: ping.latency_seconds,
                endpoint: ping.endpoint.clone(),
                peer_relay: ping.peer_relay.clone(),
                derp_region_id: ping.derp_region_id,
                derp_region_code: ping.derp_region_code.clone(),
                peer_api_port: ping.peer_api_port,
                peer_api_url: ping.peer_api_url.clone(),
                is_local_ip: ping.is_local_ip,
            }
        );
    }

    /// A peer with a different value in each field that a binding could mix up.
    pub(crate) fn node() -> tailscale::StatusNode {
        let wire = ts_control_serde::Node {
            stable_id: ts_control_serde::StableNodeId("n1".into()),
            name: "peer.tail1.ts.net.".into(),
            addresses: vec![
                "100.64.0.2/32".parse().unwrap(),
                "fd7a:115c:a1e0::2/128".parse().unwrap(),
            ],
            allowed_ips: Some(vec!["10.0.0.0/24".parse().unwrap()]),
            online: Some(true),
            last_seen: Some("2026-02-03T04:05:06Z".parse().unwrap()),
            ..Default::default()
        };
        let mut node = tailscale::StatusNode::from_node(&(&wire).into());
        node.rx_bytes = 11;
        node.tx_bytes = 22;
        node.last_handshake = Some("2026-02-03T04:05:07.5Z".parse().unwrap());
        node.in_engine = true;
        node.protocol = Some(tailscale::SessionProtocol::WireGuardV1);
        node.last_protocol = Some(tailscale::SessionProtocol::WireGuardV1PqHybridV1);
        node
    }

    /// Check that `value` equals the Python expression `expected`.
    pub(crate) fn assert_py_eq<'py>(value: &Bound<'py, PyAny>, expected: &std::ffi::CStr) {
        let expected = value.py().eval(expected, None, None).unwrap();
        assert!(value.eq(&expected).unwrap(), "{value} != {expected}");
    }

    #[test]
    fn a_node_in_the_status_has_its_traffic_counters() {
        Python::initialize();
        Python::attach(|py| {
            let mut s = status(None);
            s.self_node = Some(node());
            s.peers = vec![node()];
            let s = Status::from(&s).into_pyobject(py).unwrap();
            let expected = c"{'stable_id': 'n1', 'display_name': 'peer.tail1.ts.net',
                'ipv4': '100.64.0.2', 'ipv6': 'fd7a:115c:a1e0::2', 'online': True,
                'last_seen': 1770091506, 'allowed_routes': ['10.0.0.0/24'], 'is_exit_node': False,
                'rx_bytes': 11, 'tx_bytes': 22, 'last_handshake': 1770091507, 'in_engine': True,
                'protocol': 'wg-v1', 'last_protocol': 'wg-v1-ts-pqh-v1'}";
            assert_py_eq(&s.get_item("self_node").unwrap().unwrap(), expected);
            let peers = s.get_item("peers").unwrap().unwrap();
            assert_eq!(peers.len().unwrap(), 1);
            assert_py_eq(&peers.get_item(0).unwrap(), expected);
        });
    }
}

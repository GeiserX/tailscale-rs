//! Lane 1: `status`, `whois`, and a netmap snapshot accessor.
//!
//! Marshals the native [`tailscale::Status`] / [`tailscale::StatusNode`] / [`tailscale::WhoIs`]
//! types into Elixir structs (`Tailscale.Status`, `Tailscale.StatusNode`, `Tailscale.WhoIs`).
//! Per the native contract, every field is surfaced at its actual value — `nil`/empty when the
//! netmap did not carry one — never fabricated.

use std::{collections::HashMap, net::IpAddr};

use rustler::{Encoder, ResourceArc, Term};

use crate::{Device, NodeInfo, TOKIO_RUNTIME, atoms, ip_to_erl, sockaddr_from_erl, wait::Call};

/// An IP address as an `:inet` tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ip(IpAddr);

impl Encoder for Ip {
    fn encode<'a>(&self, env: rustler::Env<'a>) -> Term<'a> {
        ip_to_erl(env, self.0)
    }
}

#[derive(Debug, PartialEq, rustler::NifStruct)]
#[module = "Tailscale.StatusNode"]
#[rustler(encode)]
pub(crate) struct StatusNode {
    pub(crate) stable_id: String,
    pub(crate) display_name: String,
    pub(crate) ipv4: Ip,
    pub(crate) ipv6: Ip,
    /// `true` / `false` / `nil`.
    pub(crate) online: Option<bool>,
    /// Unix seconds, or `nil` when unknown.
    pub(crate) last_seen: Option<i64>,
    /// Allowed routes as CIDR strings (e.g. `"100.64.0.1/32"`, `"0.0.0.0/0"`).
    pub(crate) allowed_routes: Vec<String>,
    pub(crate) is_exit_node: bool,
    /// The traffic counters are `nil` where nothing measures them: see [`from_node`](Self::from_node).
    pub(crate) rx_bytes: Option<u64>,
    pub(crate) tx_bytes: Option<u64>,
    pub(crate) last_handshake: Option<i64>,
    pub(crate) in_engine: Option<bool>,
    /// The protocols of the current and the last session, or `nil`, like the counters.
    pub(crate) protocol: Option<&'static str>,
    pub(crate) last_protocol: Option<&'static str>,
}

impl StatusNode {
    /// A node of the netmap or the IPN bus. They do not fill in the traffic counters, so those are
    /// `nil` instead of zero.
    pub(crate) fn from_node(value: tailscale::StatusNode) -> Self {
        Self {
            stable_id: value.stable_id.0,
            display_name: value.display_name,
            ipv4: Ip(value.ipv4),
            ipv6: Ip(value.ipv6),
            online: value.online,
            last_seen: value.last_seen.map(|at| at.timestamp()),
            allowed_routes: value
                .allowed_routes
                .iter()
                .map(ToString::to_string)
                .collect(),
            is_exit_node: value.is_exit_node,
            rx_bytes: None,
            tx_bytes: None,
            last_handshake: None,
            in_engine: None,
            protocol: None,
            last_protocol: None,
        }
    }

    /// A node of the status, with its traffic counters and session protocols.
    fn with_traffic(value: tailscale::StatusNode) -> Self {
        Self {
            rx_bytes: Some(value.rx_bytes),
            tx_bytes: Some(value.tx_bytes),
            last_handshake: value.last_handshake.map(|at| at.timestamp()),
            in_engine: Some(value.in_engine),
            protocol: value.protocol.map(tailscale::SessionProtocol::as_str),
            last_protocol: value.last_protocol.map(tailscale::SessionProtocol::as_str),
            ..Self::from_node(value)
        }
    }
}

/// The Tailscale client version offered by control (Go `tailcfg.ClientVersion`).
#[derive(Debug, Clone, PartialEq, Eq, rustler::NifStruct)]
#[module = "Tailscale.ClientVersion"]
pub(crate) struct ClientVersion {
    running_latest: bool,
    latest_version: String,
    urgent_security_update: bool,
    notify: bool,
    notify_url: String,
    notify_text: String,
}

impl From<tailscale::ClientVersion> for ClientVersion {
    fn from(value: tailscale::ClientVersion) -> Self {
        Self {
            running_latest: value.running_latest,
            latest_version: value.latest_version,
            urgent_security_update: value.urgent_security_update,
            notify: value.notify,
            notify_url: value.notify_url,
            notify_text: value.notify_text,
        }
    }
}

/// WireGuard traffic and handshake counters for one peer (Go `ipnstate.PeerStatusLite`).
#[derive(Debug, Clone, PartialEq, Eq, rustler::NifStruct)]
#[module = "Tailscale.PeerTraffic"]
pub(crate) struct PeerTraffic {
    rx_bytes: u64,
    tx_bytes: u64,
    last_handshake: Option<i64>,
}

impl From<tailscale::PeerTraffic> for PeerTraffic {
    fn from(value: tailscale::PeerTraffic) -> Self {
        Self {
            rx_bytes: value.rx_bytes,
            tx_bytes: value.tx_bytes,
            last_handshake: value.last_handshake.map(|at| at.timestamp()),
        }
    }
}

/// Snapshot of the WireGuard engine's traffic and handshake counters (Go `ipn.EngineStatus`).
#[derive(Debug, Clone, PartialEq, Eq, rustler::NifStruct)]
#[module = "Tailscale.EngineStatus"]
pub(crate) struct EngineStatus {
    rx_bytes: u64,
    tx_bytes: u64,
    live_derps: usize,
    live_peers: HashMap<String, PeerTraffic>,
}

impl From<tailscale::EngineStatus> for EngineStatus {
    fn from(value: tailscale::EngineStatus) -> Self {
        Self {
            rx_bytes: value.rx_bytes,
            tx_bytes: value.tx_bytes,
            live_derps: value.live_derps,
            live_peers: value
                .live_peers
                .into_iter()
                .map(|(k, v)| (k.to_string(), PeerTraffic::from(v)))
                .collect(),
        }
    }
}

/// WireGuard session state of one peer in an IPN bus notification (Go `ipn.PeerState`).
#[derive(Debug, Clone, PartialEq, Eq, rustler::NifStruct)]
#[module = "Tailscale.PeerState"]
#[rustler(encode)]
pub(crate) struct PeerState {
    pub(crate) state: String,
    pub(crate) at_ms: i64,
    pub(crate) protocol: Option<&'static str>,
}

impl From<tailscale::PeerState> for PeerState {
    fn from(value: tailscale::PeerState) -> Self {
        Self {
            state: value.state.to_string(),
            at_ms: value.at.timestamp_millis(),
            protocol: value.protocol.map(tailscale::SessionProtocol::as_str),
        }
    }
}

/// Result of a typed ping (Go `ipnstate.PingResult`).
#[derive(Debug, Clone, PartialEq, rustler::NifStruct)]
#[module = "Tailscale.PingResult"]
pub(crate) struct PingResult {
    ip: String,
    node_ip: String,
    node_name: String,
    err: String,
    latency_seconds: f64,
    endpoint: String,
    peer_relay: String,
    derp_region_id: u32,
    derp_region_code: String,
    peer_api_port: u16,
    peer_api_url: String,
    is_local_ip: bool,
}

impl From<tailscale::PingResult> for PingResult {
    fn from(value: tailscale::PingResult) -> Self {
        Self {
            ip: value.ip,
            node_ip: value.node_ip,
            node_name: value.node_name,
            err: value.err,
            latency_seconds: value.latency_seconds,
            endpoint: value.endpoint,
            peer_relay: value.peer_relay,
            derp_region_id: value.derp_region_id,
            derp_region_code: value.derp_region_code,
            peer_api_port: value.peer_api_port,
            peer_api_url: value.peer_api_url,
            is_local_ip: value.is_local_ip,
        }
    }
}

/// The tailnet this node is in (Go `ipnstate.TailnetStatus`).
#[derive(Debug, PartialEq, Eq, rustler::NifStruct)]
#[module = "Tailscale.TailnetStatus"]
struct TailnetStatus {
    /// The tailnet's stable id (Go `TailnetStatus.StableID`), or `nil` when control sent none.
    stable_id: Option<String>,
}

impl From<tailscale::TailnetStatus> for TailnetStatus {
    fn from(value: tailscale::TailnetStatus) -> Self {
        Self {
            stable_id: value.stable_id.map(|id| id.0),
        }
    }
}

#[derive(Debug, PartialEq, rustler::NifStruct)]
#[module = "Tailscale.Status"]
#[rustler(encode)]
struct Status {
    self_node: Option<StatusNode>,
    peers: Vec<StatusNode>,
    /// `nil` before the first netmap.
    current_tailnet: Option<TailnetStatus>,
    /// The client version control offers when `auto_update_check` is on, or `nil`.
    client_version: Option<ClientVersion>,
}

impl From<tailscale::Status> for Status {
    fn from(value: tailscale::Status) -> Self {
        Self {
            self_node: value.self_node.map(StatusNode::with_traffic),
            peers: value
                .peers
                .into_iter()
                .map(StatusNode::with_traffic)
                .collect(),
            current_tailnet: value.current_tailnet.map(TailnetStatus::from),
            client_version: value.client_version.map(ClientVersion::from),
        }
    }
}

#[derive(rustler::NifStruct)]
#[module = "Tailscale.WhoIs"]
struct WhoIs<'a> {
    node: NodeInfo<'a>,
    /// Owning user login, if control sent a profile for it.
    user: Option<String>,
    /// The groups control reported for the owning user (SCIM groups such as
    /// `engineering@example.com`, or policy-document names such as `group:eng`). Empty when
    /// control reported none — which is not a proof of non-membership, so fail closed on it.
    groups: Vec<String>,
    /// Capability map as a list of `{capability, [args]}` tuples.
    capabilities: Vec<Term<'a>>,
}

impl<'a> WhoIs<'a> {
    fn from_whois(env: rustler::Env<'a>, value: tailscale::WhoIs) -> Self {
        // Read the borrowing accessors before `value.node` is moved out below.
        let user = value.user();
        let groups = value.user_groups().to_vec();
        Self {
            node: NodeInfo::from_node(env, value.node),
            user,
            groups,
            capabilities: value
                .capabilities
                .into_iter()
                .map(|(cap, args)| (cap, args).encode(env))
                .collect(),
        }
    }
}

#[rustler::nif(schedule = "DirtyIo")]
fn status(env: rustler::Env<'_>, dev: ResourceArc<Device>) -> impl Encoder {
    let dev = dev.inner.clone();

    match TOKIO_RUNTIME.block_on(async move { dev.status().await }) {
        Err(e) => (atoms::error(), e.to_string()).encode(env),
        Ok(status) => (atoms::ok(), Status::from(status)).encode(env),
    }
}

#[rustler::nif(schedule = "DirtyIo")]
fn engine_status(env: rustler::Env<'_>, dev: ResourceArc<Device>) -> impl Encoder {
    let dev = dev.inner.clone();

    match TOKIO_RUNTIME.block_on(async move { dev.engine_status().await }) {
        Err(e) => (atoms::error(), e.to_string()).encode(env),
        Ok(status) => (atoms::ok(), EngineStatus::from(status)).encode(env),
    }
}

#[rustler::nif]
fn client_version(env: rustler::Env<'_>, dev: ResourceArc<Device>) -> impl Encoder {
    let version = dev
        .inner
        .watch_client_version()
        .borrow()
        .clone()
        .map(ClientVersion::from);
    (atoms::ok(), version).encode(env)
}

#[rustler::nif]
fn whois_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    addr: Term<'_>,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let addr = sockaddr_from_erl(addr);
    let whois = async move {
        let addr = addr.ok_or("invalid sockaddr")?;
        Ok(dev.inner.whois(addr).await?)
    };
    Call::start(env, reference, whois, |env, whois| {
        whois.map(|whois| WhoIs::from_whois(env, whois)).encode(env)
    })
}

/// Snapshot the current netmap (the peer set the netmap watcher currently holds).
///
/// This is the in-process equivalent of reading the latest value from
/// [`tailscale::Device::watch_netmap`]: it returns the current set of peer [`StatusNode`]s
/// without subscribing to future updates (the BEAM has no idiomatic place to push a Rust
/// `watch::Receiver`, so we expose a pull-based snapshot).
#[rustler::nif(schedule = "DirtyIo")]
fn netmap(env: rustler::Env<'_>, dev: ResourceArc<Device>) -> impl Encoder {
    let dev = dev.inner.clone();

    match TOKIO_RUNTIME.block_on(async move {
        let rx = dev.watch_netmap().await?;
        Ok::<_, tailscale::Error>(rx.borrow().clone())
    }) {
        Err(e) => (atoms::error(), e.to_string()).encode(env),
        Ok(nodes) => (
            atoms::ok(),
            nodes
                .into_iter()
                .map(StatusNode::from_node)
                .collect::<Vec<_>>(),
        )
            .encode(env),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// `Tailscale.Status.current_tailnet.stable_id` mirrors Go `CurrentTailnet.StableID`: the id,
    /// or `nil` when control sent none.
    #[test]
    fn tailnet_status_mirrors_the_stable_id() {
        let populated = TailnetStatus::from(tailscale::TailnetStatus {
            stable_id: Some(tailscale::StableTailnetId("tailnet-abcd".to_string())),
            ..Default::default()
        });
        assert_eq!(populated.stable_id.as_deref(), Some("tailnet-abcd"));

        let missing = TailnetStatus::from(tailscale::TailnetStatus::default());
        assert_eq!(missing.stable_id, None);
    }

    #[test]
    fn engine_status_client_version_and_ping_result_conversions() {
        let hs = "2026-02-03T04:05:06Z".parse().unwrap();
        let key = tailscale::Config::default().key_state.node_key.public_key();
        let mut engine = tailscale::EngineStatus::default();
        engine.rx_bytes = 512;
        engine.tx_bytes = 1024;
        engine.live_derps = 2;
        let mut traffic = tailscale::PeerTraffic::default();
        traffic.rx_bytes = 512;
        traffic.tx_bytes = 1024;
        traffic.last_handshake = Some(hs);
        engine.live_peers.insert(key, traffic);

        let ex_engine = EngineStatus::from(engine);
        assert_eq!(ex_engine.rx_bytes, 512);
        assert_eq!(ex_engine.tx_bytes, 1024);
        assert_eq!(ex_engine.live_derps, 2);
        assert_eq!(
            ex_engine.live_peers.get(&key.to_string()),
            Some(&PeerTraffic {
                rx_bytes: 512,
                tx_bytes: 1024,
                last_handshake: Some(hs.timestamp()),
            })
        );

        let mut cv = tailscale::ClientVersion::default();
        cv.latest_version = "1.110.0".to_owned();
        cv.urgent_security_update = true;
        cv.notify = true;
        cv.notify_url = "https://example.com/u".to_owned();
        cv.notify_text = "Update".to_owned();
        let ex_cv = ClientVersion::from(cv);
        assert_eq!(ex_cv.latest_version, "1.110.0");
        assert!(ex_cv.urgent_security_update);
        assert!(ex_cv.notify);

        let ping = tailscale::PingResult {
            ip: "10.0.0.7".to_owned(),
            node_ip: "100.64.0.2".to_owned(),
            node_name: "peer".to_owned(),
            err: "why".to_owned(),
            latency_seconds: 0.015,
            endpoint: "192.0.2.1:41641".to_owned(),
            peer_relay: "192.0.2.2:7777:vni:3".to_owned(),
            derp_region_id: 1,
            derp_region_code: "nyc".to_owned(),
            peer_api_port: 4242,
            peer_api_url: "http://100.64.0.2:4242".to_owned(),
            is_local_ip: true,
        };
        assert_eq!(
            PingResult::from(ping.clone()),
            PingResult {
                ip: ping.ip,
                node_ip: ping.node_ip,
                node_name: ping.node_name,
                err: ping.err,
                latency_seconds: ping.latency_seconds,
                endpoint: ping.endpoint,
                peer_relay: ping.peer_relay,
                derp_region_id: ping.derp_region_id,
                derp_region_code: ping.derp_region_code,
                peer_api_port: ping.peer_api_port,
                peer_api_url: ping.peer_api_url,
                is_local_ip: ping.is_local_ip,
            }
        );
    }

    /// A peer with a different value in each field that a binding could mix up.
    pub(crate) fn engine_node() -> tailscale::StatusNode {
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

    /// [`engine_node`] as a notification has it.
    pub(crate) fn node() -> StatusNode {
        StatusNode {
            stable_id: "n1".to_owned(),
            display_name: "peer.tail1.ts.net".to_owned(),
            ipv4: Ip("100.64.0.2".parse().unwrap()),
            ipv6: Ip("fd7a:115c:a1e0::2".parse().unwrap()),
            online: Some(true),
            last_seen: Some(1_770_091_506),
            allowed_routes: vec!["10.0.0.0/24".to_owned()],
            is_exit_node: false,
            rx_bytes: None,
            tx_bytes: None,
            last_handshake: None,
            in_engine: None,
            protocol: None,
            last_protocol: None,
        }
    }

    #[test]
    fn a_node_in_the_status_has_its_traffic_counters() {
        let with_traffic = || StatusNode {
            rx_bytes: Some(11),
            tx_bytes: Some(22),
            last_handshake: Some(1_770_091_507),
            in_engine: Some(true),
            protocol: Some("wg-v1"),
            last_protocol: Some("wg-v1-ts-pqh-v1"),
            ..node()
        };
        let status = Status::from(tailscale::Status {
            self_node: Some(engine_node()),
            peers: vec![engine_node()],
            client_version: Some(tailscale::ClientVersion::default()),
            ..Default::default()
        });
        assert_eq!(status.self_node, Some(with_traffic()));
        assert_eq!(status.peers, [with_traffic()]);
        assert!(status.client_version.is_some());
        assert_eq!(StatusNode::from_node(engine_node()), node());
    }
}

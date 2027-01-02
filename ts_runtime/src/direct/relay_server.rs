//! The runtime half of the UDP peer-relay server (Go `feature/relayserver/relayserver.go`).
//!
//! Owns the [`UdpRelayServer`] lifecycle (driven by `Config::relay_server_port`,
//! `Config::relay_server_static_endpoints`, live setters, and the `disable-relay-server` node
//! attribute), wires inbound DERP `AllocateUDPRelayEndpointRequest` frames through
//! `tailscale.com/cap/relay` authorization, and exposes [`RelayServerStatus`] for
//! `debug peer-relay-sessions`.

use core::net::SocketAddr;
use std::sync::{Arc, RwLock};

use kameo::message::{Context, Message};
use tokio::sync::{Mutex, watch};
use ts_control::Node;
use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_magicsock::{RelayAllocHandler, RelayServerConfig, UdpRelayServer};

use super::{DirectManager, poisoned_read, relay_client::node_has_cap};
use crate::{packetfilter::CapGrants, peer_tracker::PeerDb};

/// The node attribute that prevents this node from acting as a peer relay server (Go
/// `nodecap.DisableRelayServer`, `tailcfg/nodecap/nodecap.go:310`).
const NODE_ATTR_DISABLE_RELAY_SERVER: &str = "disable-relay-server";

/// Whether control's attributes on the self node keep the relay server off. Go looks at
/// `disable-relay-server` only. `only-tcp-443` says that this network allows no UDP, and the relay
/// server has UDP sockets of its own, so it stops too.
pub(super) fn disabled_by_control(self_node: &Node) -> bool {
    self_node.has_node_attr(NODE_ATTR_DISABLE_RELAY_SERVER) || self_node.only_tcp_443()
}

/// The peer capability that grants a peer permission to allocate endpoints on this relay server
/// (Go `peercap.Relay`, `tailcfg/peercap/peercap.go:59`; `ts_peercapability::Name::RELAY`).
const PEER_CAP_RELAY: &str = "tailscale.com/cap/relay";

/// Serialize `Option<SocketAddr>` the way Go's `netip.AddrPort` marshals to JSON: `""` when
/// invalid/unset, `"ip:port"` when valid (`net/udprelay/status/status.go:31`).
fn serialize_opt_socket_addr<S>(addr: &Option<SocketAddr>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match addr {
        Some(a) => serializer.serialize_str(&a.to_string()),
        None => serializer.serialize_str(""),
    }
}

/// Status of a single peer-relay client leg (Go `net/udprelay/status.ClientInfo`,
/// `net/udprelay/status/status.go:25-51`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct RelayClientInfo {
    /// Underlay `ip:port` of this peer-relay client, or `None` if it has not completed the bind
    /// handshake.
    #[serde(serialize_with = "serialize_opt_socket_addr")]
    pub endpoint: Option<SocketAddr>,
    /// Short string representation of the client's disco public key (`d:<16 hex chars>`).
    pub short_disco: String,
    /// Number of data packets received from this client after binding.
    pub packets_tx: u64,
    /// Total bytes received from this client after binding.
    pub bytes_tx: u64,
}

impl From<ts_magicsock::RelayClientInfo> for RelayClientInfo {
    fn from(v: ts_magicsock::RelayClientInfo) -> Self {
        Self {
            endpoint: v.endpoint,
            short_disco: v.short_disco,
            packets_tx: v.packets_tx,
            bytes_tx: v.bytes_tx,
        }
    }
}

/// Status of one peer-relay session (Go `net/udprelay/status.ServerSession`,
/// `net/udprelay/status/status.go:53-70`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct RelayServerSession {
    /// Geneve 24-bit Virtual Network Identifier for this session.
    #[serde(rename = "VNI")]
    pub vni: u32,
    /// One of the two participating clients.
    pub client1: RelayClientInfo,
    /// The other participating client.
    pub client2: RelayClientInfo,
}

impl From<ts_magicsock::RelayServerSession> for RelayServerSession {
    fn from(v: ts_magicsock::RelayServerSession) -> Self {
        Self {
            vni: v.vni,
            client1: v.client1.into(),
            client2: v.client2.into(),
        }
    }
}

/// Status snapshot of this node's peer-relay server (Go `net/udprelay/status.ServerStatus`,
/// `net/udprelay/status/status.go:12-23`), backing `debug peer-relay-sessions`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, kameo::Reply)]
#[serde(rename_all = "PascalCase")]
pub struct RelayServerStatus {
    /// Configured UDP port (`None` when the relay server is not running; `Some(0)` when configured
    /// to bind a random unused port).
    #[serde(rename = "UDPPort")]
    pub udp_port: Option<u16>,
    /// Active peer-relay sessions currently tracked by this server.
    pub sessions: Vec<RelayServerSession>,
    /// Most recent UDP bind error when configured to run but not currently bound.
    ///
    /// Excluded from the Go-compatible `debug-peer-relay-sessions` JSON wire schema.
    #[serde(skip)]
    pub last_error: Option<String>,
    /// True when control's `disable-relay-server` or `only-tcp-443` attribute is keeping the
    /// server stopped.
    ///
    /// Excluded from the Go-compatible `debug-peer-relay-sessions` JSON wire schema.
    #[serde(skip)]
    pub disabled_by_control: bool,
}

impl From<ts_magicsock::RelayServerStatus> for RelayServerStatus {
    fn from(v: ts_magicsock::RelayServerStatus) -> Self {
        Self {
            udp_port: v.udp_port,
            sessions: v.sessions.into_iter().map(Into::into).collect(),
            last_error: None,
            disabled_by_control: false,
        }
    }
}

/// Manages the lifecycle of the node's [`UdpRelayServer`] (mirroring Go
/// `feature/relayserver/relayserver.go`).
pub(super) struct RelayServerController {
    port: Option<u16>,
    static_endpoints: Vec<SocketAddr>,
    stun_servers: Vec<SocketAddr>,
    enable_ipv6: bool,
    disable_relay_server: bool,
    only_static_addr_ports: bool,
    bind_warned: bool,
    last_error: Option<String>,
    #[cfg(test)]
    bind_warn_count: usize,
    #[cfg(test)]
    max_endpoints_per_peer_override: Option<usize>,
    active: Option<Arc<UdpRelayServer>>,
    /// Whether the server runs, for the health tracker.
    running: watch::Sender<bool>,
}

impl RelayServerController {
    /// `running` is told whether the server runs.
    pub(super) fn new(
        port: Option<u16>,
        static_endpoints: Vec<SocketAddr>,
        enable_ipv6: bool,
        running: watch::Sender<bool>,
    ) -> Self {
        Self {
            port,
            static_endpoints,
            stun_servers: Vec::new(),
            enable_ipv6,
            disable_relay_server: false,
            only_static_addr_ports: false,
            bind_warned: false,
            last_error: None,
            #[cfg(test)]
            bind_warn_count: 0,
            #[cfg(test)]
            max_endpoints_per_peer_override: None,
            active: None,
            running,
        }
    }

    fn should_run(&self) -> bool {
        self.port.is_some() && !self.disable_relay_server
    }

    /// Stop the server for good: a later allocation request starts no other one.
    pub(super) async fn close(&mut self) {
        self.port = None;
        self.stop().await;
    }

    async fn stop(&mut self) {
        self.bind_warned = false;
        self.last_error = None;
        if let Some(server) = self.active.take() {
            self.running.send_replace(false);
            server.close().await;
        }
    }

    fn apply_endpoints_and_stun(&self) {
        if let Some(server) = self.active.as_ref() {
            server.set_static_addr_ports(self.static_endpoints.clone());
            server.set_stun_servers(self.stun_servers.clone());
        }
    }

    /// Reconcile the running [`UdpRelayServer`] with `port` and `disable_relay_server` (Go
    /// `extension.handleRelayServerLifetimeLocked`, `feature/relayserver/relayserver.go:180-191`).
    ///
    /// If the previous bind failed (or the server closed itself after a fatal socket read error),
    /// calling `reconcile` while `should_run()` is true retries starting the server.
    pub(super) async fn reconcile(&mut self) {
        if !self.should_run() {
            self.stop().await;
            return;
        }
        // If an active server closed itself after a fatal socket error, drop it so we re-bind.
        if let Some(server) = self.active.as_ref()
            && server.status().udp_port.is_none()
        {
            self.stop().await;
        }
        if self.active.is_none() {
            let Some(port) = self.port else {
                return;
            };
            let cfg = RelayServerConfig {
                port,
                only_static_addr_ports: self.only_static_addr_ports,
                enable_ipv6: self.enable_ipv6,
                #[cfg(test)]
                max_endpoints_per_peer: self
                    .max_endpoints_per_peer_override
                    .unwrap_or(RelayServerConfig::default().max_endpoints_per_peer),
                ..Default::default()
            };
            match UdpRelayServer::bind(cfg).await {
                Ok(server) => {
                    self.bind_warned = false;
                    self.last_error = None;
                    server.set_static_addr_ports(self.static_endpoints.clone());
                    server.set_stun_servers(self.stun_servers.clone());
                    self.active = Some(Arc::new(server));
                    self.running.send_replace(true);
                }
                Err(e) => {
                    self.last_error = Some(e.to_string());
                    if !self.bind_warned {
                        self.bind_warned = true;
                        #[cfg(test)]
                        {
                            self.bind_warn_count += 1;
                        }
                        tracing::warn!(port, error = %e, "peer relay server failed to start");
                    } else {
                        tracing::debug!(port, error = %e, "peer relay server still failing to start");
                    }
                }
            }
        } else {
            self.apply_endpoints_and_stun();
        }
    }

    /// Ensure the server is running if configured and enabled, retrying a previously failed bind,
    /// and return a cloned handle if live (Go `extension.onAllocReq`,
    /// `feature/relayserver/relayserver.go:132-145`).
    async fn ensure_running_for_alloc(&mut self) -> Option<Arc<UdpRelayServer>> {
        if !self.should_run() {
            return None;
        }
        if self.active.is_none()
            || self
                .active
                .as_ref()
                .is_some_and(|s| s.status().udp_port.is_none())
        {
            self.reconcile().await;
        }
        self.active.clone()
    }

    /// Update the configured relay server port (Go `extension.profileStateChanged`,
    /// `feature/relayserver/relayserver.go:205-221`). Restarts the server only when the port
    /// changes or toggles between `None` and `Some`.
    pub(super) async fn set_port(&mut self, port: Option<u16>) {
        if self.port != port {
            self.stop().await;
            self.port = port;
        }
        self.reconcile().await;
    }

    /// Update static candidate endpoints in place without restarting a running server.
    pub(super) fn set_static_endpoints(&mut self, endpoints: Vec<SocketAddr>) {
        self.static_endpoints = endpoints;
        self.apply_endpoints_and_stun();
    }

    /// Update the `disable-relay-server` node attribute from control and reconcile (Go
    /// `extension.selfNodeViewChanged`, `feature/relayserver/relayserver.go:199-203`). Always
    /// reconciles even if the flag is unchanged so a previously failed bind is retried.
    pub(super) async fn set_disable_relay_server(&mut self, disabled: bool) {
        self.disable_relay_server = disabled;
        self.reconcile().await;
    }

    /// Update STUN servers from the DERP map for dynamic candidate discovery.
    pub(super) fn set_stun_servers(&mut self, servers: Vec<SocketAddr>) {
        self.stun_servers = servers;
        self.apply_endpoints_and_stun();
    }

    /// Return the current status snapshot for `debug peer-relay-sessions` (Go
    /// `extension.serverStatus`, `feature/relayserver/relayserver.go:258-271`).
    pub(super) fn status(&self) -> RelayServerStatus {
        match self.active.as_ref() {
            Some(server) => {
                let raw = server.status();
                if raw.udp_port.is_none() {
                    return RelayServerStatus {
                        udp_port: None,
                        sessions: Vec::new(),
                        last_error: self.last_error.clone(),
                        disabled_by_control: self.disable_relay_server,
                    };
                }
                let mut st: RelayServerStatus = raw.into();
                st.udp_port = self.port;
                st
            }
            None => RelayServerStatus {
                udp_port: None,
                sessions: Vec::new(),
                last_error: self.last_error.clone(),
                disabled_by_control: self.disable_relay_server,
            },
        }
    }
}

/// Build the async [`RelayAllocHandler`] installed on `MagicSock` to authorize and answer
/// inbound DERP `AllocateUDPRelayEndpointRequest` frames (Go `magicsock.go:2604-2619` and
/// `feature/relayserver/relayserver.go:123-167`).
pub(super) fn make_alloc_handler(
    controller: Arc<Mutex<RelayServerController>>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    self_rx: watch::Receiver<Option<Arc<Node>>>,
    grants_rx: watch::Receiver<CapGrants>,
) -> RelayAllocHandler {
    Arc::new(
        move |from_node: NodePublicKey,
              _from_disco: DiscoPublicKey,
              client_disco: [DiscoPublicKey; 2]| {
            let controller = controller.clone();
            let peer_db = peer_db.clone();
            let self_rx = self_rx.clone();
            let grants_rx = grants_rx.clone();
            Box::pin(async move {
                let self_node = self_rx.borrow().clone()?;
                if disabled_by_control(&self_node) {
                    return None;
                }
                let grants = grants_rx.borrow().clone();
                let authorized = if from_node == self_node.node_key {
                    node_has_cap(&grants, &self_node, &self_node, PEER_CAP_RELAY)
                } else {
                    let db = poisoned_read(&peer_db).clone()?;
                    let (_, peer) = db.get(&from_node)?;
                    node_has_cap(&grants, peer, &self_node, PEER_CAP_RELAY)
                };
                if !authorized {
                    tracing::debug!(
                        %from_node,
                        "refusing AllocateUDPRelayEndpointRequest: peer lacks tailscale.com/cap/relay"
                    );
                    return None;
                }
                let server = controller.lock().await.ensure_running_for_alloc().await?;
                match server.allocate_endpoint_for(
                    Some(from_node),
                    client_disco[0],
                    client_disco[1],
                ) {
                    Ok(ep) => Some(ep),
                    Err(e) => {
                        tracing::debug!(%from_node, error = %e, "peer relay allocate_endpoint failed");
                        None
                    }
                }
            })
        },
    )
}

/// Live-update the peer-relay server's configured UDP port (`None` disables it).
#[derive(Debug)]
pub struct SetRelayServerPort(pub Option<u16>);

impl Message<SetRelayServerPort> for DirectManager {
    type Reply = ();

    async fn handle(&mut self, msg: SetRelayServerPort, _ctx: &mut Context<Self, Self::Reply>) {
        self.relay_server.lock().await.set_port(msg.0).await;
    }
}

/// Live-update the peer-relay server's static candidate `ip:port` endpoints.
#[derive(Debug)]
pub struct SetRelayServerStaticEndpoints(pub Vec<SocketAddr>);

impl Message<SetRelayServerStaticEndpoints> for DirectManager {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: SetRelayServerStaticEndpoints,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.relay_server.lock().await.set_static_endpoints(msg.0);
    }
}

/// Query the peer-relay server's status and active sessions (for `debug peer-relay-sessions`).
#[derive(Debug)]
pub struct PeerRelayServerStatus;

impl Message<PeerRelayServerStatus> for DirectManager {
    type Reply = RelayServerStatus;

    async fn handle(
        &mut self,
        _msg: PeerRelayServerStatus,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.relay_server.lock().await.status()
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;
    use std::collections::{BTreeMap, HashSet};

    use kameo::actor::Spawn;
    use tokio::net::UdpSocket;
    use ts_keys::{DiscoPrivateKey, NodePrivateKey, NodeState};
    use ts_magicsock::{DerpSource, Inbound, MagicSock, RelayServerError, RelayedDisco};
    use ts_packetfilter_state::CapGrant;

    use super::*;

    fn empty_state_update() -> ts_control::StateUpdate {
        ts_control::StateUpdate {
            session_handle: None,
            seq: 0,
            keep_alive: false,
            derp: None,
            node: None,
            peer_update: None,
            peer_patches: Vec::new(),
            user_profiles: Vec::new(),
            ping: None,
            packetfilter: None,
            cap_grants: None,
            pop_browser_url: None,
            dial_plan: None,
            dns_config: None,
            ssh_policy: None,
            tka: None,
            online_change: BTreeMap::new(),
            peer_seen_change: BTreeMap::new(),
            control_time: None,
            netmap_cache: None,
        }
    }

    fn node(addr: &str, cap: u32, attrs: &[&str], unsigned: bool) -> Node {
        let caps: Vec<String> = attrs.iter().map(|a| format!(r#""{a}": null"#)).collect();
        let json = format!(
            r#"{{"ID": 1, "Name": "n.ts.net.", "Addresses": ["{addr}"], "Cap": {cap}, "CapMap": {{{}}}, "UnsignedPeerAPIOnly": {unsigned}}}"#,
            caps.join(",")
        );
        let wire: ts_control_serde::Node = serde_json::from_str(&json).unwrap();
        let mut node = Node::from(&wire);
        node.node_key = NodePrivateKey::random().public_key();
        node.disco_key = Some(DiscoPrivateKey::random().public_key());
        node
    }

    fn relay_grant(src: &str, dst: &str) -> CapGrant {
        CapGrant {
            src_pfxs: vec![src.parse().unwrap()],
            src_node_caps: Vec::new(),
            dst_pfxs: vec![dst.parse().unwrap()],
            caps: BTreeMap::from([(PEER_CAP_RELAY.to_string(), Vec::new())]),
        }
    }

    #[tokio::test]
    async fn controller_lifecycle_port_static_endpoints_and_disable_attr() {
        let mut ctrl = RelayServerController::new(None, Vec::new(), false, Default::default());
        ctrl.only_static_addr_ports = true;
        ctrl.reconcile().await;
        assert_eq!(ctrl.status().udp_port, None);
        assert!(ctrl.active.is_none());

        // Enable on ephemeral port 0.
        ctrl.set_port(Some(0)).await;
        let first = ctrl.active.clone().expect("server started");
        assert_eq!(ctrl.status().udp_port, Some(0));

        // Updating static endpoints keeps the same server instance running.
        let static_ep: SocketAddr = "127.0.0.1:41641".parse().unwrap();
        ctrl.set_static_endpoints(vec![static_ep]);
        let same = ctrl.active.clone().unwrap();
        assert!(Arc::ptr_eq(&first, &same));

        // Setting the same port is a no-op (no restart).
        ctrl.set_port(Some(0)).await;
        assert!(Arc::ptr_eq(&first, ctrl.active.as_ref().unwrap()));

        // Changing to a different port closes the old server and binds a new one.
        let probe = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let new_port = probe.local_addr().unwrap().port();
        drop(probe);
        ctrl.set_port(Some(new_port)).await;
        let on_new_port = ctrl.active.clone().expect("restarted on new port");
        assert!(!Arc::ptr_eq(&first, &on_new_port));
        assert_eq!(on_new_port.port_v4(), new_port);
        assert_eq!(ctrl.status().udp_port, Some(new_port));
        // Old server must be closed.
        let a = DiscoPrivateKey::random().public_key();
        let b = DiscoPrivateKey::random().public_key();
        assert!(matches!(
            first.allocate_endpoint(a, b),
            Err(RelayServerError::Closed)
        ));

        // Control setting `disable-relay-server` stops and closes the server.
        ctrl.set_disable_relay_server(true).await;
        assert!(ctrl.active.is_none());
        assert_eq!(ctrl.status().udp_port, None);
        assert!(matches!(
            on_new_port.allocate_endpoint(a, b),
            Err(RelayServerError::Closed)
        ));

        // Clearing `disable-relay-server` brings it back up with the stored static endpoints.
        ctrl.set_disable_relay_server(false).await;
        let restarted = ctrl.active.clone().expect("restarted");
        assert!(!Arc::ptr_eq(&on_new_port, &restarted));
        assert_eq!(ctrl.status().udp_port, Some(new_port));

        // Clearing the port stops and closes it.
        ctrl.set_port(None).await;
        assert!(ctrl.active.is_none());
        assert_eq!(ctrl.status().udp_port, None);
        assert!(matches!(
            restarted.allocate_endpoint(a, b),
            Err(RelayServerError::Closed)
        ));
    }

    /// Off and on with the same fixed port must succeed every time on a single-thread runtime
    /// because `stop().await` waits for all background tasks to release the socket.
    #[tokio::test(flavor = "current_thread")]
    async fn off_and_on_same_port_succeeds_on_single_thread_runtime() {
        let probe = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let mut ctrl =
            RelayServerController::new(Some(port), Vec::new(), false, Default::default());
        ctrl.only_static_addr_ports = true;
        ctrl.reconcile().await;
        assert_eq!(ctrl.status().udp_port, Some(port));

        for _ in 0..20 {
            ctrl.set_port(None).await;
            assert_eq!(ctrl.status().udp_port, None);
            ctrl.set_port(Some(port)).await;
            assert_eq!(
                ctrl.status().udp_port,
                Some(port),
                "re-enabling same port must bind immediately on single-thread runtime"
            );
        }
        ctrl.stop().await;
    }

    /// A failed bind is retried on the next self-node update and on the next allocation request
    /// (Go `feature/relayserver/relayserver.go:146, 212`).
    #[tokio::test]
    async fn failed_bind_retries_on_self_node_update_and_on_alloc_request() {
        // 1. Retry on self-node update (`set_disable_relay_server(false)` even when already false).
        let occupant = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port = occupant.local_addr().unwrap().port();

        let mut ctrl =
            RelayServerController::new(Some(port), Vec::new(), false, Default::default());
        ctrl.only_static_addr_ports = true;
        ctrl.reconcile().await;
        assert_eq!(
            ctrl.status().udp_port,
            None,
            "bind should fail while occupied"
        );

        drop(occupant);
        ctrl.set_disable_relay_server(false).await;
        assert_eq!(
            ctrl.status().udp_port,
            Some(port),
            "self-node update must retry failed bind"
        );
        ctrl.stop().await;

        // 2. Retry on allocation request (`ensure_running_for_alloc`).
        let occupant2 = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port2 = occupant2.local_addr().unwrap().port();
        let static_ep: SocketAddr = format!("127.0.0.1:{port2}").parse().unwrap();

        let mut ctrl2 =
            RelayServerController::new(Some(port2), vec![static_ep], false, Default::default());
        ctrl2.only_static_addr_ports = true;
        ctrl2.reconcile().await;
        assert_eq!(ctrl2.status().udp_port, None);

        drop(occupant2);
        let server = ctrl2
            .ensure_running_for_alloc()
            .await
            .expect("allocation request must retry failed bind");
        assert_eq!(server.port_v4(), port2);
        assert_eq!(ctrl2.status().udp_port, Some(port2));
        ctrl2.stop().await;
    }

    #[tokio::test]
    async fn alloc_handler_enforces_peercap_relay_disable_attr_and_sender_membership() {
        let mut ctrl = RelayServerController::new(Some(0), Vec::new(), false, Default::default());
        ctrl.only_static_addr_ports = true;
        ctrl.reconcile().await;
        let server_port = ctrl.active.as_ref().unwrap().port_v4();
        let static_ep: SocketAddr = format!("127.0.0.1:{server_port}").parse().unwrap();
        ctrl.set_static_endpoints(vec![static_ep]);
        let controller = Arc::new(Mutex::new(ctrl));

        let self_node = node("100.64.0.1/32", 121, &[], false);
        let mut peer_allowed = node("100.64.0.2/32", 121, &[], false);
        peer_allowed.id = 2;
        let mut peer_denied = node("100.64.0.3/32", 121, &[], false);
        peer_denied.id = 3;
        let mut peer_unsigned = node("100.64.0.4/32", 121, &[], true);
        peer_unsigned.id = 4;
        let other_disco = DiscoPrivateKey::random().public_key();

        let peer_allowed_disco = DiscoPrivateKey::random();
        peer_allowed.disco_key = Some(peer_allowed_disco.public_key());

        let peer_denied_disco = DiscoPrivateKey::random();
        peer_denied.disco_key = Some(peer_denied_disco.public_key());

        let peer_unsigned_disco = DiscoPrivateKey::random();
        peer_unsigned.disco_key = Some(peer_unsigned_disco.public_key());

        let mut db = PeerDb::default();
        db.upsert(&peer_allowed);
        db.upsert(&peer_denied);
        db.upsert(&peer_unsigned);
        let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));
        let (self_tx, self_rx) = watch::channel(Some(Arc::new(self_node.clone())));
        let grants: CapGrants = Arc::new(vec![
            relay_grant("100.64.0.2/32", "100.64.0.1/32"),
            relay_grant("100.64.0.4/32", "100.64.0.1/32"),
        ]);
        let (_grants_tx, grants_rx) = watch::channel(grants);

        let handler = make_alloc_handler(controller.clone(), peer_db.clone(), self_rx, grants_rx);

        let server_sock_disco = DiscoPrivateKey::random();
        let allowed_nk = peer_allowed.node_key;
        let allowed_dk = peer_allowed_disco.public_key();
        let denied_nk = peer_denied.node_key;
        let denied_dk = peer_denied_disco.public_key();
        let unsigned_nk = peer_unsigned.node_key;
        let unsigned_dk = peer_unsigned_disco.public_key();

        let sock = MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_sock_disco.clone(),
            self_node.node_key,
        )
        .await
        .unwrap()
        .with_binding_verifier(Arc::new(move |dk, nk| match nk {
            Some(n) if *n == allowed_nk => *dk == allowed_dk,
            Some(n) if *n == denied_nk => *dk == denied_dk,
            Some(n) if *n == unsigned_nk => *dk == unsigned_dk,
            _ => false,
        }));
        sock.set_relay_alloc_handler(Some(handler));

        // 1. Authorized peer with `tailscale.com/cap/relay` receives an AllocateResponse.
        let mut req = ts_magicsock::seal_allocate_request(
            &peer_allowed_disco,
            &server_sock_disco.public_key(),
            [allowed_dk, other_disco],
            7,
        )
        .unwrap();
        let reply = sock
            .handle_relayed_disco(
                &mut req,
                DerpSource {
                    node_key: allowed_nk,
                    region_id: 1,
                },
            )
            .await;
        let RelayedDisco::Reply { to, mut frame } = reply else {
            panic!("expected AllocateUDPRelayEndpointResponse reply");
        };
        assert_eq!(to, allowed_nk);
        match ts_magicsock::open(&peer_allowed_disco, &mut frame).unwrap() {
            Inbound::AllocateUdpRelayEndpointsResponse {
                generation,
                endpoint,
                ..
            } => {
                assert_eq!(generation, 7);
                assert_eq!(endpoint.addr_ports, vec![static_ep]);
            }
            other => panic!("unexpected disco response: {other:?}"),
        }

        // 2. Peer without `tailscale.com/cap/relay` is silently dropped.
        let mut req_denied = ts_magicsock::seal_allocate_request(
            &peer_denied_disco,
            &server_sock_disco.public_key(),
            [denied_dk, other_disco],
            8,
        )
        .unwrap();
        assert_eq!(
            sock.handle_relayed_disco(
                &mut req_denied,
                DerpSource {
                    node_key: denied_nk,
                    region_id: 1,
                },
            )
            .await,
            RelayedDisco::Consumed
        );

        // 3. UnsignedPeerAPIOnly peer is denied even with a matching grant.
        let mut req_unsigned = ts_magicsock::seal_allocate_request(
            &peer_unsigned_disco,
            &server_sock_disco.public_key(),
            [unsigned_dk, other_disco],
            9,
        )
        .unwrap();
        assert_eq!(
            sock.handle_relayed_disco(
                &mut req_unsigned,
                DerpSource {
                    node_key: unsigned_nk,
                    region_id: 1,
                },
            )
            .await,
            RelayedDisco::Consumed
        );

        // 4. Authorized peer whose `client_disco` omits its own disco key is dropped.
        let mut req_not_member = ts_magicsock::seal_allocate_request(
            &peer_allowed_disco,
            &server_sock_disco.public_key(),
            [denied_dk, other_disco],
            10,
        )
        .unwrap();
        assert_eq!(
            sock.handle_relayed_disco(
                &mut req_not_member,
                DerpSource {
                    node_key: allowed_nk,
                    region_id: 1,
                },
            )
            .await,
            RelayedDisco::Consumed
        );

        // 5. `disable-relay-server` node attr on self stops allocations immediately.
        let mut disabled_self = node(
            "100.64.0.1/32",
            121,
            &[NODE_ATTR_DISABLE_RELAY_SERVER],
            false,
        );
        disabled_self.node_key = self_node.node_key;
        self_tx.send_replace(Some(Arc::new(disabled_self)));
        let mut req_disabled = ts_magicsock::seal_allocate_request(
            &peer_allowed_disco,
            &server_sock_disco.public_key(),
            [allowed_dk, other_disco],
            11,
        )
        .unwrap();
        assert_eq!(
            sock.handle_relayed_disco(
                &mut req_disabled,
                DerpSource {
                    node_key: allowed_nk,
                    region_id: 1,
                },
            )
            .await,
            RelayedDisco::Consumed
        );

        controller.lock().await.stop().await;
    }

    /// End-to-end `DirectManager` wiring test covering:
    /// 1. Startup binds the relay server from `Env::{relay_server_port, relay_server_static_endpoints}`.
    /// 2. `StartRelayClient` installs the allocation handler on `DirectManager`'s `MagicSock`.
    /// 3. `StateUpdate` with `disable-relay-server` stops the relay server and clearing it restarts it.
    /// 4. `StateUpdate` carrying a `derp_map` with `node: None` refreshes STUN servers on the relay
    ///    server so it probes the new STUN server immediately.
    #[tokio::test]
    async fn direct_manager_wires_startup_alloc_handler_disable_attr_and_derp_map_stun_refresh() {
        let keys = NodeState::generate();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let cfg = ts_control::Config {
            disable_port_mapper: true,
            ..Default::default()
        };
        let forwarding = crate::env::ForwarderConfig::from_control_config(&cfg);
        let (mut env, _cells) =
            crate::Env::new_with_runtime_txs(keys.clone(), shutdown_rx, forwarding);
        let static_ep: SocketAddr = "127.0.0.1:41641".parse().unwrap();
        env.relay_server_port = Some(0);
        env.relay_server_static_endpoints = vec![static_ep];

        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let multiderp =
            crate::multiderp::Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let direct = DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));

        // 1. Startup bound the relay server.
        let st = direct.ask(PeerRelayServerStatus).await.unwrap();
        assert_eq!(st.udp_port, Some(0));

        // Set up self node + authorized peer in PeerDb and CapGrants.
        let mut self_node = node("100.64.0.1/32", 121, &[], false);
        self_node.node_key = keys.node_keys.public;
        self_node.disco_key = Some(keys.disco_keys.public);

        let peer_disco = DiscoPrivateKey::random();
        let mut peer = node("100.64.0.2/32", 121, &[], false);
        peer.id = 2;
        peer.disco_key = Some(peer_disco.public_key());
        let other_disco = DiscoPrivateKey::random().public_key();

        let mut db = PeerDb::default();
        db.upsert(&peer);
        let peer_state = Arc::new(crate::peer_tracker::PeerState {
            deletions: HashSet::new(),
            upserts: HashSet::new(),
            peers: Arc::new(db),
            silent_disco: false,
            withdrawn: false,
            self_key: Some(self_node.node_key),
            map: None,
        });
        direct.ask(peer_state).await.unwrap();

        let state_update = Arc::new(ts_control::StateUpdate {
            node: Some(self_node.clone()),
            ..empty_state_update()
        });
        direct.ask(state_update).await.unwrap();

        let (_grants_tx, grants_rx) = watch::channel::<CapGrants>(Arc::new(vec![relay_grant(
            "100.64.0.2/32",
            "100.64.0.1/32",
        )]));
        direct
            .ask(super::super::StartRelayClient(grants_rx))
            .await
            .unwrap();

        // 2. Allocation handler is installed on DirectManager's MagicSock and answers over DERP.
        let sock = direct
            .ask(super::super::SockHandle)
            .await
            .unwrap()
            .expect("MagicSock bound");
        let mut req = ts_magicsock::seal_allocate_request(
            &peer_disco,
            &keys.disco_keys.public,
            [peer_disco.public_key(), other_disco],
            42,
        )
        .unwrap();
        let reply = sock
            .handle_relayed_disco(
                &mut req,
                DerpSource {
                    node_key: peer.node_key,
                    region_id: 1,
                },
            )
            .await;
        let RelayedDisco::Reply { to, mut frame } = reply else {
            panic!("expected allocation response from DirectManager's installed handler");
        };
        assert_eq!(to, peer.node_key);
        match ts_magicsock::open(&peer_disco, &mut frame).unwrap() {
            Inbound::AllocateUdpRelayEndpointsResponse {
                generation,
                endpoint,
                ..
            } => {
                assert_eq!(generation, 42);
                assert!(endpoint.addr_ports.contains(&static_ep));
            }
            other => panic!("unexpected disco response: {other:?}"),
        }

        // 3. `disable-relay-server` or `only-tcp-443` in StateUpdate stops the relay server;
        // clearing it restarts it.
        for attr in [NODE_ATTR_DISABLE_RELAY_SERVER, "only-tcp-443"] {
            let mut disabled_self = node("100.64.0.1/32", 121, &[attr], false);
            disabled_self.node_key = self_node.node_key;
            disabled_self.disco_key = self_node.disco_key;
            for (self_node, udp_port) in [(disabled_self, None), (self_node.clone(), Some(0))] {
                direct
                    .ask(Arc::new(ts_control::StateUpdate {
                        node: Some(self_node),
                        ..empty_state_update()
                    }))
                    .await
                    .unwrap();
                let status = direct.ask(PeerRelayServerStatus).await.unwrap();
                assert_eq!(status.udp_port, udp_port, "{attr}");
            }
        }

        // 4. A DERP map update with `node: None` refreshes STUN servers on the relay server.
        let fake_stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fake_stun_port = fake_stun.local_addr().unwrap().port();
        let derp_json = format!(
            r#"{{"DERPMap": {{"Regions": {{"1": {{"RegionID": 1, "RegionCode": "test",
            "RegionName": "Test", "Nodes": [{{"Name": "1a", "RegionID": 1,
            "HostName": "127.0.0.1", "IPv4": "127.0.0.1", "STUNPort": {fake_stun_port},
            "STUNOnly": true}}]}}}}}}}}"#
        );
        let folded = ts_control::FoldedMap::default()
            .with_response(derp_json.as_bytes())
            .expect("valid derp map");
        let derp_map = (**folded.derp_regions().expect("derp regions")).clone();
        // Feed the DERP map to Multiderp first, then deliver a `node: None` StateUpdate to DirectManager.
        let derp_update = Arc::new(ts_control::StateUpdate {
            node: None,
            derp: Some(derp_map),
            ..empty_state_update()
        });
        multiderp.ask(derp_update.clone()).await.unwrap();
        direct.ask(derp_update).await.unwrap();

        let mut buf = [0u8; 512];
        let recv = tokio::time::timeout(Duration::from_secs(2), fake_stun.recv_from(&mut buf))
            .await
            .expect(
                "relay server should probe the new STUN server after a node: None DERP map update",
            )
            .unwrap();
        assert!(recv.0 >= 20, "expected a STUN Binding Request");

        // 5. `SetRelayServerStaticEndpoints` updates advertised static endpoints in place.
        let updated_static_ep: SocketAddr = "127.0.0.1:41642".parse().unwrap();
        direct
            .ask(SetRelayServerStaticEndpoints(vec![updated_static_ep]))
            .await
            .unwrap();
        let mut req_static = ts_magicsock::seal_allocate_request(
            &peer_disco,
            &keys.disco_keys.public,
            [
                peer_disco.public_key(),
                DiscoPrivateKey::random().public_key(),
            ],
            43,
        )
        .unwrap();
        let RelayedDisco::Reply { mut frame, .. } = sock
            .handle_relayed_disco(
                &mut req_static,
                DerpSource {
                    node_key: peer.node_key,
                    region_id: 1,
                },
            )
            .await
        else {
            panic!("expected allocation response after updating static endpoints");
        };
        match ts_magicsock::open(&peer_disco, &mut frame).unwrap() {
            Inbound::AllocateUdpRelayEndpointsResponse {
                generation,
                endpoint,
                ..
            } => {
                assert_eq!(generation, 43);
                assert!(
                    endpoint.addr_ports.contains(&updated_static_ep),
                    "expected updated static endpoint {updated_static_ep}, got {:?}",
                    endpoint.addr_ports
                );
                assert!(
                    !endpoint.addr_ports.contains(&static_ep),
                    "old static endpoint should have been replaced"
                );
            }
            other => panic!("unexpected disco response: {other:?}"),
        }

        // 6. `SetRelayServerPort` switches to a specific port and then disables the server.
        let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);
        direct
            .ask(SetRelayServerPort(Some(target_port)))
            .await
            .unwrap();
        assert_eq!(
            direct.ask(PeerRelayServerStatus).await.unwrap().udp_port,
            Some(target_port)
        );

        direct.ask(SetRelayServerPort(None)).await.unwrap();
        assert_eq!(
            direct.ask(PeerRelayServerStatus).await.unwrap().udp_port,
            None
        );
    }

    #[tokio::test]
    async fn alloc_handler_enforces_per_peer_endpoint_limit_by_node_key() {
        let mut ctrl = RelayServerController::new(Some(0), Vec::new(), false, Default::default());
        ctrl.max_endpoints_per_peer_override = Some(1);
        ctrl.reconcile().await;
        let server_port = ctrl.active.as_ref().unwrap().port_v4();
        ctrl.set_static_endpoints(vec![format!("127.0.0.1:{server_port}").parse().unwrap()]);
        let controller = Arc::new(Mutex::new(ctrl));

        let self_node = node("100.64.0.1/32", 121, &[], false);
        let peer1_disco = DiscoPrivateKey::random();
        let peer2_disco = DiscoPrivateKey::random();

        let mut peer1 = node("100.64.0.2/32", 121, &[], false);
        peer1.id = 2;
        peer1.disco_key = Some(peer1_disco.public_key());

        let mut peer2 = node("100.64.0.3/32", 121, &[], false);
        peer2.id = 3;
        peer2.disco_key = Some(peer2_disco.public_key());

        let mut db = PeerDb::default();
        db.upsert(&peer1);
        db.upsert(&peer2);
        let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));
        let (_self_tx, self_rx) = watch::channel(Some(Arc::new(self_node.clone())));
        let (_grants_tx, grants_rx) = watch::channel::<CapGrants>(Arc::new(vec![
            relay_grant("100.64.0.2/32", "100.64.0.1/32"),
            relay_grant("100.64.0.3/32", "100.64.0.1/32"),
        ]));

        let server_sock_disco = DiscoPrivateKey::random();
        let p1_nk = peer1.node_key;
        let p1_dk = peer1_disco.public_key();
        let p2_nk = peer2.node_key;
        let p2_dk = peer2_disco.public_key();
        let sock = MagicSock::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_sock_disco.clone(),
            self_node.node_key,
        )
        .await
        .unwrap()
        .with_binding_verifier(Arc::new(move |dk, nk| match nk {
            Some(n) if *n == p1_nk => *dk == p1_dk,
            Some(n) if *n == p2_nk => *dk == p2_dk,
            _ => false,
        }));
        sock.set_relay_alloc_handler(Some(make_alloc_handler(
            controller.clone(),
            peer_db,
            self_rx,
            grants_rx,
        )));

        // Peer 1's first allocation succeeds (uses its 1-endpoint per-peer quota).
        let mut req1 = ts_magicsock::seal_allocate_request(
            &peer1_disco,
            &server_sock_disco.public_key(),
            [
                peer1_disco.public_key(),
                DiscoPrivateKey::random().public_key(),
            ],
            1,
        )
        .unwrap();
        assert!(matches!(
            sock.handle_relayed_disco(
                &mut req1,
                DerpSource {
                    node_key: peer1.node_key,
                    region_id: 1,
                },
            )
            .await,
            RelayedDisco::Reply { .. }
        ));

        // Peer 1's second distinct allocation is refused because the per-peer limit is 1.
        let mut req2 = ts_magicsock::seal_allocate_request(
            &peer1_disco,
            &server_sock_disco.public_key(),
            [
                peer1_disco.public_key(),
                DiscoPrivateKey::random().public_key(),
            ],
            2,
        )
        .unwrap();
        assert_eq!(
            sock.handle_relayed_disco(
                &mut req2,
                DerpSource {
                    node_key: peer1.node_key,
                    region_id: 1,
                },
            )
            .await,
            RelayedDisco::Consumed
        );

        // Peer 2 has its own quota and can still allocate.
        let mut req3 = ts_magicsock::seal_allocate_request(
            &peer2_disco,
            &server_sock_disco.public_key(),
            [
                peer2_disco.public_key(),
                DiscoPrivateKey::random().public_key(),
            ],
            3,
        )
        .unwrap();
        assert!(matches!(
            sock.handle_relayed_disco(
                &mut req3,
                DerpSource {
                    node_key: peer2.node_key,
                    region_id: 1,
                },
            )
            .await,
            RelayedDisco::Reply { .. }
        ));

        controller.lock().await.stop().await;
    }

    #[tokio::test]
    async fn failed_bind_logs_warning_once_until_state_changes() {
        let occupied = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port = occupied.local_addr().unwrap().port();

        let mut ctrl =
            RelayServerController::new(Some(port), Vec::new(), false, Default::default());
        ctrl.reconcile().await;
        assert_eq!(ctrl.bind_warn_count, 1);

        // Repeated allocation retries and self-node updates while the port stays occupied must not
        // spam additional warnings.
        for _ in 0..50 {
            assert!(ctrl.ensure_running_for_alloc().await.is_none());
        }
        for _ in 0..10 {
            ctrl.set_disable_relay_server(false).await;
        }
        assert_eq!(ctrl.bind_warn_count, 1);

        // Once the port is freed, the next retry succeeds and clears the warning latch.
        drop(occupied);
        assert!(ctrl.ensure_running_for_alloc().await.is_some());
        assert!(!ctrl.bind_warned);

        // Stopping and hitting a bind failure again logs one fresh warning for the new failure.
        ctrl.set_port(None).await;
        assert!(ctrl.status().last_error.is_none());
        let occupied_again = UdpSocket::bind(("0.0.0.0", port)).await.unwrap();
        ctrl.set_port(Some(port)).await;
        assert_eq!(ctrl.bind_warn_count, 2);
        assert!(ctrl.status().udp_port.is_none());
        assert!(ctrl.status().last_error.is_some());
        assert!(ctrl.ensure_running_for_alloc().await.is_none());
        assert_eq!(ctrl.bind_warn_count, 2);

        drop(occupied_again);
        ctrl.reconcile().await;
        assert_eq!(ctrl.status().udp_port, Some(port));
        assert!(ctrl.status().last_error.is_none());
        ctrl.stop().await;
    }

    #[test]
    fn relay_server_status_serializes_with_go_wire_schema() {
        let st = RelayServerStatus {
            udp_port: Some(40000),
            sessions: vec![RelayServerSession {
                vni: 42,
                client1: RelayClientInfo {
                    endpoint: Some("198.51.100.1:12345".parse().unwrap()),
                    short_disco: "d:0102030405060708".into(),
                    packets_tx: 10,
                    bytes_tx: 1024,
                },
                client2: RelayClientInfo {
                    endpoint: None,
                    short_disco: "d:1112131415161718".into(),
                    packets_tx: 0,
                    bytes_tx: 0,
                },
            }],
            last_error: Some("address already in use".into()),
            disabled_by_control: true,
        };
        let v = serde_json::to_value(&st).unwrap();
        assert_eq!(v["UDPPort"], 40000);
        assert!(v.get("LastError").is_none());
        assert!(v.get("DisabledByControl").is_none());
        assert_eq!(v["Sessions"][0]["VNI"], 42);
        assert_eq!(
            v["Sessions"][0]["Client1"]["Endpoint"],
            "198.51.100.1:12345"
        );
        assert_eq!(
            v["Sessions"][0]["Client1"]["ShortDisco"],
            "d:0102030405060708"
        );
        assert_eq!(v["Sessions"][0]["Client1"]["PacketsTx"], 10);
        assert_eq!(v["Sessions"][0]["Client1"]["BytesTx"], 1024);
        assert_eq!(v["Sessions"][0]["Client2"]["Endpoint"], "");
    }
}

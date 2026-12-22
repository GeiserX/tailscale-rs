//! The runtime half of the peer-relay allocation client: which peers are relay servers for us,
//! which peers to look for relay paths to, and sending the resulting disco frames over DERP.
//!
//! The state machine lives in `ts_magicsock` (`MagicSock::relay_discovery` and the allocation
//! response it handles). This module feeds it from the netmap and the packet filter's peer
//! capability grants, as Go's `Conn.updateRelayServersSet` and `endpoint.heartbeat` do
//! (`wgengine/magicsock/magicsock.go:3041-3123`, `wgengine/magicsock/endpoint.go:941-943`).

use core::time::Duration;
use std::{
    collections::HashSet,
    sync::{Arc, RwLock},
};

use kameo::message::{Context, Message};
use tokio::sync::watch;
use ts_control::Node;
use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_magicsock::{MagicSock, RelayServer};
use ts_packetfilter_state::CapGrant;

use super::{DirectManager, DiscoRelay, discovery_now, poisoned_read};
use crate::{packetfilter::CapGrants, peer_tracker::PeerDb};

/// How often the allocation client runs: request retries and timeouts are timed against it, and
/// peers that start sending get their first discovery within one tick. Go runs discovery from the
/// endpoint heartbeat (3s) and the send path; the allocation timers are their own timers there.
const RELAY_CLIENT_TICK: Duration = Duration::from_secs(1);

/// The node attribute that turns the relay client off (Go `nodecap.DisableRelayClient`,
/// `tailcfg/nodecap/nodecap.go:312-322`).
const NODE_ATTR_DISABLE_RELAY_CLIENT: &str = "disable-relay-client";

/// The peer capability a relay server holds on us when we may allocate on it (Go
/// `peercap.RelayTarget`; `ts_peercapability::Name::RELAY_TARGET` in this tree).
const RELAY_TARGET: &str = "tailscale.com/cap/relay-target";

/// Start the allocation client. Sent once by the runtime when the packet filter's capability
/// grants exist, because the direct manager starts before the packet-filter updater.
#[derive(Debug)]
pub struct StartRelayClient(pub watch::Receiver<CapGrants>);

impl Message<StartRelayClient> for DirectManager {
    type Reply = ();

    async fn handle(&mut self, msg: StartRelayClient, _ctx: &mut Context<Self, Self::Reply>) {
        // No underlay socket: DERP-only, so there is no relay path to look for.
        let Some(sock) = self.sock.clone() else {
            return;
        };
        sock.set_relay_alloc_handler(Some(super::relay_server::make_alloc_handler(
            self.relay_server.clone(),
            self.peer_db.clone(),
            self.relay_self.subscribe(),
            msg.0.clone(),
        )));
        self.tasks.spawn(run_relay_client(
            sock,
            self.peer_db.clone(),
            self.multiderp.clone(),
            self.relay_self.subscribe(),
            msg.0,
            self.shutdown.clone(),
        ));
    }
}

/// Whether this node may act as a peer-relay client at all (Go `relayClientEnabled`,
/// `wgengine/magicsock/magicsock.go:3164-3166`).
pub(super) fn relay_client_enabled(self_node: &Node) -> bool {
    !self_node.has_node_attr(NODE_ATTR_DISABLE_RELAY_CLIENT) && !self_node.only_tcp_443()
}

/// Whether `src` holds peer capability `cap` on `dst` under `grants` (Go `nodeHasCap`,
/// `wgengine/magicsock/magicsock.go:3087-3123`).
///
/// As in Go, only the first single-IP address pair of the same family is evaluated, and a node
/// that only reaches our PeerAPI unsigned (`UnsignedPeerAPIOnly`) never holds a capability.
pub(super) fn node_has_cap(grants: &[CapGrant], src: &Node, dst: &Node, cap: &str) -> bool {
    if src.unsigned_peer_api_only {
        return false;
    }
    let single = |p: &&ipnet::IpNet| p.prefix_len() == p.max_prefix_len();
    for src_addr in src.addresses.iter().filter(single).map(|p| p.addr()) {
        for dst_addr in dst.addresses.iter().filter(single).map(|p| p.addr()) {
            if src_addr.is_ipv4() == dst_addr.is_ipv4() {
                return ts_packetfilter_state::caps_for(grants, src_addr, dst_addr, |c| {
                    src.has_node_attr(c)
                })
                .contains_key(cap);
            }
        }
    }
    false
}

/// The peer relay servers we may ask for endpoints (Go `Conn.updateRelayServersSet`,
/// `wgengine/magicsock/magicsock.go:3065-3085`): peers whose capability version is relay capable
/// and which hold the `relay-target` capability on us. Empty when the relay client is off.
///
/// Go also considers the self node when it runs a relay server and shortcuts allocation locally;
/// self-allocation shortcut is not yet wired on the client side, so only remote peers are listed.
pub(super) fn relay_servers<'a>(
    self_node: &Node,
    peers: impl IntoIterator<Item = &'a Node>,
    grants: &[CapGrant],
) -> Vec<RelayServer> {
    if !relay_client_enabled(self_node) {
        return Vec::new();
    }
    peers
        .into_iter()
        .filter(|p| p.cap.is_relay_capable())
        .filter(|p| node_has_cap(grants, p, self_node, RELAY_TARGET))
        .filter_map(|p| {
            Some(RelayServer {
                node_key: p.node_key,
                disco_key: p.disco_key?,
            })
        })
        .collect()
}

/// The peers relay path discovery may run for: relay capable (Go `endpoint.relayCapable`) and with
/// a disco key. Rows that share a disco key count once, as the row the db elects for that key, so
/// a row that expired locally cannot put its broken node key in place of the live one.
fn discovery_candidates(db: &PeerDb) -> Vec<(NodePublicKey, DiscoPublicKey)> {
    let keys: HashSet<DiscoPublicKey> = db.peers().values().filter_map(|n| n.disco_key).collect();
    keys.into_iter()
        .filter_map(|disco| {
            let (_, node, _) = db.peer_by_known_disco_key(&disco)?;
            node.cap
                .is_relay_capable()
                .then_some((node.node_key, disco))
        })
        .collect()
}

/// The [`discovery_candidates`] that are active, since Go only discovers from the heartbeat and the
/// send path of an endpoint carrying traffic.
fn discovery_targets(
    sock: &MagicSock,
    db: &PeerDb,
    now: std::time::Instant,
) -> Vec<(NodePublicKey, DiscoPublicKey)> {
    let mut targets = discovery_candidates(db);
    targets.retain(|(_, disco)| sock.is_peer_active(disco, now));
    targets
}

/// Run the allocation client until shutdown: keep the relay server set current, start discovery
/// for active peers, and send the allocation requests and `CallMeMaybeVia`s it produces over DERP.
async fn run_relay_client(
    sock: Arc<MagicSock>,
    peer_db: Arc<RwLock<Option<Arc<PeerDb>>>>,
    relay: impl DiscoRelay,
    mut self_rx: watch::Receiver<Option<Arc<Node>>>,
    mut grants_rx: watch::Receiver<CapGrants>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(RELAY_CLIENT_TICK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The netmap snapshot the server set was last computed from. `PeerDb` is replaced wholesale on
    // each update, so pointer identity is a change check.
    let mut last_db: Option<Arc<PeerDb>> = None;

    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = interval.tick() => {}
            _ = sock.relay_outbox_ready() => {}
        }

        let db = poisoned_read(&peer_db).clone();
        let inputs_changed = self_rx.has_changed().unwrap_or(false)
            || grants_rx.has_changed().unwrap_or(false)
            || match (&db, &last_db) {
                (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
                (None, None) => false,
                _ => true,
            };
        if inputs_changed {
            let self_node = self_rx.borrow_and_update().clone();
            let grants = grants_rx.borrow_and_update().clone();
            let servers = match (&self_node, &db) {
                (Some(self_node), Some(db)) => {
                    relay_servers(self_node, db.peers().values(), &grants)
                }
                _ => Vec::new(),
            };
            sock.set_relay_servers(servers);
            last_db = db.clone();
        }

        let now = discovery_now();
        let targets = db
            .as_deref()
            .map(|db| discovery_targets(&sock, db, now))
            .unwrap_or_default();
        let mut sends = sock.relay_discovery(now, &targets);
        sends.extend(sock.take_relay_outbox());

        for (to, frame) in sends {
            // The node's netmap home region, as Go sends to `derpHomeRegionID` and `ep.derpAddr`;
            // else the same inferred region a `CallMeMaybe` falls back to.
            let region = match db
                .as_deref()
                .and_then(|db| db.get(&to))
                .and_then(|(_, n)| n.derp_region)
            {
                Some(region) => Some(region),
                None => relay.region_for_node(to).await,
            };
            match region {
                Some(region) => relay.send_disco(to, region, frame).await,
                None => tracing::trace!(node = %to, "no DERP region for a peer-relay disco frame"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ts_keys::{DiscoPrivateKey, NodePrivateKey};

    use super::*;

    fn node(addr: &str, cap: u32, attrs: &[&str]) -> Node {
        let caps: Vec<String> = attrs.iter().map(|a| format!(r#""{a}": null"#)).collect();
        let json = format!(
            r#"{{"ID": 1, "Name": "n.ts.net.", "Addresses": ["{addr}"], "Cap": {cap}, "CapMap": {{{}}}}}"#,
            caps.join(",")
        );
        let wire: ts_control_serde::Node = serde_json::from_str(&json).unwrap();
        let mut node = Node::from(&wire);
        node.node_key = NodePrivateKey::random().public_key();
        node.disco_key = Some(DiscoPrivateKey::random().public_key());
        node
    }

    fn grant(src: &str, dst: &str, cap: &str) -> CapGrant {
        CapGrant {
            src_pfxs: vec![src.parse().unwrap()],
            src_node_caps: Vec::new(),
            dst_pfxs: vec![dst.parse().unwrap()],
            caps: BTreeMap::from([(cap.to_string(), Vec::new())]),
        }
    }

    /// Two rows share a disco key and one of them expired locally, which breaks its node key. The
    /// key is offered for discovery once, under the live row's node key, in either row order.
    #[test]
    fn a_shared_disco_key_is_discovered_under_the_live_rows_node_key() {
        let live = node("100.64.0.1/32", 121, &[]);
        let mut expiring = live.clone();
        expiring.id = 2;
        expiring.stable_id = ts_control::StableNodeId("n2".to_string());
        let want = vec![(live.node_key, live.disco_key.unwrap())];
        for rows in [[&live, &expiring], [&expiring, &live]] {
            let mut db = PeerDb::default();
            for row in rows {
                db.upsert(row);
            }
            let (id, _) = db.get(&expiring.id).unwrap();
            db.update_view(id, |view| {
                view.expired = true;
                view.node_key = ts_keys::node_public_with_bad_old_prefix(view.node_key);
            });
            assert_eq!(db.peers().len(), 2);
            assert_eq!(discovery_candidates(&db), want);
        }
    }

    /// Go `Test_nodeHasCap` (`wgengine/magicsock/magicsock_test.go:4072-4165`), case by case.
    #[test]
    fn node_has_cap_matches_go() {
        let a4 = node("1.1.1.1/32", 121, &[]);
        let b6 = node("::1/128", 121, &[]);
        let c4 = node("2.2.2.2/32", 121, &[]);
        let d6 = node("::2/128", 121, &[]);
        let mut c4_unsigned = c4.clone();
        c4_unsigned.unsigned_peer_api_only = true;

        let v4 = [grant("2.2.2.2/32", "1.1.1.1/32", RELAY_TARGET)];
        let v6 = [grant("::2/128", "::1/128", RELAY_TARGET)];
        assert!(node_has_cap(&v4, &c4, &a4, RELAY_TARGET), "match-v4");
        assert!(node_has_cap(&v6, &d6, &b6, RELAY_TARGET), "match-v6");
        assert!(
            !node_has_cap(
                &[grant("::2/128", "::3/128", RELAY_TARGET)],
                &d6,
                &b6,
                RELAY_TARGET
            ),
            "no-match-CapMatch-Dst"
        );
        assert!(
            !node_has_cap(&v6, &d6, &b6, "tailscale.com/cap/relay"),
            "no-match-peer-cap"
        );
        assert!(
            !node_has_cap(&v4, &c4_unsigned, &a4, RELAY_TARGET),
            "unsigned-src"
        );
        assert!(
            !node_has_cap(&v4, &c4, &b6, RELAY_TARGET),
            "no address of the same family"
        );
    }

    /// Go `TestConn_SetNetworkMap_updateRelayServersSet`
    /// (`wgengine/magicsock/magicsock_test.go:4238-4390`), covering remote peer candidates (self
    /// local-allocation shortcut is not wired on the client side).
    #[test]
    fn relay_servers_match_go() {
        let peer = node("1.1.1.1/32", 121, &[]);
        let old_peer = node("1.1.1.1/32", 120, &[]);
        let self_node = node("2.2.2.2/32", 120, &[]);
        let grants = [grant("1.1.1.1/32", "2.2.2.2/32", RELAY_TARGET)];

        assert_eq!(
            relay_servers(&self_node, [&peer], &grants),
            vec![RelayServer {
                node_key: peer.node_key,
                disco_key: peer.disco_key.unwrap(),
            }],
            "candidate-relay-server"
        );
        assert!(
            relay_servers(&self_node, [&old_peer], &grants).is_empty(),
            "no-candidate-relay-server (capability version 120)"
        );
        for attr in [NODE_ATTR_DISABLE_RELAY_CLIENT, "only-tcp-443"] {
            let off = node("2.2.2.2/32", 120, &[attr]);
            assert!(!relay_client_enabled(&off), "{attr}");
            assert!(relay_servers(&off, [&peer], &grants).is_empty(), "{attr}");
        }
        assert!(relay_client_enabled(&self_node));
        // No grant, no server.
        assert!(relay_servers(&self_node, [&peer], &[]).is_empty());
        // A peer with no disco key cannot be sent a sealed request.
        let mut no_disco = peer.clone();
        no_disco.disco_key = None;
        assert!(relay_servers(&self_node, [&no_disco], &grants).is_empty());
        // A grant sourced from a node capability the peer holds counts too.
        let by_attr = node("1.1.1.1/32", 121, &["tag-relay"]);
        let cap_grant = CapGrant {
            src_pfxs: Vec::new(),
            src_node_caps: vec!["tag-relay".into()],
            dst_pfxs: vec!["2.2.2.2/32".parse().unwrap()],
            caps: BTreeMap::from([(RELAY_TARGET.to_string(), Vec::new())]),
        };
        assert_eq!(relay_servers(&self_node, [&by_attr], &[cap_grant]).len(), 1);
    }

    /// One disco frame sent over DERP: destination, region, frame.
    type Sent = (NodePublicKey, ts_derp::RegionId, Vec<u8>);

    /// Records every disco frame the client sends over DERP.
    #[derive(Clone, Default)]
    struct Recorder(Arc<std::sync::Mutex<Vec<Sent>>>);

    impl DiscoRelay for Recorder {
        async fn region_for_node(&self, _node: NodePublicKey) -> Option<ts_derp::RegionId> {
            None
        }

        async fn send_disco(&self, peer: NodePublicKey, region: ts_derp::RegionId, frame: Vec<u8>) {
            self.0.lock().unwrap().push((peer, region, frame));
        }
    }

    /// The wiring end to end: a peer holding `relay-target` on us becomes a relay server, an
    /// active relay-capable peer with no path gets a discovery, and the allocation request goes
    /// over DERP to the relay node's home region, sealed to its disco key and naming the pair.
    #[tokio::test]
    async fn an_active_peer_gets_an_allocation_request_to_the_relay_node() {
        let sock = Arc::new(
            MagicSock::bind(
                "127.0.0.1:0".parse().unwrap(),
                DiscoPrivateKey::random(),
                NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );
        tokio::time::pause();

        let relay_disco = DiscoPrivateKey::random();
        let mut relay_node = node("1.1.1.1/32", 121, &[]);
        relay_node.disco_key = Some(relay_disco.public_key());
        relay_node.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(7).unwrap()));
        let mut peer = node("1.1.1.2/32", 121, &[]);
        peer.id = 2;
        let peer_disco = peer.disco_key.unwrap();
        let mut db = PeerDb::default();
        db.upsert(&relay_node);
        db.upsert(&peer);
        let peer_db = Arc::new(RwLock::new(Some(Arc::new(db))));

        let self_node = Arc::new(node("2.2.2.2/32", 121, &[]));
        let (_self_tx, self_rx) = watch::channel(Some(self_node));
        let grants: CapGrants = Arc::new(vec![grant("1.1.1.1/32", "2.2.2.2/32", RELAY_TARGET)]);
        let (_grants_tx, grants_rx) = watch::channel(grants);
        sock.note_peer_activity(&peer_disco, discovery_now());

        let relay = Recorder::default();
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(run_relay_client(
            sock.clone(),
            peer_db,
            relay.clone(),
            self_rx,
            grants_rx,
            stopped,
        ));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        stop.send(true).unwrap();
        task.await.unwrap();

        assert!(sock.has_relay_servers());
        let sent = relay.0.lock().unwrap().clone();
        assert_eq!(
            sent.len(),
            1,
            "one request, to the one relay server: {sent:?}"
        );
        let (to, region, mut frame) = sent.into_iter().next().unwrap();
        assert_eq!(to, relay_node.node_key);
        assert_eq!(region, relay_node.derp_region.unwrap());
        match ts_magicsock::open(&relay_disco, &mut frame).unwrap() {
            ts_magicsock::Inbound::AllocateUdpRelayEndpointsRequest { client_disco, .. } => {
                assert!(client_disco.contains(&peer_disco));
            }
            other => panic!("expected an allocation request, got {other:?}"),
        }
    }
}

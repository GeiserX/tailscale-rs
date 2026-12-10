//! Tests for the pure derivations, Go's route-manager lookup cases ported onto them, and two actor
//! checks that the updaters calling them keep their publication rules.
//!
//! Addresses are documentation ranges only: peers sit in `192.0.2.0/24` and `2001:db8::/64`,
//! advertised subnets in `198.51.100.0/24`, and "the internet" is probed at `203.0.113.8` and
//! `2001:db8:ffff::1`.

use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Duration};

use kameo::{
    actor::{ActorRef, Spawn as _},
    message::{Context, Message},
};
use tokio::sync::watch;
use ts_bart::{RoutingTable, Table};
use ts_control::{ExitNodeSelector, Node, StableNodeId, TailnetAddress};
use ts_overlay_router::outbound::RouteAction as OutboundRouteAction;
use ts_packetfilter::FilterExt;
use ts_transport::{OverlayTransportId, PeerId};

use super::*;
use crate::{
    packetfilter::{LiveFilterRx, PacketfilterUpdater},
    peer_tracker::{PeerDb, PeerState},
    route_updater::{ActiveExitNode, PeerRouteUpdate, RouteUpdater},
};

const INTERNET_V4: &str = "203.0.113.8";
const INTERNET_V6: &str = "2001:db8:ffff::1";

/// A peer `n<id>` at `192.0.2.<id>` / `2001:db8::<id>`, whose accepted routes are its own two
/// addresses plus `routes` (as control's AllowedIPs are once the #365 clamp has run).
fn peer(id: u8, routes: &[&str]) -> Node {
    let v4: ipnet::IpNet = format!("192.0.2.{id}/32").parse().unwrap();
    let v6: ipnet::IpNet = format!("2001:db8::{id}/128").parse().unwrap();
    let mut node = crate::peer_tracker::tka_tests::peer_node(&format!("n{id}"), [id; 32], vec![]);
    node.id = i64::from(id);
    node.addresses = vec![v4, v6];
    node.tailnet_address = TailnetAddress {
        ipv4: v4.to_string().parse().unwrap(),
        ipv6: v6.to_string().parse().unwrap(),
    };
    node.accepted_routes = [v4, v6]
        .into_iter()
        .chain(routes.iter().map(|r| r.parse().unwrap()))
        .collect();
    node
}

fn exit_peer(id: u8) -> Node {
    peer(id, &["0.0.0.0/0", "::/0"])
}

fn peers(nodes: impl IntoIterator<Item = Node>) -> HashMap<PeerId, Node> {
    nodes
        .into_iter()
        .map(|n| (PeerId(n.id as u32), n))
        .collect()
}

fn prefs(accept_routes: bool, exit: Option<u8>) -> RoutePrefs {
    RoutePrefs {
        accept_routes,
        exit_node: exit.map(|id| ExitNodeSelector::StableId(StableNodeId(format!("n{id}")))),
    }
}

/// The peer the outbound table sends `ip` to, if any (Go `wantOutbound`).
fn outbound(routes: &PeerRoutes, ip: &str) -> Option<PeerId> {
    match routes.overlay_out.lookup(ip.parse().unwrap())? {
        OutboundRouteAction::Wireguard(id) => Some(*id),
        other => panic!("unexpected outbound action {other:?}"),
    }
}

/// The peer the source filter accepts `ip` from, if any.
fn source(table: &Table<PeerId>, ip: &str) -> Option<PeerId> {
    table.lookup(ip.parse().unwrap()).copied()
}

/// Both tables, checked to agree on `ip` (the cryptokey-routing coupling), returning that peer.
fn lookup(db: &HashMap<PeerId, Node>, prefs: &RoutePrefs, ip: &str) -> Option<PeerId> {
    let out = outbound(&peer_routes(db, prefs), ip);
    let src = source(&source_filter(db, prefs), ip);
    assert_eq!(out, src, "outbound and source filter disagree on {ip}");
    out
}

const P1: Option<PeerId> = Some(PeerId(1));
const P2: Option<PeerId> = Some(PeerId(2));

// ---- T1 / T2: peer_routes and source_filter ----

#[test]
fn t1_self_addresses_always_subnets_only_with_accept_routes() {
    let db = peers([peer(1, &["198.51.100.0/24"])]);
    assert_eq!(lookup(&db, &prefs(false, None), "192.0.2.1"), P1);
    assert_eq!(lookup(&db, &prefs(false, None), "2001:db8::1"), P1);
    assert_eq!(lookup(&db, &prefs(false, None), "198.51.100.5"), None);
    assert_eq!(lookup(&db, &prefs(true, None), "198.51.100.5"), P1);
}

#[test]
fn t1_exit_resolution_and_the_satisfied_bit() {
    let db = peers([exit_peer(1), peer(2, &[])]);

    let none = peer_routes(&db, &prefs(false, None));
    assert_eq!(
        (none.exit_node_id.clone(), none.exit_node_satisfied),
        (None, true)
    );
    assert_eq!(outbound(&none, INTERNET_V4), None);

    let selected = peer_routes(&db, &prefs(false, Some(1)));
    assert_eq!(selected.exit_node_id, Some(StableNodeId("n1".into())));
    assert!(selected.exit_node_satisfied);
    assert_eq!(outbound(&selected, INTERNET_V4), P1);

    // Resolves, but the peer advertises no default route: fail-closed, not satisfied.
    let no_default = peer_routes(&db, &prefs(false, Some(2)));
    assert_eq!(no_default.exit_node_id, Some(StableNodeId("n2".into())));
    assert!(!no_default.exit_node_satisfied);
    assert_eq!(outbound(&no_default, INTERNET_V4), None);

    // Selects nobody: no exit id, not satisfied, no default route.
    let stale = peer_routes(&db, &prefs(false, Some(9)));
    assert_eq!(
        (stale.exit_node_id.clone(), stale.exit_node_satisfied),
        (None, false)
    );
    assert_eq!(outbound(&stale, INTERNET_V4), None);
}

#[test]
fn t2_the_source_filter_gives_the_default_route_to_the_selected_exit_only() {
    let db = peers([exit_peer(1), exit_peer(2)]);
    for (exit, want) in [(None, None), (Some(1), P1), (Some(2), P2), (Some(9), None)] {
        let p = prefs(false, exit);
        assert_eq!(lookup(&db, &p, INTERNET_V4), want, "exit {exit:?}");
        assert_eq!(lookup(&db, &p, INTERNET_V6), want, "exit {exit:?}");
    }
}

/// Every selector form resolves through the production derivation, and changing the selector
/// against a fixed peer set moves the default route (both tables) to the newly selected peer.
#[test]
fn t1_t2_exit_selection_by_stable_id_ip_and_name() {
    let db = peers([exit_peer(1), exit_peer(2)]);
    let with = |sel: ExitNodeSelector| RoutePrefs {
        accept_routes: false,
        exit_node: Some(sel),
    };
    for (sel, want) in [
        (ExitNodeSelector::StableId(StableNodeId("n1".into())), P1),
        (ExitNodeSelector::Ip("192.0.2.1".parse().unwrap()), P1),
        (ExitNodeSelector::Ip("2001:db8::2".parse().unwrap()), P2),
        (ExitNodeSelector::Name("n2".into()), P2),
        (ExitNodeSelector::Name("N1.".into()), P1),
        (ExitNodeSelector::Ip("192.0.2.9".parse().unwrap()), None),
        (ExitNodeSelector::Name("nobody".into()), None),
    ] {
        let p = with(sel.clone());
        assert_eq!(lookup(&db, &p, INTERNET_V4), want, "{sel:?}");
        assert_eq!(lookup(&db, &p, INTERNET_V6), want, "{sel:?}");
        assert_eq!(
            peer_routes(&db, &p).exit_node_satisfied,
            want.is_some(),
            "{sel:?}"
        );
    }
}

#[test]
fn t1_t2_an_expired_peer_contributes_nothing() {
    let mut expired = exit_peer(1);
    expired.expired = true;
    let db = peers([expired]);
    let p = prefs(true, Some(1));
    assert_eq!(lookup(&db, &p, "192.0.2.1"), None);
    assert_eq!(lookup(&db, &p, INTERNET_V4), None);
    // It still resolves (the selector names it), but its default route is not installed.
    assert!(!peer_routes(&db, &p).exit_node_satisfied);
}

// ---- Go route-manager ports (net/routemanager/routemanager_test.go, v1.106.0) ----
// Lookup assertions only; OS routes, result flags and snapshot identity belong to other seams.

/// `TestSelfAddrs`.
#[test]
fn go_self_addrs() {
    let db = peers([peer(1, &[])]);
    let p = RoutePrefs::default();
    assert_eq!(lookup(&db, &p, "192.0.2.1"), P1);
    assert_eq!(lookup(&db, &p, "2001:db8::1"), P1);
    assert_eq!(lookup(&db, &p, "192.0.2.2"), None);
}

/// `TestRemovePeer`: a snapshot without the peer routes nothing to it.
#[test]
fn go_remove_peer() {
    let p = RoutePrefs::default();
    assert_eq!(lookup(&peers([peer(1, &[])]), &p, "192.0.2.1"), P1);
    assert_eq!(lookup(&peers([]), &p, "192.0.2.1"), None);
}

/// `TestExitNodeGating`.
#[test]
fn go_exit_node_gating() {
    let db = peers([exit_peer(1)]);
    // Not selected: no default route anywhere.
    assert_eq!(lookup(&db, &prefs(false, None), INTERNET_V4), None);
    // Selected.
    assert_eq!(lookup(&db, &prefs(false, Some(1)), INTERNET_V4), P1);
    assert_eq!(lookup(&db, &prefs(false, Some(1)), INTERNET_V6), P1);
    // Deselected: gone again.
    assert_eq!(lookup(&db, &prefs(false, None), INTERNET_V4), None);
    // Selecting a peer that doesn't advertise default routes adds nothing.
    let db = peers([exit_peer(1), peer(2, &[])]);
    assert_eq!(lookup(&db, &prefs(false, Some(2)), INTERNET_V4), None);
}

/// `TestRouteAll`.
#[test]
fn go_route_all() {
    let db = peers([peer(1, &["198.51.100.0/24"])]);
    assert_eq!(lookup(&db, &prefs(false, None), "198.51.100.5"), None);
    assert_eq!(lookup(&db, &prefs(true, None), "198.51.100.5"), P1);
    assert_eq!(lookup(&db, &prefs(false, None), "198.51.100.5"), None);
}

/// `TestPeerModifyRoutes`: swapping the advertised route moves the lookup with it.
#[test]
fn go_peer_modify_routes() {
    let p = prefs(true, None);
    let before = peers([peer(1, &["198.51.100.0/25"])]);
    assert_eq!(lookup(&before, &p, "198.51.100.5"), P1);
    let after = peers([peer(1, &["198.51.100.128/25"])]);
    assert_eq!(lookup(&after, &p, "198.51.100.5"), None);
    assert_eq!(lookup(&after, &p, "198.51.100.133"), P1);
}

/// `TestUpsertPeerNodeViewIneligible`, the `expired` case: an expired peer routes nothing, and the
/// update that clears the condition restores it. As in Go's `base`, both snapshots have home DERP
/// region 1 and only the expiry differs. (The `noDERPOrDisco` case is not ported: Rust routes such
/// a peer through its DERP fallback — divergence D5, recorded in the S3a scope.)
#[test]
fn go_upsert_peer_ineligible_expired() {
    let p = RoutePrefs::default();
    let base = || {
        let mut n = peer(1, &[]);
        n.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap()));
        n
    };
    let mut expired = base();
    expired.expired = true;
    assert_eq!(lookup(&peers([expired]), &p, "192.0.2.1"), None);
    assert_eq!(lookup(&peers([base()]), &p, "192.0.2.1"), P1);
}

// ---- T3: unlocked_verdict and filter_for_publication ----

/// A rule letting `src` reach every TCP port on `dst`.
fn tcp_rule(src: &str, dst: &str) -> ts_packetfilter::Rule {
    ts_packetfilter::Rule {
        src: ts_packetfilter::SrcMatch {
            pfxs: vec![src.parse().unwrap()],
            caps: vec![],
        },
        protos: vec![ts_packetfilter::IpProto::TCP],
        dst: vec![ts_packetfilter::DstMatch {
            ports: 0..=u16::MAX,
            ips: vec![dst.parse().unwrap()],
        }],
    }
}

fn compiled(rules: Vec<ts_packetfilter::Rule>) -> CompiledFilter {
    let mut filter = CompiledFilter::default();
    ts_packetfilter_state::apply_update(&mut filter, Some(rules), &Default::default());
    filter
}

/// Whether `filter` lets `src` open TCP 22 on `dst`.
fn admits(filter: &PacketFilterState, src: &str, dst: &str) -> bool {
    filter.0.can_access(
        &ts_packetfilter::PacketInfo {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            ip_proto: ts_packetfilter::IpProto::TCP,
            port: 22,
            l4: ts_packetfilter::L4Header::Unknown,
        },
        core::iter::empty(),
    )
}

#[test]
fn t3_unlocked_verdict() {
    let rules = compiled(vec![tcp_rule("192.0.2.9/32", "192.0.2.1/32")]);
    let unlocked: ipnet::IpNet = "192.0.2.9/32".parse().unwrap();
    let other: ipnet::IpNet = "192.0.2.10/32".parse().unwrap();
    assert!(unlocked_verdict(&rules, [&unlocked]));
    assert!(!unlocked_verdict(&rules, [&other]));
    assert!(!unlocked_verdict(&rules, []));
    assert!(!unlocked_verdict(&CompiledFilter::default(), [&unlocked]));
}

#[test]
fn t3_filter_for_publication() {
    let rules = compiled(vec![tcp_rule("192.0.2.9/32", "192.0.2.0/24")]);
    let a: IpAddr = "192.0.2.1".parse().unwrap();

    let plain = filter_for_publication(&rules, false, None);
    assert!(admits(&plain, "192.0.2.9", "192.0.2.1"));

    // A rejected filter is a deny-all, shields or not.
    assert!(!admits(
        &filter_for_publication(&rules, true, None),
        "192.0.2.9",
        "192.0.2.1"
    ));

    // Shields-up drops what is addressed to this node and leaves the rest to the ACL.
    let shielded = filter_for_publication(&rules, false, Some(&[a]));
    assert!(!admits(&shielded, "192.0.2.9", "192.0.2.1"));
    assert!(admits(&shielded, "192.0.2.9", "192.0.2.2"));

    // Shields-up on, no self address known yet: the ACL decides everything, but the wrapper is
    // still there, so a drop is still reported to the peer as a shields-up drop.
    let empty = filter_for_publication(&rules, false, Some(&[]));
    assert!(admits(&empty, "192.0.2.9", "192.0.2.1"));

    // Which publications carry the shields-up wrapper (the dataplane's drop reason).
    assert!(!plain.0.shields_up());
    assert!(!filter_for_publication(&rules, true, None).0.shields_up());
    assert!(shielded.0.shields_up());
    assert!(empty.0.shields_up());
    assert!(
        filter_for_publication(&rules, true, Some(&[a]))
            .0
            .shields_up()
    );
    assert!(
        filter_for_publication(&rules, true, Some(&[]))
            .0
            .shields_up()
    );
}

// ---- Actor checks: the updaters keep their publication rules around the derivations ----

fn forwarder_cfg(block_incoming: bool) -> crate::env::ForwarderConfig {
    crate::env::ForwarderConfig {
        accept_routes: false,
        accept_dns: true,
        exit_node: None,
        forward_routes: Vec::new(),
        forward_tcp_ports: Vec::new(),
        forward_udp_ports: Vec::new(),
        forward_all_ports: false,
        forward_exit_egress: false,
        block_incoming,
        exit_proxy: None,
        exit_node_dns: None,
        peerapi_port: None,
        taildrop_dir: None,
        enable_ipv6: false,
        wireguard_listen_port: None,
        network_monitor: false,
        port_mapper: None,
        persistent_keepalive_interval: None,
        ingress_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    }
}

/// A no-op message: once an `ask` of it returns, everything told to the actor before it has been
/// handled, and everything those handlers published is queued on the bus.
struct Settle;

impl Message<Settle> for RouteUpdater {
    type Reply = ();
    async fn handle(&mut self, _: Settle, _: &mut Context<Self, ()>) {}
}

impl Message<Settle> for PacketfilterUpdater {
    type Reply = ();
    async fn handle(&mut self, _: Settle, _: &mut Context<Self, ()>) {}
}

/// Records what the route updater publishes.
#[derive(Default)]
struct Seen {
    route_updates: usize,
    exit_edges: Vec<Option<StableNodeId>>,
    filters: usize,
}

struct Tap(Arc<std::sync::Mutex<Seen>>);

impl kameo::Actor for Tap {
    type Args = Arc<std::sync::Mutex<Seen>>;
    type Error = kameo::error::Infallible;
    async fn on_start(seen: Self::Args, _: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self(seen))
    }
}

impl Message<PeerRouteUpdate> for Tap {
    type Reply = ();
    async fn handle(&mut self, _: PeerRouteUpdate, _: &mut Context<Self, ()>) {
        self.0.lock().unwrap().route_updates += 1;
    }
}

impl Message<PacketFilterState> for Tap {
    type Reply = ();
    async fn handle(&mut self, _: PacketFilterState, _: &mut Context<Self, ()>) {
        self.0.lock().unwrap().filters += 1;
    }
}

impl Message<ActiveExitNode> for Tap {
    type Reply = ();
    async fn handle(&mut self, m: ActiveExitNode, _: &mut Context<Self, ()>) {
        let id = m.node.map(|n| n.stable_id.clone());
        self.0.lock().unwrap().exit_edges.push(id);
    }
}

/// The bus delivers to each subscriber in order, so once the tap has seen this it has seen
/// everything published before it.
#[derive(Clone)]
struct Barrier(Arc<tokio::sync::Notify>);

impl Message<Barrier> for Tap {
    type Reply = ();
    async fn handle(&mut self, m: Barrier, _: &mut Context<Self, ()>) {
        m.0.notify_one();
    }
}

fn peer_state(nodes: impl IntoIterator<Item = Node>) -> Arc<PeerState> {
    let mut db = PeerDb::default();
    for node in nodes {
        db.upsert(&node);
    }
    Arc::new(PeerState {
        deletions: Default::default(),
        upserts: Default::default(),
        peers: Arc::new(db),
        silent_disco: false,
    })
}

/// T1's publication rules around `derive::peer_routes`: every `PeerState` (a preference republish
/// with the same rows included) publishes the route update even when the underlay is unchanged;
/// `ActiveExitNode` goes out only when the active exit's stable ID changes, not when the same exit
/// changes another field.
#[tokio::test]
async fn t1_route_updater_publication_rules() {
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let (env, cells) = Env::new_with_runtime_txs(
        ts_keys::NodeState::generate(),
        shutdown_rx,
        forwarder_cfg(false),
    );
    let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
    let (_home_tx, home_rx) = watch::channel(None);
    let multiderp = crate::multiderp::Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
    let direct =
        crate::direct::DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));
    let (active_tx, active_rx) = watch::channel(None);
    let updater = RouteUpdater::spawn((
        multiderp,
        direct,
        env.clone(),
        OverlayTransportId(1),
        OverlayTransportId(2),
        active_tx,
    ));
    let seen: Arc<std::sync::Mutex<Seen>> = Default::default();
    let tap = Tap::spawn(seen.clone());
    env.subscribe::<PeerRouteUpdate>(&tap).await.unwrap();
    env.subscribe::<ActiveExitNode>(&tap).await.unwrap();
    env.subscribe::<Barrier>(&tap).await.unwrap();

    let drained = async || {
        updater.ask(Settle).await.unwrap();
        let delivered = Arc::new(tokio::sync::Notify::new());
        env.publish(Barrier(delivered.clone())).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), delivered.notified())
            .await
            .expect("the tap sees the barrier");
        let seen = seen.lock().unwrap();
        (seen.route_updates, seen.exit_edges.clone())
    };
    let deliver = async |state: &Arc<PeerState>| {
        updater.tell(state.clone()).await.unwrap();
        drained().await
    };

    let mut exit = exit_peer(1);
    exit.peerapi_port = Some(1);
    let rows = peer_state([exit.clone(), peer(2, &[])]);

    assert_eq!(
        deliver(&rows).await,
        (1, vec![]),
        "first rows publish routes, no exit edge"
    );
    assert_eq!(
        deliver(&rows).await,
        (2, vec![]),
        "a republish of the same rows still publishes the route update"
    );

    cells
        .exit_node
        .send_replace(Some(ExitNodeSelector::StableId(StableNodeId("n1".into()))));
    let n1 = Some(StableNodeId("n1".into()));
    assert_eq!(
        deliver(&rows).await,
        (3, vec![n1.clone()]),
        "selecting the exit publishes one edge with an unchanged underlay"
    );
    assert_eq!(
        *active_rx.borrow(),
        n1,
        "the active-exit cell follows the edge"
    );

    exit.peerapi_port = Some(2);
    assert_eq!(
        deliver(&peer_state([exit, peer(2, &[])])).await,
        (4, vec![n1.clone()]),
        "a change of the same exit's other fields publishes no new edge"
    );

    // An unforced rebuild (a DERP route change) with the underlay unchanged: the exit edge still
    // goes out, but the route update is skipped.
    cells.exit_node.send_replace(None);
    updater
        .tell(crate::multiderp::DerpRoutesChanged)
        .await
        .unwrap();
    assert_eq!(
        drained().await,
        (4, vec![n1, None]),
        "an unforced rebuild publishes the edge but not the unchanged routes"
    );
}

/// The netmap carrying whichever of the self node and the packet filter is given.
fn netmap(
    node: Option<Node>,
    rules: Option<Vec<ts_packetfilter::Rule>>,
) -> Arc<ts_control::StateUpdate> {
    let mut update = ts_control::FoldedMap::default().state_update();
    update.node = node;
    update.packetfilter = rules.map(|r| (Some(r), Default::default()));
    Arc::new(update)
}

async fn published(filter_rx: &mut LiveFilterRx) -> PacketFilterState {
    tokio::time::timeout(Duration::from_secs(5), filter_rx.changed())
        .await
        .expect("the updater republished within five seconds")
        .expect("the live-filter cell is still open");
    filter_rx.borrow_and_update().clone().expect("a filter")
}

/// T3's publication rules around the derivations, with shields-up on: a self-only update retains
/// the new self address without publishing, and the next filter update wraps with it.
#[tokio::test]
async fn t3_shields_follow_the_retained_self_address() {
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let env = Env::new(
        ts_keys::NodeState::generate(),
        shutdown_rx,
        forwarder_cfg(true),
    );
    let (cap_grants_tx, _cap_grants_rx) = watch::channel(Default::default());
    let (filter_tx, mut filter_rx) = watch::channel(None);
    let (health_tx, _health_rx) = watch::channel(false);
    let updater = PacketfilterUpdater::spawn((env.clone(), cap_grants_tx, filter_tx, health_tx));
    let rule = || vec![tcp_rule("192.0.2.9/32", "192.0.2.0/24")];

    // The bus side of the publication, next to the live cell.
    let seen: Arc<std::sync::Mutex<Seen>> = Default::default();
    let tap = Tap::spawn(seen.clone());
    env.subscribe::<PacketFilterState>(&tap).await.unwrap();
    env.subscribe::<Barrier>(&tap).await.unwrap();
    let bus_filters = async || {
        updater.ask(Settle).await.unwrap();
        let delivered = Arc::new(tokio::sync::Notify::new());
        env.publish(Barrier(delivered.clone())).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), delivered.notified())
            .await
            .expect("the tap sees the barrier");
        seen.lock().unwrap().filters
    };

    updater
        .tell(netmap(Some(peer(1, &[])), Some(rule())))
        .await
        .unwrap();
    let first = published(&mut filter_rx).await;
    assert!(
        !admits(&first, "192.0.2.9", "192.0.2.1"),
        "self A is shielded"
    );
    assert!(admits(&first, "192.0.2.9", "192.0.2.2"));
    assert_eq!(bus_filters().await, 1);

    updater
        .tell(netmap(Some(peer(2, &[])), None))
        .await
        .unwrap();
    updater.ask(Settle).await.unwrap();
    assert!(
        !filter_rx.has_changed().unwrap(),
        "a self-only update publishes nothing"
    );
    assert_eq!(
        bus_filters().await,
        1,
        "a self-only update publishes nothing on the bus either"
    );

    updater.tell(netmap(None, Some(rule()))).await.unwrap();
    let next = published(&mut filter_rx).await;
    assert!(
        admits(&next, "192.0.2.9", "192.0.2.1"),
        "A is no longer this node"
    );
    assert!(
        !admits(&next, "192.0.2.9", "192.0.2.2"),
        "self B is shielded"
    );
    assert!(next.0.shields_up());
    assert_eq!(bus_filters().await, 2);
}

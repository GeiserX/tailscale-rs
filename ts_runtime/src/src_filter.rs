use std::{
    net::IpAddr,
    sync::{Arc, PoisonError, RwLock},
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use ts_bart::{RoutingTable, Table};
use ts_transport::PeerId;

use crate::{
    Error,
    env::Env,
    peer_tracker::{PeerDb, PeerState},
};

pub struct SourceFilterUpdater {
    env: Env,
}

impl kameo::Actor for SourceFilterUpdater {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<PeerState>>(&slf).await?;

        Ok(Self { env })
    }
}

/// A source filter, and the peers it is for.
#[derive(Clone, Default)]
pub struct SourceFilterState(pub Arc<Table<PeerId>>, pub Arc<PeerDb>);

/// The source filter that the dataplane checks packets by, for the forwarder: it counts a flow for the
/// node that may send from its address.
///
/// The dataplane replaces both in one step, so the forwarder knows the sender of every packet that
/// passes the filter. One case remains. If an address moves to another node while a packet from it
/// waits for the forwarder, the flow counts for the new node until it ends.
#[derive(Clone, Default)]
pub(crate) struct SourceOwners(Arc<RwLock<SourceFilterState>>);

impl SourceOwners {
    /// Returns the old state, which can be large: drop it after the lock of the dataplane.
    pub(crate) fn replace(&self, state: SourceFilterState) -> SourceFilterState {
        let mut current = self.0.write().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut *current, state)
    }

    /// The control ID of the node that may send from `source`. Not the peer, because a new key makes
    /// the node another peer while its flows are open.
    pub(crate) fn node_at(&self, source: IpAddr) -> Option<u64> {
        let current = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let SourceFilterState(table, peers) = &*current;
        let node = peers.peers().get(table.lookup(source)?)?;
        Some(node.id.cast_unsigned())
    }
}

impl Message<Arc<PeerState>> for SourceFilterUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        state_update: Arc<PeerState>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        // Resolve the exit-node selector against the live peer set once. The route updater resolves
        // the same selector the same (deterministic) way, so both agree on the chosen peer — the
        // cryptokey-routing coupling the comment below depends on.
        let exit_node_id = self
            .env
            .exit_node()
            .as_ref()
            .and_then(|sel| sel.resolve(state_update.peers.peers().values()));

        // Inbound source validation. This MUST use the same filtered set as the outbound route
        // table in `route_updater.rs` (both come from [`peer_routes`] with the same
        // `env.accept_routes()` and the exit node resolved from `env.exit_node`), so a peer can only
        // source traffic from the exact subnets we route to it. Reading the live `accept_routes`
        // cell means a runtime toggle tightens this source filter in lock-step with the route table
        // (a flip OFF removes a now-unrouted subnet from BOTH — never accept a source for a route
        // we dropped).
        let src_filter = source_filter(
            &state_update.peers,
            self.env.accept_routes(),
            exit_node_id.as_ref(),
        );

        tracing::trace!(updated_source_filter = ?src_filter);

        let state = SourceFilterState(Arc::new(src_filter), state_update.peers.clone());
        if let Err(e) = self.env.publish(state).await {
            tracing::error!(error = %e, "publishing source filter state");
        }
    }
}

/// The inbound source filter for `peers`: which peer may send from each prefix.
pub(crate) fn source_filter(
    peers: &PeerDb,
    accept_routes: bool,
    exit_node: Option<&ts_control::StableNodeId>,
) -> Table<PeerId> {
    let mut table = Table::default();
    for (id, route) in peer_routes(peers, accept_routes, exit_node) {
        table.insert(route.to_owned(), id);
    }
    table
}

/// The routes each peer row owns: [`Node::routes_to_install`](ts_control::Node::routes_to_install)
/// of every row, except the rows that lose a shared node key to a live row with a higher node ID
/// ([`contested_rows`](crate::dataplane::contested_rows)).
///
/// The outbound route table and the inbound source filter are both built from this, so they give
/// a shared key's prefixes to the row that holds the key in the tunnel. A losing row has no tunnel
/// peer: a route to it drops the packet, and a source filter entry for it rejects packets from the
/// winner. Both tables are rebuilt from each snapshot, so a losing row gets its routes back on the
/// first snapshot where it is the only live holder of its key.
///
/// Go has one WireGuard peer per key, whose allowed IPs come from the node `nodeByKey` gives the
/// key, the highest node ID (`ipn/ipnlocal/node_backend.go:278-297`, `node_backend.go:781-787`).
///
/// The rows come by ascending node ID. Both tables keep the last entry for a prefix, so of the rows
/// that have the same prefix the one with the highest ID gets it, in both directions.
pub(crate) fn peer_routes<'a>(
    peers: &'a PeerDb,
    accept_routes: bool,
    exit_node: Option<&'a ts_control::StableNodeId>,
) -> impl Iterator<Item = (PeerId, &'a ipnet::IpNet)> + 'a {
    let contested = crate::dataplane::contested_rows(peers);
    let mut rows: Vec<_> = peers.peers().iter().collect();
    rows.retain(|(id, _)| !contested.contains(id));
    rows.sort_unstable_by_key(|(id, node)| (node.id, **id));
    rows.into_iter().flat_map(move |(&id, node)| {
        node.routes_to_install(accept_routes, exit_node)
            .map(move |route| (id, route))
    })
}

/// The peer that may send from `ip`: the one with the longest route to it.
fn sender_at(
    peers: &PeerDb,
    accept_routes: bool,
    exit_node: Option<&ts_control::StableNodeId>,
    ip: std::net::IpAddr,
) -> Option<PeerId> {
    // `max_by_key` gives the last of equal ones, which is the one a table keeps.
    peer_routes(peers, accept_routes, exit_node)
        .filter(|(_, route)| route.contains(&ip))
        .max_by_key(|(_, route)| route.prefix_len())
        .map(|(id, _)| id)
}

/// The peer that a packet from `ip` comes from, if `ip` is a single address of that peer. With other
/// settings than the ones here it must be the same peer, or nobody has the address.
///
/// This is for what gives a peer rights. The source filter gets a new `accept_routes` or exit node
/// earlier or later than its readers do, and in between a rule that goes by the settings would name
/// the wrong peer. Without accepted routes, only routes to a single address count. An exit node has no
/// longer one, so it cannot change who sends from `ip`.
pub(crate) fn peer_always_at(peers: &PeerDb, ip: std::net::IpAddr) -> Option<&ts_control::Node> {
    let id = sender_at(peers, false, None, ip)?;
    let node = peers.peers().get(&id)?;
    let has_ip = crate::status::node_ips(node).any(|own| own == ip);
    (has_ip && sender_at(peers, true, None, ip) == Some(id)).then_some(node)
}

/// [`peer_always_at`] for many addresses: the tables are built once.
pub(crate) fn peers_always_at<'a>(
    peers: &'a PeerDb,
) -> impl Fn(std::net::IpAddr) -> Option<&'a ts_control::Node> {
    let [without, with] = [false, true].map(|accept| source_filter(peers, accept, None));
    move |ip| {
        let id = without.lookup(ip)?;
        let node = peers.peers().get(id)?;
        let has_ip = crate::status::node_ips(node).any(|own| own == ip);
        (has_ip && with.lookup(ip) == Some(id)).then_some(node)
    }
}

/// The peer that has the address `ip`. If, whatever the settings, only one peer may ever send from
/// `ip`, it is that one, or nobody if it does not have `ip` as an address. If different peers may, with
/// different settings, nobody has it.
///
/// If no peer may with any setting, the address brings no packets. Then it belongs to the peer that
/// names it, a live one and the highest node ID first.
pub(crate) fn peer_at(peers: &PeerDb, ip: std::net::IpAddr) -> Option<&ts_control::Node> {
    let [without, with] = [false, true].map(|accept| sender_at(peers, accept, None, ip));
    let mut senders: Vec<_> = without.into_iter().chain(with).collect();
    // A default route loses to every other one, so an exit node may send from `ip` only if nobody else
    // may. If that holds with any setting, it does without accepted routes.
    if without.is_none() {
        let contested = crate::dataplane::contested_rows(peers);
        let exits = peers.peers().iter().filter(|(id, node)| {
            let mut routes = node.routes_to_install(false, Some(&node.stable_id));
            !contested.contains(id) && routes.any(|route| route.contains(&ip))
        });
        senders.extend(exits.map(|(id, _)| *id));
    }
    let has_ip = |node: &&ts_control::Node| crate::status::node_ips(node).any(|own| own == ip);
    match senders.first() {
        Some(first) if senders.iter().all(|id| id == first) => {
            peers.peers().get(first).filter(has_ip)
        }
        Some(_) => None,
        None => {
            let named = peers.peers().values().filter(has_ip);
            named.max_by_key(|node| (!node.expired, node.id))
        }
    }
}

#[cfg(test)]
mod tests {
    use ts_control::{Node, StableNodeId, TailnetAddress};

    use super::*;

    fn subnet_router_node() -> Node {
        Node {
            id: 1,
            stable_id: StableNodeId("n1".to_string()),
            hostname: "router".to_string(),
            user_id: 0,
            tailnet: Some("ts.net".to_string()),
            tags: vec![],
            addresses: vec![
                "100.64.0.7/32".parse().unwrap(),
                "fd7a::7/128".parse().unwrap(),
            ],
            tailnet_address: TailnetAddress {
                ipv4: "100.64.0.7/32".parse().unwrap(),
                ipv6: "fd7a::7/128".parse().unwrap(),
            },
            node_key: [0u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            key_signature: vec![],
            machine_key: None,
            disco_key: None,
            // Own tailnet addresses plus an advertised LAN subnet.
            accepted_routes: vec![
                "100.64.0.7/32".parse().unwrap(),
                "fd7a::7/128".parse().unwrap(),
                "192.168.1.0/24".parse().unwrap(),
            ],
            underlay_addresses: vec![],
            derp_region: Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap())),
            cap: Default::default(),
            cap_map: Default::default(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            stable_tailnet_id: None,
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
            extra: Default::default(),
        }
    }

    /// Build the source-filter table the same way the `Arc<PeerState>` handler does, for a single
    /// peer, under the given `accept_routes` and exit-node selection.
    fn build_table(
        node: &Node,
        accept_routes: bool,
        exit_node: Option<&StableNodeId>,
    ) -> Table<PeerId> {
        let mut t = Table::default();
        for route in node.routes_to_install(accept_routes, exit_node) {
            t.insert(route.to_owned(), PeerId(node.id as u32));
        }
        t
    }

    #[test]
    fn subnet_source_rejected_unless_accept_routes() {
        let node = subnet_router_node();
        let peer = PeerId(node.id as u32);

        // accept_routes off: the peer may source its own tailnet addresses, but a packet sourced
        // from inside its advertised subnet is NOT attributable to it (anti-spoof, fail-closed).
        let off = build_table(&node, false, None);
        assert_eq!(off.lookup("100.64.0.7".parse().unwrap()), Some(&peer));
        assert_eq!(off.lookup("fd7a::7".parse().unwrap()), Some(&peer));
        assert_eq!(off.lookup("192.168.1.5".parse().unwrap()), None);

        // accept_routes on: the peer may now source the advertised subnet too.
        let on = build_table(&node, true, None);
        assert_eq!(on.lookup("192.168.1.5".parse().unwrap()), Some(&peer));
    }

    /// Two live rows share a node key and a subnet route. Only the row with the higher node ID
    /// holds the key in the tunnel, so only it may source the shared subnet and its own address,
    /// and the losing row may source nothing. Once the winner leaves, the other row gets its
    /// sources back.
    #[test]
    fn a_row_that_loses_a_shared_key_sources_nothing() {
        let row = |stable: &str, id: u8| {
            let mut n = subnet_router_node();
            n.id = id.into();
            n.stable_id = StableNodeId(stable.to_string());
            n.hostname = stable.to_string();
            let addr: ipnet::IpNet = format!("100.64.0.{id}/32").parse().unwrap();
            n.addresses = vec![addr];
            n.tailnet_address.ipv4 = format!("100.64.0.{id}/32").parse().unwrap();
            n.tailnet_address.ipv6 = format!("fd7a::{id}/128").parse().unwrap();
            n.accepted_routes = vec![addr, "192.168.1.0/24".parse().unwrap()];
            n.node_key = [7u8; 32].into();
            n
        };
        let subnet_host = "192.168.1.5".parse().unwrap();

        // Fresh dbs iterate in their own order, so an order-dependent result shows up.
        for loser_first in [true, false] {
            for _ in 0..16 {
                let mut db = PeerDb::default();
                let (loser, winner) = if loser_first {
                    let loser = db.upsert(&row("loser", 1));
                    (loser, db.upsert(&row("winner", 2)))
                } else {
                    let winner = db.upsert(&row("winner", 2));
                    (db.upsert(&row("loser", 1)), winner)
                };

                let table = source_filter(&db, true, None);
                assert_eq!(table.lookup(subnet_host), Some(&winner));
                assert_eq!(table.lookup("100.64.0.2".parse().unwrap()), Some(&winner));
                assert_eq!(table.lookup("100.64.0.1".parse().unwrap()), None);

                db.remove(&StableNodeId("winner".into()));
                let table = source_filter(&db, true, None);
                assert_eq!(table.lookup(subnet_host), Some(&loser));
                assert_eq!(table.lookup("100.64.0.1".parse().unwrap()), Some(&loser));
            }
        }
    }

    /// Guards the runtime accept-routes toggle (`Device::set_accept_routes` → the `Env::accept_routes`
    /// watch cell). Against a FIXED peer set, re-filtering after a flip must ADD the advertised subnet
    /// on ON and REMOVE it on OFF — the anti-leak removal direction, in lock-step with the route
    /// table (both rebuild from the same `routes_to_install` against the same live cell). The peer's
    /// own tailnet address stays reachable regardless. Pure (no `Env` / network) — the network-free
    /// analog of flipping the cell, mirroring `exit_node_selector_change_reresolves_to_different_peer`.
    #[test]
    fn accept_routes_toggle_adds_then_removes_subnet_source() {
        let node = subnet_router_node();
        let peer = PeerId(node.id as u32);
        let subnet_host = "192.168.1.5".parse().unwrap();
        let own_addr = "100.64.0.7".parse().unwrap();

        // ON: the advertised subnet source is attributable to the peer.
        let on = build_table(&node, true, None);
        assert_eq!(on.lookup(subnet_host), Some(&peer));
        assert_eq!(on.lookup(own_addr), Some(&peer));

        // Flip OFF (same fixed node): the subnet source is REMOVED from the filter (the anti-leak
        // removal — never accept a source for a route we no longer install), own addr kept.
        let off = build_table(&node, false, None);
        assert_eq!(
            off.lookup(subnet_host),
            None,
            "flip OFF removes the subnet from the source filter"
        );
        assert_eq!(
            off.lookup(own_addr),
            Some(&peer),
            "the peer's own tailnet addr is always reachable"
        );

        // Flip back ON: re-widens (repeatable / idempotent toggling).
        let on_again = build_table(&node, true, None);
        assert_eq!(
            on_again.lookup(subnet_host),
            Some(&peer),
            "OFF→ON re-installs the subnet source"
        );
    }

    /// A peer advertising a default route may only source arbitrary internet IPs when it is the
    /// selected exit node — the inbound source filter is coupled to the outbound route table.
    fn exit_router_node() -> Node {
        let mut n = subnet_router_node();
        n.stable_id = StableNodeId("exit1".to_string());
        n.accepted_routes = vec![
            "100.64.0.7/32".parse().unwrap(),
            "fd7a::7/128".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
            "::/0".parse().unwrap(),
        ];
        n
    }

    #[test]
    fn internet_source_rejected_unless_peer_is_exit_node() {
        let node = exit_router_node();
        let peer = PeerId(node.id as u32);
        let arbitrary_internet_ip = "8.8.8.8".parse().unwrap();

        // No exit node selected: the peer may source its own tailnet address, but NOT an arbitrary
        // internet IP — return traffic from the internet is not attributable to it (fail-closed).
        let none = build_table(&node, false, None);
        assert_eq!(none.lookup("100.64.0.7".parse().unwrap()), Some(&peer));
        assert_eq!(none.lookup(arbitrary_internet_ip), None);

        // A different peer is the exit node: this peer still may not source internet IPs.
        let other = StableNodeId("exit2".to_string());
        let other_sel = build_table(&node, false, Some(&other));
        assert_eq!(other_sel.lookup(arbitrary_internet_ip), None);

        // This peer is the selected exit node: it may now source arbitrary internet IPs (return
        // traffic), matched by its installed default route.
        let me = StableNodeId("exit1".to_string());
        let sel = build_table(&node, false, Some(&me));
        assert_eq!(sel.lookup(arbitrary_internet_ip), Some(&peer));
    }

    /// End-to-end of the runtime path: an `ExitNodeSelector` (by IP or name) is resolved against
    /// the peer set first, then fed to `routes_to_install` — exactly as the `Arc<PeerState>`
    /// handler does. Proves IP/name selection actually installs the exit peer's default route.
    fn build_table_resolved(
        node: &Node,
        accept_routes: bool,
        selector: Option<&ts_control::ExitNodeSelector>,
    ) -> Table<PeerId> {
        let peers = [node.clone()];
        let resolved = selector.and_then(|s| s.resolve(peers.iter()));
        let mut t = Table::default();
        for route in node.routes_to_install(accept_routes, resolved.as_ref()) {
            t.insert(route.to_owned(), PeerId(node.id as u32));
        }
        t
    }

    /// A second exit-advertising peer with a distinct stable id / IP, so we can prove that
    /// *changing* the selector re-resolves to a *different* peer against a fixed peer set.
    fn exit_router_node_2() -> Node {
        let mut n = exit_router_node();
        n.id = 2;
        n.stable_id = StableNodeId("exit2".to_string());
        n.hostname = "router2".to_string();
        // The whole assigned list moves with the identity projection derived from it. Leaving the
        // cloned `.7` behind would credit this node with a prefix control gave the *other* peer.
        n.addresses = vec![
            "100.64.0.8/32".parse().unwrap(),
            "fd7a::8/128".parse().unwrap(),
        ];
        n.tailnet_address = TailnetAddress {
            ipv4: "100.64.0.8/32".parse().unwrap(),
            ipv6: "fd7a::8/128".parse().unwrap(),
        };
        n.accepted_routes = vec![
            "100.64.0.8/32".parse().unwrap(),
            "fd7a::8/128".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
            "::/0".parse().unwrap(),
        ];
        n
    }

    /// Build the whole-tailnet source-filter table exactly as the `Arc<PeerState>` handler does:
    /// resolve the selector ONCE against the full peer set, then attribute each peer's
    /// `routes_to_install` (under that one resolved exit) into the table. This is the path the
    /// runtime re-runs whenever the `env.exit_node` watch cell changes — so calling it twice with
    /// two different selectors is the network-free equivalent of `set_exit_node` flipping the cell.
    fn build_table_resolved_multi(
        peers: &[Node],
        accept_routes: bool,
        selector: Option<&ts_control::ExitNodeSelector>,
    ) -> Table<PeerId> {
        let resolved = selector.and_then(|s| s.resolve(peers.iter()));
        let mut t = Table::default();
        for node in peers {
            for route in node.routes_to_install(accept_routes, resolved.as_ref()) {
                t.insert(route.to_owned(), PeerId(node.id as u32));
            }
        }
        t
    }

    /// Guards runtime exit-node switching (`Device::set_exit_node` -> `Env::exit_node` watch cell).
    /// Against a FIXED two-exit peer set, re-resolving with a CHANGED selector must attribute the
    /// internet source to the newly-selected peer and no longer to the old one. A regression that
    /// caches a resolved snapshot instead of re-reading the cell would keep returning the first
    /// peer here and fail. Pure: no Env, no network, no tokio.
    #[test]
    fn exit_node_selector_change_reresolves_to_different_peer() {
        use ts_control::ExitNodeSelector;

        let exit1 = exit_router_node(); // id 1, "exit1", 100.64.0.7
        let exit2 = exit_router_node_2(); // id 2, "exit2", 100.64.0.8
        let peers = [exit1.clone(), exit2.clone()];
        let peer1 = PeerId(exit1.id as u32);
        let peer2 = PeerId(exit2.id as u32);
        let arbitrary_internet_ip = "8.8.8.8".parse().unwrap();

        // Selector A -> exit1: internet source attributed to exit1, NOT exit2.
        let a = build_table_resolved_multi(
            &peers,
            false,
            Some(&ExitNodeSelector::Ip("100.64.0.7".parse().unwrap())),
        );
        assert_eq!(a.lookup(arbitrary_internet_ip), Some(&peer1));
        assert_eq!(a.lookup("100.64.0.8".parse().unwrap()), Some(&peer2)); // exit2 still sources only its own tailnet addr
        assert_ne!(a.lookup(arbitrary_internet_ip), Some(&peer2));

        // Selector B -> exit2 (same fixed peer set): internet source now exit2, NOT exit1.
        let b = build_table_resolved_multi(
            &peers,
            false,
            Some(&ExitNodeSelector::StableId(StableNodeId("exit2".into()))),
        );
        assert_eq!(b.lookup(arbitrary_internet_ip), Some(&peer2));
        assert_ne!(b.lookup(arbitrary_internet_ip), Some(&peer1));

        // None -> fail-closed: NEITHER peer is the internet source (no `/0` source admitted).
        let none = build_table_resolved_multi(&peers, false, None);
        assert_eq!(none.lookup(arbitrary_internet_ip), None);
        // Each peer still sources only its own tailnet address.
        assert_eq!(none.lookup("100.64.0.7".parse().unwrap()), Some(&peer1));
        assert_eq!(none.lookup("100.64.0.8".parse().unwrap()), Some(&peer2));
    }

    /// `exit_router_node_2` renumbers a clone of the `.7` router to `.8`, so its `addresses` (Go
    /// `Node.Addresses` — the prefixes control assigned *this* node) must move with it. A stale
    /// `.7` left in that list credits this peer with the other peer's address, and because
    /// `Node::is_router` asks "does this node route anything besides its own addresses" of exactly
    /// that list, it also reads a peer advertising nothing but its own prefixes as a router.
    #[test]
    fn renumbered_exit_fixture_owns_the_addresses_it_is_assigned() {
        let exit2 = exit_router_node_2();
        let own = vec![
            ipnet::IpNet::V4(exit2.tailnet_address.ipv4),
            ipnet::IpNet::V6(exit2.tailnet_address.ipv6),
        ];

        // Strip the advertised default routes: what is left is this node's own assigned prefixes
        // and nothing else, which is the definition of "not a router".
        let mut plain = exit2.clone();
        plain.accepted_routes = own.clone();
        assert!(
            !plain.is_router(),
            "a peer advertising only the prefixes it was assigned is not a router"
        );

        assert_eq!(
            exit2.addresses, own,
            "the assigned list follows the renumber"
        );
        assert!(
            !exit2.addresses.contains(&"100.64.0.7/32".parse().unwrap()),
            "the .7 peer's address stays the .7 peer's"
        );
    }

    #[test]
    fn exit_node_selected_by_ip_or_name_installs_default_route() {
        use ts_control::ExitNodeSelector;

        let node = exit_router_node(); // stable_id "exit1", tailnet ipv4 100.64.0.7
        let peer = PeerId(node.id as u32);
        let arbitrary_internet_ip = "8.8.8.8".parse().unwrap();

        // Selected by tailnet IP: resolves to this peer, default route installed.
        let by_ip = build_table_resolved(
            &node,
            false,
            Some(&ExitNodeSelector::Ip("100.64.0.7".parse().unwrap())),
        );
        assert_eq!(by_ip.lookup(arbitrary_internet_ip), Some(&peer));

        // Selected by MagicDNS name (the helper's hostname is "router" in tailnet "ts.net").
        let by_name = build_table_resolved(
            &node,
            false,
            Some(&ExitNodeSelector::Name("router.ts.net".into())),
        );
        assert_eq!(by_name.lookup(arbitrary_internet_ip), Some(&peer));

        // A non-matching IP selector resolves to None => fail-closed, no internet source allowed.
        let by_wrong_ip = build_table_resolved(
            &node,
            false,
            Some(&ExitNodeSelector::Ip("100.64.0.99".parse().unwrap())),
        );
        assert_eq!(by_wrong_ip.lookup(arbitrary_internet_ip), None);
    }

    /// Overlapping-prefix eligibility (Go `net/routemanager/routemanager.go:416-421`):
    /// - an unusable router (no disco key, no home DERP, not WireGuard-only) advertising
    ///   `10.99.0.0/16` must not shadow a working exit node's `/0` for `10.99.1.2` in either
    ///   outbound routing or inbound source attribution;
    /// - a WireGuard-only router keeps its prefixes;
    /// - a delta that adds disco key or home DERP restores the peer's routes immediately, and a
    ///   reverse delta that clears both removes them immediately.
    #[test]
    fn unreachable_router_does_not_shadow_exit_node_and_tracks_deltas() {
        let mut router = subnet_router_node();
        router.id = 10;
        router.stable_id = StableNodeId("r-unusable".into());
        router.node_key = ts_keys::NodePrivateKey::random().public_key();
        router.addresses = vec![
            "100.64.0.10/32".parse().unwrap(),
            "fd7a::10/128".parse().unwrap(),
        ];
        router.tailnet_address = TailnetAddress {
            ipv4: "100.64.0.10/32".parse().unwrap(),
            ipv6: "fd7a::10/128".parse().unwrap(),
        };
        router.accepted_routes = vec![
            "100.64.0.10/32".parse().unwrap(),
            "fd7a::10/128".parse().unwrap(),
            "10.99.0.0/16".parse().unwrap(),
        ];
        router.disco_key = None;
        router.derp_region = None;
        router.is_wireguard_only = false;

        let mut exit = exit_router_node_2();
        exit.id = 20;
        exit.stable_id = StableNodeId("exit-ok".into());
        exit.node_key = ts_keys::NodePrivateKey::random().public_key();
        exit.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap()));

        let target: core::net::IpAddr = "10.99.1.2".parse().unwrap();

        let make_db = |r: &Node, e: &Node| -> (PeerDb, PeerId, PeerId) {
            let mut db = PeerDb::default();
            db.upsert(r);
            db.upsert(e);
            let r_id = db.get(&r.id).unwrap().0;
            let e_id = db.get(&e.id).unwrap().0;
            (db, r_id, e_id)
        };

        let out_peer = |t: &Table<ts_overlay_router::outbound::RouteAction>, ip| match t.lookup(ip)
        {
            Some(ts_overlay_router::outbound::RouteAction::Wireguard(id)) => Some(*id),
            _ => None,
        };

        // 1. Unusable router: both outbound routing and source attribution fall through to exit.
        let (db, _, exit_id) = make_db(&router, &exit);
        let (out, has_default) =
            crate::route_updater::overlay_routes(&db, true, Some(&exit.stable_id));
        let src = source_filter(&db, true, Some(&exit.stable_id));
        assert!(has_default);
        assert_eq!(out_peer(&out, target), Some(exit_id));
        assert_eq!(src.lookup(target), Some(&exit_id));
        // Own /32 and /128 of unreachable peer are also absent (Go `peerViewOf`).
        assert_eq!(
            out_peer(&out, "100.64.0.10".parse().unwrap()),
            Some(exit_id)
        );
        assert_eq!(src.lookup("100.64.0.10".parse().unwrap()), Some(&exit_id));

        // 2. WireGuard-only router without disco/DERP keeps its routes in both tables.
        let mut wg_only = router.clone();
        wg_only.is_wireguard_only = true;
        let (db_wg, router_id, _) = make_db(&wg_only, &exit);
        let (out_wg, _) = crate::route_updater::overlay_routes(&db_wg, true, Some(&exit.stable_id));
        let src_wg = source_filter(&db_wg, true, Some(&exit.stable_id));
        assert_eq!(out_peer(&out_wg, target), Some(router_id));
        assert_eq!(src_wg.lookup(target), Some(&router_id));

        // 3. Delta adding disco key restores routes immediately.
        let mut with_disco = router.clone();
        let patch = ts_control::PeerChange {
            id: router.id,
            derp_region: None,
            cap: None,
            cap_map: None,
            underlay_addresses: None,
            node_key: None,
            key_signature: None,
            disco_key: Some(ts_keys::DiscoPrivateKey::random().public_key()),
            node_key_expiry: None,
            online: None,
            last_seen: None,
        };
        patch.apply_to(&mut with_disco);
        let (db_disco, router_id, _) = make_db(&with_disco, &exit);
        let (out_disco, _) =
            crate::route_updater::overlay_routes(&db_disco, true, Some(&exit.stable_id));
        let src_disco = source_filter(&db_disco, true, Some(&exit.stable_id));
        assert_eq!(out_peer(&out_disco, target), Some(router_id));
        assert_eq!(src_disco.lookup(target), Some(&router_id));

        // 4. Delta adding home DERP restores routes immediately.
        let mut with_derp = router.clone();
        let patch_derp = ts_control::PeerChange {
            id: router.id,
            derp_region: Some(ts_derp::RegionId(core::num::NonZeroU32::new(2).unwrap())),
            cap: None,
            cap_map: None,
            underlay_addresses: None,
            node_key: None,
            key_signature: None,
            disco_key: None,
            node_key_expiry: None,
            online: None,
            last_seen: None,
        };
        patch_derp.apply_to(&mut with_derp);
        let (db_derp, router_id, _) = make_db(&with_derp, &exit);
        let (out_derp, _) =
            crate::route_updater::overlay_routes(&db_derp, true, Some(&exit.stable_id));
        let src_derp = source_filter(&db_derp, true, Some(&exit.stable_id));
        assert_eq!(out_peer(&out_derp, target), Some(router_id));
        assert_eq!(src_derp.lookup(target), Some(&router_id));

        // 5. Reverse delta clearing both removes routes immediately (falls back to exit).
        let mut cleared = with_derp.clone();
        cleared.disco_key = None;
        cleared.derp_region = None;
        let (db_cleared, _, exit_id) = make_db(&cleared, &exit);
        let (out_cleared, _) =
            crate::route_updater::overlay_routes(&db_cleared, true, Some(&exit.stable_id));
        let src_cleared = source_filter(&db_cleared, true, Some(&exit.stable_id));
        assert_eq!(out_peer(&out_cleared, target), Some(exit_id));
        assert_eq!(src_cleared.lookup(target), Some(&exit_id));
    }
}

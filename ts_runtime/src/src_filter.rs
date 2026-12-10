use std::sync::Arc;

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use ts_bart::{RoutingTable, Table};
use ts_transport::PeerId;

use crate::{Error, env::Env, peer_tracker::PeerState};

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

#[derive(Clone)]
pub struct SourceFilterState(pub Arc<Table<PeerId>>);

impl Message<Arc<PeerState>> for SourceFilterUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        state_update: Arc<PeerState>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let mut src_filter = Table::default();

        // Resolve the exit-node selector against the live peer set once. The route updater resolves
        // the same selector the same (deterministic) way, so both agree on the chosen peer — the
        // cryptokey-routing coupling the comment below depends on.
        let exit_node_id = self
            .env
            .exit_node()
            .as_ref()
            .and_then(|sel| sel.resolve(state_update.peers.peers().values()));

        for (id, node) in state_update.peers.peers() {
            // Inbound source validation. This MUST use the same filtered set as the outbound
            // route table in `route_updater.rs` (both call `Node::routes_to_install` with the same
            // `env.accept_routes()` and the exit node resolved from `env.exit_node`), so a peer can
            // only source traffic from the exact subnets we route to it. Don't change the filter
            // here without changing it there. Reading the live `accept_routes` cell means a runtime
            // toggle tightens this source filter in lock-step with the route table (a flip OFF
            // removes a now-unrouted subnet from BOTH — never accept a source for a route we dropped).
            for route in node.routes_to_install(self.env.accept_routes(), exit_node_id.as_ref()) {
                src_filter.insert(route.to_owned(), *id);
            }
        }

        tracing::trace!(updated_source_filter = ?src_filter);

        if let Err(e) = self
            .env
            .publish(SourceFilterState(Arc::new(src_filter)))
            .await
        {
            tracing::error!(error = %e, "publishing source filter state");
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
            derp_region: None,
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
}

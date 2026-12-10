//! Pure derivations of the values the route updater, the source filter and the packet-filter
//! updater apply.
//!
//! Go keeps the peer routes in the node backend's route manager (`net/routemanager`), which the
//! netmap and the prefs update and `LocalBackend.authReconfig` reads, and it compiles the packet
//! filter separately, in `updateFilterLocked`. Here three actors compute these values, each from
//! the messages it receives. This module holds the computations, so that one owner can call them
//! later. The actors call them with the inputs they hold and keep every ask, warning, cell write
//! and publication of their own.
//!
//! The four derivations ([`peer_routes`], [`source_filter`], [`unlocked_verdict`] and
//! [`filter_for_publication`]) do no I/O and read no live cell. The preferences reach them as a
//! [`RoutePrefs`] value, which the caller samples once per call with [`RoutePrefs::from_env`] (the
//! only code here that reads a cell), as Go reads its prefs once per reconfiguration.

use std::{collections::HashMap, net::IpAddr};

use ts_bart::{RoutingTable, Table};
use ts_overlay_router::outbound::RouteAction as OutboundRouteAction;
use ts_transport::PeerId;

use crate::{env::Env, packetfilter::PacketFilterState};

/// The routing preferences one derivation reads, sampled once per call (Go `routePrefs`).
#[derive(Clone, Debug, Default)]
pub(crate) struct RoutePrefs {
    /// Whether peers' advertised subnet routes are accepted (`--accept-routes`, Go `RouteAll`).
    pub accept_routes: bool,
    /// The selected exit node, unresolved (Go `ExitNodeID` / `ExitNodeIP`).
    pub exit_node: Option<ts_control::ExitNodeSelector>,
}

impl RoutePrefs {
    /// Sample the live preference cells once each: the exit-node selector first, then
    /// accept-routes, the order in which the updaters have always read them.
    pub(crate) fn from_env(env: &Env) -> Self {
        let exit_node = env.exit_node();
        let accept_routes = env.accept_routes();
        Self {
            accept_routes,
            exit_node,
        }
    }
}

/// The outbound side of the peer routes: what [`peer_routes`] derives.
pub(crate) struct PeerRoutes {
    /// Destination prefix → the peer that carries it (Go route manager `Outbound`).
    pub overlay_out: Table<OutboundRouteAction>,
    /// The peer the exit-node selector resolves to, if any.
    pub exit_node_id: Option<ts_control::StableNodeId>,
    /// `true` when no exit node is selected, or when some peer's default route was installed.
    /// `false` means internet-bound traffic has no route (fail-closed).
    pub exit_node_satisfied: bool,
}

/// The outbound overlay table, the resolved exit node and whether it is satisfied.
///
/// Every peer contributes [`Node::routes_to_install`](ts_control::Node::routes_to_install) under
/// `prefs`; a prefix two peers carry goes to the one iterated last, as before. The exit selector
/// is resolved once against the same peer set [`source_filter`] resolves it against, so both
/// tables pick the same exit peer.
pub(crate) fn peer_routes(
    peers: &HashMap<PeerId, ts_control::Node>,
    prefs: &RoutePrefs,
) -> PeerRoutes {
    let exit_node_id = resolve_exit_node(peers, prefs);
    let mut exit_node_satisfied = prefs.exit_node.is_none();
    let mut overlay_out = Table::default();

    for (id, peer) in peers {
        for route in peer.routes_to_install(prefs.accept_routes, exit_node_id.as_ref()) {
            if route.prefix_len() == 0 {
                exit_node_satisfied = true;
            }
            overlay_out.insert(*route, OutboundRouteAction::Wireguard(*id));
        }
    }

    PeerRoutes {
        overlay_out,
        exit_node_id,
        exit_node_satisfied,
    }
}

/// The inbound source filter: source prefix → the peer allowed to send from it (Go route manager
/// `PeerAllowedIPs`). The same per-peer routes as [`peer_routes`], so a peer can only source
/// traffic from the prefixes we route to it.
pub(crate) fn source_filter(
    peers: &HashMap<PeerId, ts_control::Node>,
    prefs: &RoutePrefs,
) -> Table<PeerId> {
    let exit_node_id = resolve_exit_node(peers, prefs);
    let mut table = Table::default();

    for (id, node) in peers {
        for route in node.routes_to_install(prefs.accept_routes, exit_node_id.as_ref()) {
            table.insert(route.to_owned(), *id);
        }
    }

    table
}

fn resolve_exit_node(
    peers: &HashMap<PeerId, ts_control::Node>,
    prefs: &RoutePrefs,
) -> Option<ts_control::StableNodeId> {
    prefs
        .exit_node
        .as_ref()
        .and_then(|sel| sel.resolve(peers.values()))
}

/// The packet filter as the packet-filter updater compiles it.
pub(crate) type CompiledFilter = ts_packetfilter::CheckingFilter<
    ts_packetfilter::HashbrownFilter,
    ts_bart_packetfilter::BartFilter,
>;

/// Whether `rules` grant network access to any of the prefixes of peers control marked
/// `UnsignedPeerAPIOnly` (Go `packetFilterPermitsUnlockedNodes`, via
/// `nodeBackend.unlockedNodesPermitted`).
pub(crate) fn unlocked_verdict<'a>(
    rules: &CompiledFilter,
    unlocked_prefixes: impl IntoIterator<Item = &'a ipnet::IpNet>,
) -> bool {
    let allowed: Vec<ipnet::IpNet> = unlocked_prefixes.into_iter().copied().collect();
    rules
        .0
        .values()
        .any(|ruleset| ts_packetfilter::permits_unlocked_nodes(ruleset, &allowed))
}

/// The filter to hand the dataplane.
///
/// The compiled `rules`, unless `unlocked_permitted` is set, in which case a deny-all (Go replaces
/// the match list with `nil`). `shields` is `None` when shields-up is off and `Some` with this
/// node's own addresses when it is on — even an empty list, which still wraps the filter.
pub(crate) fn filter_for_publication(
    rules: &CompiledFilter,
    unlocked_permitted: bool,
    shields: Option<&[IpAddr]>,
) -> PacketFilterState {
    if unlocked_permitted {
        wrap_for_publication(ts_packetfilter::HashbrownFilter::default(), shields)
    } else {
        wrap_for_publication(rules.clone(), shields)
    }
}

fn wrap_for_publication(
    inner: impl ts_packetfilter::Filter + Send + Sync + 'static,
    shields: Option<&[IpAddr]>,
) -> PacketFilterState {
    match shields {
        Some(self_addrs) => {
            PacketFilterState(std::sync::Arc::new(ts_packetfilter::ShieldsUpFilter {
                inner,
                self_addrs: self_addrs.to_vec(),
            }))
        }
        None => PacketFilterState(std::sync::Arc::new(inner)),
    }
}

#[cfg(test)]
mod tests;

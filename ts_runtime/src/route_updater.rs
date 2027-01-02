//! Route reconciliation: turns peer/control state into the overlay+underlay route tables.
//!
//! [`RouteUpdater`] resolves the exit-node selector against the live peer set, builds the outbound
//! cryptokey-routing table and the DERP/direct underlay map, splits inbound self-routes between the
//! application and forwarder netstacks, and republishes on every peer/control update plus a periodic
//! recompute that moves peers on and off the magicsock transport as their trusted paths (direct, or
//! a confirmed peer relay) come and go.
//!
//! Fail-closed: a peer is routed over magicsock only while it holds a trusted direct address or a
//! trusted confirmed peer-relay path (else DERP), and a stale/typo'd exit-node selector grants no
//! `/0` (internet-bound traffic is dropped, not leaked).

use core::time::Duration;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use kameo::{
    actor::{ActorRef, WeakActorRef},
    message::{Context, Message},
};
use tokio::sync::watch;
use ts_bart::RoutingTable;
use ts_overlay_router::{
    inbound::RouteAction as InboundRouteAction, outbound::RouteAction as OutboundRouteAction,
};
use ts_transport::{OverlayTransportId, PeerId, UnderlayTransportId};

use crate::{
    Error,
    direct::{self, DirectManager},
    env::Env,
    multiderp,
    multiderp::Multiderp,
    peer_tracker::PeerState,
};

/// How often to recompute routes to re-evaluate magicsock send-path availability.
///
/// Trust in a direct or peer-relay path ends with time alone, so we poll on this interval to move
/// peers back to DERP. Matched to the disco pinger interval; `TRUST_DURATION` (6.5s) is the actual
/// bound on staleness. A peer that gets a trusted path, and a send that finds none, trigger a
/// recompute at once ([`Env::send_path_changed`]).
const RECOMPUTE_INTERVAL: Duration = Duration::from_secs(2);

pub struct RouteUpdater {
    multiderp: ActorRef<Multiderp>,
    direct: ActorRef<DirectManager>,
    /// The magicsock transport id, fetched once at startup. That one transport carries both the
    /// direct leg and the peer-relay leg (`MagicSock::send_wireguard` picks between them). It is
    /// fixed for the life of the `DirectManager`, so caching it avoids a second `ask` (and its
    /// TOCTOU) on every recompute. `None` only if the direct manager was unreachable at startup —
    /// in which case we never route over magicsock (fail-closed to DERP).
    direct_tid: Option<UnderlayTransportId>,
    /// The send-only magicsock transport for the UDP copy of an untrusted path
    /// ([`direct::DirectManager::untrusted_transport_id`]), fetched once at startup like
    /// `direct_tid`. `None`: no copies, DERP only.
    untrusted_tid: Option<UnderlayTransportId>,
    default_overlay_transport: OverlayTransportId,
    /// The forwarder netstack's overlay transport. Inbound packets for advertised subnet routes /
    /// the exit-node default route are delivered here (the any-IP forwarder netstack), while the
    /// node's own tailnet addresses go to [`default_overlay_transport`](Self::default_overlay_transport)
    /// (the application netstack). The split is by [`Node::is_subnet_route`](ts_control::Node::is_subnet_route),
    /// not prefix-equality, so it doesn't depend on control echoing advertised prefixes verbatim.
    forwarder_overlay_transport: OverlayTransportId,
    env: Env,
    /// The most recent peer state, cached so periodic recomputes can re-evaluate direct paths
    /// without waiting for a new control update.
    last_peer_state: Option<Arc<PeerState>>,
    /// The exit node problem that the log has: the selector, the peer it matched, and whether that
    /// peer advertises a default route. `None` while there is none.
    exit_node_warned: Option<ExitNodeProblem>,
    /// The underlay tables we last published, so a periodic recompute that produces no change can
    /// skip republishing.
    last_underlay: UnderlayTables,
    /// Live cell mirroring the *active* (resolved) exit node's stable id for
    /// [`Runtime::status`](crate::Runtime::status). The route updater is the single authoritative
    /// resolver of [`Env::exit_node`](crate::env::Env::exit_node) against the live peer set, so it is
    /// the only correct source of "which exit node is engaged right now"; `Status` reads this rather
    /// than re-resolving. `None` whenever no exit node is configured or the selector matches no peer.
    active_exit_tx: watch::Sender<Option<ts_control::StableNodeId>>,
}

type ExitNodeProblem = (
    Option<ts_control::ExitNodeSelector>,
    Option<ts_control::StableNodeId>,
    bool,
);

/// Self-message asking the route updater to recompute routes from cached state.
#[derive(Clone)]
struct RecomputeRoutes;

impl kameo::Actor for RouteUpdater {
    type Args = (
        ActorRef<Multiderp>,
        ActorRef<DirectManager>,
        Env,
        OverlayTransportId,
        OverlayTransportId,
        watch::Sender<Option<ts_control::StableNodeId>>,
    );
    type Error = Error;

    async fn on_start(
        (multiderp, direct, env, default_transport, forwarder_transport, active_exit_tx): Self::Args,
        actor_ref: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<PeerState>>(&actor_ref).await?;
        env.subscribe::<Arc<ts_control::StateUpdate>>(&actor_ref)
            .await?;
        env.subscribe::<multiderp::DerpRoutesChanged>(&actor_ref)
            .await?;

        // The direct transport id is fixed once the direct manager has started; fetch it once.
        // On failure we leave it None and stay DERP-only (fail-closed) rather than retrying.
        let direct_tid = match direct.ask(direct::DirectTransportId).await {
            Ok(tid) => tid,
            Err(e) => {
                tracing::error!(error = %e, "direct transport id unavailable at startup, staying on derp");
                None
            }
        };

        let untrusted_tid = match direct.ask(direct::UntrustedTransportId).await {
            Ok(tid) => tid,
            Err(e) => {
                tracing::error!(error = %e, "untrusted-path transport id unavailable at startup");
                None
            }
        };

        spawn_recompute_ticker(
            actor_ref.downgrade(),
            env.send_path_changed.clone(),
            RECOMPUTE_INTERVAL,
        );

        Ok(Self {
            multiderp,
            direct,
            direct_tid,
            untrusted_tid,
            default_overlay_transport: default_transport,
            forwarder_overlay_transport: forwarder_transport,
            env,
            last_peer_state: None,
            exit_node_warned: None,
            last_underlay: UnderlayTables::default(),
            active_exit_tx,
        })
    }
}

/// Ask `updater` to recompute routes every `every`, to re-evaluate direct-path availability, and
/// at once when a peer gained a trusted path or a send found none (`path_changed`, from
/// [`Env::send_path_changed`]). Each recompute is awaited before the next wait, so the one permit
/// that `Notify` stores folds every change during a rebuild into one follow-up rebuild. Holds
/// a weak ref, so the loop ends once the actor is gone.
fn spawn_recompute_ticker<A>(
    updater: WeakActorRef<A>,
    path_changed: Arc<tokio::sync::Notify>,
    every: Duration,
) where
    A: Message<RecomputeRoutes, Reply = ()>,
{
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(every);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                () = path_changed.notified() => {}
            }
            let Some(aref) = updater.upgrade() else {
                break;
            };
            if aref.ask(RecomputeRoutes).await.is_err() {
                break;
            }
        }
    });
}

#[derive(Clone)]
pub struct SelfRouteUpdate {
    pub overlay_in_routes: Arc<ts_bart::Table<InboundRouteAction>>,
    /// The addresses no peer may send from ([`ts_dataplane::DataPlane::self_addrs`]). They travel
    /// with the routes, so the tunnel delivers nothing before it knows them.
    pub self_addrs: Vec<core::net::IpAddr>,
}

#[derive(Clone)]
pub struct PeerRouteUpdate {
    pub inner: Arc<PeerRoutesInner>,
}

#[derive(Default)]
pub struct PeerRoutesInner {
    pub underlay_routes: HashMap<PeerId, UnderlayTransportId>,
    /// Each peer's DERP transport, also for peers `underlay_routes` sends direct: retried
    /// handshakes are copied there ([`ts_dataplane::DataPlane::derp_routes`]).
    pub derp_routes: HashMap<PeerId, UnderlayTransportId>,
    /// Peers with an untrusted direct or peer-relay path that kept its address, each with the transport that
    /// sends the UDP copy of their packets ([`ts_dataplane::DataPlane::udp_mirror_routes`]).
    pub udp_mirror_routes: HashMap<PeerId, UnderlayTransportId>,
    pub overlay_out_routes: ts_bart::Table<OutboundRouteAction>,
}

/// Overlay peers with a trusted send path on top of a DERP-derived underlay map.
///
/// Every peer in `send_ready` is (re)pointed at the magicsock transport (which sends over its
/// direct address, else its confirmed peer-relay path); peers absent from `send_ready` keep
/// whatever DERP route `derp_underlay` already gave them. This is the fail-closed
/// upgrade/downgrade: a peer is routed over magicsock *only* while it has a live trusted path, and
/// falls back to DERP the instant it drops out of `send_ready`.
fn overlay_send_path(
    mut derp_underlay: HashMap<PeerId, UnderlayTransportId>,
    send_ready: &HashSet<PeerId>,
    direct_tid: UnderlayTransportId,
) -> HashMap<PeerId, UnderlayTransportId> {
    for id in send_ready {
        derp_underlay.insert(*id, direct_tid);
    }
    derp_underlay
}

/// The two underlay tables a route update carries, built from one peer snapshot.
#[derive(Clone, Default, PartialEq, Debug)]
struct UnderlayTables {
    /// The transport each peer is routed to: magicsock when it has a trusted send path (direct,
    /// else a confirmed peer relay), else DERP.
    routes: HashMap<PeerId, UnderlayTransportId>,
    /// Each peer's DERP transport, whatever `routes` says.
    derp: HashMap<PeerId, UnderlayTransportId>,
    /// Peers whose direct or peer-relay path is untrusted but kept its address, each with the transport that
    /// sends the UDP copy of their packets. Their `routes` entry is DERP when they have one.
    udp_mirror: HashMap<PeerId, UnderlayTransportId>,
}

impl UnderlayTables {
    fn new(
        derp: HashMap<PeerId, UnderlayTransportId>,
        send_ready: &HashSet<PeerId>,
        direct_tid: Option<UnderlayTransportId>,
    ) -> Self {
        let routes = match direct_tid {
            Some(direct_tid) if !send_ready.is_empty() => {
                overlay_send_path(derp.clone(), send_ready, direct_tid)
            }
            _ => derp.clone(),
        };
        Self {
            routes,
            derp,
            udp_mirror: HashMap::new(),
        }
    }

    /// Add Go's untrusted send for the peers in `untrusted`: a peer with no trusted path whose last
    /// address, direct or peer relay, is still known gets each packet over DERP **and** to that address
    /// (`endpoint.addrForSendLocked`, `endpoint.go:635-652`; `endpoint.send`, `:1150-1200`).
    ///
    /// The DERP route stays the route, so the packet that must arrive takes the path that does
    /// not depend on the lapsed one, and the copy goes to `untrusted_tid`. A peer with no DERP
    /// route is routed to `untrusted_tid` alone, as Go sends to the UDP address alone when the
    /// DERP address is invalid. A peer that also has a trusted path (it can be in both sets when
    /// they were read in turn) keeps that path and gets no copy. `None`: no copies.
    fn with_untrusted(
        mut self,
        untrusted: &HashSet<PeerId>,
        untrusted_tid: Option<UnderlayTransportId>,
        send_ready: &HashSet<PeerId>,
    ) -> Self {
        let Some(tid) = untrusted_tid else {
            return self;
        };
        for id in untrusted.difference(send_ready) {
            self.udp_mirror.insert(*id, tid);
            self.routes.entry(*id).or_insert(tid);
        }
        self
    }

    /// The route update these tables make with `overlay_out_routes`: the routed table and the
    /// DERP table both reach the dataplane.
    fn into_peer_routes(
        self,
        overlay_out_routes: ts_bart::Table<OutboundRouteAction>,
    ) -> PeerRoutesInner {
        PeerRoutesInner {
            underlay_routes: self.routes,
            derp_routes: self.derp,
            udp_mirror_routes: self.udp_mirror,
            overlay_out_routes,
        }
    }
}

/// Whether a rebuild that produced `tables` must be published, given the `last` ones published.
/// A change to either table counts: a direct peer's DERP transport can change while its route
/// stays direct.
fn must_publish(force: bool, tables: &UnderlayTables, last: &UnderlayTables) -> bool {
    force || tables != last
}

/// The outbound route table for `peers`, and whether it holds a default route.
///
/// Built from [`peer_routes`](crate::src_filter::peer_routes), like the inbound source filter, so
/// a row that loses a shared node key gets no outbound route.
pub(crate) fn overlay_routes(
    peers: &crate::peer_tracker::PeerDb,
    accept_routes: bool,
    exit_node: Option<&ts_control::StableNodeId>,
) -> (ts_bart::Table<OutboundRouteAction>, bool) {
    let mut table = ts_bart::Table::default();
    let mut has_default = false;
    for (id, route) in crate::src_filter::peer_routes(peers, accept_routes, exit_node) {
        has_default |= route.prefix_len() == 0;
        table.insert(*route, OutboundRouteAction::Wireguard(id));
    }
    (table, has_default)
}

impl RouteUpdater {
    /// Rebuild and (conditionally) publish the peer route update from cached peer state.
    ///
    /// `force` republishes even if the underlay map is unchanged — used when peer state itself
    /// changed (so overlay routes may differ). Periodic recomputes pass `force = false` and
    /// only republish when the send-path overlay actually flipped.
    async fn rebuild_and_publish(&mut self, force: bool) {
        let Some(state) = self.last_peer_state.clone() else {
            return;
        };

        let mut derp_underlay = HashMap::default();
        let mut peer_ids = Vec::new();

        // Resolve the exit-node selector against the live peer set once per rebuild. The source
        // filter resolves the same selector the same (deterministic) way, so both agree on the
        // chosen peer — the cryptokey-routing coupling the comment below depends on.
        // Snapshot the live exit-node selector once per rebuild (it can change at runtime via
        // `Device::set_exit_node`); use this single value for resolution + the satisfied check + the
        // trace below so they can't disagree within one rebuild. Across a back-to-back runtime
        // switch this actor and the source filter may briefly read different selector values (each
        // reads the cell when it processes the re-broadcast `PeerState`), but both converge on the
        // next queued message and both only ever resolve to a validly-selected exit — the anti-leak
        // coupling never admits a non-exit peer.
        let (exit_node_changed, exit_node_selector) = {
            let selected = self.env.exit_node_rx.borrow_and_update();
            (selected.has_changed(), selected.clone())
        };
        let exit_node_id = exit_node_selector
            .as_ref()
            .and_then(|sel| sel.resolve(state.peers.peers().values()));
        // Outbound peer-selection. This MUST use the same filtered set as the inbound source
        // filter in `src_filter.rs` (both come from `src_filter::peer_routes` with the same
        // `env.accept_routes()` and the exit node resolved from `env.exit_node`), so a peer can
        // only source traffic from the exact subnets we route to it. Both read the live
        // `accept_routes` cell, so a runtime `set_accept_routes` toggle re-filters both on the next
        // recompute (driven by the `RepublishState` kick), keeping them coupled.
        let (overlay_out, routes_default) = overlay_routes(
            &state.peers,
            self.env.accept_routes(),
            exit_node_id.as_ref(),
        );
        // Whether the configured exit node (if any) was matched to a peer that actually installed
        // a default route. Stays false on a typo'd/stale selector, a peer that dropped its `/0`,
        // or a peer that advertises `/0` but is expired or unreachable (no disco key and no home
        // DERP, and not WireGuard-only), which is fail-closed (internet-bound traffic is dropped)
        // but otherwise silent — we warn below so the black-hole is diagnosable in the field.
        let exit_node_satisfied = exit_node_selector.is_none() || routes_default;
        let resolved_exit_peer = exit_node_id.as_ref().and_then(|id| {
            state
                .peers
                .peers()
                .values()
                .find(|peer| &peer.stable_id == id)
        });
        let resolved_exit_advertises_default = resolved_exit_peer
            .is_some_and(|peer| peer.accepted_routes.iter().any(|r| r.prefix_len() == 0));

        for (id, peer) in state.peers.peers() {
            peer_ids.push(*id);

            let span = tracing::trace_span!(
                "peer_update",
                peer_key = %peer.node_key,
                region = ?peer.derp_region,
                peer_id = ?id,
            );

            // The relay region for this peer. Prefer the netmap's home region (`HomeDERP`); when
            // control carried none (common on a self-hosted control plane that omits `HomeDERP`,
            // or in the window before a peer's home DERP propagates), fall back to a region
            // multiderp has observed traffic from this peer on, else our own home region — so the
            // peer still gets a DERP underlay route instead of being silently dropped (issue #24:
            // a peer with no region got no route at all, so every WireGuard packet to it —
            // handshake included — was discarded, symmetric, and the dial timed out). This is the
            // connectivity floor; the disco machinery still upgrades to a direct path on top
            // whenever one opens.
            let region = match peer.derp_region {
                Some(region) => Some(region),
                None => match self
                    .multiderp
                    .ask(multiderp::RegionForPeer { peer: *id })
                    .await
                {
                    Ok(region) => region,
                    Err(e) => {
                        tracing::error!(error = %e, "multiderp unavailable");
                        None
                    }
                },
            };
            let Some(region) = region else {
                tracing::trace!(parent: &span, "peer has no derp region and none could be inferred");
                continue;
            };

            match self
                .multiderp
                .ask(multiderp::TransportIdForRegion { id: region })
                .await
            {
                Ok(Some(transport_id)) => {
                    derp_underlay.insert(*id, transport_id);
                }
                Ok(None) => {
                    tracing::error!(parent: &span, "no region stored in multiderp, no underlay route");
                }
                Err(e) => {
                    tracing::error!(error = %e, "multiderp unavailable");
                }
            }
        }

        let problem = (!exit_node_satisfied).then(|| {
            (
                exit_node_selector.clone(),
                exit_node_id.clone(),
                resolved_exit_advertises_default,
            )
        });
        let new_problem = self.exit_node_warned != problem;
        self.exit_node_warned = problem;
        if !exit_node_satisfied && new_problem {
            // An exit node is configured but installed no default route. Egress is fail-closed
            // (internet-bound traffic dropped), not leaked — surface it so the operator can spot
            // the cause. Distinguish the three cases:
            //   - resolved_exit_advertises_default → the peer advertises `/0` but its route is
            //     withheld because it is expired, not reachable (no disco key, no home DERP, not
            //     WireGuard-only), or loses a contested node key to another peer (`src_filter.rs`).
            //   - resolved == Some (no `/0`)       → the peer exists but advertises no `0.0.0.0/0`.
            //   - resolved == None                 → stale/typo'd selector (no peer matched).
            if resolved_exit_advertises_default {
                tracing::warn!(
                    exit_node = ?exit_node_selector,
                    resolved = ?exit_node_id,
                    "configured exit node advertises a default route, but its route is withheld \
                     (peer is expired, not reachable with no disco key or home DERP, or shares a \
                     contested node key); internet-bound traffic will be dropped (fail-closed) \
                     until it recovers or another exit node is selected"
                );
            } else if exit_node_id.is_some() {
                tracing::warn!(
                    exit_node = ?exit_node_selector,
                    resolved = ?exit_node_id,
                    "configured exit node resolved to a peer that advertises no default route \
                     (0.0.0.0/0); internet-bound traffic will be dropped (fail-closed). If you only \
                     need to reach this peer's ports over the tailnet (not full-tunnel egress), \
                     leave `exit_node` unset — direct peer dials don't require it."
                );
            } else {
                tracing::warn!(
                    exit_node = ?exit_node_selector,
                    "configured exit node not found among peers (stale or typo'd selector); \
                     internet-bound traffic will be dropped (fail-closed)"
                );
            }
        }

        match (&exit_node_selector, &exit_node_id) {
            (Some(selector), Some(id)) => {
                let resolved = Some((selector.clone(), id.clone()));
                self.env.resolved_exit_node.send_if_modified(|last| {
                    let changed = *last != resolved;
                    *last = resolved;
                    changed
                });
            }
            (None, _) => {
                self.env.resolved_exit_node.send_if_modified(|last| {
                    let changed = last.is_some();
                    *last = None;
                    changed
                });
            }
            (Some(selector), None) => {
                // Keep a cached resolution only while the same selection stays uninterrupted.
                // Any watch update (clear, switch away, or a coalesced clear/re-selection) or a
                // selector mismatch invalidates it so a fresh unresolved selection never
                // resurrects a stale peer ID.
                self.env.resolved_exit_node.send_if_modified(|last| {
                    let stale =
                        exit_node_changed || last.as_ref().is_some_and(|(of, _)| of != selector);
                    if stale && last.is_some() {
                        *last = None;
                        true
                    } else {
                        false
                    }
                });
            }
        }

        // The active exit node for `Runtime::status`.
        //
        // Go v1.106.0 `ipn/ipnlocal/local.go:1592-1599` (`Status.ExitNodeStatus`) matches the
        // selected exit peer by `StableID` alone: it stays reported while it is in the netmap, even
        // with no `/0`, expired or unreachable.
        self.active_exit_tx.send_if_modified(|cur| {
            let changed = *cur != exit_node_id;
            cur.clone_from(&exit_node_id);
            changed
        });

        // Query the direct manager for which peers have a live trusted send path (direct, or a
        // confirmed peer relay) and the id of the magicsock transport to point them at. On any
        // failure we fall back to the DERP-only map (fail-closed: never route over magicsock
        // without a trusted path).
        let send_ready = match self
            .direct
            .ask(direct::PeersWithSendPath {
                ids: peer_ids.clone(),
            })
            .await
        {
            Ok(ready) => ready,
            Err(e) => {
                tracing::error!(error = %e, "direct manager unavailable, staying on derp");
                HashSet::new()
            }
        };
        // Peers whose last path lapsed but kept its address: Go still sends to it, next to DERP.
        let untrusted = match self
            .direct
            .ask(direct::PeersWithUntrustedAddr { ids: peer_ids })
            .await
        {
            Ok(untrusted) => untrusted,
            Err(e) => {
                tracing::error!(error = %e, "direct manager unavailable, no untrusted-path copies");
                HashSet::new()
            }
        };

        let tables = UnderlayTables::new(derp_underlay, &send_ready, self.direct_tid)
            .with_untrusted(&untrusted, self.untrusted_tid, &send_ready);

        if !must_publish(force, &tables, &self.last_underlay) {
            tracing::trace!("routes unchanged, skipping republish");
            return;
        }

        self.last_underlay = tables.clone();

        if let Err(e) = self
            .env
            .publish(PeerRouteUpdate {
                inner: Arc::new(tables.into_peer_routes(overlay_out)),
            })
            .await
        {
            tracing::error!(error = %e, "publishing peer route update");
        }
    }
}

impl Message<Arc<PeerState>> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::trace!(
            n_peers = msg.peers.peers().len(),
            "reconstructing routes for peer update"
        );

        self.last_peer_state = Some(msg);
        self.rebuild_and_publish(true).await;
    }
}

impl Message<multiderp::DerpRoutesChanged> for RouteUpdater {
    type Reply = ();

    /// A DERP region left the map or came back: resolve every peer's route again, so a route that
    /// named a withdrawn region's transport moves to an inferred region or goes (review 88 R2-H3).
    async fn handle(
        &mut self,
        _msg: multiderp::DerpRoutesChanged,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.rebuild_and_publish(false).await;
    }
}

impl Message<RecomputeRoutes> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, _msg: RecomputeRoutes, _ctx: &mut Context<Self, Self::Reply>) {
        self.rebuild_and_publish(false).await;
    }
}

/// Build the inbound self-route table, splitting each accepted route between the application
/// netstack and the any-IP forwarder netstack.
///
/// The node's own tailnet host addresses ([`Node::is_subnet_route`] == `false`) terminate in the
/// application netstack (`app_transport`); advertised subnet routes and the exit-node default
/// route (`is_subnet_route` == `true`) are delivered to the forwarder netstack
/// (`forwarder_transport`), which splices them to real OS sockets. Splitting on `is_subnet_route`
/// (the same Go-mirroring predicate `nmcfg.go` uses) rather than matching the advertised prefix set
/// by equality keeps the split independent of how control echoes prefixes back to us.
///
/// A 4via6 address is in the range of the tailnet but is never a node's own. A `/128` route to one
/// goes to the forwarder too, as Go gives the whole 4via6 range to its netstack
/// (`wgengine/netstack/netstack.go:1366`).
fn split_inbound_routes(
    node: &ts_control::Node,
    app_transport: OverlayTransportId,
    forwarder_transport: OverlayTransportId,
) -> ts_bart::Table<InboundRouteAction> {
    let mut out = ts_bart::Table::default();

    for &accepted_route in &node.accepted_routes {
        let transport = if node.is_subnet_route(&accepted_route)
            || ts_control::is_4via6(accepted_route.addr())
        {
            forwarder_transport
        } else {
            app_transport
        };

        out.insert(accepted_route, InboundRouteAction::ToOverlay(transport));
    }

    out
}

/// What the dataplane has to know about this node itself.
fn self_route_update(
    node: &ts_control::Node,
    app_transport: OverlayTransportId,
    forwarder_transport: OverlayTransportId,
) -> SelfRouteUpdate {
    let routes = split_inbound_routes(node, app_transport, forwarder_transport);
    SelfRouteUpdate {
        overlay_in_routes: Arc::new(routes),
        self_addrs: node.addresses.iter().map(|net| net.addr()).collect(),
    }
}

impl Message<Arc<ts_control::StateUpdate>> for RouteUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(node) = msg.node.as_ref() else {
            return;
        };

        tracing::debug!(accepted_routes = ?node.accepted_routes, "populating accepted routes");

        let update = self_route_update(
            node,
            self.default_overlay_transport,
            self.forwarder_overlay_transport,
        );

        if let Err(e) = self.env.publish(update).await {
            tracing::error!(error = %e, "publishing self route update");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Counts rebuilds, each taking 100 ms.
    struct SlowRebuild(Arc<std::sync::atomic::AtomicUsize>);

    impl kameo::Actor for SlowRebuild {
        type Args = Arc<std::sync::atomic::AtomicUsize>;
        type Error = Error;
        async fn on_start(count: Self::Args, _: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(Self(count))
        }
    }

    impl Message<RecomputeRoutes> for SlowRebuild {
        type Reply = ();
        async fn handle(&mut self, _: RecomputeRoutes, _: &mut Context<Self, Self::Reply>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// A lost send asks for a rebuild long before the next tick, and a burst of them during a
    /// rebuild asks for one more rebuild, not one per lost send.
    #[tokio::test(start_paused = true)]
    async fn lost_sends_during_a_rebuild_ask_for_one_more() {
        use kameo::actor::Spawn;
        use std::sync::atomic::Ordering;

        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let updater = SlowRebuild::spawn(count.clone());
        let path_lost = Arc::new(tokio::sync::Notify::new());
        spawn_recompute_ticker(
            updater.downgrade(),
            path_lost.clone(),
            Duration::from_secs(3600),
        );
        // The first tick fires at once.
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(count.load(Ordering::SeqCst), 1);
        for _ in 0..10 {
            path_lost.notify_one();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            count.load(Ordering::SeqCst),
            2,
            "a burst of lost sends must fold into one rebuild"
        );
    }

    #[test]
    fn send_ready_peers_are_upgraded_others_keep_derp() {
        let derp_a = UnderlayTransportId(1);
        let derp_b = UnderlayTransportId(2);
        let direct_tid = UnderlayTransportId(99);

        let peer_a = PeerId(10);
        let peer_b = PeerId(20);
        let peer_c = PeerId(30); // direct-ready but had no derp route

        let mut derp_underlay = HashMap::new();
        derp_underlay.insert(peer_a, derp_a);
        derp_underlay.insert(peer_b, derp_b);

        // a and c are direct-ready; b is not.
        let ready: HashSet<PeerId> = [peer_a, peer_c].into_iter().collect();

        let out = overlay_send_path(derp_underlay, &ready, direct_tid);

        assert_eq!(out.get(&peer_a), Some(&direct_tid), "a upgraded to direct");
        assert_eq!(out.get(&peer_b), Some(&derp_b), "b stays on derp");
        assert_eq!(
            out.get(&peer_c),
            Some(&direct_tid),
            "c routed direct even with no derp route"
        );
    }

    /// A subnet-router node: own host /32 + /128, plus an advertised subnet and the exit-node
    /// default route. The split must send host addresses to the app netstack and the
    /// subnet/default routes to the forwarder netstack.
    fn split_router_node() -> ts_control::Node {
        use ts_control::{Node, StableNodeId, TailnetAddress};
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
            accepted_routes: vec![
                "100.64.0.7/32".parse().unwrap(),
                "fd7a::7/128".parse().unwrap(),
                "192.168.1.0/24".parse().unwrap(),
                "0.0.0.0/0".parse().unwrap(),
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

    fn node_addrs(node: &ts_control::Node) -> Vec<core::net::IpAddr> {
        let own = &node.tailnet_address;
        vec![own.ipv4.addr().into(), own.ipv6.addr().into()]
    }

    fn routed_transport(
        table: &ts_bart::Table<InboundRouteAction>,
        ip: &str,
    ) -> Option<OverlayTransportId> {
        match table.lookup(ip.parse().unwrap()) {
            Some(InboundRouteAction::ToOverlay(id)) => Some(*id),
            _ => None,
        }
    }

    #[test]
    fn inbound_split_sends_subnets_to_forwarder_and_host_addrs_to_app() {
        let app = OverlayTransportId(0);
        let fwd = OverlayTransportId(1);
        let node = split_router_node();

        let update = self_route_update(&node, app, fwd);
        let table = update.overlay_in_routes;
        assert_eq!(update.self_addrs, node_addrs(&node));

        // Own tailnet host addresses terminate in the application netstack.
        assert_eq!(routed_transport(&table, "100.64.0.7"), Some(app));
        assert_eq!(routed_transport(&table, "fd7a::7"), Some(app));

        // Advertised subnet route -> forwarder netstack (any-IP, dials real sockets).
        assert_eq!(routed_transport(&table, "192.168.1.5"), Some(fwd));

        // Exit-node default route -> forwarder netstack. (DirectDialer structurally refuses the
        // egress, so this is leak-free until an exit-capable dialer is explicitly wired.)
        assert_eq!(routed_transport(&table, "8.8.8.8"), Some(fwd));
    }

    #[test]
    fn inbound_split_sends_ipv6_subnets_to_forwarder() {
        let (app, fwd) = (OverlayTransportId(0), OverlayTransportId(1));
        let mut node = split_router_node();
        let own = "fd7a:115c:a1e0::7";
        // One host behind the 4via6 site 7: a single address in the range of the tailnet.
        let via = "fd7a:115c:a1e0:b1a:0:7:a01:203";
        for route in [
            &format!("{own}/128"),
            &format!("{via}/128"),
            "2001:db8::/64",
        ] {
            node.accepted_routes.push(route.parse().unwrap());
        }
        let table = split_inbound_routes(&node, app, fwd);
        assert_eq!(routed_transport(&table, own), Some(app));
        assert_eq!(routed_transport(&table, via), Some(fwd));
        assert_eq!(routed_transport(&table, "2001:db8::9"), Some(fwd));
    }

    /// A row whose node key changes is a new peer: its routes and source-filter entries move to
    /// the fresh `PeerId`, and none stays with the retired one.
    #[test]
    fn a_rotated_node_key_moves_its_routes_to_the_fresh_peer_id() {
        let mut node = split_router_node();
        let addr: ipnet::IpNet = "192.0.2.7/32".parse().unwrap();
        node.addresses = vec![addr];
        node.tailnet_address.ipv4 = "192.0.2.7/32".parse().unwrap();
        node.tailnet_address.ipv6 = "2001:db8::7/128".parse().unwrap();
        node.accepted_routes = vec![addr, "198.51.100.0/24".parse().unwrap()];
        node.node_key = [7u8; 32].into();
        let mut db = crate::peer_tracker::PeerDb::default();
        let old = db.upsert(&node);
        node.node_key = [8u8; 32].into();
        let new = db.upsert(&node);
        assert_ne!(old, new);

        let (table, _) = overlay_routes(&db, true, None);
        for ip in ["198.51.100.5", "192.0.2.7"] {
            match table.lookup(ip.parse().unwrap()) {
                Some(OutboundRouteAction::Wireguard(id)) => assert_eq!(*id, new),
                other => panic!("{ip} routed to {other:?}"),
            }
        }
        let owners = crate::src_filter::peer_routes(&db, true, None)
            .map(|(id, _)| id)
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(owners, [new].into());
    }

    /// Two live rows share a node key and a subnet route. Only the row with the higher node ID
    /// holds the key in the tunnel, so the shared subnet and the winner's own address route to it,
    /// and the losing row gets no route. Once the winner leaves, the other row gets its routes
    /// back.
    #[test]
    fn a_row_that_loses_a_shared_key_gets_no_route() {
        let row = |stable: &str, id: u8| {
            let mut n = split_router_node();
            n.id = id.into();
            n.stable_id = ts_control::StableNodeId(stable.to_string());
            n.hostname = stable.to_string();
            let addr: ipnet::IpNet = format!("100.64.0.{id}/32").parse().unwrap();
            n.addresses = vec![addr];
            n.tailnet_address.ipv4 = format!("100.64.0.{id}/32").parse().unwrap();
            n.tailnet_address.ipv6 = format!("fd7a::{id}/128").parse().unwrap();
            n.accepted_routes = vec![addr, "192.168.1.0/24".parse().unwrap()];
            n.node_key = [7u8; 32].into();
            n
        };
        let routed = |table: &ts_bart::Table<OutboundRouteAction>, ip: &str| match table
            .lookup(ip.parse().unwrap())
        {
            Some(OutboundRouteAction::Wireguard(id)) => Some(*id),
            _ => None,
        };

        // Fresh dbs iterate in their own order, so an order-dependent result shows up.
        for loser_first in [true, false] {
            for _ in 0..16 {
                let mut db = crate::peer_tracker::PeerDb::default();
                let (loser, winner) = if loser_first {
                    let loser = db.upsert(&row("loser", 1));
                    (loser, db.upsert(&row("winner", 2)))
                } else {
                    let winner = db.upsert(&row("winner", 2));
                    (db.upsert(&row("loser", 1)), winner)
                };

                let (table, _) = overlay_routes(&db, true, None);
                assert_eq!(routed(&table, "192.168.1.5"), Some(winner));
                assert_eq!(routed(&table, "100.64.0.2"), Some(winner));
                assert_eq!(routed(&table, "100.64.0.1"), None);

                db.remove(&ts_control::StableNodeId("winner".into()));
                let (table, _) = overlay_routes(&db, true, None);
                assert_eq!(routed(&table, "192.168.1.5"), Some(loser));
                assert_eq!(routed(&table, "100.64.0.1"), Some(loser));
            }
        }
    }

    #[test]
    fn empty_ready_set_is_pure_derp() {
        let derp_a = UnderlayTransportId(1);
        let peer_a = PeerId(10);

        let mut derp_underlay = HashMap::new();
        derp_underlay.insert(peer_a, derp_a);

        let out = overlay_send_path(
            derp_underlay.clone(),
            &HashSet::new(),
            UnderlayTransportId(99),
        );

        assert_eq!(
            out, derp_underlay,
            "no send-ready peers => unchanged derp map"
        );
    }

    /// A peer routed direct keeps its DERP transport in the DERP table, where retried handshakes
    /// are copied; a peer without a direct path is routed to the same DERP transport.
    #[test]
    fn a_direct_peer_keeps_its_derp_transport_for_retries() {
        let (direct, derp_a, derp_b) = (
            UnderlayTransportId(99),
            UnderlayTransportId(1),
            UnderlayTransportId(2),
        );
        let (peer_a, peer_b) = (PeerId(10), PeerId(11));
        let derp = HashMap::from([(peer_a, derp_a), (peer_b, derp_b)]);
        let tables = UnderlayTables::new(derp.clone(), &HashSet::from([peer_a]), Some(direct));
        assert_eq!(
            tables,
            UnderlayTables {
                routes: HashMap::from([(peer_a, direct), (peer_b, derp_b)]),
                derp,
                udp_mirror: HashMap::new(),
            }
        );
    }

    /// Go's untrusted send (`endpoint.go:635-652`): a peer whose direct path lapsed but kept its
    /// address stays routed over DERP and gets a copy to the untrusted-path transport; with no DERP
    /// route it is routed to that transport alone; a peer with a trusted path keeps it and gets no
    /// copy; with no untrusted-path transport nothing changes.
    #[test]
    fn an_untrusted_direct_peer_goes_over_derp_with_a_udp_copy() {
        let (direct, untrusted_tid, derp) = (
            UnderlayTransportId(99),
            UnderlayTransportId(98),
            UnderlayTransportId(1),
        );
        let (lapsed, lapsed_no_derp, trusted, derp_only) =
            (PeerId(10), PeerId(11), PeerId(12), PeerId(13));
        let derp_map = HashMap::from([(lapsed, derp), (trusted, derp), (derp_only, derp)]);
        let ready = HashSet::from([trusted]);
        // `trusted` is in both sets, as when it regained trust between the two reads.
        let untrusted = HashSet::from([lapsed, lapsed_no_derp, trusted]);

        let tables = UnderlayTables::new(derp_map.clone(), &ready, Some(direct)).with_untrusted(
            &untrusted,
            Some(untrusted_tid),
            &ready,
        );
        assert_eq!(
            tables.routes,
            HashMap::from([
                (lapsed, derp),
                (lapsed_no_derp, untrusted_tid),
                (trusted, direct),
                (derp_only, derp),
            ])
        );
        assert_eq!(
            tables.udp_mirror,
            HashMap::from([(lapsed, untrusted_tid), (lapsed_no_derp, untrusted_tid)])
        );
        assert_eq!(tables.derp, derp_map);
        let update = tables.clone().into_peer_routes(Default::default());
        assert_eq!(update.udp_mirror_routes, tables.udp_mirror);

        let without = UnderlayTables::new(derp_map.clone(), &ready, Some(direct));
        assert_eq!(
            without.clone().with_untrusted(&untrusted, None, &ready),
            without
        );
        assert!(
            must_publish(false, &tables, &without),
            "a peer starting or stopping the copy is a route change"
        );
    }

    /// The published route update carries both tables: the direct peer's route and its DERP
    /// transport, so the dataplane has somewhere to copy its retried handshakes.
    #[test]
    fn a_route_update_carries_the_derp_table() {
        let (direct, derp) = (UnderlayTransportId(99), UnderlayTransportId(1));
        let peer = PeerId(10);
        let tables = UnderlayTables::new(
            HashMap::from([(peer, derp)]),
            &HashSet::from([peer]),
            Some(direct),
        );
        let update = tables.into_peer_routes(Default::default());
        assert_eq!(update.underlay_routes, HashMap::from([(peer, direct)]));
        assert_eq!(update.derp_routes, HashMap::from([(peer, derp)]));
    }

    /// A rebuild is published when a direct peer's DERP transport is added, replaced or removed
    /// although every route stays the same (a region came, moved or was withdrawn), and skipped,
    /// unless forced, when nothing changed.
    #[test]
    fn a_derp_change_for_a_direct_peer_is_published() {
        let direct = UnderlayTransportId(99);
        let peer = PeerId(10);
        let ready = HashSet::from([peer]);
        let tables = |derp: Option<u32>| {
            UnderlayTables::new(
                derp.map(|d| (peer, UnderlayTransportId(d)))
                    .into_iter()
                    .collect(),
                &ready,
                Some(direct),
            )
        };
        for (last, now) in [(None, Some(1)), (Some(1), Some(2)), (Some(1), None)] {
            let (last, now) = (tables(last), tables(now));
            assert_eq!(last.routes, now.routes, "the route itself stays direct");
            assert!(must_publish(false, &now, &last), "{last:?} -> {now:?}");
        }
        assert!(!must_publish(false, &tables(Some(1)), &tables(Some(1))));
        assert!(must_publish(true, &tables(Some(1)), &tables(Some(1))));
    }

    /// The real actors, wired as `Runtime::spawn` wires them, over the real `MagicSock`. A test
    /// installs a trusted direct or peer-relay path with magicsock's `test-util` seeds, which make
    /// the same state changes a confirming pong makes without a second node or a relay server.
    /// Everything from the magicsock reads to the published routes and the status join is
    /// production code: the `PeerState` bus delivery, `DirectManager`'s reads, the
    /// `PeersWithSendPath` ask, `rebuild_and_publish`, and `peer_path_state`.
    mod harness {
        use core::net::{IpAddr, Ipv4Addr, SocketAddr};

        use kameo::{actor::Spawn, message::Context};
        use ts_control::{Node, StableNodeId, TailnetAddress};
        use ts_keys::{DiscoPrivateKey, DiscoPublicKey, NodePrivateKey};
        use ts_magicsock::MagicSock;

        use super::super::*;
        use crate::peer_tracker::{PeerDb, PeerState};

        pub(super) type Routes = HashMap<PeerId, UnderlayTransportId>;

        struct RouteTap(watch::Sender<Option<Routes>>);

        impl kameo::Actor for RouteTap {
            type Args = watch::Sender<Option<Routes>>;
            type Error = Error;
            async fn on_start(tx: Self::Args, _s: ActorRef<Self>) -> Result<Self, Self::Error> {
                Ok(Self(tx))
            }
        }

        impl Message<PeerRouteUpdate> for RouteTap {
            type Reply = ();
            async fn handle(&mut self, msg: PeerRouteUpdate, _c: &mut Context<Self, ()>) {
                self.0.send_replace(Some(msg.inner.underlay_routes.clone()));
            }
        }

        pub(super) struct Harness {
            pub direct: ActorRef<DirectManager>,
            pub multiderp: ActorRef<Multiderp>,
            pub updater: ActorRef<RouteUpdater>,
            pub env: Env,
            pub exit_node: watch::Sender<Option<ts_control::ExitNodeSelector>>,
            pub tid: UnderlayTransportId,
            pub routes: watch::Receiver<Option<Routes>>,
            #[cfg(feature = "tun")]
            pub active_exit: watch::Receiver<Option<StableNodeId>>,
            _tap: ActorRef<RouteTap>,
            _shutdown: watch::Sender<bool>,
            _home: watch::Sender<Option<ts_derp::RegionId>>,
        }

        pub(super) fn node(id: u64, disco: DiscoPublicKey, host: u8) -> Node {
            Node {
                id: id as _,
                stable_id: StableNodeId(format!("n{id}")),
                hostname: format!("peer{id}"),
                user_id: 0,
                tailnet: Some("ts.net".to_string()),
                tags: vec![],
                addresses: vec![],
                tailnet_address: TailnetAddress {
                    ipv4: format!("192.0.2.{host}/32").parse().unwrap(),
                    ipv6: format!("2001:db8::{host}/128").parse().unwrap(),
                },
                node_key: NodePrivateKey::random().public_key(),
                node_key_expiry: None,
                expired: false,
                online: None,
                last_seen: None,
                key_signature: vec![],
                machine_key: None,
                disco_key: Some(disco),
                accepted_routes: vec![],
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

        /// A snapshot of one peer per disco key, with the `PeerId` each got.
        pub(super) fn snapshot(discos: &[DiscoPublicKey]) -> (Arc<PeerState>, Vec<PeerId>) {
            let mut db = PeerDb::default();
            let ids = discos
                .iter()
                .enumerate()
                .map(|(i, d)| db.upsert(&node(i as u64 + 1, *d, i as u8 + 1)))
                .collect();
            let state = PeerState {
                deletions: Default::default(),
                upserts: Default::default(),
                peers: Arc::new(db),
                silent_disco: false,
                withdrawn: false,
                self_key: None,
                map: None,
            };
            (Arc::new(state), ids)
        }

        pub(super) fn disco() -> DiscoPublicKey {
            DiscoPrivateKey::random().public_key()
        }

        /// The relay address every seeded relay path uses.
        pub(super) const RELAY: SocketAddr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41641);

        /// The loopback address a seeded direct path on `port` uses.
        pub(super) fn direct_addr(port: u16) -> SocketAddr {
            SocketAddr::from((Ipv4Addr::LOCALHOST, port))
        }

        impl Harness {
            pub async fn start() -> Self {
                let (shutdown, shutdown_rx) = watch::channel(false);
                let (env, prefs) = Env::new_with_runtime_txs(
                    ts_keys::NodeState::generate(),
                    shutdown_rx,
                    crate::env::ForwarderConfig {
                        accept_routes: false,
                        accept_dns: true,
                        exit_node: None,
                        exit_node_allow_lan_access: false,
                        forward_routes: vec![],
                        advertise_exit_node: false,
                        forward_tcp_ports: vec![],
                        forward_udp_ports: vec![],
                        forward_all_ports: false,
                        forward_exit_egress: false,
                        block_incoming: false,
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
                    },
                );
                let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
                let (home, home_rx) = watch::channel(None);
                let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
                let direct = DirectManager::spawn((env.clone(), dataplane, multiderp.clone()));
                multiderp.wait_for_startup().await;
                direct.wait_for_startup().await;
                let tid = direct
                    .ask(direct::DirectTransportId)
                    .await
                    .unwrap()
                    .expect("the loopback underlay socket binds");
                let (tap_tx, routes) = watch::channel(None);
                let tap = RouteTap::spawn(tap_tx);
                tap.wait_for_startup().await;
                env.subscribe::<PeerRouteUpdate>(&tap).await.unwrap();
                let (active_exit_tx, active_exit_rx) = watch::channel(None);
                #[cfg(not(feature = "tun"))]
                drop(active_exit_rx);
                let updater = RouteUpdater::spawn((
                    multiderp.clone(),
                    direct.clone(),
                    env.clone(),
                    OverlayTransportId(1),
                    OverlayTransportId(2),
                    active_exit_tx,
                ));
                updater.wait_for_startup().await;
                Self {
                    direct,
                    multiderp,
                    updater,
                    env,
                    exit_node: prefs.exit_node,
                    tid,
                    routes,
                    #[cfg(feature = "tun")]
                    active_exit: active_exit_rx,
                    _tap: tap,
                    _shutdown: shutdown,
                    _home: home,
                }
            }

            /// Publish `state`, then re-run the rebuild until `done` holds of the latest routes.
            /// The recompute covers the race between the two bus deliveries (the updater may ask
            /// before the direct manager has the snapshot).
            pub async fn settle(
                &mut self,
                state: Option<Arc<PeerState>>,
                done: impl Fn(&Routes) -> bool,
            ) -> Routes {
                if let Some(state) = state {
                    self.env.publish(state).await.unwrap();
                }
                for _ in 0..200 {
                    self.updater.tell(RecomputeRoutes).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    if let Some(routes) = self.routes.borrow().as_ref()
                        && done(routes)
                    {
                        return routes.clone();
                    }
                }
                panic!("routes never settled: {:?}", self.routes.borrow());
            }

            /// The direct manager's real `MagicSock`.
            pub async fn sock(&self) -> Arc<MagicSock> {
                self.direct
                    .ask(direct::SockHandle)
                    .await
                    .unwrap()
                    .expect("the loopback underlay socket binds")
            }
        }
    }

    use harness::{Harness, RELAY, Routes, direct_addr, disco, node, snapshot};

    /// A peer with only a relay path is routed over the magicsock transport and gets there by the
    /// real readiness query; when readiness is lost the next rebuild withdraws it (it has no DERP
    /// route here: no region resolves).
    #[tokio::test]
    async fn relay_only_peer_is_routed_over_magicsock_until_readiness_is_lost() {
        let mut h = Harness::start().await;
        let (relay, direct, none) = (disco(), disco(), disco());
        let (state, ids) = snapshot(&[relay, direct, none]);
        let sock = h.sock().await;
        sock.confirm_direct_path_for_test(direct, direct_addr(40001));
        sock.confirm_relay_path_for_test(relay, RELAY, 1);

        let routes = h.settle(Some(state), |r| r.contains_key(&ids[0])).await;
        assert_eq!(routes.get(&ids[0]), Some(&h.tid), "relay-only peer");
        assert_eq!(routes.get(&ids[1]), Some(&h.tid), "direct peer");
        assert_eq!(routes.get(&ids[2]), None, "no path, no DERP route here");

        sock.forget_relay_path(&relay);
        let routes = h.settle(None, |r| !r.contains_key(&ids[0])).await;
        assert_eq!(routes.get(&ids[0]), None, "readiness lost, demoted");
        assert_eq!(routes.get(&ids[1]), Some(&h.tid), "direct peer unchanged");
    }

    #[tokio::test]
    async fn clearing_exit_discards_previous_resolution() {
        use ts_control::{ExitNodeSelector, StableNodeId};

        let h = Harness::start().await;
        let selector = ExitNodeSelector::Name("peer1".into());
        let reported = || crate::control_runner::reported_exit_node_id(&h.env);

        h.exit_node.send_replace(Some(selector.clone()));
        h.updater.ask(snapshot(&[disco()]).0).await.unwrap();
        assert_eq!(reported(), Some(StableNodeId("n1".into())));

        h.updater.ask(snapshot(&[]).0).await.unwrap();
        assert_eq!(
            reported(),
            Some(StableNodeId("n1".into())),
            "continuous selection retains ID during peer loss"
        );

        h.exit_node.send_replace(None);
        h.updater.ask(RecomputeRoutes).await.unwrap();
        assert_eq!(reported(), None);

        h.exit_node.send_replace(Some(selector.clone()));
        h.updater.ask(RecomputeRoutes).await.unwrap();
        assert_eq!(reported(), None, "fresh selection with no matching peer");

        // Changing away to another selector and back while peer1 is absent must also not
        // resurrect the stale resolution.
        h.updater.ask(snapshot(&[disco()]).0).await.unwrap();
        assert_eq!(reported(), Some(StableNodeId("n1".into())));
        h.updater.ask(snapshot(&[]).0).await.unwrap();
        h.exit_node
            .send_replace(Some(ExitNodeSelector::Name("nobody".into())));
        h.updater.ask(RecomputeRoutes).await.unwrap();
        assert_eq!(reported(), None);
        h.exit_node.send_replace(Some(selector.clone()));
        h.updater.ask(RecomputeRoutes).await.unwrap();
        assert_eq!(
            reported(),
            None,
            "returning to absent peer after another selector must not resurrect stale ID"
        );

        // Watch updates that coalesce a clear and re-selection before the updater runs must also
        // invalidate the cached resolution.
        h.updater.ask(snapshot(&[disco()]).0).await.unwrap();
        assert_eq!(reported(), Some(StableNodeId("n1".into())));
        h.updater.ask(snapshot(&[]).0).await.unwrap();
        assert_eq!(reported(), Some(StableNodeId("n1".into())));
        h.exit_node.send_replace(None);
        h.exit_node.send_replace(Some(selector));
        h.updater.ask(RecomputeRoutes).await.unwrap();
        assert_eq!(
            reported(),
            None,
            "coalesced clear and re-selection must not resurrect stale ID"
        );
    }

    /// Switching away to another selector and back before the updater runs must invalidate the
    /// cached resolution while the peer is absent, then resolve and retain it again once the peer
    /// returns.
    ///
    /// Note: `RouteUpdater::rebuild_and_publish` reads `(selected.has_changed(), selected.clone())`
    /// from a single `borrow_and_update()` guard so a clear-and-reselect landing between two
    /// separate reads (`has_changed()` followed by `borrow_and_update()`) cannot be missed and
    /// silently resurrect the stale ID. That concurrent interleaving is not tested directly here
    /// because reproducing it without a production hook would require a timing race.
    #[tokio::test]
    async fn coalesced_switch_away_and_back_discards_cached_resolution() {
        use ts_control::{ExitNodeSelector, StableNodeId};

        let h = Harness::start().await;
        let selector = ExitNodeSelector::Name("peer1".into());
        let reported = || crate::control_runner::reported_exit_node_id(&h.env);

        h.exit_node.send_replace(Some(selector.clone()));
        h.updater.ask(snapshot(&[disco()]).0).await.unwrap();
        assert_eq!(reported(), Some(StableNodeId("n1".into())));

        h.updater.ask(snapshot(&[]).0).await.unwrap();
        assert_eq!(reported(), Some(StableNodeId("n1".into())));

        h.exit_node
            .send_replace(Some(ExitNodeSelector::Name("peer2".into())));
        h.exit_node.send_replace(Some(selector));
        h.updater.ask(RecomputeRoutes).await.unwrap();
        assert_eq!(
            reported(),
            None,
            "coalesced switch away and back must not resurrect stale ID"
        );

        h.updater.ask(snapshot(&[disco()]).0).await.unwrap();
        assert_eq!(
            reported(),
            Some(StableNodeId("n1".into())),
            "resolves again when the peer returns"
        );
        h.updater.ask(snapshot(&[]).0).await.unwrap();
        assert_eq!(
            reported(),
            Some(StableNodeId("n1".into())),
            "retains the newly resolved ID during subsequent peer loss"
        );
    }

    /// A candidate selection that the host refuses never replaced the active selection, so giving
    /// it up must not bump the watch channel and drop the cached exit-node resolution.
    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn refused_exit_selection_keeps_cached_resolution() {
        use ts_control::{ExitNodeSelector, StableNodeId};

        let h = Harness::start().await;
        let selector = ExitNodeSelector::Name("peer1".into());
        let reported = || crate::control_runner::reported_exit_node_id(&h.env);

        h.exit_node.send_replace(Some(selector.clone()));
        h.updater.ask(snapshot(&[disco()]).0).await.unwrap();
        assert_eq!(reported(), Some(StableNodeId("n1".into())));

        h.updater.ask(snapshot(&[]).0).await.unwrap();
        assert_eq!(reported(), Some(StableNodeId("n1".into())));

        let candidate = crate::env::ExitNodeCandidate::new(
            ExitNodeSelector::Name("peer2".into()),
            h.exit_node.clone(),
            h.env.resolved_exit_node.clone(),
        );
        candidate.give_up(Some(selector.clone()));
        assert_eq!(h.env.exit_node(), Some(selector), "selection never changed");

        h.updater.ask(RecomputeRoutes).await.unwrap();
        assert_eq!(
            reported().map(|id| id.0).as_deref(),
            Some("n1"),
            "refused selection lost the ID"
        );
    }

    /// When `ExitNodeCandidate::give_up` genuinely changes the selected exit node (rolling back a
    /// previously selected candidate to a different node or to `None`), the watch channel must
    /// still notify and `RouteUpdater` must update both the reported and active exit-node IDs.
    #[cfg(feature = "tun")]
    #[tokio::test]
    async fn changing_give_up_notifies_and_updates_exit_resolution() {
        use ts_control::{ExitNodeSelector, StableNodeId};

        let h = Harness::start().await;
        let mut rx = h.exit_node.subscribe();
        let (one, two) = (disco(), disco());
        let reported = || crate::control_runner::reported_exit_node_id(&h.env);
        let active = || h.active_exit.borrow().clone();

        for back_to in [Some("peer1"), None] {
            let previous = back_to.map(|n| ExitNodeSelector::Name(n.into()));
            let want_prev = back_to.map(|_| StableNodeId("n1".into()));

            h.exit_node.send_replace(previous.clone());
            h.updater.ask(snapshot(&[one, two]).0).await.unwrap();
            assert_eq!(reported(), want_prev);
            assert_eq!(active(), want_prev);

            // (a) Candidate is selected, observed by the updater, then rolled back to `previous`.
            let candidate = crate::env::ExitNodeCandidate::new(
                ExitNodeSelector::Name("peer2".into()),
                h.exit_node.clone(),
                h.env.resolved_exit_node.clone(),
            );
            rx.mark_unchanged();
            candidate.select();
            assert!(rx.has_changed().unwrap(), "select must notify");
            h.updater.ask(RecomputeRoutes).await.unwrap();
            assert_eq!(reported(), Some(StableNodeId("n2".into())));
            assert_eq!(active(), Some(StableNodeId("n2".into())));

            rx.mark_unchanged();
            candidate.give_up(previous.clone());
            assert!(
                rx.has_changed().unwrap(),
                "give_up that changes the selection to {back_to:?} must notify"
            );
            assert_eq!(h.env.exit_node(), previous);
            h.updater.ask(RecomputeRoutes).await.unwrap();
            assert_eq!(
                reported(),
                want_prev,
                "route updater must react to rollback to {back_to:?} (reported ID)"
            );
            assert_eq!(
                active(),
                want_prev,
                "route updater must react to rollback to {back_to:?} (active exit node)"
            );

            // A late `select` after `give_up` is a no-op and must not notify.
            rx.mark_unchanged();
            candidate.select();
            assert!(!rx.has_changed().unwrap(), "late select must not notify");
            assert_eq!(h.env.exit_node(), previous);

            // (b) Coalesced `select` + `give_up` while peers are absent must still invalidate
            // the cached resolution because the selection actually changed away and back.
            h.updater.ask(snapshot(&[]).0).await.unwrap();
            assert_eq!(reported(), want_prev);
            assert_eq!(active(), None);
            let candidate = crate::env::ExitNodeCandidate::new(
                ExitNodeSelector::Name("peer2".into()),
                h.exit_node.clone(),
                h.env.resolved_exit_node.clone(),
            );
            candidate.select();
            candidate.give_up(previous.clone());
            assert_eq!(reported(), None, "at once, before the next rebuild");
            h.updater.ask(RecomputeRoutes).await.unwrap();
            assert_eq!(
                reported(),
                None,
                "coalesced select + give_up back to {back_to:?} with absent peer must clear stale ID"
            );
        }
    }

    /// What a name was resolved to stays known while the peer is not in the network map, and is
    /// cleared once the selection changes away (so a fresh unresolved choice never reuses it).
    #[tokio::test]
    async fn the_resolved_exit_node_outlives_its_peer() {
        use ts_control::{ExitNodeSelector, StableNodeId};

        let mut h = Harness::start().await;
        let resolved = h.env.resolved_exit_node.subscribe();
        let by_name = |name: &str| ExitNodeSelector::Name(name.to_owned());
        let of = |name: &str, id: &str| Some((by_name(name), StableNodeId(id.to_owned())));
        let sock = h.sock().await;
        let (one, two) = (disco(), disco());
        // The socket forgets a peer that left the network map, so this comes before each map.
        let reachable = || sock.confirm_direct_path_for_test(two, direct_addr(40002));
        reachable();
        let (both, ids) = snapshot(&[one, two]);

        h.exit_node.send_replace(Some(by_name("peer1")));
        h.settle(Some(both.clone()), |r| r.contains_key(&ids[1]))
            .await;
        assert_eq!(*resolved.borrow(), of("peer1", "n1"));

        let (none, _) = snapshot(&[]);
        h.settle(Some(none), |r| r.is_empty()).await;
        assert_eq!(*resolved.borrow(), of("peer1", "n1"), "the peer is gone");

        h.exit_node.send_replace(Some(by_name("nobody")));
        reachable();
        h.settle(Some(both.clone()), |r| r.contains_key(&ids[1]))
            .await;
        assert_eq!(*resolved.borrow(), None, "selection changed with no match");
        h.exit_node.send_replace(Some(by_name("peer2")));
        let mut resolved = resolved;
        h.updater.tell(RecomputeRoutes).await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            resolved.wait_for(|r| *r == of("peer2", "n2")),
        )
        .await
        .expect("the new selection is resolved")
        .unwrap();
    }

    /// Counts the warnings of this module while it is the thread's default subscriber.
    #[derive(Clone, Default)]
    struct WarningCount(Arc<std::sync::atomic::AtomicUsize>);

    impl tracing::Subscriber for WarningCount {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() == tracing::Level::WARN
                && metadata.target().ends_with("::route_updater")
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, _: &tracing::Event<'_>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// An exit node that cannot be used is logged once, not on each network map, and again when
    /// the selection changes.
    #[tokio::test]
    async fn an_unusable_exit_node_is_logged_once() {
        let warnings = WarningCount::default();
        // A second live dispatcher makes tracing ask every live one, also if a parallel test
        // reached the log first.
        let _second = tracing::Dispatch::new(WarningCount::default());
        let _default = tracing::subscriber::set_default(warnings.clone());
        let count = || warnings.0.load(std::sync::atomic::Ordering::Relaxed);
        let h = Harness::start().await;
        for (name, want) in [("nobody", 1), ("nobody-else", 2), ("nobody", 3)] {
            h.exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::Name(name.into())));
            for _ in 0..3 {
                h.updater.ask(snapshot(&[]).0).await.unwrap();
            }
            assert_eq!(count(), want, "{name}");
        }
        // The same problem after a time without one is new.
        h.exit_node.send_replace(None);
        h.updater.ask(snapshot(&[]).0).await.unwrap();
        h.exit_node
            .send_replace(Some(ts_control::ExitNodeSelector::Name("nobody".into())));
        h.updater.ask(snapshot(&[]).0).await.unwrap();
        assert_eq!(count(), 4);
    }

    /// An error-driven rebind carries the socket generation it saw. If an explicit rebind replaced
    /// the socket first, the stale request is skipped instead of rebinding the new socket and
    /// clearing its paths again; a request for the bound socket rebinds it.
    #[tokio::test]
    async fn a_stale_error_rebind_leaves_the_new_socket_alone() {
        let h = Harness::start().await;
        let sock = h.sock().await;
        h.direct.ask(direct::Rebind).await.unwrap();
        assert_eq!(sock.socket_generation(), 2);
        let peer = disco();
        sock.confirm_direct_path_for_test(peer, direct_addr(40030));

        let rebound = h
            .direct
            .ask(direct::ErrorRebind { generation: 1 })
            .await
            .unwrap();
        assert!(!rebound);
        assert_eq!(sock.socket_generation(), 2);
        assert_eq!(
            sock.best_addr(&peer),
            Some(direct_addr(40030)),
            "paths kept"
        );

        let rebound = h
            .direct
            .ask(direct::ErrorRebind { generation: 2 })
            .await
            .unwrap();
        assert!(rebound);
        assert_eq!(sock.socket_generation(), 3);
        assert_eq!(sock.best_addr(&peer), None, "a real rebind clears paths");
    }

    /// The real actors over the real magicsock: a direct peer whose trust lapses keeps its address,
    /// so the rebuild routes it to the untrusted-path transport (no DERP route resolves here, so
    /// that copy is the only send, as Go sends to the UDP address alone without a DERP address).
    /// Trust regained moves it back to the direct transport; a rebind, which clears the address,
    /// withdraws it.
    #[tokio::test]
    async fn a_lapsed_direct_peer_is_sent_to_its_last_address() {
        let mut h = Harness::start().await;
        let untrusted_tid = h
            .direct
            .ask(direct::UntrustedTransportId)
            .await
            .unwrap()
            .expect("the loopback underlay socket binds");
        assert_ne!(untrusted_tid, h.tid);
        let peer = disco();
        let (state, ids) = snapshot(&[peer]);
        let sock = h.sock().await;
        sock.confirm_direct_path_for_test(peer, direct_addr(40020));
        let tid = h.tid;
        h.settle(Some(state), |r| r.get(&ids[0]) == Some(&tid))
            .await;

        sock.lapse_direct_trust_for_test(&peer);
        let untrusted = h
            .direct
            .ask(direct::PeersWithUntrustedAddr { ids: ids.clone() })
            .await
            .unwrap();
        assert_eq!(untrusted, HashSet::from([ids[0]]));
        h.settle(None, |r| r.get(&ids[0]) == Some(&untrusted_tid))
            .await;

        sock.confirm_direct_path_for_test(peer, direct_addr(40020));
        h.settle(None, |r| r.get(&ids[0]) == Some(&tid)).await;

        sock.lapse_direct_trust_for_test(&peer);
        sock.rebind().await.unwrap();
        h.settle(None, |r| !r.contains_key(&ids[0])).await;
    }

    /// The same for a peer whose last path was a peer relay: Go's untrusted `bestAddr` can be a
    /// relay address (`endpoint.go:635-652`). Forgetting the path withdraws the route.
    #[tokio::test]
    async fn a_lapsed_relay_peer_is_sent_to_its_last_address() {
        let mut h = Harness::start().await;
        let untrusted_tid = h
            .direct
            .ask(direct::UntrustedTransportId)
            .await
            .unwrap()
            .expect("the loopback underlay socket binds");
        let peer = disco();
        let (state, ids) = snapshot(&[peer]);
        let sock = h.sock().await;
        sock.confirm_relay_path_for_test(peer, RELAY, 1);
        let tid = h.tid;
        h.settle(Some(state), |r| r.get(&ids[0]) == Some(&tid))
            .await;

        sock.lapse_relay_trust_for_test(&peer);
        h.settle(None, |r| r.get(&ids[0]) == Some(&untrusted_tid))
            .await;

        sock.forget_relay_path(&peer);
        h.settle(None, |r| !r.contains_key(&ids[0])).await;
    }

    /// A path that becomes trusted takes its peer's traffic at once. The clock is paused, and it
    /// moves only when every task waits, so no time passes unless the route waits for the tick.
    #[tokio::test]
    async fn a_new_path_is_routed_without_waiting_for_the_tick() {
        let mut h = Harness::start().await;
        let (known, direct, relay) = (disco(), disco(), disco());
        let (state, ids) = snapshot(&[known, direct, relay]);
        let sock = h.sock().await;
        sock.confirm_direct_path_for_test(known, direct_addr(40001));
        h.settle(Some(state), |r| r.contains_key(&ids[0])).await;

        tokio::time::pause();
        let start = tokio::time::Instant::now();
        sock.confirm_direct_path_for_test(direct, direct_addr(40002));
        let routed = |r: &Option<Routes>, id| r.as_ref().unwrap().get(id) == Some(&h.tid);
        h.routes.wait_for(|r| routed(r, &ids[1])).await.unwrap();
        sock.confirm_relay_path_for_test(relay, RELAY, 1);
        h.routes.wait_for(|r| routed(r, &ids[2])).await.unwrap();
        assert_eq!(start.elapsed(), Duration::ZERO, "the route waited");
    }

    /// The readiness query returns a relay-only peer; the status read `best_addrs` does not, and
    /// the status read `peer_relay_paths` returns that peer's relay path.
    #[tokio::test]
    async fn readiness_includes_a_relay_only_peer_but_best_addrs_does_not() {
        let mut h = Harness::start().await;
        let (relay, direct) = (disco(), disco());
        let (state, ids) = snapshot(&[relay, direct]);
        let sock = h.sock().await;
        sock.confirm_direct_path_for_test(direct, direct_addr(40002));
        sock.confirm_relay_path_for_test(relay, RELAY, 1);
        h.settle(Some(state), |r| r.contains_key(&ids[0])).await;

        let ready = h
            .direct
            .ask(direct::PeersWithSendPath { ids: ids.clone() })
            .await
            .unwrap();
        assert_eq!(ready, HashSet::from([ids[0], ids[1]]));

        let addrs = h
            .direct
            .ask(direct::BestAddrs { ids: ids.clone() })
            .await
            .unwrap();
        assert_eq!(addrs.keys().copied().collect::<Vec<_>>(), vec![ids[1]]);

        let relays = h
            .direct
            .ask(direct::PeerRelayPaths { ids: ids.clone() })
            .await
            .unwrap();
        assert_eq!(relays, HashMap::from([(ids[0], (RELAY, 1))]));
    }

    /// `Runtime::status`'s path join, run against the real actors and magicsock: a direct peer
    /// reports `cur_addr` alone, a relay-only peer reports its peer-relay path in Go's
    /// `epAddr.String` form, and a peer with neither reports no path.
    #[tokio::test]
    async fn status_reports_a_relay_only_peer_as_peer_relay() {
        let mut h = Harness::start().await;
        let (relay, direct, none) = (disco(), disco(), disco());
        let (state, ids) = snapshot(&[relay, direct, none]);
        let sock = h.sock().await;
        sock.confirm_direct_path_for_test(direct, direct_addr(40003));
        sock.confirm_relay_path_for_test(relay, RELAY, 5);
        h.settle(Some(state), |r| r.contains_key(&ids[0])).await;

        let peers = ids
            .iter()
            .zip([relay, direct, none])
            .zip(1u8..)
            .map(|((id, d), n)| {
                let entry = crate::status::StatusNode::from_node(&node(n.into(), d, n));
                (*id, entry)
            })
            .collect();
        let activity = crate::dataplane::PeerActivity::default();
        let out = crate::peer_path_state(&h.direct, &h.multiderp, &activity, peers).await;

        assert_eq!(out[0].cur_addr, None);
        assert_eq!(out[0].peer_relay.as_deref(), Some("127.0.0.1:41641:vni:5"));
        assert_eq!(out[1].cur_addr, Some(direct_addr(40003)));
        assert_eq!(out[1].peer_relay, None, "a send prefers the direct address");
        assert_eq!(out[2].cur_addr, None);
        assert_eq!(out[2].peer_relay, None);
    }

    /// The DNS settings a node with `peers` takes from the exit node it selected by `id`.
    fn exit_view(
        id: &ts_control::StableNodeId,
        peers: &[ts_control::Node],
    ) -> crate::magic_dns::DnsView {
        let mut db = crate::peer_tracker::PeerDb::default();
        for peer in peers {
            db.upsert(peer);
        }
        let mut view = crate::magic_dns::DnsView {
            peers: Some(Arc::new(db)),
            exit_selector: Some(ts_control::ExitNodeSelector::StableId(id.clone())),
            accept_dns: true,
            ..Default::default()
        };
        view.refresh_exit();
        view
    }

    /// Selecting `exit` plans no dial over the host's network for a public resolver (`1.1.1.1:53`).
    fn assert_exit_node_plans_no_host_dns_dial(exit: &ts_control::Node) {
        let view = exit_view(&exit.stable_id, std::slice::from_ref(exit));
        assert_eq!(view.exit_node_id.as_ref(), Some(&exit.stable_id));
        assert!(view.exit_proxies_dns);
        let resolvers = [ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp("1.1.1.1:53".parse().unwrap()),
            use_with_exit_node: false,
        }];
        let (scheduled, _) =
            crate::dns_forward_encrypted::plan_scheduled_upstreams(Some(&view), &resolvers);
        let has_host_dial = scheduled.iter().any(|u| {
            matches!(
                u.target,
                crate::dns_forward_encrypted::UpstreamTarget::Encrypted(ref enc)
                    if enc
                        .dial_addrs
                        .iter()
                        .any(|t| t.transport.is_outside())
            )
        });
        assert!(
            !has_host_dial,
            "selecting an unusable/expired exit node must never plan a host DNS dial: {scheduled:?}"
        );
    }

    /// An unreachable exit node (no disco key, no home DERP, not WireGuard-only) that advertises
    /// `0.0.0.0/0` installs no `/0`, yet it stays the exit node of the DNS view, so
    /// DNS forwarding fails closed instead of dialing DoH resolvers over the host network.
    #[test]
    fn unreachable_exit_node_keeps_active_exit_and_plans_no_host_dns_dial() {
        let mut exit = split_router_node();
        exit.stable_id = ts_control::StableNodeId("exit-unreachable".into());
        exit.disco_key = None;
        exit.derp_region = None;
        exit.is_wireguard_only = false;
        exit.expired = false;
        exit.peerapi_port = Some(8080);
        exit.peerapi_dns_proxy = true;
        assert_exit_node_plans_no_host_dns_dial(&exit);
    }

    /// An expired exit node that advertises `0.0.0.0/0` installs no `/0`, yet it stays the exit
    /// node of the DNS view, so DNS forwarding fails closed instead of dialing DoH
    /// resolvers over the host network.
    #[test]
    fn expired_exit_node_keeps_active_exit_and_plans_no_host_dns_dial() {
        let mut exit = split_router_node();
        exit.stable_id = ts_control::StableNodeId("exit-expired".into());
        exit.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap()));
        exit.expired = true;
        exit.peerapi_port = Some(8080);
        exit.peerapi_dns_proxy = true;
        assert_exit_node_plans_no_host_dns_dial(&exit);
    }

    /// When the same selected exit node goes live -> expired -> live -> another PeerAPI port, the DNS
    /// view follows its endpoint, and knows all the time that the node proxies DNS.
    #[test]
    fn the_dns_view_follows_the_doh_endpoint_of_the_exit_node() {
        let live = |port| ts_control::Node {
            peerapi_port: Some(port),
            peerapi_dns_proxy: true,
            ..split_router_node()
        };
        let expired = ts_control::Node {
            expired: true,
            ..live(8080)
        };
        for (exit, endpoint) in [
            (live(8080), Some("100.64.0.7:8080")),
            (expired, None),
            (live(8080), Some("100.64.0.7:8080")),
            (live(9090), Some("100.64.0.7:9090")),
        ] {
            let view = exit_view(&exit.stable_id, std::slice::from_ref(&exit));
            assert_eq!(view.exit_doh, endpoint.map(|addr| addr.parse().unwrap()));
            assert!(view.exit_proxies_dns);
        }
    }

    #[tokio::test]
    async fn exit_node_dns_planned_dial_across_exit_node_states() {
        use kameo::actor::Spawn;

        use crate::dns_forward_encrypted::{
            DialTransport, UpstreamTarget, plan_scheduled_upstreams,
        };
        use crate::magic_dns::{
            Decision, DnsView, RecursivePlan, decide, forward_plan_with_encrypted,
        };
        use crate::peer_tracker::{PeerDb, PeerState};

        let make_state = |peers: Arc<PeerDb>| {
            Arc::new(PeerState {
                deletions: Default::default(),
                upserts: Default::default(),
                peers,
                silent_disco: false,
                withdrawn: false,
                self_key: None,
                map: None,
            })
        };

        let public_1111 = ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp("1.1.1.1:53".parse().unwrap()),
            use_with_exit_node: false,
        };
        let query = ts_dns_wire::encode_query(
            0x4242,
            &ts_dns_wire::Name(vec!["example".into(), "com".into()]),
            &ts_dns_wire::QType::A,
            1,
        );

        let build_view = |exit: &ts_control::StableNodeId,
                          peers: &[ts_control::Node],
                          resolvers: Vec<ts_control::DnsResolver>| {
            let mut view = exit_view(exit, peers);
            view.cfg.magic_dns = true;
            view.cfg.resolvers = resolvers;
            view
        };

        let any_host_dial = |sched: &[crate::dns_forward_encrypted::ScheduledUpstream]| {
            sched.iter().any(|s| match &s.target {
                UpstreamTarget::Encrypted(up) => {
                    up.dial_addrs.iter().any(|t| t.transport.is_outside())
                }
                UpstreamTarget::Udp(_) => false,
            })
        };

        let any_overlay_dial = |sched: &[crate::dns_forward_encrypted::ScheduledUpstream]| {
            sched.iter().any(|s| match &s.target {
                UpstreamTarget::Encrypted(up) => up
                    .dial_addrs
                    .iter()
                    .any(|t| t.transport == DialTransport::Overlay),
                UpstreamTarget::Udp(_) => false,
            })
        };

        // Start a real RouteUpdater with an exit node selected by stable ID.
        let mut exit_peer = node(1, disco(), 1);
        let exit_stable = exit_peer.stable_id.clone();
        exit_peer.peerapi_port = Some(41234);
        exit_peer.peerapi_dns_proxy = true;
        exit_peer.accepted_routes = vec![]; // NO /0!

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let cfg = crate::env::ForwarderConfig::from_control_config(&ts_control::Config {
            exit_node: Some(ts_control::ExitNodeSelector::StableId(exit_stable.clone())),
            ..Default::default()
        });
        let env = Env::new(ts_keys::NodeState::generate(), shutdown_rx, cfg);
        let deadline = std::time::Duration::from_secs(5);
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home, home_rx) = watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let direct = DirectManager::spawn((env.clone(), dataplane, multiderp.clone()));
        tokio::time::timeout(deadline, multiderp.wait_for_startup())
            .await
            .expect("Multiderp startup timed out");
        tokio::time::timeout(deadline, direct.wait_for_startup())
            .await
            .expect("DirectManager startup timed out");
        let (active_exit_tx, active_exit_rx) = watch::channel(None);
        let updater = RouteUpdater::spawn((
            multiderp,
            direct,
            env.clone(),
            OverlayTransportId(1),
            OverlayTransportId(2),
            active_exit_tx,
        ));
        tokio::time::timeout(deadline, updater.wait_for_startup())
            .await
            .expect("RouteUpdater startup timed out");

        // State 1: Exit node in netmap, advertises NO /0, can proxy DNS (DoH).
        // Go exitNodeCanProxyDNS and Status.ExitNodeStatus (local.go:1592-1599) never check /0:
        // active_exit_tx reports the peer, and DNS uses DoH over the overlay.
        let mut db1 = PeerDb::default();
        db1.upsert(&exit_peer);
        tokio::time::timeout(deadline, updater.ask(make_state(Arc::new(db1))))
            .await
            .expect("RouteUpdater ask 1 timed out")
            .unwrap();
        tokio::task::yield_now().await;
        assert_eq!(
            *active_exit_rx.borrow(),
            Some(exit_stable.clone()),
            "active_exit_tx must report selected exit peer in netmap even without /0"
        );
        let expected_doh = exit_peer.peerapi_doh_addr().expect("has DoH");
        let peers1 = std::slice::from_ref(&exit_peer);
        let view1 = build_view(&exit_stable, peers1, vec![public_1111.clone()]);
        match decide(&view1, &query).expect("decides") {
            Decision::Forward {
                upstreams,
                scheduled,
                recursive,
                ..
            } => {
                let (plan, kept) =
                    forward_plan_with_encrypted(&view1, upstreams, scheduled, recursive);
                assert_eq!(plan, RecursivePlan::Doh(expected_doh));
                assert!(kept.is_empty());
            }
            Decision::Reply(_) => panic!("expected exit-node DoH forward"),
        }
        let (sched1, _) =
            plan_scheduled_upstreams(Some(&view1), std::slice::from_ref(&public_1111));
        assert!(
            !any_host_dial(&sched1),
            "exit node without /0 must never plan a host DoH dial"
        );

        // State 2: Exit node in netmap, advertises NO /0, CANNOT proxy DNS.
        let mut no_doh_exit = exit_peer.clone();
        no_doh_exit.peerapi_port = None;
        let peers2 = std::slice::from_ref(&no_doh_exit);
        let view2 = build_view(&exit_stable, peers2, vec![public_1111.clone()]);
        let (sched2, _) =
            plan_scheduled_upstreams(Some(&view2), std::slice::from_ref(&public_1111));
        assert!(
            !any_host_dial(&sched2),
            "non-DoH exit node without /0 must never plan a host DoH dial"
        );

        // State 3: Exit node gone from netmap (deleted / unmatched selector), still selected.
        // Go keeps blackhole 0.0.0.0/0 in OSRoutes whenever ExitNodeSelected is true, so tsdial
        // never falls back to SystemDial (host network).
        let db3 = Arc::new(PeerDb::default());
        tokio::time::timeout(deadline, updater.ask(make_state(db3)))
            .await
            .expect("RouteUpdater ask 3 timed out")
            .unwrap();
        tokio::task::yield_now().await;
        assert_eq!(*active_exit_rx.borrow(), None, "deleted exit node");
        let view3 = build_view(&exit_stable, &[], vec![public_1111.clone()]);
        let (sched3, _) =
            plan_scheduled_upstreams(Some(&view3), std::slice::from_ref(&public_1111));
        assert!(
            !any_host_dial(&sched3),
            "deleted exit node while selected must never plan a host DoH dial"
        );

        // State 4: WireGuard-only exit node with /0 and exit_node_dns_resolvers = [1.1.1.1:53].
        // Control's resolvers become the default resolvers and dial over the overlay (not host).
        let mut wg_exit = exit_peer.clone();
        wg_exit.is_wireguard_only = true;
        wg_exit.peerapi_port = None;
        wg_exit.accepted_routes = vec!["0.0.0.0/0".parse().unwrap()];
        wg_exit.exit_node_dns_resolvers = vec![public_1111.clone()];
        let view4 = build_view(&exit_stable, std::slice::from_ref(&wg_exit), vec![]);
        match decide(&view4, &query).expect("decides") {
            Decision::Forward { scheduled, .. } => {
                assert!(
                    any_overlay_dial(&scheduled),
                    "WireGuard-only exit node DNS resolver dials over overlay"
                );
                assert!(
                    !any_host_dial(&scheduled),
                    "WireGuard-only exit node DNS resolver must never dial over host"
                );
            }
            Decision::Reply(_) => panic!("expected forward via WireGuard-only exit node resolvers"),
        }

        // State 5: No exit node selected -> public 1.1.1.1 plans a Host DoH dial.
        let view5 = DnsView {
            exit_selector: None,
            ..view3
        };
        let (sched5, _) = plan_scheduled_upstreams(Some(&view5), &[public_1111]);
        assert!(
            any_host_dial(&sched5),
            "with no exit node selected, public 1.1.1.1 plans a host DoH dial"
        );
    }
}

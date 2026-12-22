//! Route reachability for overlapping routers (Go `net/routecheck` and `feature/routecheck`,
//! v1.106.0).
//!
//! When more than one peer routes the same prefix, a client needs to know which of those routers
//! it can actually reach. This module keeps Go's report: the routers that answered a disco ping,
//! with when the probe finished. It probes every router of a prefix that has more than one router
//! (`ProbeAllHARouters`, `net/routecheck/probe.go`), and seeds a first report from control's
//! online flags until the first probe ends (`bootstrap`, `net/routecheck/routecheck.go`).
//!
//! The background refresh runs only while control enables it on the self node with both
//! `client-side-reachability` and `client-side-reachability-routecheck`, or while
//! `TS_DEBUG_FORCE_CLIENT_SIDE_REACHABILITY_ROUTECHECK` forces it (Go `IsEnabled`). An explicit
//! [`route_check_probe`](crate::Runtime::route_check_probe) always runs, as Go's `Refresh` does.
//!
//! Not ported: app-connector (`conn25`) grouping, which this engine does not implement, and Go's
//! ordering of probes by traffic score; probes run in node-id order, at most
//! [`PROBE_CONCURRENCY`] at once, as Go limits them.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::{DateTime, Utc};
use ts_control::{Node, NodeId, StableNodeId};

/// The default probe timeout (Go `routecheck.DefaultTimeout`, `tsconst.DefaultPingTimeout`).
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// The longest probe timeout a caller may ask for (Go `clampRouteCheckTimeout`,
/// `feature/routecheck/localapi.go`).
pub const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(60);

/// How many routers are probed at once (Go `Refresh` passes `limit` 5 to `ProbeAllHARouters`).
pub const PROBE_CONCURRENCY: usize = 5;

/// Node attribute that enables client-side reachability (Go `nodecap.ClientSideReachability`).
pub const NODE_ATTR_CLIENT_SIDE_REACHABILITY: &str = "client-side-reachability";

/// Node attribute that enables the routecheck subsystem (Go
/// `nodecap.ClientSideReachabilityRouteCheck`).
pub const NODE_ATTR_CLIENT_SIDE_REACHABILITY_ROUTECHECK: &str =
    "client-side-reachability-routecheck";

/// The environment knob that forces routecheck on or off (Go
/// `DebugForceClientSideReachabilityRoutecheck`).
pub const FORCE_ENV: &str = "TS_DEBUG_FORCE_CLIENT_SIDE_REACHABILITY_ROUTECHECK";

/// A reachability report: Go `routecheck.Report`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteCheckReport {
    /// When the probe (or the bootstrap from control's online flags) finished (Go `Done`).
    pub done: DateTime<Utc>,
    /// The routers found reachable, in node-id order (Go `Reachable`, a `NodeSet` that Go
    /// marshals sorted by id).
    pub reachable: Vec<ReachableRouter>,
}

/// One reachable router: Go `routecheck.Node`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachableRouter {
    /// Control's node id (Go `ID`).
    pub node_id: NodeId,
    /// The node's stable id, the handle the rest of this crate's status uses.
    pub stable_id: StableNodeId,
    /// The node's MagicDNS name as control sent it, trailing dot included (Go `Name`).
    pub name: String,
    /// The tailnet address that was probed (Go `Addr`).
    pub addr: IpAddr,
    /// The routes the node advertises besides its own addresses (Go `Routes`).
    pub routes: Vec<ipnet::IpNet>,
}

impl RouteCheckReport {
    /// Whether the router with control id `id` was found reachable (Go `Report.IsReachable`).
    pub fn is_reachable(&self, id: NodeId) -> bool {
        self.reachable.iter().any(|r| r.node_id == id)
    }

    /// The reachable routers of each prefix, prefixes in order and routers in node-id order (Go
    /// `Report.RoutablePrefixes` with `Sorted`). This is the table `tailscale routecheck` prints.
    pub fn routable_prefixes(&self) -> BTreeMap<ipnet::IpNet, Vec<ReachableRouter>> {
        let mut out: BTreeMap<ipnet::IpNet, Vec<ReachableRouter>> = BTreeMap::new();
        for router in &self.reachable {
            for prefix in &router.routes {
                out.entry(*prefix).or_default().push(router.clone());
            }
        }
        out
    }
}

/// Go `IsEnabled` (`net/routecheck/routecheck.go:38-48`): the force knob when set, else both node
/// attributes on the self node. `force` is the knob's raw value.
pub fn is_enabled(self_node: Option<&Node>, force: Option<&str>) -> bool {
    match force.and_then(parse_go_bool) {
        Some(forced) => forced,
        None => self_node.is_some_and(|n| {
            n.has_node_attr(NODE_ATTR_CLIENT_SIDE_REACHABILITY)
                && n.has_node_attr(NODE_ATTR_CLIENT_SIDE_REACHABILITY_ROUTECHECK)
        }),
    }
}

/// Go `strconv.ParseBool`; `None` for an empty or unparsable value, which leaves Go's
/// `opt.Bool` unset.
fn parse_go_bool(v: &str) -> Option<bool> {
    match v {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// The routes `node` advertises besides its own addresses (Go `routes`,
/// `net/routecheck/routes.go`).
fn routes(node: &Node) -> Vec<ipnet::IpNet> {
    node.accepted_routes
        .iter()
        .filter(|p| !node.addresses.contains(p))
        .copied()
        .collect()
}

/// The routers of every prefix that more than one peer routes, each once, in node-id order (Go
/// `ProbeAllHARouters` before its traffic-score sort, `net/routecheck/probe.go`).
pub(crate) fn ha_routers(peers: &[Node]) -> Vec<&Node> {
    let mut by_prefix: BTreeMap<ipnet::IpNet, Vec<&Node>> = BTreeMap::new();
    for peer in peers {
        for prefix in routes(peer) {
            by_prefix.entry(prefix).or_default().push(peer);
        }
    }
    let mut nodes: Vec<&Node> = by_prefix
        .into_values()
        .filter(|routers| routers.len() > 1)
        .flatten()
        .collect();
    nodes.sort_by_key(|n| n.id);
    nodes.dedup_by_key(|n| n.id);
    nodes
}

/// The address families the self node has (Go `supportsIPVersions`).
fn families(self_node: &Node) -> (bool, bool) {
    let can4 = self_node.addresses.iter().any(|p| p.addr().is_ipv4());
    let can6 = self_node.addresses.iter().any(|p| p.addr().is_ipv6());
    (can4, can6)
}

/// The first of `node`'s addresses in a family the self node has (Go `addrPicker`).
fn addr_for(node: &Node, can4: bool, can6: bool) -> Option<IpAddr> {
    node.addresses
        .iter()
        .map(|p| p.addr())
        .find(|a| (can4 && a.is_ipv4()) || (can6 && a.is_ipv6()))
}

fn router(node: &Node, addr: IpAddr) -> ReachableRouter {
    ReachableRouter {
        node_id: node.id,
        stable_id: node.stable_id.clone(),
        name: node.extra.name.clone(),
        addr,
        routes: routes(node),
    }
}

/// A first report that trusts control's online flag for every overlapping router, used until the
/// first probe ends (Go `Client.bootstrap`, `net/routecheck/routecheck.go`). `None` when the self
/// node has no tailnet address.
pub(crate) fn bootstrap(
    self_node: &Node,
    peers: &[Node],
    now: DateTime<Utc>,
) -> Option<RouteCheckReport> {
    let (can4, can6) = families(self_node);
    if !can4 && !can6 {
        return None;
    }
    let reachable = ha_routers(peers)
        .into_iter()
        .filter(|n| n.online == Some(true))
        .filter_map(|n| Some(router(n, addr_for(n, can4, can6)?)))
        .collect();
    Some(RouteCheckReport {
        done: now,
        reachable,
    })
}

/// Probe every overlapping router with `ping` (Go `Client.Probe` over `ProbeAllHARouters`,
/// `net/routecheck/probe.go`). A WireGuard-only peer runs no disco, so it counts as reachable
/// without a probe, as in Go. `ping` answers whether a pong came back within the timeout. `None`
/// when the self node has no tailnet address.
pub(crate) async fn probe<F, Fut>(
    self_node: &Node,
    peers: &[Node],
    ping: F,
) -> Option<RouteCheckReport>
where
    F: Fn(IpAddr) -> Fut,
    Fut: Future<Output = bool>,
{
    use futures::StreamExt as _;

    let (can4, can6) = families(self_node);
    if !can4 && !can6 {
        return None;
    }
    // Owned targets, and each ping future made before its `async` block, so the stream borrows
    // nothing and the future stays `Send` for `tokio::spawn`.
    let probes: Vec<_> = ha_routers(peers)
        .into_iter()
        .filter_map(|n| {
            let addr = addr_for(n, can4, can6)?;
            let entry = router(n, addr);
            let pong = (!n.is_wireguard_only).then(|| ping(addr));
            Some(async move {
                let answered = match pong {
                    Some(pong) => pong.await,
                    None => true,
                };
                answered.then_some(entry)
            })
        })
        .collect();
    let mut reachable: Vec<ReachableRouter> = futures::stream::iter(probes)
        .buffer_unordered(PROBE_CONCURRENCY)
        .filter_map(std::future::ready)
        .collect()
        .await;
    reachable.sort_by_key(|r| r.node_id);
    Some(RouteCheckReport {
        done: now(),
        reachable,
    })
}

/// Each overlapping router's id, routes, online flag and underlay endpoints.
pub(crate) type RouterKey = BTreeSet<(
    NodeId,
    Vec<ipnet::IpNet>,
    Option<bool>,
    Vec<std::net::SocketAddr>,
)>;

/// What a background refresh compares to decide whether the routers changed (Go's
/// `RouterTracker` reports added, modified and removed routers): each overlapping router's id,
/// routes, online flag and underlay endpoints.
pub(crate) fn router_key(peers: &[Node]) -> RouterKey {
    ha_routers(peers)
        .into_iter()
        .map(|n| (n.id, routes(n), n.online, n.underlay_addresses.clone()))
        .collect()
}

/// A background refresh's memory between netmap changes: the routers it last probed. Go keeps
/// `needsBootstrap` in `Client.Start` (`net/routecheck/routecheck.go:265-295`); here an empty
/// cache plays that role.
#[derive(Debug, Default)]
pub(crate) struct Refresher {
    last_key: Option<RouterKey>,
}

impl Refresher {
    /// There is no netmap (logged out, or not yet mapped): drop the report so callers never see
    /// the last session's, and bootstrap and probe again once a netmap returns (Go
    /// `c.report.Store(nil); needsBootstrap = true`, `net/routecheck/routecheck.go:273-278`).
    pub(crate) fn lost_netmap(&mut self, cache: &RouteCheck) {
        cache.clear();
        self.last_key = None;
    }

    /// The refresh is off: probe again when it comes back on.
    pub(crate) fn disabled(&mut self) {
        self.last_key = None;
    }

    /// Seed an empty cache from control's online flags, and answer whether the overlapping
    /// routers changed since the last probe, so a new one must run. Without a tailnet address there
    /// is nothing to probe from, and the first address starts a probe.
    pub(crate) fn needs_probe(
        &mut self,
        cache: &RouteCheck,
        self_node: &Node,
        peers: &[Node],
    ) -> bool {
        if families(self_node) == (false, false) {
            self.last_key = None;
            return false;
        }
        if cache.report().is_none()
            && let Some(seed) = bootstrap(self_node, peers, now())
        {
            cache.store(seed);
        }
        let key = router_key(peers);
        if self.last_key.as_ref() == Some(&key) {
            return false;
        }
        self.last_key = Some(key);
        true
    }
}

/// The cached report (Go `Client.report`).
#[derive(Debug, Default)]
pub struct RouteCheck {
    report: Mutex<Option<Arc<RouteCheckReport>>>,
}

impl RouteCheck {
    /// The cached report, if any (Go `Client.Report`).
    pub fn report(&self) -> Option<Arc<RouteCheckReport>> {
        self.lock().clone()
    }

    /// Store `report` unless the cache already holds one at least as new, and answer the report
    /// the cache holds afterwards (Go `Refresh`'s compare-and-swap: never clobber a newer report).
    pub fn store(&self, report: RouteCheckReport) -> Arc<RouteCheckReport> {
        let mut slot = self.lock();
        match slot.as_ref() {
            Some(saved) if saved.done >= report.done => saved.clone(),
            _ => {
                let report = Arc::new(report);
                *slot = Some(report.clone());
                report
            }
        }
    }

    /// Drop the cached report (Go clears it when there is no netmap).
    pub fn clear(&self) {
        *self.lock() = None;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Arc<RouteCheckReport>>> {
        self.report.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The wall clock in UTC (this crate's `chrono` has no `clock` feature).
pub(crate) fn now() -> DateTime<Utc> {
    use crate::health::HealthClock as _;
    crate::health::SystemClock.wall()
}

/// Clamp a caller's probe timeout to Go's `[0 s, 60 s]` (`clampRouteCheckTimeout`).
pub fn clamp_timeout(timeout: Option<Duration>) -> Duration {
    timeout
        .unwrap_or(DEFAULT_PROBE_TIMEOUT)
        .min(MAX_PROBE_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: NodeId, addr4: &str, routes: &[&str], online: Option<bool>) -> Node {
        let addr: ipnet::IpNet = format!("{addr4}/32").parse().unwrap();
        let mut accepted = vec![addr];
        accepted.extend(routes.iter().map(|r| r.parse::<ipnet::IpNet>().unwrap()));
        let mut n = crate::status::tests::node(&format!("n{id}"), "h", Some("ts.net"), addr4);
        n.id = id;
        n.stable_id = StableNodeId(format!("s{id}"));
        n.extra.name = format!("n{id}.ts.net.");
        n.addresses = vec![addr];
        n.accepted_routes = accepted;
        n.online = online;
        n
    }

    fn self_node() -> Node {
        node(1, "100.64.0.1", &[], Some(true))
    }

    /// Only prefixes with more than one router count, each router once (Go
    /// `GroupRoutersByPrefix` + `ProbeAllHARouters`).
    #[test]
    fn ha_routers_are_the_routers_of_shared_prefixes() {
        let peers = vec![
            node(4, "100.64.0.4", &["10.0.0.0/24", "10.1.0.0/24"], Some(true)),
            node(2, "100.64.0.2", &["10.0.0.0/24"], Some(true)),
            node(3, "100.64.0.3", &["10.9.0.0/24"], Some(true)),
            node(5, "100.64.0.5", &["10.1.0.0/24"], Some(true)),
        ];
        let ids: Vec<NodeId> = ha_routers(&peers).iter().map(|n| n.id).collect();
        assert_eq!(ids, vec![2, 4, 5], "3 is the only router of its prefix");
    }

    /// Bootstrap trusts control's online flag (Go `bootstrap`).
    #[test]
    fn bootstrap_trusts_online_routers() {
        let peers = vec![
            node(2, "100.64.0.2", &["10.0.0.0/24"], Some(true)),
            node(3, "100.64.0.3", &["10.0.0.0/24"], Some(false)),
            node(4, "100.64.0.4", &["10.0.0.0/24"], None),
        ];
        let r = bootstrap(&self_node(), &peers, DateTime::UNIX_EPOCH).unwrap();
        assert_eq!(r.reachable.len(), 1);
        assert_eq!(r.reachable[0].node_id, 2);
        assert_eq!(r.reachable[0].name, "n2.ts.net.");
        assert_eq!(r.reachable[0].routes, vec!["10.0.0.0/24".parse().unwrap()]);
    }

    /// Probing marks the routers that answered; a WireGuard-only peer needs no answer.
    #[tokio::test]
    async fn probe_marks_answering_routers() {
        let mut wg_only = node(5, "100.64.0.5", &["10.0.0.0/24"], Some(true));
        wg_only.is_wireguard_only = true;
        let peers = vec![
            node(2, "100.64.0.2", &["10.0.0.0/24"], Some(true)),
            node(3, "100.64.0.3", &["10.0.0.0/24"], Some(true)),
            node(4, "100.64.0.4", &["10.0.0.0/24"], Some(true)),
            wg_only,
        ];
        let answering: IpAddr = "100.64.0.3".parse().unwrap();
        let r = probe(&self_node(), &peers, |ip| {
            std::future::ready(ip == answering)
        })
        .await
        .unwrap();
        let ids: Vec<NodeId> = r.reachable.iter().map(|n| n.node_id).collect();
        assert_eq!(ids, vec![3, 5]);
        assert!(r.is_reachable(3) && !r.is_reachable(2));
        let table = r.routable_prefixes();
        assert_eq!(table.len(), 1);
        assert_eq!(table[&"10.0.0.0/24".parse().unwrap()].len(), 2);
    }

    /// A self node with no tailnet address can probe nothing (Go returns a nil report).
    #[tokio::test]
    async fn no_report_without_a_self_address() {
        let mut bare = self_node();
        bare.addresses.clear();
        let peers = vec![node(2, "100.64.0.2", &["10.0.0.0/24"], Some(true))];
        assert!(bootstrap(&bare, &peers, now()).is_none());
        assert!(
            probe(&bare, &peers, |_| std::future::ready(true))
                .await
                .is_none()
        );
    }

    /// Losing the netmap drops the report and restarts the refresh from a bootstrap, so a new
    /// session with the same routers is probed again (Go `routecheck.go:273-278`).
    #[test]
    fn losing_the_netmap_clears_the_report_and_reprobes() {
        let cache = RouteCheck::default();
        let mut refresher = Refresher::default();
        let peers = vec![
            node(2, "100.64.0.2", &["10.0.0.0/24"], Some(true)),
            node(3, "100.64.0.3", &["10.0.0.0/24"], Some(false)),
        ];
        assert!(refresher.needs_probe(&cache, &self_node(), &peers));
        assert_eq!(cache.report().unwrap().reachable.len(), 1, "bootstrapped");
        let probed = RouteCheckReport {
            done: now() + chrono::TimeDelta::seconds(60),
            reachable: Vec::new(),
        };
        cache.store(probed);
        assert!(
            !refresher.needs_probe(&cache, &self_node(), &peers),
            "unchanged"
        );

        refresher.lost_netmap(&cache);
        assert!(cache.report().is_none(), "no stale report after logout");
        assert!(
            refresher.needs_probe(&cache, &self_node(), &peers),
            "probe again"
        );
        assert_eq!(
            cache.report().unwrap().reachable.len(),
            1,
            "bootstrapped again, not the old session's empty report"
        );
    }

    /// A router's new endpoints start a probe, and so does the first tailnet address of this node.
    #[test]
    fn new_endpoints_and_a_first_address_need_a_probe() {
        let cache = RouteCheck::default();
        let mut refresher = Refresher::default();
        let mut peers = vec![
            node(2, "100.64.0.2", &["10.0.0.0/24"], Some(true)),
            node(3, "100.64.0.3", &["10.0.0.0/24"], Some(true)),
        ];
        let mut bare = self_node();
        bare.addresses.clear();
        assert!(!refresher.needs_probe(&cache, &bare, &peers));
        assert!(refresher.needs_probe(&cache, &self_node(), &peers));
        assert!(!refresher.needs_probe(&cache, &self_node(), &peers));
        peers[0].underlay_addresses = vec!["192.0.2.7:41641".parse().unwrap()];
        assert!(refresher.needs_probe(&cache, &self_node(), &peers));
        assert!(!refresher.needs_probe(&cache, &self_node(), &peers));
    }

    /// The cache never replaces a newer report with an older one (Go `Refresh`).
    #[test]
    fn cache_keeps_the_newer_report() {
        let cache = RouteCheck::default();
        let at = |s: i64| RouteCheckReport {
            done: DateTime::from_timestamp(s, 0).unwrap(),
            reachable: Vec::new(),
        };
        assert!(cache.report().is_none());
        assert_eq!(cache.store(at(10)).done.timestamp(), 10);
        assert_eq!(
            cache.store(at(5)).done.timestamp(),
            10,
            "an older report loses"
        );
        assert_eq!(cache.store(at(20)).done.timestamp(), 20);
        cache.clear();
        assert!(cache.report().is_none());
    }

    /// Go `IsEnabled`: the knob wins either way; otherwise both node attributes are needed.
    #[test]
    fn enabled_needs_both_attributes_or_the_knob() {
        let mut n = self_node();
        assert!(!is_enabled(Some(&n), None));
        n.cap_map
            .insert(NODE_ATTR_CLIENT_SIDE_REACHABILITY.into(), Vec::new());
        assert!(!is_enabled(Some(&n), None));
        n.cap_map.insert(
            NODE_ATTR_CLIENT_SIDE_REACHABILITY_ROUTECHECK.into(),
            Vec::new(),
        );
        assert!(is_enabled(Some(&n), None));
        assert!(!is_enabled(Some(&n), Some("false")));
        assert!(is_enabled(None, Some("1")));
        assert!(
            !is_enabled(None, Some("")),
            "an empty knob leaves the attributes in charge"
        );
    }

    #[test]
    fn timeout_is_clamped_like_go() {
        assert_eq!(clamp_timeout(None), DEFAULT_PROBE_TIMEOUT);
        assert_eq!(
            clamp_timeout(Some(Duration::from_secs(600))),
            MAX_PROBE_TIMEOUT
        );
        assert_eq!(clamp_timeout(Some(Duration::ZERO)), Duration::ZERO);
    }
}

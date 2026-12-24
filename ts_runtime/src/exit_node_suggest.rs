//! Exit-node suggestion: pick a reasonably good exit node from the netmap, recent DERP latency,
//! geographic location, or traffic steering scores.
//!
//! This is the Rust port of Go v1.106.0 `ipnlocal`'s `suggestExitNode`,
//! `suggestExitNodeUsingDERP`, `suggestExitNodeUsingTrafficSteering`, `pickWeighted`,
//! `minLatencyDERPRegion`, `longLatDistance`, `randomRegion`, `randomNode`, and
//! `net/traffic/traffic.go`'s `ScoresFor` / `MakeRendezvousHasher`
//! (`ipn/ipnlocal/local.go:9205-9627`, `ipn/ipnlocal/node_backend.go:578-627`,
//! `net/traffic/traffic.go:1-148`), surfaced as
//! [`Runtime::suggest_exit_node`](crate::Runtime::suggest_exit_node) and
//! [`Runtime::suggest_exit_node_allowed`](crate::Runtime::suggest_exit_node_allowed).
//!
//! ## Algorithms
//! 1. **Traffic steering** (`suggest_exit_node_using_traffic_steering`): active when the self node
//!    has `traffic-steering` ([`ts_control::NODE_ATTR_TRAFFIC_STEERING`]). Ranks reachable,
//!    permitted, suggestable exit nodes by `Location.priority` (default `0`, negative values
//!    allowed), breaking ties deterministically via FNV-1a 64-bit + Stafford mix13 rendezvous
//!    hashing seeded with the self node's numeric ID.
//! 2. **DERP latency + Mullvad geo-distance** (`suggest_exit_node_using_derp`):
//!    - Prefers DERP-homed candidates over region-less ones (typically Mullvad).
//!    - Among DERP-homed candidates, picks the lowest-latency region from recent measurement
//!      history (tiebreak lowest region ID), falling back to `select_region` when no region has a
//!      usable latency, then `select_node` (which preserves `prev_suggestion` stickiness).
//!    - When no candidate has a DERP home, computes spherical great-circle distance
//!      (`long_lat_distance`) from the preferred DERP region's coordinates, keeps candidates within
//!      100 km of the closest, filters to highest `Location.priority` (`pick_weighted`), falls back
//!      to all eligible candidates if none had coordinates/non-negative priority, and picks via
//!      `select_node`.

use std::collections::{BTreeMap, HashMap, HashSet};

use ts_control::{Location, NodeId, StableNodeId};
use ts_derp::RegionId;

use crate::routecheck::RouteCheckReport;

/// The lowest latency seen for each DERP region across the retained measurement history — the Rust
/// analog of the map Go's `netcheck.Client.RecentRegionLatency()` returns, and the input
/// the picker uses to rank candidate regions. A region absent from the map has no recent
/// measurement and ranks after every measured region.
pub type RegionLatencies = HashMap<RegionId, core::time::Duration>;

/// Geographic coordinates `(latitude, longitude)` in degrees for each known DERP region from the
/// current netmap's `DERPMap.Regions`.
pub type DerpRegionCoords = HashMap<RegionId, (f64, f64)>;

/// Reachability of a peer reported by a routecheck report (Go `peernode.Reachability`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerReachability {
    Unknown,
    Reachable,
    #[cfg_attr(not(test), allow(dead_code))]
    Unreachable,
}

/// Netmap and self-node context read by [`suggest_exit_node_full`].
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SuggestContext<'a> {
    /// Whether control has delivered a network map (`nb.NetMap() != nil`).
    pub has_netmap: bool,
    /// This node's numeric ID (`nb.Self().ID()`), `Some` when self is valid in the netmap.
    pub self_node_id: Option<NodeId>,
    /// Whether the self node has `traffic-steering` (`nb.SelfHasCap(nodecap.TrafficSteering)`).
    pub has_traffic_steering: bool,
    /// Whether the self node has `client-side-reachability`.
    pub has_client_side_reachability: bool,
    /// Whether the self node has `client-side-reachability-routecheck`.
    pub has_client_side_reachability_routecheck: bool,
    /// Whether routecheck is enabled (`routecheck::is_enabled`).
    pub use_routecheck: bool,
    /// Latest cached routecheck report, if any (used by traffic steering's `PeerIsReachable`).
    pub route_check: Option<&'a RouteCheckReport>,
    /// DERP region coordinates from the netmap's `DERPMap.Regions` (`None` when `DERPMap == nil`).
    pub derp_regions: Option<&'a DerpRegionCoords>,
}

/// A peer being considered as an exit-node suggestion, carrying exactly the inputs the suggestion
/// algorithm reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitNodeCandidate {
    /// The peer's numeric control node id (`Node.ID()`), used for rendezvous hashing in traffic
    /// steering and for routecheck reachability lookups.
    pub node_id: NodeId,
    /// The peer's stable node id (`Node.StableID()`), the identity returned in the suggestion and
    /// matched against `prev_suggestion` for stickiness.
    pub stable_id: StableNodeId,
    /// The peer's display name (`Node.Name()`), echoed into the suggestion.
    pub name: String,
    /// The peer's home DERP region (`Node.HomeDERP()`), or `None` when it has no DERP home (Go
    /// `HomeDERP == 0`; typically a Mullvad node).
    pub derp_region: Option<RegionId>,
    /// Whether control reports the peer online (`Node.Online == Some(true)`).
    pub online: Option<bool>,
    /// Whether the peer advertises an exit route.
    pub advertises_exit_route: bool,
    /// Whether the peer carries the `suggest-exit-node` node-capability
    /// ([`ts_control::NODE_ATTR_SUGGEST_EXIT_NODE`]) in its `CapMap`.
    pub has_suggest_cap: bool,
    /// The peer's `Hostinfo.Location`, if set (used for Mullvad distance, priority weighting,
    /// traffic steering scores, and echoed into [`ExitNodeSuggestion::location`]).
    pub location: Option<Location>,
}

/// The result of an exit-node suggestion — the Rust analog of Go
/// `apitype.ExitNodeSuggestionResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitNodeSuggestion {
    /// The suggested exit node's stable id (`apitype.ExitNodeSuggestionResponse.ID`).
    pub id: StableNodeId,
    /// The suggested exit node's display name (`apitype.ExitNodeSuggestionResponse.Name`).
    pub name: String,
    /// The suggested exit node's location (`apitype.ExitNodeSuggestionResponse.Location`), when
    /// present on the peer's Hostinfo.
    pub location: Option<Location>,
}

/// Why an exit-node suggestion could not be produced — the Rust analog of Go's `ErrNoPreferredDERP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuggestExitNodeError {
    /// No usable netcheck report, netmap, or DERP map yet (Go `ErrNoPreferredDERP`: `"no preferred
    /// DERP, try again later"`).
    NoPreferredDerp,
}

impl core::fmt::Display for SuggestExitNodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoPreferredDerp => write!(f, "no preferred DERP, try again later"),
        }
    }
}

impl core::error::Error for SuggestExitNodeError {}

/// A region-selection closure: given the candidate regions (those with at least one DERP-homed
/// candidate), return one to draw the suggestion from. Port of Go's `selectRegionFunc`.
pub type SelectRegion<'a> = dyn Fn(&[RegionId]) -> RegionId + 'a;

/// A node-selection closure: given a set of candidates and the previous suggestion, return the
/// chosen one. Port of Go's `selectNodeFunc`. The slice is always non-empty when invoked.
pub type SelectNode<'a> =
    dyn Fn(&[ExitNodeCandidate], Option<&StableNodeId>) -> ExitNodeCandidate + 'a;

/// Port of Go `nodeBackend.PeerIsReachable` (`ipn/ipnlocal/node_backend.go:578-627`).
fn peer_is_reachable(
    rp: Option<&dyn Fn(NodeId) -> PeerReachability>,
    peer: &ExitNodeCandidate,
    ctx: &SuggestContext<'_>,
) -> bool {
    let online = peer.online == Some(true);
    if !ctx.has_netmap {
        return online;
    }
    if !ctx.use_routecheck && !ctx.has_client_side_reachability {
        return online;
    }
    if ctx.self_node_id == Some(peer.node_id) {
        return true;
    }
    if !ctx.use_routecheck && !ctx.has_client_side_reachability_routecheck {
        return true;
    }
    let Some(lookup) = rp else {
        return online;
    };
    match lookup(peer.node_id) {
        PeerReachability::Unknown => online,
        PeerReachability::Reachable => true,
        PeerReachability::Unreachable => false,
    }
}

/// Port of Go `routecheck.Report.IsReachable` (`net/routecheck/report.go:51-60`).
fn report_reachability(report: &RouteCheckReport, id: NodeId) -> PeerReachability {
    if report.is_reachable(id) {
        PeerReachability::Reachable
    } else {
        PeerReachability::Unknown
    }
}

/// Port of Go `suggestExitNode` (`ipn/ipnlocal/local.go:9309-9329`).
///
/// Dispatches to traffic steering when `ctx.has_traffic_steering` is true, else to the classic
/// DERP-latency + Mullvad geo-distance algorithm.
#[allow(clippy::too_many_arguments)]
pub(crate) fn suggest_exit_node_full(
    preferred_region: Option<u32>,
    region_latency: &RegionLatencies,
    ctx: &SuggestContext<'_>,
    candidates: &[ExitNodeCandidate],
    prev_suggestion: Option<&StableNodeId>,
    select_region: &SelectRegion<'_>,
    select_node: &SelectNode<'_>,
    allowed: Option<&HashSet<StableNodeId>>,
) -> Result<Option<ExitNodeSuggestion>, SuggestExitNodeError> {
    if ctx.has_traffic_steering {
        let lookup = ctx
            .route_check
            .map(|r| move |id: NodeId| report_reachability(r, id));
        let lookup_ref: Option<&dyn Fn(NodeId) -> PeerReachability> =
            lookup.as_ref().map(|f| f as _);
        suggest_exit_node_using_traffic_steering(ctx, lookup_ref, candidates, allowed)
    } else {
        suggest_exit_node_using_derp(
            preferred_region,
            region_latency,
            ctx,
            candidates,
            prev_suggestion,
            select_region,
            select_node,
            allowed,
        )
    }
}

/// Port of Go `suggestExitNodeUsingDERP` (`ipn/ipnlocal/local.go:9345-9473`).
#[allow(clippy::too_many_arguments)]
fn suggest_exit_node_using_derp(
    preferred_region: Option<u32>,
    region_latency: &RegionLatencies,
    ctx: &SuggestContext<'_>,
    candidates: &[ExitNodeCandidate],
    prev_suggestion: Option<&StableNodeId>,
    select_region: &SelectRegion<'_>,
    select_node: &SelectNode<'_>,
    allowed: Option<&HashSet<StableNodeId>>,
) -> Result<Option<ExitNodeSuggestion>, SuggestExitNodeError> {
    // Go `local.go:9347-9349`: preferredRegionID == 0 || netMap == nil || netMap.DERPMap == nil.
    let pref_region_id = match preferred_region.and_then(core::num::NonZeroU32::new) {
        Some(nz) => RegionId(nz),
        None => return Err(SuggestExitNodeError::NoPreferredDerp),
    };
    let Some(derp_regions) = ctx.derp_regions else {
        return Err(SuggestExitNodeError::NoPreferredDerp);
    };
    if !ctx.has_netmap {
        return Err(SuggestExitNodeError::NoPreferredDerp);
    }

    // Go `local.go:9353-9360`: AppendMatchingPeers with PeerIsReachable(nil, peer), allowList,
    // SuggestExitNode cap, and exit routes.
    let eligible: Vec<&ExitNodeCandidate> = candidates
        .iter()
        .filter(|c| {
            peer_is_reachable(None, c, ctx)
                && allowed.is_none_or(|ids| ids.contains(&c.stable_id))
                && c.has_suggest_cap
                && c.advertises_exit_route
        })
        .collect();

    match eligible.as_slice() {
        [] => return Ok(None),
        [only] => {
            return Ok(Some(ExitNodeSuggestion {
                id: only.stable_id.clone(),
                name: only.name.clone(),
                location: only.location.clone(),
            }));
        }
        _ => {}
    }

    // Go `local.go:9377-9380`: preferred DERP region must exist in DERPMap.Regions.
    let Some(&(pref_lat, pref_lon)) = derp_regions.get(&pref_region_id) else {
        return Err(SuggestExitNodeError::NoPreferredDerp);
    };

    let mut by_region: BTreeMap<RegionId, Vec<ExitNodeCandidate>> = BTreeMap::new();
    let mut min_distance = f64::MAX;
    let mut distances: Vec<(&ExitNodeCandidate, f64)> = Vec::with_capacity(eligible.len());

    for &c in &eligible {
        if let Some(region) = c.derp_region {
            by_region.entry(region).or_default().push(c.clone());
            continue;
        }
        if !by_region.is_empty() {
            // Never select a candidate without a DERP home if a DERP-homed candidate exists.
            continue;
        }
        let Some(loc) = c.location.as_ref() else {
            continue;
        };
        // As in Go, a location without coordinates counts as 0°, 0°.
        let distance = long_lat_distance(
            pref_lat,
            pref_lon,
            loc.latitude.unwrap_or(0.0),
            loc.longitude.unwrap_or(0.0),
        );
        if distance < min_distance {
            min_distance = distance;
        }
        distances.push((c, distance));
    }

    if !by_region.is_empty() {
        let regions: Vec<RegionId> = by_region.keys().copied().collect();
        let min_region = match min_latency_derp_region(&regions, region_latency) {
            Some(region) => region,
            None => select_region(&regions),
        };
        let region_candidates = by_region
            .get(&min_region)
            .expect("selected region must be a candidate region");
        let chosen = select_node(region_candidates, prev_suggestion);
        return Ok(Some(ExitNodeSuggestion {
            id: chosen.stable_id,
            name: chosen.name,
            location: chosen.location,
        }));
    }

    // None of the candidates have a DERP home: pick by geographic distance from our preferred DERP
    // region (100 km allowance) and highest location priority (`pick_weighted`).
    const ALLOWANCE_METERS: f64 = 100_000.0;
    let pick_from: Vec<ExitNodeCandidate> = distances
        .into_iter()
        .filter(|&(_, d)| d <= min_distance + ALLOWANCE_METERS)
        .map(|(c, _)| c.clone())
        .collect();
    let mut best_candidates = pick_weighted(&pick_from);
    if best_candidates.is_empty() {
        best_candidates = eligible.into_iter().cloned().collect();
    }

    let chosen = select_node(&best_candidates, prev_suggestion);
    Ok(Some(ExitNodeSuggestion {
        id: chosen.stable_id,
        name: chosen.name,
        location: chosen.location,
    }))
}

/// Port of Go `suggestExitNodeUsingTrafficSteering` (`ipn/ipnlocal/local.go:9482-9558`).
fn suggest_exit_node_using_traffic_steering(
    ctx: &SuggestContext<'_>,
    rp: Option<&dyn Fn(NodeId) -> PeerReachability>,
    candidates: &[ExitNodeCandidate],
    allowed: Option<&HashSet<StableNodeId>>,
) -> Result<Option<ExitNodeSuggestion>, SuggestExitNodeError> {
    if !ctx.has_netmap {
        return Err(SuggestExitNodeError::NoPreferredDerp);
    }
    let Some(self_id) = ctx.self_node_id else {
        return Err(SuggestExitNodeError::NoPreferredDerp);
    };

    let mut nodes: Vec<&ExitNodeCandidate> = candidates
        .iter()
        .filter(|c| {
            peer_is_reachable(rp, c, ctx)
                && allowed.is_none_or(|ids| ids.contains(&c.stable_id))
                && c.has_suggest_cap
                && c.advertises_exit_route
        })
        .collect();

    if nodes.is_empty() {
        return Ok(None);
    }

    if nodes.len() > 1 {
        let seed = self_id as u64;
        nodes.sort_by(|a, b| {
            let score_a = a.location.as_ref().map_or(0, |l| l.priority);
            let score_b = b.location.as_ref().map_or(0, |l| l.priority);
            score_b
                .cmp(&score_a)
                .then_with(|| {
                    rendezvous_hash(seed, b.node_id as u64)
                        .cmp(&rendezvous_hash(seed, a.node_id as u64))
                })
                .then_with(|| b.node_id.cmp(&a.node_id))
        });
    }

    let pick = nodes[0];
    Ok(Some(ExitNodeSuggestion {
        id: pick.stable_id.clone(),
        name: pick.name.clone(),
        location: pick.location.clone(),
    }))
}

/// Port of Go `traffic.MakeRendezvousHasher` (`net/traffic/traffic.go:103-135`):
/// FNV-1a 64-bit over `big_endian(seed) || big_endian(node_id)` followed by David Stafford's
/// `mix13` finalizer.
fn rendezvous_hash(seed: u64, node_id: u64) -> u64 {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&seed.to_be_bytes());
    b[8..].copy_from_slice(&node_id.to_be_bytes());

    let mut v: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in b {
        v ^= u64::from(byte);
        v = v.wrapping_mul(0x0000_0100_0000_01b3);
    }

    v ^= v >> 30;
    v = v.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    v ^= v >> 27;
    v = v.wrapping_mul(0x94d0_49bb_1331_11eb);
    v ^= v >> 31;
    v
}

/// Port of Go `pickWeighted` (`ipn/ipnlocal/local.go:9560-9579`): keeps the candidates with the
/// highest non-negative `Location.priority`.
fn pick_weighted(candidates: &[ExitNodeCandidate]) -> Vec<ExitNodeCandidate> {
    let mut max_weight: i64 = 0;
    let mut best = Vec::with_capacity(1);
    for c in candidates {
        let Some(loc) = c.location.as_ref() else {
            continue;
        };
        if loc.priority < max_weight {
            continue;
        }
        if max_weight != loc.priority {
            best.clear();
        }
        max_weight = loc.priority;
        best.push(c.clone());
    }
    best
}

/// Port of Go `longLatDistance` (`ipn/ipnlocal/local.go:9617-9627`): spherical haversine distance
/// in meters between two `(lat, lon)` coordinates in degrees.
fn long_lat_distance(from_lat: f64, from_long: f64, to_lat: f64, to_long: f64) -> f64 {
    const TO_RADIANS: f64 = core::f64::consts::PI / 180.0;
    const EARTH_RADIUS_METERS: f64 = 6_371_000.0;
    let diff_lat = (from_lat - to_lat) * TO_RADIANS;
    let diff_long = (from_long - to_long) * TO_RADIANS;
    let lat1 = from_lat * TO_RADIANS;
    let lat2 = to_lat * TO_RADIANS;
    let a =
        (diff_lat / 2.0).sin().powi(2) + lat1.cos() * lat2.cos() * (diff_long / 2.0).sin().powi(2);
    let c = 2.0 * a.sqrt().atan2((1.0 - a).sqrt());
    EARTH_RADIUS_METERS * c
}

/// Convenience helper for DERP-path callers in tests (default netmap with a region map containing
/// the preferred region at `(0.0, 0.0)` and no traffic steering).
#[cfg(test)]
pub(crate) fn suggest_exit_node_allowed(
    preferred_region: Option<u32>,
    region_latency: &RegionLatencies,
    candidates: &[ExitNodeCandidate],
    prev_suggestion: Option<&StableNodeId>,
    select_region: &SelectRegion<'_>,
    select_node: &SelectNode<'_>,
    allowed: Option<&HashSet<StableNodeId>>,
) -> Result<Option<ExitNodeSuggestion>, SuggestExitNodeError> {
    let mut regions = DerpRegionCoords::new();
    if let Some(nz) = preferred_region.and_then(core::num::NonZeroU32::new) {
        regions.insert(RegionId(nz), (0.0, 0.0));
    }
    let ctx = SuggestContext {
        has_netmap: true,
        self_node_id: Some(0),
        derp_regions: Some(&regions),
        ..Default::default()
    };
    suggest_exit_node_full(
        preferred_region,
        region_latency,
        &ctx,
        candidates,
        prev_suggestion,
        select_region,
        select_node,
        allowed,
    )
}

/// [`suggest_exit_node_allowed`] with the policy unset (every node permitted).
#[cfg(test)]
pub(crate) fn suggest_exit_node(
    preferred_region: Option<u32>,
    region_latency: &RegionLatencies,
    candidates: &[ExitNodeCandidate],
    prev_suggestion: Option<&StableNodeId>,
    select_region: &SelectRegion<'_>,
    select_node: &SelectNode<'_>,
) -> Result<Option<ExitNodeSuggestion>, SuggestExitNodeError> {
    suggest_exit_node_allowed(
        preferred_region,
        region_latency,
        candidates,
        prev_suggestion,
        select_region,
        select_node,
        None,
    )
}

/// The region with the lowest recent latency in `region_latency`, tiebroken by the lowest region id;
/// `None` when the winner has no usable latency. Pure port of Go `minLatencyDERPRegion`.
///
/// Go v1.106.0 `net/netcheck/netcheck.go:206-214` ranks defined entries first, then latency,
/// then region ID. Since an unmeasured winner triggers fallback anyway, we can skip missing
/// entries. Keep zero in the ranking until after selection (`ipn/ipnlocal/local.go:9604-9612`).
fn min_latency_derp_region(
    regions: &[RegionId],
    region_latency: &RegionLatencies,
) -> Option<RegionId> {
    let (latency, region) = regions
        .iter()
        .filter_map(|&region| {
            region_latency
                .get(&region)
                .map(|&latency| (latency, region))
        })
        .min()?;
    (!latency.is_zero()).then_some(region)
}

/// A uniformly-random region from `regions` — the production [`SelectRegion`].
/// Port of Go `randomRegion`. `regions` must be non-empty.
pub(crate) fn random_region(regions: &[RegionId]) -> RegionId {
    regions[rand::random_range(0..regions.len())]
}

/// A node from `nodes`, preferring `prefer` (the previous suggestion) when it is still present —
/// otherwise a uniformly-random node. The production [`SelectNode`] and a verbatim port of Go
/// `randomNode`: this is where `prev_suggestion` **stickiness** lives. `nodes` must be non-empty.
pub(crate) fn random_node(
    nodes: &[ExitNodeCandidate],
    prefer: Option<&StableNodeId>,
) -> ExitNodeCandidate {
    if let Some(prefer) = prefer.filter(|p| !p.0.is_empty())
        && let Some(found) = nodes.iter().find(|n| &n.stable_id == prefer)
    {
        return found.clone();
    }
    nodes[rand::random_range(0..nodes.len())].clone()
}

/// Compute the next sticky `prev_suggestion` value from the previous one and a suggestion outcome,
/// mirroring Go `suggestExitNodeLocked` (`ipn/ipnlocal/local.go:9231-9236`).
pub(crate) fn next_sticky(
    prev: Option<StableNodeId>,
    outcome: &Result<Option<ExitNodeSuggestion>, SuggestExitNodeError>,
) -> Option<StableNodeId> {
    match outcome {
        Ok(maybe) => maybe.as_ref().map(|s| s.id.clone()),
        Err(_) => prev,
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use super::*;

    fn region(id: u32) -> RegionId {
        RegionId(core::num::NonZeroU32::new(id).unwrap())
    }

    fn latencies(pairs: &[(u32, u64)]) -> RegionLatencies {
        pairs
            .iter()
            .map(|&(region_id, ms)| (region(region_id), Duration::from_millis(ms)))
            .collect()
    }

    fn candidate(id: u32, derp: Option<u32>) -> ExitNodeCandidate {
        ExitNodeCandidate {
            node_id: i64::from(id),
            stable_id: StableNodeId(format!("stable{id}")),
            name: format!("peer{id}"),
            derp_region: derp.map(region),
            online: Some(true),
            advertises_exit_route: true,
            has_suggest_cap: true,
            location: None,
        }
    }

    fn pick_region(want: Vec<RegionId>, use_region: RegionId) -> impl Fn(&[RegionId]) -> RegionId {
        move |got: &[RegionId]| {
            let mut got_sorted = got.to_vec();
            got_sorted.sort();
            let mut want_sorted = want.clone();
            want_sorted.sort();
            assert_eq!(got_sorted, want_sorted, "candidate regions mismatch");
            assert!(want.contains(&use_region), "use_region must be in want");
            use_region
        }
    }

    fn pick_node(
        want: Vec<&'static str>,
        want_last: Option<&'static str>,
        use_id: &'static str,
    ) -> impl Fn(&[ExitNodeCandidate], Option<&StableNodeId>) -> ExitNodeCandidate {
        move |got: &[ExitNodeCandidate], last: Option<&StableNodeId>| {
            let via_random = random_node(got, last);
            assert!(
                got.iter().any(|c| c.stable_id == via_random.stable_id),
                "random_node returned a non-member"
            );

            let got_ids: Vec<String> = got.iter().map(|c| c.stable_id.0.clone()).collect();
            let mut got_sorted = got_ids.clone();
            got_sorted.sort();
            let mut want_sorted: Vec<String> = want.iter().map(|s| s.to_string()).collect();
            want_sorted.sort();
            assert_eq!(got_sorted, want_sorted, "candidate nodes mismatch");

            let last_str = last.map(|s| s.0.as_str());
            assert_eq!(last_str, want_last, "last (prev suggestion) mismatch");

            got.iter()
                .find(|c| c.stable_id.0 == use_id)
                .cloned()
                .expect("use_id must be among candidates")
        }
    }

    fn unused_region() -> impl Fn(&[RegionId]) -> RegionId {
        |_: &[RegionId]| panic!("select_region must not be called on this path")
    }

    fn unused_node() -> impl Fn(&[ExitNodeCandidate], Option<&StableNodeId>) -> ExitNodeCandidate {
        |_: &[ExitNodeCandidate], _: Option<&StableNodeId>| {
            panic!("select_node must not be called on this path")
        }
    }

    fn allow(ids: &[u32]) -> HashSet<StableNodeId> {
        ids.iter()
            .map(|id| StableNodeId(format!("stable{id}")))
            .collect()
    }

    // -------------------------------------------------------------------------
    // Port of Go v1.106.0 `TestSuggestExitNode` (`ipn/ipnlocal/local_test.go:6380-6896`)
    // -------------------------------------------------------------------------
    #[test]
    fn go_table_test_suggest_exit_node() {
        let default_derp_map = DerpRegionCoords::from([
            (region(1), (32.0, -97.0)),
            (region(2), (0.0, 0.0)),
            (region(3), (0.0, 0.0)),
        ]);

        let preferred1_lat = latencies(&[(1, 10), (2, 20), (3, 30)]);
        let no_latency1_lat = latencies(&[(1, 0), (2, 0), (3, 0)]);
        let equal_lat = RegionLatencies::from([
            (region(1), Duration::from_nanos(10)),
            (region(2), Duration::from_nanos(20)),
            (region(3), Duration::from_nanos(10)),
        ]);

        let dallas = Location {
            latitude: Some(32.779167),
            longitude: Some(-96.808889),
            priority: 100,
            ..Default::default()
        };
        let san_jose = Location {
            latitude: Some(37.3382082),
            longitude: Some(-121.8863286),
            priority: 20,
            ..Default::default()
        };
        let fort_worth = Location {
            latitude: Some(32.756389),
            longitude: Some(-97.3325),
            priority: 150,
            ..Default::default()
        };
        let fort_worth_low = Location {
            latitude: Some(32.756389),
            longitude: Some(-97.3325),
            priority: 100,
            ..Default::default()
        };

        let peer1 = candidate(1, Some(1));
        let peer2_derp1 = candidate(2, Some(1));
        let peer3 = candidate(3, Some(3));
        let peer4_derp3 = candidate(4, Some(3));
        let dallas_peer5 = ExitNodeCandidate {
            name: "Dallas".into(),
            location: Some(dallas.clone()),
            ..candidate(5, None)
        };
        let san_jose_peer6 = ExitNodeCandidate {
            name: "San Jose".into(),
            location: Some(san_jose.clone()),
            ..candidate(6, None)
        };
        let fort_worth_peer7 = ExitNodeCandidate {
            name: "Fort Worth".into(),
            location: Some(fort_worth.clone()),
            ..candidate(7, None)
        };
        let fort_worth_peer8_low = ExitNodeCandidate {
            name: "Fort Worth Low".into(),
            location: Some(fort_worth_low.clone()),
            ..candidate(8, None)
        };
        let empty_loc_peer9 = candidate(9, None);
        let empty_loc_peer10 = candidate(10, None);

        let default_peers = vec![peer2_derp1.clone(), peer3.clone()];
        let location_peers = vec![dallas_peer5.clone(), san_jose_peer6.clone()];
        let large_peers = vec![
            peer1.clone(),
            peer2_derp1.clone(),
            peer3.clone(),
            peer4_derp3.clone(),
            dallas_peer5.clone(),
            san_jose_peer6.clone(),
            fort_worth_peer7.clone(),
        ];

        struct Case<'a> {
            name: &'static str,
            preferred_derp: Option<u32>,
            latencies: &'a RegionLatencies,
            has_netmap: bool,
            derp_regions: Option<&'a DerpRegionCoords>,
            peers: Vec<ExitNodeCandidate>,
            last_suggestion: Option<&'static str>,
            allow_policy: Option<Vec<&'static str>>,
            want_regions: Option<Vec<u32>>,
            use_region: u32,
            want_nodes: Option<Vec<&'static str>>,
            want_id: Option<&'static str>,
            want_name: &'static str,
            want_location: Option<Location>,
            want_error: Option<SuggestExitNodeError>,
        }

        let empty_lat = RegionLatencies::new();
        let cases = vec![
            Case {
                name: "2-exits-same-region",
                preferred_derp: Some(1),
                latencies: &preferred1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: vec![peer1.clone(), peer2_derp1.clone()],
                last_suggestion: None,
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: Some(vec!["stable1", "stable2"]),
                want_id: Some("stable1"),
                want_name: "peer1",
                want_location: None,
                want_error: None,
            },
            Case {
                name: "2-exits-different-regions-unknown-latency",
                preferred_derp: Some(1),
                latencies: &no_latency1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: default_peers.clone(),
                last_suggestion: None,
                allow_policy: None,
                want_regions: Some(vec![1, 3]),
                use_region: 1,
                want_nodes: None,
                want_id: Some("stable2"),
                want_name: "peer2",
                want_location: None,
                want_error: None,
            },
            Case {
                name: "2-derp-exits-different-regions-equal-latency",
                preferred_derp: Some(1),
                latencies: &equal_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: vec![peer1.clone(), peer3.clone()],
                last_suggestion: None,
                allow_policy: None,
                want_regions: None,
                use_region: 1,
                want_nodes: None,
                want_id: Some("stable1"),
                want_name: "peer1",
                want_location: None,
                want_error: None,
            },
            Case {
                name: "mullvad-no-derp-exits",
                preferred_derp: Some(1),
                latencies: &no_latency1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: location_peers.clone(),
                last_suggestion: None,
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: None,
                want_id: Some("stable5"),
                want_name: "Dallas",
                want_location: Some(dallas.clone()),
                want_error: None,
            },
            Case {
                name: "nearby-mullvad-different-priorities",
                preferred_derp: Some(1),
                latencies: &no_latency1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: vec![
                    dallas_peer5.clone(),
                    san_jose_peer6.clone(),
                    fort_worth_peer7.clone(),
                ],
                last_suggestion: None,
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: None,
                want_id: Some("stable7"),
                want_name: "Fort Worth",
                want_location: Some(fort_worth.clone()),
                want_error: None,
            },
            Case {
                name: "nearby-mullvad-same-priorities",
                preferred_derp: Some(1),
                latencies: &no_latency1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: vec![
                    dallas_peer5.clone(),
                    san_jose_peer6.clone(),
                    fort_worth_peer8_low.clone(),
                ],
                last_suggestion: None,
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: Some(vec!["stable5", "stable8"]),
                want_id: Some("stable5"),
                want_name: "Dallas",
                want_location: Some(dallas.clone()),
                want_error: None,
            },
            Case {
                name: "mullvad-remaining-not-in-preferred-derp",
                preferred_derp: Some(1),
                latencies: &no_latency1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: vec![
                    dallas_peer5.clone(),
                    san_jose_peer6.clone(),
                    peer4_derp3.clone(),
                ],
                last_suggestion: None,
                allow_policy: None,
                want_regions: Some(vec![3]),
                use_region: 3,
                want_nodes: None,
                want_id: Some("stable4"),
                want_name: "peer4",
                want_location: None,
                want_error: None,
            },
            Case {
                name: "no-peers",
                preferred_derp: Some(1),
                latencies: &no_latency1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: vec![],
                last_suggestion: None,
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: None,
                want_id: None,
                want_name: "",
                want_location: None,
                want_error: None,
            },
            Case {
                name: "nil-report",
                preferred_derp: None,
                latencies: &empty_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: large_peers.clone(),
                last_suggestion: None,
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: None,
                want_id: None,
                want_name: "",
                want_location: None,
                want_error: Some(SuggestExitNodeError::NoPreferredDerp),
            },
            Case {
                name: "no-preferred-derp-region",
                preferred_derp: Some(0),
                latencies: &preferred1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: vec![],
                last_suggestion: None,
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: None,
                want_id: None,
                want_name: "",
                want_location: None,
                want_error: Some(SuggestExitNodeError::NoPreferredDerp),
            },
            Case {
                name: "nil-netmap",
                preferred_derp: Some(1),
                latencies: &no_latency1_lat,
                has_netmap: false,
                derp_regions: None,
                peers: vec![],
                last_suggestion: None,
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: None,
                want_id: None,
                want_name: "",
                want_location: None,
                want_error: Some(SuggestExitNodeError::NoPreferredDerp),
            },
            Case {
                name: "nil-derpmap",
                preferred_derp: Some(1),
                latencies: &no_latency1_lat,
                has_netmap: true,
                derp_regions: None,
                peers: vec![dallas_peer5.clone()],
                last_suggestion: None,
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: None,
                want_id: None,
                want_name: "",
                want_location: None,
                want_error: Some(SuggestExitNodeError::NoPreferredDerp),
            },
            Case {
                name: "missing-suggestion-capability",
                preferred_derp: Some(1),
                latencies: &no_latency1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: vec![
                    ExitNodeCandidate {
                        has_suggest_cap: false,
                        ..candidate(1, Some(1))
                    },
                    ExitNodeCandidate {
                        has_suggest_cap: false,
                        location: Some(dallas.clone()),
                        ..candidate(2, Some(2))
                    },
                ],
                last_suggestion: None,
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: None,
                want_id: None,
                want_name: "",
                want_location: None,
                want_error: None,
            },
            Case {
                name: "prefer-last-node",
                preferred_derp: Some(1),
                latencies: &preferred1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: vec![peer1.clone(), peer2_derp1.clone()],
                last_suggestion: Some("stable2"),
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: Some(vec!["stable1", "stable2"]),
                want_id: Some("stable2"),
                want_name: "peer2",
                want_location: None,
                want_error: None,
            },
            Case {
                name: "found-better-derp-node",
                preferred_derp: Some(1),
                latencies: &preferred1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: default_peers.clone(),
                last_suggestion: Some("stable3"),
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: None,
                want_id: Some("stable2"),
                want_name: "peer2",
                want_location: None,
                want_error: None,
            },
            Case {
                name: "prefer-last-mullvad-node",
                preferred_derp: Some(1),
                latencies: &preferred1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: vec![
                    dallas_peer5.clone(),
                    san_jose_peer6.clone(),
                    fort_worth_peer8_low.clone(),
                ],
                last_suggestion: Some("stable2"),
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: Some(vec!["stable5", "stable8"]),
                want_id: Some("stable5"),
                want_name: "Dallas",
                want_location: Some(dallas.clone()),
                want_error: None,
            },
            Case {
                name: "prefer-better-mullvad-node",
                preferred_derp: Some(1),
                latencies: &preferred1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: vec![
                    dallas_peer5.clone(),
                    san_jose_peer6.clone(),
                    fort_worth_peer7.clone(),
                ],
                last_suggestion: Some("stable2"),
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: Some(vec!["stable7"]),
                want_id: Some("stable7"),
                want_name: "Fort Worth",
                want_location: Some(fort_worth.clone()),
                want_error: None,
            },
            Case {
                name: "large-netmap",
                preferred_derp: Some(1),
                latencies: &preferred1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: large_peers.clone(),
                last_suggestion: None,
                allow_policy: None,
                want_regions: None,
                use_region: 0,
                want_nodes: Some(vec!["stable1", "stable2"]),
                want_id: Some("stable2"),
                want_name: "peer2",
                want_location: None,
                want_error: None,
            },
            Case {
                name: "no-allowed-suggestions",
                preferred_derp: Some(1),
                latencies: &preferred1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: large_peers.clone(),
                last_suggestion: None,
                allow_policy: Some(vec![]),
                want_regions: None,
                use_region: 0,
                want_nodes: None,
                want_id: None,
                want_name: "",
                want_location: None,
                want_error: None,
            },
            Case {
                name: "only-derp-suggestions",
                preferred_derp: Some(1),
                latencies: &preferred1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: large_peers.clone(),
                last_suggestion: None,
                allow_policy: Some(vec!["stable1", "stable2", "stable3"]),
                want_regions: None,
                use_region: 0,
                want_nodes: Some(vec!["stable1", "stable2"]),
                want_id: Some("stable2"),
                want_name: "peer2",
                want_location: None,
                want_error: None,
            },
            Case {
                name: "only-mullvad-suggestions",
                preferred_derp: Some(1),
                latencies: &preferred1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: large_peers.clone(),
                last_suggestion: None,
                allow_policy: Some(vec!["stable5", "stable6", "stable7"]),
                want_regions: None,
                use_region: 0,
                want_nodes: None,
                want_id: Some("stable7"),
                want_name: "Fort Worth",
                want_location: Some(fort_worth.clone()),
                want_error: None,
            },
            Case {
                name: "only-worst-derp",
                preferred_derp: Some(1),
                latencies: &preferred1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: large_peers.clone(),
                last_suggestion: None,
                allow_policy: Some(vec!["stable3"]),
                want_regions: None,
                use_region: 0,
                want_nodes: None,
                want_id: Some("stable3"),
                want_name: "peer3",
                want_location: None,
                want_error: None,
            },
            Case {
                name: "only-worst-mullvad",
                preferred_derp: Some(1),
                latencies: &preferred1_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: large_peers.clone(),
                last_suggestion: None,
                allow_policy: Some(vec!["stable6"]),
                want_regions: None,
                use_region: 0,
                want_nodes: None,
                want_id: Some("stable6"),
                want_name: "San Jose",
                want_location: Some(san_jose.clone()),
                want_error: None,
            },
            Case {
                // Regression test for tailscale/tailscale#17661
                name: "exits-no-home-DERP-random-selection",
                preferred_derp: Some(1),
                latencies: &equal_lat,
                has_netmap: true,
                derp_regions: Some(&default_derp_map),
                peers: vec![empty_loc_peer9, empty_loc_peer10],
                last_suggestion: None,
                allow_policy: None,
                want_regions: None,
                use_region: 1,
                want_nodes: Some(vec!["stable9", "stable10"]),
                want_id: Some("stable9"),
                want_name: "peer9",
                want_location: None,
                want_error: None,
            },
        ];

        for tc in cases {
            let ctx = SuggestContext {
                has_netmap: tc.has_netmap,
                self_node_id: tc.has_netmap.then_some(0),
                derp_regions: tc.derp_regions,
                ..Default::default()
            };
            let prev = tc.last_suggestion.map(|s| StableNodeId(s.to_owned()));
            let allow_set: Option<HashSet<StableNodeId>> = tc
                .allow_policy
                .map(|v| v.into_iter().map(|s| StableNodeId(s.to_owned())).collect());

            let select_region_box: Box<SelectRegion<'_>> = match tc.want_regions {
                Some(want) => Box::new(pick_region(
                    want.into_iter().map(region).collect(),
                    region(tc.use_region),
                )),
                None => Box::new(unused_region()),
            };
            let select_node_box: Box<SelectNode<'_>> = match (tc.want_nodes, tc.want_id) {
                (Some(want), Some(use_id)) => Box::new(pick_node(want, tc.last_suggestion, use_id)),
                (None, Some(use_id)) => {
                    Box::new(pick_node(vec![use_id], tc.last_suggestion, use_id))
                }
                _ => Box::new(unused_node()),
            };

            let got = suggest_exit_node_full(
                tc.preferred_derp,
                tc.latencies,
                &ctx,
                &tc.peers,
                prev.as_ref(),
                select_region_box.as_ref(),
                select_node_box.as_ref(),
                allow_set.as_ref(),
            );

            match tc.want_error {
                Some(want_err) => {
                    assert_eq!(got, Err(want_err), "case {}", tc.name);
                }
                None => {
                    let got =
                        got.unwrap_or_else(|e| panic!("case {} unexpected err: {e}", tc.name));
                    match tc.want_id {
                        None => assert_eq!(got, None, "case {}", tc.name),
                        Some(want_id) => {
                            let s = got.unwrap_or_else(|| {
                                panic!("case {} expected suggestion {want_id}", tc.name)
                            });
                            assert_eq!(s.id.0, want_id, "case {} id", tc.name);
                            assert_eq!(s.name, tc.want_name, "case {} name", tc.name);
                            assert_eq!(s.location, tc.want_location, "case {} location", tc.name);
                        }
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Port of Go v1.106.0 `TestSuggestExitNodePickWeighted` (`local_test.go:6977-7037`)
    // -------------------------------------------------------------------------
    #[test]
    fn go_table_test_pick_weighted() {
        let loc10 = Location {
            priority: 10,
            ..Default::default()
        };
        let loc20 = Location {
            priority: 20,
            ..Default::default()
        };

        let cases = [
            (
                "different-priorities",
                vec![
                    ExitNodeCandidate {
                        location: Some(loc20.clone()),
                        ..candidate(2, None)
                    },
                    ExitNodeCandidate {
                        location: Some(loc10.clone()),
                        ..candidate(3, None)
                    },
                ],
                vec!["stable2"],
            ),
            (
                "same-priorities",
                vec![
                    ExitNodeCandidate {
                        location: Some(loc10.clone()),
                        ..candidate(2, None)
                    },
                    ExitNodeCandidate {
                        location: Some(loc10.clone()),
                        ..candidate(3, None)
                    },
                ],
                vec!["stable2", "stable3"],
            ),
            ("lt1-candidates", vec![], vec![]),
            (
                "1-candidate",
                vec![ExitNodeCandidate {
                    location: Some(loc20),
                    ..candidate(2, None)
                }],
                vec!["stable2"],
            ),
        ];

        for (name, cands, mut want) in cases {
            let mut got: Vec<String> = pick_weighted(&cands)
                .into_iter()
                .map(|c| c.stable_id.0)
                .collect();
            got.sort();
            want.sort();
            assert_eq!(got, want, "case {name}");
        }
    }

    // -------------------------------------------------------------------------
    // Port of Go v1.106.0 `TestSuggestExitNodeLongLatDistance` (`local_test.go:7039-7085`)
    // -------------------------------------------------------------------------
    #[test]
    fn go_table_test_long_lat_distance() {
        let cases = [
            ("zero-values", 0.0, 0.0, 0.0, 0.0, 0.0),
            (
                "valid-values",
                40.73061,
                -73.935242,
                37.3382082,
                -121.8863286,
                4_117_266.873_301_274,
            ),
            (
                "valid-values-cross-equator",
                40.73061,
                -73.935242,
                -33.861481,
                151.205475,
                15_994_089.144_368_416,
            ),
        ];
        const MAX_ERROR: f64 = 10_000.0; // 10 km, matching Go
        for (name, from_lat, from_long, to_lat, to_long, want) in cases {
            let got = long_lat_distance(from_lat, from_long, to_lat, to_long);
            assert!(
                (got - want).abs() <= MAX_ERROR,
                "case {name}: distance={got}m, want within {MAX_ERROR}m of {want}m"
            );
        }
    }

    // -------------------------------------------------------------------------
    // Port of Go v1.106.0 `TestSuggestExitNodeTrafficSteering` (`local_test.go:7087-7464`)
    // -------------------------------------------------------------------------
    #[test]
    fn go_table_test_traffic_steering() {
        let city = Location {
            country: "Canada".into(),
            country_code: "CA".into(),
            city: "Montreal".into(),
            city_code: "MTR".into(),
            latitude: Some(45.5053),
            longitude: Some(-73.5525),
            priority: 0,
        };
        let no_lat_lng = Location {
            country: "Canada".into(),
            country_code: "CA".into(),
            city: "Montreal".into(),
            city_code: "MTR".into(),
            latitude: None,
            longitude: None,
            priority: 0,
        };

        let with_pri = |mut c: ExitNodeCandidate, pri: i64| {
            let loc = c.location.get_or_insert_with(Location::default);
            loc.priority = pri;
            c
        };
        let with_loc = |mut c: ExitNodeCandidate, loc: Location| {
            c.location = Some(loc);
            c
        };

        struct Case {
            name: &'static str,
            has_netmap: bool,
            peers: Vec<ExitNodeCandidate>,
            allow_policy: Option<Vec<&'static str>>,
            want_id: Option<&'static str>,
            want_name: &'static str,
            want_loc: Option<Location>,
            want_pri: i64,
            want_err: Option<SuggestExitNodeError>,
        }

        let cases = vec![
            Case {
                name: "no-netmap",
                has_netmap: false,
                peers: vec![],
                allow_policy: None,
                want_id: None,
                want_name: "",
                want_loc: None,
                want_pri: 0,
                want_err: Some(SuggestExitNodeError::NoPreferredDerp),
            },
            Case {
                name: "no-nodes",
                has_netmap: true,
                peers: vec![],
                allow_policy: None,
                want_id: None,
                want_name: "",
                want_loc: None,
                want_pri: 0,
                want_err: None,
            },
            Case {
                name: "no-exit-nodes",
                has_netmap: true,
                peers: vec![ExitNodeCandidate {
                    advertises_exit_route: false,
                    has_suggest_cap: false,
                    ..candidate(1, Some(1))
                }],
                allow_policy: None,
                want_id: None,
                want_name: "",
                want_loc: None,
                want_pri: 0,
                want_err: None,
            },
            Case {
                name: "exit-node-without-suggestion",
                has_netmap: true,
                peers: vec![ExitNodeCandidate {
                    has_suggest_cap: false,
                    ..candidate(1, Some(1))
                }],
                allow_policy: None,
                want_id: None,
                want_name: "",
                want_loc: None,
                want_pri: 0,
                want_err: None,
            },
            Case {
                name: "suggested-exit-node-without-routes",
                has_netmap: true,
                peers: vec![ExitNodeCandidate {
                    advertises_exit_route: false,
                    ..candidate(1, Some(1))
                }],
                allow_policy: None,
                want_id: None,
                want_name: "",
                want_loc: None,
                want_pri: 0,
                want_err: None,
            },
            Case {
                name: "suggested-exit-node",
                has_netmap: true,
                peers: vec![candidate(1, Some(1))],
                allow_policy: None,
                want_id: Some("stable1"),
                want_name: "peer1",
                want_loc: None,
                want_pri: 0,
                want_err: None,
            },
            Case {
                name: "suggest-exit-node-stable-pick",
                has_netmap: true,
                peers: vec![
                    candidate(1, Some(1)),
                    candidate(2, Some(2)),
                    candidate(3, Some(3)),
                    candidate(4, Some(4)),
                ],
                allow_policy: None,
                // Exact Go FNV-1a + mix13 rendezvous hash winner for self_id=0 over {1,2,3,4}.
                want_id: Some("stable4"),
                want_name: "peer4",
                want_loc: None,
                want_pri: 0,
                want_err: None,
            },
            Case {
                name: "exit-nodes-without-priority-for-suggestions",
                has_netmap: true,
                peers: vec![
                    candidate(1, Some(1)),
                    candidate(2, Some(2)),
                    with_pri(
                        ExitNodeCandidate {
                            has_suggest_cap: false,
                            ..candidate(3, Some(3))
                        },
                        1,
                    ),
                ],
                allow_policy: None,
                // Exact Go FNV-1a + mix13 rendezvous hash winner for self_id=0 over {1,2}.
                want_id: Some("stable2"),
                want_name: "peer2",
                want_loc: None,
                want_pri: 0,
                want_err: None,
            },
            Case {
                name: "exit-nodes-with-and-without-priority",
                has_netmap: true,
                peers: vec![with_pri(candidate(1, Some(1)), 1), candidate(2, Some(2))],
                allow_policy: None,
                want_id: Some("stable1"),
                want_name: "peer1",
                want_loc: None,
                want_pri: 1,
                want_err: None,
            },
            Case {
                name: "exit-nodes-without-and-with-priority",
                has_netmap: true,
                peers: vec![candidate(1, Some(1)), with_pri(candidate(2, Some(2)), 1)],
                allow_policy: None,
                want_id: Some("stable2"),
                want_name: "peer2",
                want_loc: None,
                want_pri: 1,
                want_err: None,
            },
            Case {
                name: "exit-nodes-with-negative-priority",
                has_netmap: true,
                peers: vec![
                    with_pri(candidate(1, Some(1)), -1),
                    with_pri(candidate(2, Some(2)), -2),
                    with_pri(candidate(3, Some(3)), -3),
                    with_pri(candidate(4, Some(4)), -4),
                ],
                allow_policy: None,
                want_id: Some("stable1"),
                want_name: "peer1",
                want_loc: None,
                want_pri: -1,
                want_err: None,
            },
            Case {
                name: "exit-nodes-no-priority-beats-negative-priority",
                has_netmap: true,
                peers: vec![
                    with_pri(candidate(1, Some(1)), -1),
                    with_pri(candidate(2, Some(2)), -2),
                    candidate(3, Some(3)),
                ],
                allow_policy: None,
                want_id: Some("stable3"),
                want_name: "peer3",
                want_loc: None,
                want_pri: 0,
                want_err: None,
            },
            Case {
                name: "exit-nodes-same-priority",
                has_netmap: true,
                peers: vec![
                    with_pri(candidate(1, Some(1)), 1),
                    with_pri(candidate(2, Some(2)), 2),
                    with_pri(candidate(3, Some(3)), 1),
                    with_pri(candidate(4, Some(4)), 2),
                    with_pri(candidate(5, Some(5)), 2),
                    candidate(6, Some(6)),
                    with_pri(candidate(7, Some(7)), 2),
                ],
                allow_policy: None,
                // Exact Go FNV-1a + mix13 rendezvous hash winner for self_id=0 over {2,4,5,7}.
                want_id: Some("stable7"),
                want_name: "peer7",
                want_loc: None,
                want_pri: 2,
                want_err: None,
            },
            Case {
                name: "suggested-exit-node-with-city",
                has_netmap: true,
                peers: vec![with_loc(candidate(1, Some(1)), city.clone())],
                allow_policy: None,
                want_id: Some("stable1"),
                want_name: "peer1",
                want_loc: Some(city.clone()),
                want_pri: 0,
                want_err: None,
            },
            Case {
                name: "suggested-exit-node-with-city-and-priority",
                has_netmap: true,
                peers: vec![with_pri(with_loc(candidate(1, Some(1)), city.clone()), 1)],
                allow_policy: None,
                want_id: Some("stable1"),
                want_name: "peer1",
                want_loc: Some(city.clone()),
                want_pri: 1,
                want_err: None,
            },
            Case {
                name: "suggested-exit-node-without-latlng",
                has_netmap: true,
                peers: vec![with_loc(candidate(1, Some(1)), no_lat_lng.clone())],
                allow_policy: None,
                want_id: Some("stable1"),
                want_name: "peer1",
                want_loc: Some(no_lat_lng.clone()),
                want_pri: 0,
                want_err: None,
            },
            Case {
                name: "suggested-exit-node-without-latlng-with-priority",
                has_netmap: true,
                peers: vec![with_pri(
                    with_loc(candidate(1, Some(1)), no_lat_lng.clone()),
                    1,
                )],
                allow_policy: None,
                want_id: Some("stable1"),
                want_name: "peer1",
                want_loc: Some(no_lat_lng.clone()),
                want_pri: 1,
                want_err: None,
            },
            Case {
                name: "allow-policy-filters-traffic-steering",
                has_netmap: true,
                peers: vec![
                    with_pri(candidate(1, Some(1)), 10),
                    with_pri(candidate(2, Some(2)), 5),
                ],
                allow_policy: Some(vec!["stable2"]),
                want_id: Some("stable2"),
                want_name: "peer2",
                want_loc: None,
                want_pri: 5,
                want_err: None,
            },
        ];

        let empty_lat = RegionLatencies::new();
        for tc in cases {
            let ctx = SuggestContext {
                has_netmap: tc.has_netmap,
                self_node_id: tc.has_netmap.then_some(0),
                has_traffic_steering: true,
                ..Default::default()
            };
            let allow_set: Option<HashSet<StableNodeId>> = tc
                .allow_policy
                .map(|v| v.into_iter().map(|s| StableNodeId(s.to_owned())).collect());

            let got = suggest_exit_node_full(
                None, // Traffic steering does not require preferred_derp.
                &empty_lat,
                &ctx,
                &tc.peers,
                None,
                &unused_region(),
                &unused_node(),
                allow_set.as_ref(),
            );

            match tc.want_err {
                Some(want_err) => assert_eq!(got, Err(want_err), "case {}", tc.name),
                None => {
                    let got =
                        got.unwrap_or_else(|e| panic!("case {} unexpected err: {e}", tc.name));
                    match tc.want_id {
                        None => assert_eq!(got, None, "case {}", tc.name),
                        Some(want_id) => {
                            let s = got.unwrap_or_else(|| {
                                panic!("case {} expected suggestion {want_id}", tc.name)
                            });
                            assert_eq!(s.id.0, want_id, "case {} id", tc.name);
                            assert_eq!(s.name, tc.want_name, "case {} name", tc.name);
                            let mut want_loc = tc.want_loc;
                            if tc.want_pri != 0 {
                                want_loc.get_or_insert_with(Location::default).priority =
                                    tc.want_pri;
                            }
                            assert_eq!(s.location, want_loc, "case {} location", tc.name);
                        }
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Port of Go v1.106.0 `PeerIsReachable` semantics (`node_backend.go:578-627`)
    // -------------------------------------------------------------------------
    #[test]
    fn peer_is_reachable_matches_go() {
        let mut offline_peer = candidate(2, Some(2));
        offline_peer.online = Some(false);
        let online_peer = candidate(3, Some(3));

        // Legacy: no client-side-reachability => trust peer.online.
        let legacy = SuggestContext {
            has_netmap: true,
            self_node_id: Some(1),
            ..Default::default()
        };
        assert!(!peer_is_reachable(None, &offline_peer, &legacy));
        assert!(peer_is_reachable(None, &online_peer, &legacy));

        // ClientSideReachability without RouteCheck => ignore peer.online (always true).
        let csr_only = SuggestContext {
            has_netmap: true,
            self_node_id: Some(1),
            has_client_side_reachability: true,
            ..Default::default()
        };
        assert!(peer_is_reachable(None, &offline_peer, &csr_only));

        // RouteCheck enabled, report present: Reachable overrides offline, Unknown falls back to
        // online, Unreachable overrides online.
        let rc = SuggestContext {
            has_netmap: true,
            self_node_id: Some(1),
            has_client_side_reachability: true,
            has_client_side_reachability_routecheck: true,
            use_routecheck: true,
            ..Default::default()
        };
        let lookup = |id: NodeId| match id {
            2 => PeerReachability::Reachable,
            3 => PeerReachability::Unreachable,
            _ => PeerReachability::Unknown,
        };
        assert!(peer_is_reachable(Some(&lookup), &offline_peer, &rc));
        assert!(!peer_is_reachable(Some(&lookup), &online_peer, &rc));
        assert!(!peer_is_reachable(None, &offline_peer, &rc));
        assert!(peer_is_reachable(None, &online_peer, &rc));
    }

    #[test]
    fn no_preferred_derp_errors() {
        let lat = latencies(&[(1, 10)]);
        let cands = [candidate(1, Some(1)), candidate(2, Some(2))];
        let err = suggest_exit_node(None, &lat, &cands, None, &unused_region(), &unused_node())
            .expect_err("no preferred DERP must error");
        assert_eq!(err, SuggestExitNodeError::NoPreferredDerp);

        assert_eq!(
            suggest_exit_node(
                Some(0),
                &lat,
                &cands,
                None,
                &unused_region(),
                &unused_node()
            ),
            Err(SuggestExitNodeError::NoPreferredDerp)
        );
    }

    #[test]
    fn no_candidates_returns_none() {
        let r = latencies(&[(1, 10)]);
        assert_eq!(
            suggest_exit_node(Some(1), &r, &[], None, &unused_region(), &unused_node()),
            Ok(None)
        );
    }

    #[test]
    fn single_candidate_returned_directly() {
        let r = latencies(&[(1, 10)]);
        let cands = [candidate(7, Some(2))];
        let got = suggest_exit_node(Some(1), &r, &cands, None, &unused_region(), &unused_node())
            .expect("ok")
            .expect("some");
        assert_eq!(got.id, StableNodeId("stable7".into()));
        assert_eq!(got.name, "peer7");
    }

    #[test]
    fn two_regions_lower_latency_wins() {
        let r = latencies(&[(1, 10), (2, 20), (3, 30)]);
        let cands = [candidate(2, Some(1)), candidate(4, Some(3))];
        let select_node = pick_node(vec!["stable2"], None, "stable2");
        let got = suggest_exit_node(Some(1), &r, &cands, None, &unused_region(), &select_node)
            .expect("ok")
            .expect("some");
        assert_eq!(got.id, StableNodeId("stable2".into()));
        assert_eq!(got.name, "peer2");
    }

    #[test]
    fn two_candidates_same_region_select_node_picks() {
        let r = latencies(&[(1, 10), (2, 20), (3, 30)]);
        let cands = [candidate(1, Some(1)), candidate(2, Some(1))];
        let select_node = pick_node(vec!["stable1", "stable2"], None, "stable1");
        let got = suggest_exit_node(Some(1), &r, &cands, None, &unused_region(), &select_node)
            .expect("ok")
            .expect("some");
        assert_eq!(got.id, StableNodeId("stable1".into()));
        assert_eq!(got.name, "peer1");
    }

    #[test]
    fn prev_suggestion_sticky_when_present() {
        let r = latencies(&[(1, 10), (2, 20), (3, 30)]);
        let cands = [candidate(1, Some(1)), candidate(2, Some(1))];
        let prev = StableNodeId("stable2".into());
        let select_node = pick_node(vec!["stable1", "stable2"], Some("stable2"), "stable2");
        let got = suggest_exit_node(
            Some(1),
            &r,
            &cands,
            Some(&prev),
            &unused_region(),
            &select_node,
        )
        .expect("ok")
        .expect("some");
        assert_eq!(got.id, StableNodeId("stable2".into()));
        assert_eq!(got.name, "peer2");
    }

    #[test]
    fn better_region_beats_stale_prev_suggestion() {
        let r = latencies(&[(1, 10), (2, 20), (3, 30)]);
        let cands = [candidate(2, Some(1)), candidate(3, Some(3))];
        let prev = StableNodeId("stable3".into());
        let select_node = pick_node(vec!["stable2"], Some("stable3"), "stable2");
        let got = suggest_exit_node(
            Some(1),
            &r,
            &cands,
            Some(&prev),
            &unused_region(),
            &select_node,
        )
        .expect("ok")
        .expect("some");
        assert_eq!(got.id, StableNodeId("stable2".into()));
    }

    #[test]
    fn equal_latency_lower_region_id_wins() {
        let r = latencies(&[(1, 10), (2, 20), (3, 10)]);
        let cands = [candidate(1, Some(1)), candidate(3, Some(3))];
        let select_node = pick_node(vec!["stable1"], None, "stable1");
        let got = suggest_exit_node(Some(1), &r, &cands, None, &unused_region(), &select_node)
            .expect("ok")
            .expect("some");
        assert_eq!(got.id, StableNodeId("stable1".into()));
        assert_eq!(got.name, "peer1");
    }

    #[test]
    fn no_usable_latency_falls_back_to_select_region() {
        let r = latencies(&[(1, 0), (2, 0), (3, 0)]);
        let cands = [candidate(2, Some(1)), candidate(4, Some(3))];
        let select_region = pick_region(vec![region(1), region(3)], region(1));
        let select_node = pick_node(vec!["stable2"], None, "stable2");
        let got = suggest_exit_node(Some(1), &r, &cands, None, &select_region, &select_node)
            .expect("ok")
            .expect("some");
        assert_eq!(got.id, StableNodeId("stable2".into()));
        assert_eq!(got.name, "peer2");
    }

    #[test]
    fn missing_latency_loses_to_measured_region() {
        let cands = [candidate(1, Some(1)), candidate(3, Some(3))];
        let select_node = pick_node(vec!["stable3"], None, "stable3");
        for latency in [Duration::from_millis(10), Duration::MAX] {
            let r = RegionLatencies::from([(region(3), latency)]);
            let got = suggest_exit_node(Some(3), &r, &cands, None, &unused_region(), &select_node)
                .expect("ok")
                .expect("some");
            assert_eq!(got.id, StableNodeId("stable3".into()));
        }
    }

    #[test]
    fn predicate_excludes_missing_suggest_cap() {
        let r = latencies(&[(1, 10)]);
        let mut no_cap = candidate(1, Some(1));
        no_cap.has_suggest_cap = false;
        let cands = [no_cap, candidate(2, Some(2))];
        let got = suggest_exit_node(Some(1), &r, &cands, None, &unused_region(), &unused_node())
            .expect("ok")
            .expect("some");
        assert_eq!(got.id, StableNodeId("stable2".into()));
    }

    #[test]
    fn predicate_excludes_no_exit_route() {
        let r = latencies(&[(1, 10)]);
        let mut no_route = candidate(1, Some(1));
        no_route.advertises_exit_route = false;
        let cands = [no_route, candidate(2, Some(2))];
        let got = suggest_exit_node(Some(1), &r, &cands, None, &unused_region(), &unused_node())
            .expect("ok")
            .expect("some");
        assert_eq!(got.id, StableNodeId("stable2".into()));
    }

    #[test]
    fn predicate_excludes_offline_and_unknown() {
        let r = latencies(&[(1, 10)]);
        let mut offline = candidate(1, Some(1));
        offline.online = Some(false);
        let mut unknown = candidate(3, Some(3));
        unknown.online = None;
        let cands = [offline, unknown, candidate(2, Some(2))];
        let got = suggest_exit_node(Some(1), &r, &cands, None, &unused_region(), &unused_node())
            .expect("ok")
            .expect("some");
        assert_eq!(got.id, StableNodeId("stable2".into()));

        let r2 = latencies(&[(1, 10)]);
        let mut lone_offline = candidate(9, Some(1));
        lone_offline.online = Some(false);
        assert_eq!(
            suggest_exit_node(
                Some(1),
                &r2,
                &[lone_offline],
                None,
                &unused_region(),
                &unused_node()
            ),
            Ok(None)
        );
    }

    #[test]
    fn all_region_less_without_location_falls_back_to_select_node() {
        let r = latencies(&[(1, 10)]);
        let cands = [candidate(5, None), candidate(6, None)];
        let select_node = pick_node(vec!["stable5", "stable6"], None, "stable5");
        let got = suggest_exit_node(Some(1), &r, &cands, None, &unused_region(), &select_node)
            .expect("ok")
            .expect("some");
        assert_eq!(got.id, StableNodeId("stable5".into()));
        assert_eq!(got.name, "peer5");
    }

    #[test]
    fn a_location_without_coordinates_counts_as_zero() {
        let located = |id, degrees| ExitNodeCandidate {
            location: Some(ts_control::Location {
                country: String::new(),
                country_code: String::new(),
                city: String::new(),
                city_code: String::new(),
                latitude: degrees,
                longitude: degrees,
                priority: 0,
            }),
            ..candidate(id, None)
        };
        let r = latencies(&[(1, 10)]);
        let cands = [
            located(5, None),
            located(6, Some(0.0)),
            located(7, Some(170.0)),
        ];
        let select_node = pick_node(vec!["stable5", "stable6"], None, "stable5");
        let got = suggest_exit_node(Some(1), &r, &cands, None, &unused_region(), &select_node)
            .expect("ok")
            .expect("some");
        assert_eq!(got.id, StableNodeId("stable5".into()));
    }

    #[test]
    fn region_less_skipped_when_derp_homed_exists() {
        let r = latencies(&[(1, 10)]);
        let cands = [candidate(6, None), candidate(2, Some(1))];
        let select_node = pick_node(vec!["stable2"], None, "stable2");
        let got = suggest_exit_node(Some(1), &r, &cands, None, &unused_region(), &select_node)
            .expect("ok")
            .expect("some");
        assert_eq!(got.id, StableNodeId("stable2".into()));
    }

    #[test]
    fn random_node_prefers_then_falls_back() {
        let cands = [candidate(1, Some(1)), candidate(2, Some(1))];
        let prefer = StableNodeId("stable2".into());
        assert_eq!(random_node(&cands, Some(&prefer)).stable_id, prefer);

        let absent = StableNodeId("stableX".into());
        let got = random_node(&cands, Some(&absent));
        assert!(cands.iter().any(|c| c.stable_id == got.stable_id));

        let got2 = random_node(&cands, None);
        assert!(cands.iter().any(|c| c.stable_id == got2.stable_id));
    }

    #[test]
    fn min_latency_region_semantics() {
        let r = latencies(&[(1, 30), (2, 10), (3, 20)]);
        assert_eq!(
            min_latency_derp_region(&[region(1), region(2), region(3)], &r),
            Some(region(2))
        );
        let req = latencies(&[(1, 10), (2, 10)]);
        assert_eq!(
            min_latency_derp_region(&[region(1), region(2)], &req),
            Some(region(1))
        );
        let mixed = latencies(&[(1, 10), (2, 0)]);
        assert_eq!(
            min_latency_derp_region(&[region(1), region(2)], &mixed),
            None
        );
        let rz = latencies(&[(1, 0), (2, 0)]);
        assert_eq!(min_latency_derp_region(&[region(1), region(2)], &rz), None);
        let rm = latencies(&[(1, 10)]);
        assert_eq!(min_latency_derp_region(&[region(5)], &rm), None);
    }

    #[test]
    fn next_sticky_matches_go_last_suggested() {
        let sugg = ExitNodeSuggestion {
            id: StableNodeId("stable2".to_owned()),
            name: "peer2".to_owned(),
            location: None,
        };
        let prev = || Some(StableNodeId("stable1".to_owned()));

        assert_eq!(
            next_sticky(prev(), &Ok(Some(sugg.clone()))),
            Some(StableNodeId("stable2".to_owned()))
        );
        assert_eq!(
            next_sticky(None, &Ok(Some(sugg))),
            Some(StableNodeId("stable2".to_owned()))
        );
        assert_eq!(next_sticky(prev(), &Ok(None)), None);
        assert_eq!(
            next_sticky(prev(), &Err(SuggestExitNodeError::NoPreferredDerp)),
            prev()
        );
        assert_eq!(
            next_sticky(None, &Err(SuggestExitNodeError::NoPreferredDerp)),
            None
        );
    }

    #[test]
    fn random_node_ignores_empty_prefer_id() {
        let only = candidate(7, Some(1));
        let empty = StableNodeId(String::new());
        let picked = random_node(std::slice::from_ref(&only), Some(&empty));
        assert_eq!(picked.stable_id, only.stable_id);
    }

    #[test]
    fn allow_list_unset_ranks_every_candidate() {
        let r = latencies(&[(1, 10), (2, 20)]);
        let cands = [candidate(1, Some(1)), candidate(2, Some(2))];
        let select_node = pick_node(vec!["stable1"], None, "stable1");
        let got = suggest_exit_node_allowed(
            Some(1),
            &r,
            &cands,
            None,
            &unused_region(),
            &select_node,
            None,
        )
        .expect("ok")
        .expect("some");
        assert_eq!(got.id, StableNodeId("stable1".into()));
    }

    #[test]
    fn allow_list_empty_permits_nothing() {
        let r = latencies(&[(1, 10)]);
        let cands = [candidate(1, Some(1))];
        let empty = HashSet::new();
        let got = suggest_exit_node_allowed(
            Some(1),
            &r,
            &cands,
            None,
            &unused_region(),
            &unused_node(),
            Some(&empty),
        );
        assert_eq!(got, Ok(None));
        assert_eq!(
            next_sticky(Some(StableNodeId("stable1".into())), &got),
            None
        );
    }

    #[test]
    fn allow_list_runner_up_wins_when_best_is_not_permitted() {
        let r = latencies(&[(1, 10), (2, 20), (3, 30)]);
        let cands = [
            candidate(1, Some(1)),
            candidate(2, Some(2)),
            candidate(3, Some(3)),
        ];

        let got = suggest_exit_node_allowed(
            Some(1),
            &r,
            &cands,
            None,
            &unused_region(),
            &unused_node(),
            Some(&allow(&[2])),
        )
        .expect("ok")
        .expect("some");
        assert_eq!(got.id, StableNodeId("stable2".into()));
        assert_eq!(got.name, "peer2");

        let select_node = pick_node(vec!["stable2"], None, "stable2");
        let got = suggest_exit_node_allowed(
            Some(1),
            &r,
            &cands,
            None,
            &unused_region(),
            &select_node,
            Some(&allow(&[2, 3])),
        )
        .expect("ok")
        .expect("some");
        assert_eq!(got.id, StableNodeId("stable2".into()));

        let got = suggest_exit_node_allowed(
            Some(1),
            &latencies(&[]),
            &cands,
            None,
            &pick_region(vec![region(2), region(3)], region(2)),
            &select_node,
            Some(&allow(&[2, 3])),
        )
        .expect("ok")
        .expect("some");
        assert_eq!(got.id, StableNodeId("stable2".into()));

        let mut offline = candidate(2, Some(2));
        offline.online = Some(false);
        let got = suggest_exit_node_allowed(
            Some(1),
            &r,
            &[candidate(1, Some(1)), offline],
            None,
            &unused_region(),
            &unused_node(),
            Some(&allow(&[2])),
        );
        assert_eq!(got, Ok(None));
    }

    #[test]
    fn allow_list_change_drops_disallowed_sticky_winner() {
        let r = latencies(&[(1, 10), (2, 20)]);
        let cands = [
            candidate(1, Some(1)),
            candidate(2, Some(1)),
            candidate(3, Some(2)),
        ];

        let first_pick = pick_node(vec!["stable1", "stable2"], None, "stable1");
        let first = suggest_exit_node_allowed(
            Some(1),
            &r,
            &cands,
            None,
            &unused_region(),
            &first_pick,
            None,
        );
        let sticky = next_sticky(None, &first);
        assert_eq!(sticky, Some(StableNodeId("stable1".into())));

        let second = suggest_exit_node_allowed(
            Some(1),
            &r,
            &cands,
            sticky.as_ref(),
            &unused_region(),
            &random_node,
            Some(&allow(&[2, 3])),
        );
        let sticky = next_sticky(sticky, &second);
        assert_eq!(sticky, Some(StableNodeId("stable2".into())));

        let third = suggest_exit_node_allowed(
            Some(1),
            &r,
            &cands,
            sticky.as_ref(),
            &unused_region(),
            &random_node,
            Some(&allow(&[1, 2])),
        );
        assert_eq!(
            third.expect("ok").expect("some").id,
            StableNodeId("stable2".into())
        );
    }

    // -------------------------------------------------------------------------
    // Additional edge-case tests covering Go hash vectors, self-ID sensitivity,
    // 100 km Mullvad allowance bounds, negative pick_weighted priorities,
    // RouteCheckReport integration, self-reachability, and missing DERP region.
    // -------------------------------------------------------------------------

    #[test]
    fn rendezvous_hash_matches_go_vectors_and_varies_by_self_id() {
        let vectors: &[(i64, i64, u64)] = &[
            (0, 1, 0x1af7_b85a_5eef_58e4),
            (0, 4, 0x3cc0_6fc0_a8b8_b956),
            (1, 10, 0x903b_4eb8_e09b_021d),
            (1, 11, 0xe0cd_893d_3526_6497),
            (2, 10, 0xa8a2_eb1a_1fb8_d4cd),
            (2, 11, 0x86bb_15d1_6df6_a2f7),
            (
                5_376_970_906_336_561_236,
                2_417_489_263_451_880_030,
                0x23ec_b1e9_8a6d_4eae,
            ),
            (-1, 7, 0xae50_9b16_ce63_273c),
        ];
        for &(self_id, node_id, want) in vectors {
            assert_eq!(
                rendezvous_hash(self_id as u64, node_id as u64),
                want,
                "hash({self_id}, {node_id})"
            );
        }

        // Tied peers 10 and 11 pick differently for self_id=1 vs self_id=2 (fails if self_id is
        // ignored in the rendezvous hash).
        let peers = [candidate(10, Some(1)), candidate(11, Some(1))];
        let empty_lat = RegionLatencies::new();
        let ctx1 = SuggestContext {
            has_netmap: true,
            self_node_id: Some(1),
            has_traffic_steering: true,
            ..Default::default()
        };
        let ctx2 = SuggestContext {
            self_node_id: Some(2),
            ..ctx1
        };
        let pick1 = suggest_exit_node_full(
            None,
            &empty_lat,
            &ctx1,
            &peers,
            None,
            &unused_region(),
            &unused_node(),
            None,
        )
        .unwrap()
        .unwrap();
        let pick2 = suggest_exit_node_full(
            None,
            &empty_lat,
            &ctx2,
            &peers,
            None,
            &unused_region(),
            &unused_node(),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(pick1.id.0, "stable11");
        assert_eq!(pick2.id.0, "stable10");
    }

    #[test]
    fn mullvad_100km_allowance_includes_50km_and_excludes_200km() {
        // Preferred DERP at (0.0, 0.0). On the equator, 1 deg longitude ~ 111.195 km.
        // near: 0 km (priority 10)
        // mid:  ~50 km (0.45 deg, priority 50) — within 100 km allowance, must beat `near`
        // far:  ~200 km (1.80 deg, priority 100) — outside 100 km allowance, must be excluded
        let derp_regions = DerpRegionCoords::from([(region(1), (0.0, 0.0))]);
        let near = ExitNodeCandidate {
            location: Some(Location {
                latitude: Some(0.0),
                longitude: Some(0.0),
                priority: 10,
                ..Default::default()
            }),
            ..candidate(1, None)
        };
        let mid = ExitNodeCandidate {
            location: Some(Location {
                latitude: Some(0.0),
                longitude: Some(0.45),
                priority: 50,
                ..Default::default()
            }),
            ..candidate(2, None)
        };
        let far = ExitNodeCandidate {
            location: Some(Location {
                latitude: Some(0.0),
                longitude: Some(1.80),
                priority: 100,
                ..Default::default()
            }),
            ..candidate(3, None)
        };
        let ctx = SuggestContext {
            has_netmap: true,
            self_node_id: Some(1),
            derp_regions: Some(&derp_regions),
            ..Default::default()
        };
        let select_node = pick_node(vec!["stable2"], None, "stable2");
        let got = suggest_exit_node_full(
            Some(1),
            &latencies(&[(1, 10)]),
            &ctx,
            &[near, mid, far],
            None,
            &unused_region(),
            &select_node,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(got.id.0, "stable2");
    }

    #[test]
    fn pick_weighted_ignores_negative_priorities_and_falls_back() {
        let neg1 = ExitNodeCandidate {
            location: Some(Location {
                latitude: Some(0.0),
                longitude: Some(0.0),
                priority: -1,
                ..Default::default()
            }),
            ..candidate(1, None)
        };
        let neg2 = ExitNodeCandidate {
            location: Some(Location {
                latitude: Some(0.0),
                longitude: Some(0.1),
                priority: -2,
                ..Default::default()
            }),
            ..candidate(2, None)
        };
        assert!(
            pick_weighted(&[neg1.clone(), neg2.clone()]).is_empty(),
            "negative priorities are excluded by pick_weighted (maxWeight starts at 0)"
        );

        // Because pick_weighted returns empty, suggest_exit_node_using_derp falls back to all
        // eligible candidates rather than picking only the less-negative one.
        let derp_regions = DerpRegionCoords::from([(region(1), (0.0, 0.0))]);
        let ctx = SuggestContext {
            has_netmap: true,
            self_node_id: Some(1),
            derp_regions: Some(&derp_regions),
            ..Default::default()
        };
        let select_node = pick_node(vec!["stable1", "stable2"], None, "stable2");
        let got = suggest_exit_node_full(
            Some(1),
            &latencies(&[(1, 10)]),
            &ctx,
            &[neg1, neg2],
            None,
            &unused_region(),
            &select_node,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(got.id.0, "stable2");
    }

    #[test]
    fn traffic_steering_uses_route_check_report_and_self_reachability() {
        use crate::routecheck::{ReachableRouter, RouteCheckReport};

        // Peer 2 is marked offline by control, but present in RouteCheckReport.reachable.
        let mut offline_but_reachable = candidate(2, Some(1));
        offline_but_reachable.online = Some(false);
        let report = RouteCheckReport {
            done: chrono::Utc::now(),
            reachable: vec![ReachableRouter {
                node_id: 2,
                stable_id: StableNodeId("stable2".into()),
                name: "peer2.".into(),
                addr: "100.64.0.2".parse().unwrap(),
                routes: vec!["0.0.0.0/0".parse().unwrap()],
            }],
        };

        let ctx_with_report = SuggestContext {
            has_netmap: true,
            self_node_id: Some(1),
            has_traffic_steering: true,
            has_client_side_reachability: true,
            has_client_side_reachability_routecheck: true,
            use_routecheck: true,
            route_check: Some(&report),
            derp_regions: None,
        };
        let empty_lat = RegionLatencies::new();
        let got = suggest_exit_node_full(
            None,
            &empty_lat,
            &ctx_with_report,
            std::slice::from_ref(&offline_but_reachable),
            None,
            &unused_region(),
            &unused_node(),
            None,
        )
        .unwrap();
        assert_eq!(got.as_ref().map(|s| s.id.0.as_str()), Some("stable2"));

        // Without the report, the same offline peer is NOT suggested.
        let ctx_no_report = SuggestContext {
            route_check: None,
            ..ctx_with_report
        };
        let none = suggest_exit_node_full(
            None,
            &empty_lat,
            &ctx_no_report,
            std::slice::from_ref(&offline_but_reachable),
            None,
            &unused_region(),
            &unused_node(),
            None,
        )
        .unwrap();
        assert_eq!(none, None);

        // Self-reachability rule: a node can always reach itself even if online=false and rp=None.
        let mut self_peer = candidate(1, Some(1));
        self_peer.online = Some(false);
        assert!(peer_is_reachable(None, &self_peer, &ctx_no_report));
    }

    #[test]
    fn missing_preferred_derp_region_in_derp_map_errors() {
        let derp_regions = DerpRegionCoords::from([(region(1), (0.0, 0.0))]);
        let ctx = SuggestContext {
            has_netmap: true,
            self_node_id: Some(1),
            derp_regions: Some(&derp_regions),
            ..Default::default()
        };
        let cands = [candidate(1, Some(1)), candidate(2, Some(1))];
        let err = suggest_exit_node_full(
            Some(99), // not in derp_regions
            &latencies(&[(1, 10)]),
            &ctx,
            &cands,
            None,
            &unused_region(),
            &unused_node(),
            None,
        )
        .expect_err("preferred region absent from DERPMap must error");
        assert_eq!(err, SuggestExitNodeError::NoPreferredDerp);
    }
}

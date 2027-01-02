//! Subnet-mode App Connector, after Go v1.106.0 `appc/appconnector.go`, `appc/observe.go`,
//! `types/appctype/appconnector.go` and `ipn/ipnlocal/local.go` (`reconfigAppConnectorLocked`,
//! `readvertiseAppConnectorRoutes`, `AdvertiseRoute`).
//!
//! Control configures the connector through the `"tailscale.com/app-connectors"` node capability:
//! routes to advertise, and exact or wildcard (`*.suffix`) domains. The connector reads the DNS
//! answers that this node gives to its peers over peerAPI `/dns-query`, and remembers the addresses
//! of those domains.
//!
//! [`AppConnector::routes`] derives the routes to advertise from that state. The runtime keeps them
//! apart from the user's own `AdvertiseRoutes` and advertises the union. Go writes both into one
//! preference and patches it with additions and removals, so it cannot tell them apart later.
//!
//! Embedders can persist learned addresses across restarts when control enables
//! `store-appc-routes` (Go `ipn/ipnlocal/local.go:9118-9160`) by watching
//! [`AppConnectorRouteSnapshot`] and seeding the next start via [`AppConnector::from_initial_routes`].
//!
//! The connector handles both IPv4 (`A`) and IPv6 (`AAAA`) DNS answers as well as IPv4, IPv6, and
//! 4via6 routes configured in policy.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Mutex, MutexGuard, OnceLock, PoisonError},
    time::{Duration, Instant},
};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};

/// Snapshot published whenever the App Connector's route state or control's `store-appc-routes`
/// persistence knob changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppConnectorRouteSnapshot {
    /// Current App Connector route state (`Control`, `Domains`, `Wildcards`).
    pub route_info: ts_control::AppConnectorRouteInfo,
    /// Whether control's `store-appc-routes` capability knob is enabled on the self node.
    pub should_store: bool,
}

/// Node capability name carrying App Connector configuration in `Node.CapMap`
/// (Go v1.106.0 `ipn/ipnlocal/local.go:6302`).
pub(crate) const APP_CONNECTORS_CAP: &str = "tailscale.com/app-connectors";

/// Maximum DNS wire message size accepted by [`AppConnector::observe_dns_response`] (RFC 1035).
const MAX_DNS_MESSAGE_BYTES: usize = u16::MAX as usize;
/// Maximum number of answer RRs inspected per DNS message.
const MAX_ANSWER_RRS: usize = 512;
/// Maximum DNS compression pointer hops allowed while decoding a single name.
const MAX_POINTER_HOPS: usize = 16;
/// Maximum decoded wire name length (RFC 1035 §2.3.4).
const MAX_DNS_NAME_LEN: usize = 255;
/// How long no DNS answer may have named an entry before a full connector may drop it. A peer can
/// hold a connection open for hours without asking for the name again.
const IDLE: Duration = Duration::from_secs(24 * 60 * 60);
/// Shortest time between two log lines about addresses that were not learned.
const REFUSED_LOG_PERIOD: Duration = Duration::from_secs(60 * 60);

/// One entry in `"tailscale.com/app-connectors"` node capability JSON
/// (Go v1.106.0 `types/appctype/appconnector.go:63-81`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AppConnectorAttr {
    /// Human-readable name of this collection of domains.
    #[serde(default)]
    pub name: String,
    /// Domains serviced by the connector (`example.com` or `*.example.com`).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Predetermined routes to advertise directly.
    #[serde(default)]
    pub routes: Vec<IpNet>,
    /// `"*"` or `"tag:<name>"` selectors identifying which connectors serve this entry.
    #[serde(default)]
    pub connectors: Vec<String>,
    /// Mode of operation (`""` or `"subnet"` -> subnet mode; `"magicip"` -> conn25, skipped here).
    #[serde(default)]
    pub mode: String,
}

/// Errors returned when parsing a DNS wire response in [`AppConnector::observe_dns_response`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ObserveError {
    /// Packet is shorter than the 12-byte DNS header or exceeds 65,535 bytes.
    #[error("invalid DNS message length")]
    InvalidLength,
    /// Packet header, question, or answer section is truncated or malformed.
    #[error("malformed DNS wire message")]
    Malformed,
}

/// Returns the refusal reason if `ipp` is disallowed as an admin-configured App Connector route
/// (from `"tailscale.com/app-connectors"` capability `routes`), or `None` if permitted.
///
/// Stricter than Go v1.106.8 `ipn/ipnlocal/local.go:9288-9301` (`allowedAutoRoute`):
/// - Rejects prefixes with host bits set (`ipp != ipp.trunc()`, `local.go:9145-9148`).
/// - Rejects default routes (`prefix_len == 0`).
/// - Rejects `0.0.0.0/8` (RFC 1122), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local /
///   cloud metadata), `224.0.0.0/4` (multicast), and `240.0.0.0/4` (reserved / broadcast).
/// - Rejects `::/128`, `::1/128`, `fe80::/10` (link-local), and `ff00::/8` (multicast).
///
/// - Rejects IPv6 prefixes that the forwarder always refuses ([`ts_control::is_never_forwarded`]),
///   as for the user's own routes. A 4via6 prefix must be at least a `/96` with a site ID of at most
///   16 bits, and lead to an IPv4 address that the node may dial.
///
/// Permits RFC 1918 private ranges and valid 4via6 prefixes when explicitly written in admin
/// policy, matching Go v1.106.8.
pub(crate) fn control_route_refusal_reason(ipp: IpNet) -> Option<&'static str> {
    if ipp != ipp.trunc() {
        return Some("host_bits_set");
    }
    if ipp.prefix_len() == 0 {
        return Some("default_route");
    }
    let addr = ipp.addr();
    if addr == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
        return Some("unspecified_v4");
    }
    if addr == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
        return Some("unspecified_v6");
    }
    if addr == IpAddr::V6(Ipv6Addr::LOCALHOST) {
        return Some("loopback_v6");
    }
    let disallowed_v4: [(ipnet::Ipv4Net, &'static str); 5] = [
        (
            ipnet::Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 8).expect("valid"),
            "unspecified_v4",
        ),
        (
            ipnet::Ipv4Net::new(Ipv4Addr::new(127, 0, 0, 0), 8).expect("valid"),
            "loopback_v4",
        ),
        (
            ipnet::Ipv4Net::new(Ipv4Addr::new(169, 254, 0, 0), 16).expect("valid"),
            "link_local_v4",
        ),
        (
            ipnet::Ipv4Net::new(Ipv4Addr::new(224, 0, 0, 0), 4).expect("valid"),
            "multicast_v4",
        ),
        (
            ipnet::Ipv4Net::new(Ipv4Addr::new(240, 0, 0, 0), 4).expect("valid"),
            "reserved_v4",
        ),
    ];
    let disallowed_v6: [(ipnet::Ipv6Net, &'static str); 2] = [
        (
            ipnet::Ipv6Net::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10).expect("valid"),
            "link_local_v6",
        ),
        (
            ipnet::Ipv6Net::new(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8).expect("valid"),
            "multicast_v6",
        ),
    ];
    match ipp {
        IpNet::V4(v4) => disallowed_v4
            .iter()
            .find(|(d, _)| prefixes_overlap_v4(*d, v4))
            .map(|(_, reason)| *reason),
        IpNet::V6(v6) => disallowed_v6
            .iter()
            .find(|(d, _)| prefixes_overlap_v6(*d, v6))
            .map(|(_, reason)| *reason)
            .or_else(|| ts_control::is_never_forwarded(ipp).then_some("never_forwarded_v6")),
    }
}

/// Whether the advertised `route` makes `other` needless. The forwarder takes a 4via6 address only
/// with a 4via6 route, so a wider route such as `fd00::/8` does not cover one. `route` is valid.
fn covers(route: &IpNet, other: &IpNet) -> bool {
    let is_via = |net: &IpNet| net.prefix_len() >= 64 && ts_control::is_4via6(net.addr());
    route.contains(other) && (is_via(route) || !is_via(other))
}

/// Whether `ipp` is permitted as an admin-configured App Connector route.
pub(crate) fn allowed_auto_route(ipp: IpNet) -> bool {
    control_route_refusal_reason(ipp).is_none()
}

fn prefixes_overlap_v4(a: ipnet::Ipv4Net, b: ipnet::Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn prefixes_overlap_v6(a: ipnet::Ipv6Net, b: ipnet::Ipv6Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// Extract the subnet-mode App Connector `(domains, routes)` targeting `self_node` from its
/// `cap_map` and `tags`, matching Go v1.106.0 `ipn/ipnlocal/local.go:6331-6362`
/// (`reconfigAppConnectorLocked`).
pub(crate) fn extract_config_from_self_node(
    self_node: &ts_control::Node,
) -> Result<(Vec<String>, Vec<IpNet>), serde_json::Error> {
    let Some(raw_entries) = self_node.cap_map.get(APP_CONNECTORS_CAP) else {
        return Ok((Vec::new(), Vec::new()));
    };

    let mut domains = Vec::new();
    let mut routes = Vec::new();

    for raw in raw_entries {
        let attr: AppConnectorAttr = serde_json::from_str(raw)?;
        // Go local.go:6350: skip non-subnet modes (e.g. conn25 "magicip").
        if !attr.mode.is_empty() && attr.mode != "subnet" {
            continue;
        }
        let matches_self = attr.connectors.iter().any(|c| c == "*")
            || self_node
                .tags
                .iter()
                .any(|tag| attr.connectors.iter().any(|c| c == tag));
        if matches_self {
            domains.extend(attr.domains);
            routes.extend(attr.routes);
        }
    }

    domains.sort();
    domains.dedup();
    routes.sort_by_key(|p| (p.addr(), p.prefix_len()));
    routes.dedup();
    Ok((domains, routes))
}

/// Bounds on what peers can make the connector remember. Go has none.
#[derive(Debug, Clone, Copy)]
struct Limits {
    domains: usize,
    addrs: usize,
    addrs_per_domain: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            domains: 4096,
            addrs: 16_384,
            addrs_per_domain: 1024,
        }
    }
}

struct Domain {
    last_answer: Instant,
    /// Learned addresses, with the last answer that held each. Only a domain that control names
    /// itself can be empty.
    addrs: BTreeMap<IpAddr, Instant>,
}

/// What control configured. Names are lowercase and have no trailing dot.
#[derive(Default, PartialEq, Eq)]
struct Configuration {
    domains: BTreeSet<String>,
    /// Suffixes without the leading `*.`.
    wildcards: Vec<String>,
    routes: Vec<IpNet>,
}

impl Configuration {
    fn new(domains: Vec<String>, routes: Vec<IpNet>) -> Self {
        let mut config = Self {
            routes,
            ..Self::default()
        };
        for raw in domains {
            let name = raw.strip_suffix('.').unwrap_or(&raw).to_ascii_lowercase();
            if name.chars().any(char::is_control) {
                continue;
            }
            match name.strip_prefix("*.") {
                Some("") => {}
                Some(suffix) => config.wildcards.push(suffix.to_owned()),
                None if name.is_empty() => {}
                None => {
                    config.domains.insert(name);
                }
            }
        }
        config
    }

    fn wildcard_covers(&self, name: &str) -> bool {
        self.wildcards.iter().any(|w| is_subdomain(name, w))
    }
}

/// Names the state that a question started with ([`AppConnector::generation`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Generation(u64);

#[derive(Default)]
struct State {
    /// Counts the new configurations and the edits of the user's routes.
    generation: Generation,
    /// True after seeding from persisted routes until the first authoritative netmap reconciles.
    seeded: bool,
    /// Whether control's `store-appc-routes` knob is enabled on the self node.
    should_store: bool,
    config: Configuration,
    /// By name, as in [`Configuration`].
    domains: BTreeMap<String, Domain>,
    /// Number of addresses in `domains`.
    total_addrs: usize,
    /// While the table is full, no domain or address is idle before these times.
    next_idle_domain: Option<Instant>,
    next_idle_addr: Option<Instant>,
    /// Addresses not learned since the last log line, and the time of that line.
    refused: u64,
    refused_logged: Option<Instant>,
    /// Total addresses or control routes refused because they fall in a disallowed range.
    refused_disallowed: u64,
}

impl State {
    fn route_info(&self) -> ts_control::AppConnectorRouteInfo {
        let mut control: Vec<IpNet> = self
            .config
            .routes
            .iter()
            .copied()
            .filter(|r| allowed_auto_route(*r))
            .collect();
        control.sort_by_key(|p| (p.addr(), p.prefix_len()));
        control.dedup();
        let domains = self
            .domains
            .iter()
            .map(|(name, d)| (name.clone(), d.addrs.keys().copied().collect()))
            .collect();
        let mut wildcards = self.config.wildcards.clone();
        wildcards.sort();
        wildcards.dedup();
        ts_control::AppConnectorRouteInfo {
            control,
            domains,
            wildcards,
        }
    }

    fn snapshot(&self) -> AppConnectorRouteSnapshot {
        AppConnectorRouteSnapshot {
            route_info: self.route_info(),
            should_store: self.should_store,
        }
    }

    /// Replace control's configuration. Domains that no longer match lose their addresses.
    fn configure(&mut self, config: Configuration, now: Instant) {
        if !self.seeded && self.config == config {
            return;
        }
        self.seeded = false;
        for route in &config.routes {
            if let Some(reason) = control_route_refusal_reason(*route) {
                self.refuse_disallowed(reason);
            }
        }
        self.config = config;
        self.next_generation();
        let config = &self.config;
        self.domains.retain(|name, domain| {
            config.domains.contains(name)
                || (config.wildcard_covers(name) && !domain.addrs.is_empty())
        });
        for name in &config.domains {
            self.domains.entry(name.clone()).or_insert_with(|| Domain {
                last_answer: now,
                addrs: BTreeMap::new(),
            });
        }
        self.total_addrs = self.domains.values().map(|d| d.addrs.len()).sum();
        self.next_idle_domain = None;
    }

    fn next_generation(&mut self) {
        self.generation.0 += 1;
    }

    /// Follow `cname_chain` from `start` to the first name that a configured domain covers
    /// (Go v1.106.0 `appc/appconnector.go:445-471`, `findRoutedDomainLocked`).
    fn routed_domain(&self, start: &str, cname_chain: &HashMap<String, String>) -> Option<String> {
        let mut name = start;
        let mut seen = HashSet::new();
        while seen.insert(name) {
            if self.domains.contains_key(name) || self.config.wildcard_covers(name) {
                return Some(name.to_owned());
            }
            name = cname_chain.get(name)?;
        }
        None
    }

    /// Remember that an answer gave `addr` for `name`. Returns whether the addresses changed.
    ///
    /// At a limit, only an idle entry makes room. With none, the new address is not learned: to
    /// drop an entry in use would cut the peers that use it, and let one peer do that to others.
    fn learn(&mut self, name: &str, addr: IpAddr, now: Instant, limits: Limits) -> bool {
        let known = self.domains.get_mut(name).map(|d| &mut d.addrs);
        let known_addrs = known.as_ref().map(|addrs| addrs.len());
        if let Some(last_answer) = known.and_then(|addrs| addrs.get_mut(&addr)) {
            *last_answer = now;
            return false;
        }
        // One entry always makes enough room: a dropped domain also frees at least one address, and
        // an address of a full domain counts for the total too.
        let room = if known_addrs.is_none() && self.domains.len() >= limits.domains {
            self.evict_domain(now)
        } else if known_addrs.is_some_and(|known| known >= limits.addrs_per_domain) {
            self.evict_addr_of(name, now)
        } else {
            self.total_addrs < limits.addrs || self.evict_addr(now)
        };
        if !room {
            self.refuse(now);
            return false;
        }
        let domain = self
            .domains
            .entry(name.to_owned())
            .or_insert_with(|| Domain {
                last_answer: now,
                addrs: BTreeMap::new(),
            });
        domain.addrs.insert(addr, now);
        self.total_addrs += 1;
        true
    }

    /// Drop the oldest address of `name` if it is idle, and with its last address a domain that
    /// control does not name itself.
    fn evict_addr_of(&mut self, name: &str, now: Instant) -> bool {
        let Some(domain) = self.domains.get_mut(name) else {
            return false;
        };
        let oldest = domain.addrs.iter().map(|(addr, at)| (*at, *addr)).min();
        let Some((_, addr)) = oldest.filter(|(at, _)| now >= *at + IDLE) else {
            return false;
        };
        domain.addrs.remove(&addr);
        self.total_addrs -= 1;
        if domain.addrs.is_empty() && !self.config.domains.contains(name) {
            self.domains.remove(name);
        }
        true
    }

    fn evict_addr(&mut self, now: Instant) -> bool {
        if self.next_idle_addr.is_some_and(|at| now < at) {
            return false;
        }
        let oldest = self
            .domains
            .iter()
            .flat_map(|(name, d)| d.addrs.values().map(move |at| (*at, name)))
            .min();
        let Some((at, name)) = oldest.map(|(at, name)| (at, name.clone())) else {
            return false;
        };
        self.next_idle_addr = Some(at + IDLE);
        self.evict_addr_of(&name, now)
    }

    fn evict_domain(&mut self, now: Instant) -> bool {
        if self.next_idle_domain.is_some_and(|at| now < at) {
            return false;
        }
        let oldest = self
            .domains
            .iter()
            .filter(|(name, _)| !self.config.domains.contains(*name))
            .map(|(name, d)| (d.last_answer, name))
            .min();
        let Some((at, name)) = oldest.map(|(at, name)| (at, name.clone())) else {
            return false;
        };
        self.next_idle_domain = Some(at + IDLE);
        if now < at + IDLE {
            return false;
        }
        if let Some(domain) = self.domains.remove(&name) {
            self.total_addrs -= domain.addrs.len();
        }
        true
    }

    fn refuse(&mut self, now: Instant) {
        metric_addrs_not_learned().add(1);
        self.refused += 1;
        if self
            .refused_logged
            .is_none_or(|at| now >= at + REFUSED_LOG_PERIOD)
        {
            tracing::warn!(
                addresses = self.refused,
                "app connector is full of addresses in use; peers cannot reach new ones through it"
            );
            self.refused = 0;
            self.refused_logged = Some(now);
        }
    }
    fn refuse_disallowed(&mut self, reason: &'static str) {
        metric_addrs_refused_disallowed().add(1);
        self.refused_disallowed += 1;
        tracing::debug!(reason, "app connector refused disallowed route or address");
    }
}

fn metric_addrs_not_learned() -> &'static ts_metrics::Metric {
    static M: OnceLock<&'static ts_metrics::Metric> = OnceLock::new();
    M.get_or_init(|| ts_metrics::Metric::new_counter("appc_addresses_not_learned"))
}

fn metric_addrs_refused_disallowed() -> &'static ts_metrics::Metric {
    static M: OnceLock<&'static ts_metrics::Metric> = OnceLock::new();
    M.get_or_init(|| ts_metrics::Metric::new_counter("appc_addresses_refused_disallowed"))
}

/// Subnet-mode App Connector (Go v1.106.8 `appc/appconnector.go`).
pub struct AppConnector {
    state: Mutex<State>,
    limits: Limits,
    /// Signalled when [`AppConnector::routes`] may have changed.
    changed: Notify,
    /// Latest route-info snapshot for daemon-side persistence (`store-appc-routes`).
    snapshot_tx: watch::Sender<AppConnectorRouteSnapshot>,
}

impl Default for AppConnector {
    fn default() -> Self {
        Self::with_limits(Limits::default(), None)
    }
}

impl AppConnector {
    /// Create an App Connector optionally seeded from previously persisted routes (Go
    /// `appc.NewAppConnector` with `Config.RouteInfo`).
    pub(crate) fn from_initial_routes(initial: Option<ts_control::AppConnectorRouteInfo>) -> Self {
        Self::with_limits(Limits::default(), initial)
    }

    fn with_limits(limits: Limits, initial: Option<ts_control::AppConnectorRouteInfo>) -> Self {
        let mut state = State::default();
        if let Some(ri) = initial {
            let now = Instant::now();
            let mut wildcards = Vec::new();
            for raw in ri.wildcards {
                let norm = raw.strip_suffix('.').unwrap_or(&raw).to_ascii_lowercase();
                let suffix = norm.strip_prefix("*.").unwrap_or(&norm);
                if !suffix.is_empty()
                    && !suffix.chars().any(char::is_control)
                    && !wildcards.iter().any(|w| w == suffix)
                {
                    wildcards.push(suffix.to_owned());
                }
            }
            let mut control_routes = Vec::new();
            for r in ri.control {
                if let Some(reason) = control_route_refusal_reason(r) {
                    state.refuse_disallowed(reason);
                } else {
                    control_routes.push(r);
                }
            }
            control_routes.sort_by_key(|p| (p.addr(), p.prefix_len()));
            control_routes.dedup();
            state.config.wildcards = wildcards;
            state.config.routes = control_routes;
            for (raw_name, addrs) in ri.domains {
                let name = raw_name
                    .strip_suffix('.')
                    .unwrap_or(&raw_name)
                    .to_ascii_lowercase();
                if name.is_empty() || name.chars().any(char::is_control) {
                    if !name.is_empty() {
                        state.refuse_disallowed("control_chars_in_name");
                    }
                    continue;
                }
                if !state.config.wildcard_covers(&name) {
                    state.config.domains.insert(name.clone());
                    if state.domains.len() < limits.domains {
                        state.domains.entry(name.clone()).or_insert_with(|| Domain {
                            last_answer: now,
                            addrs: BTreeMap::new(),
                        });
                    }
                }
                for addr in addrs {
                    if let Some(reason) = learned_refusal_reason(addr) {
                        state.refuse_disallowed(reason);
                    } else {
                        state.learn(&name, addr, now, limits);
                    }
                }
            }
            state.seeded = true;
        }
        let initial_snap = state.snapshot();
        let (snapshot_tx, _) = watch::channel(initial_snap);
        Self {
            state: Mutex::new(state),
            limits,
            changed: Notify::new(),
            snapshot_tx,
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Publish the state as it is now. It is read inside the channel's lock, so a late caller cannot put
    /// an older state over a newer one. Do not call this with the state locked: a subscriber may hold
    /// the channel's value and ask for the state.
    fn publish_snapshot(&self) {
        self.snapshot_tx.send_if_modified(|current| {
            let snap = self.state().snapshot();
            if *current == snap {
                false
            } else {
                *current = snap;
                true
            }
        });
    }

    /// Current route info (`Control`, `Domains`, `Wildcards`) for LocalAPI `appc-route-info`
    /// and `tnet appc-routes`.
    pub(crate) fn route_info(&self) -> ts_control::AppConnectorRouteInfo {
        self.state().route_info()
    }

    /// Watch route-info snapshots and control's `store-appc-routes` persistence knob.
    pub(crate) fn watch(&self) -> watch::Receiver<AppConnectorRouteSnapshot> {
        self.snapshot_tx.subscribe()
    }

    /// The routes to advertise beside the user's own `user_routes`: control's routes, and each
    /// learned address. A route that another one covers is left out; a default route covers
    /// nothing (Go v1.106.0 `ipn/ipnlocal/local.go:9030-9085`).
    pub(crate) fn routes(&self, user_routes: &[IpNet]) -> Vec<IpNet> {
        let s = self.state();
        let mut ranges = user_routes.to_vec();
        // The node does not advertise these, so they cover nothing.
        ranges.retain(|r| r.prefix_len() != 0 && !ts_control::is_never_forwarded(*r));
        let mut routes = Vec::new();
        for route in &s.config.routes {
            if allowed_auto_route(*route) && !ranges.iter().any(|r| covers(r, route)) {
                ranges.push(*route);
                routes.push(*route);
            }
        }
        // Sorted and disjoint, for a binary search per address.
        let ranges = IpNet::aggregate(&ranges);
        let covered = |addr: &IpAddr| {
            let after = ranges.partition_point(|r| r.network() <= *addr);
            after > 0 && ranges[after - 1].contains(addr)
        };
        let learned: BTreeSet<IpAddr> = s
            .domains
            .values()
            .flat_map(|d| d.addrs.keys().copied())
            .collect();
        routes.extend(
            learned
                .into_iter()
                .filter(|addr| !covered(addr))
                .map(IpNet::from),
        );
        routes
    }

    /// Wait until [`AppConnector::routes`] may have changed.
    pub(crate) async fn changed(&self) {
        self.changed.notified().await;
    }

    /// Learned addresses per domain, for c2n `GET /appconnector/routes`
    /// (Go `appc.AppConnector.DomainRoutes`).
    pub(crate) fn domain_routes(&self) -> BTreeMap<String, Vec<IpAddr>> {
        self.state()
            .domains
            .iter()
            .map(|(name, d)| (name.clone(), d.addrs.keys().copied().collect()))
            .collect()
    }

    /// Take the configuration from a self node (Go v1.106.0 `ipn/ipnlocal/local.go:6298-6362`).
    ///
    /// Go advertises every known address again after each netmap (`local.go:6365-6395`), so this
    /// always signals a change.
    pub(crate) fn reconfig_from_self_node(&self, self_node: &ts_control::Node) {
        let should_store =
            ts_control::ControlKnobs::from_cap_map(&self_node.cap_map).appc_store_routes;
        {
            let mut s = self.state();
            s.should_store = should_store;
            match extract_config_from_self_node(self_node) {
                Ok((domains, routes)) => {
                    s.configure(Configuration::new(domains, routes), Instant::now());
                }
                Err(e) => tracing::warn!(error = %e, "invalid app connector capability"),
            }
        }
        self.publish_snapshot();
        self.changed.notify_one();
    }

    /// The state that a question starts with, for
    /// [`observe_dns_response`](Self::observe_dns_response). Read it before anything else that the
    /// question depends on.
    pub(crate) fn generation(&self) -> Generation {
        self.state().generation
    }

    /// Learn from a DNS answer given to an authorized peer
    /// (Go v1.106.0 `ipn/ipnlocal/peerapi.go:914-920`, `appc/observe.go:19-132`).
    ///
    /// `asked` is the [`generation`](Self::generation) that the question started with. After a
    /// logout, a new configuration or an edit of the user's routes, the answer teaches nothing.
    pub(crate) fn observe_dns_response(
        &self,
        asked: Generation,
        res: &[u8],
    ) -> Result<(), ObserveError> {
        self.observe_at(asked, res, Instant::now())
    }

    fn observe_at(&self, asked: Generation, res: &[u8], now: Instant) -> Result<(), ObserveError> {
        let (cname_chain, address_records) = parse_dns_answers(res)?;
        let mut changed = false;
        {
            let mut s = self.state();
            if s.generation != asked {
                return Ok(());
            }
            for (owner, addrs) in address_records {
                let Some(name) = s.routed_domain(&owner, &cname_chain) else {
                    continue;
                };
                if name.chars().any(char::is_control) {
                    s.refuse_disallowed("control_chars_in_name");
                    continue;
                }
                if let Some(domain) = s.domains.get_mut(&name) {
                    domain.last_answer = now;
                }
                for addr in addrs {
                    if let Some(reason) = learned_refusal_reason(addr) {
                        s.refuse_disallowed(reason);
                    } else {
                        changed |= s.learn(&name, addr, now, self.limits);
                    }
                }
            }
        }
        if changed {
            self.publish_snapshot();
            self.changed.notify_one();
        }
        Ok(())
    }

    /// Forget the learned addresses and keep control's configuration. Go does this when the user
    /// edits `AdvertiseRoutes` (`ipn/ipnlocal/local.go:5521-5534`): it clears the connector, and
    /// the netmap then configures it again. The caller applies the new routes.
    pub(crate) fn forget_learned(&self) {
        {
            let mut s = self.state();
            let State {
                config, domains, ..
            } = &mut *s;
            domains.retain(|name, _| config.domains.contains(name));
            for domain in domains.values_mut() {
                domain.addrs.clear();
            }
            s.total_addrs = 0;
            s.next_generation();
        }
        self.publish_snapshot();
    }

    /// Forget everything, for a logout. Nothing is learned until the next configuration, which has
    /// its own [`Generation`].
    pub(crate) fn reset(&self) {
        {
            let mut s = self.state();
            *s = State {
                generation: s.generation,
                ..State::default()
            };
        }
        self.publish_snapshot();
        self.changed.notify_one();
    }
}

/// Returns the refusal reason if `addr` may not be learned from an untrusted DNS answer, or
/// `None` if permitted.
///
/// Matches Go v1.106.8 on RFC 1918 private addresses (`10.0.0.0/8`, `172.16.0.0/12`,
/// `192.168.0.0/16`) — internal corporate apps are a primary App Connector use case, and control's
/// tailnet policy approves which routes peers can reach.
///
/// Stricter than Go v1.106.8 `ipn/ipnlocal/local.go:9288-9301` (`allowedAutoRoute`): in addition
/// to [`control_route_refusal_reason`] (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`,
/// `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `fe80::/10`, `ff00::/8`), refuses tailnet
/// CGNAT (`100.64.0.0/10`), tailnet ULA (`fd7a:115c:a1e0::/48`), and IPv4-mapped IPv6
/// (`::ffff:0:0/96`) on learned DNS answers so a hostile DNS answer cannot hijack tailnet peer or
/// Quad100 traffic while still permitting admin policy 4via6 routes in
/// [`control_route_refusal_reason`].
fn learned_refusal_reason(addr: IpAddr) -> Option<&'static str> {
    let tailnet_cgnat = ipnet::Ipv4Net::new(Ipv4Addr::new(100, 64, 0, 0), 10).expect("valid");
    let tailnet_ula = ipnet::Ipv6Net::new(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48)
        .expect("valid");
    match addr {
        IpAddr::V4(v4) if tailnet_cgnat.contains(&v4) => Some("tailnet_cgnat_v4"),
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => Some("ipv4_mapped_v6"),
        IpAddr::V6(v6) if tailnet_ula.contains(&v6) => Some("tailnet_ula_v6"),
        _ => control_route_refusal_reason(IpNet::from(addr)),
    }
}

/// Whether `name` is under `suffix`, and not `suffix` itself: Go `dnsname.HasSuffix`
/// (v1.106.0 `util/dnsname/dnsname.go:207-212`).
fn is_subdomain(name: &str, suffix: &str) -> bool {
    !suffix.is_empty()
        && name
            .strip_suffix(suffix)
            .is_some_and(|base| base.ends_with('.'))
}

type ParsedDnsAnswers = (HashMap<String, String>, BTreeMap<String, Vec<IpAddr>>);

/// Parse the answer section of a DNS wire message into `(cname_chain, address_records)`
/// (Go v1.106.0 `appc/observe.go:19-105`).
///
/// `cname_chain` maps `cname_target -> owner_name` so chains flatten back to the queried name.
fn parse_dns_answers(buf: &[u8]) -> Result<ParsedDnsAnswers, ObserveError> {
    if buf.len() < 12 || buf.len() > MAX_DNS_MESSAGE_BYTES {
        return Err(ObserveError::InvalidLength);
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut off = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(buf, off)?;
        off = next.checked_add(4).ok_or(ObserveError::Malformed)?;
        if off > buf.len() {
            return Err(ObserveError::Malformed);
        }
    }

    let mut cname_chain: HashMap<String, String> = HashMap::new();
    let mut address_records: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();

    let answer_limit = ancount.min(MAX_ANSWER_RRS);
    for _ in 0..answer_limit {
        let (owner, next) = read_dns_name(buf, off)?;
        let header_end = next.checked_add(10).ok_or(ObserveError::Malformed)?;
        if header_end > buf.len() {
            return Err(ObserveError::Malformed);
        }
        let rtype = u16::from_be_bytes([buf[next], buf[next + 1]]);
        let rclass = u16::from_be_bytes([buf[next + 2], buf[next + 3]]);
        let rdlen = u16::from_be_bytes([buf[next + 8], buf[next + 9]]) as usize;
        let rdata_start = header_end;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .ok_or(ObserveError::Malformed)?;
        if rdata_end > buf.len() {
            return Err(ObserveError::Malformed);
        }
        off = rdata_end;

        // CLASS_IN = 1
        if rclass != 1 || owner.is_empty() {
            continue;
        }
        match rtype {
            // CNAME = 5
            5 => {
                let (target, end) = read_dns_name(buf, rdata_start)?;
                if end != rdata_end {
                    return Err(ObserveError::Malformed);
                }
                if !target.is_empty() {
                    cname_chain.insert(target, owner);
                }
            }
            // A = 1
            1 if rdlen == 4 => {
                let ip = Ipv4Addr::new(
                    buf[rdata_start],
                    buf[rdata_start + 1],
                    buf[rdata_start + 2],
                    buf[rdata_start + 3],
                );
                address_records
                    .entry(owner)
                    .or_default()
                    .push(IpAddr::V4(ip));
            }
            // AAAA = 28
            28 if rdlen == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[rdata_start..rdata_end]);
                address_records
                    .entry(owner)
                    .or_default()
                    .push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            _ => {}
        }
    }

    Ok((cname_chain, address_records))
}

/// Decode a DNS wire name (with RFC 1035 compression pointers) starting at `start`, returning
/// `(canonical_lowercase_no_trailing_dot, offset_after_uncompressed_tail)`.
fn read_dns_name(buf: &[u8], start: usize) -> Result<(String, usize), ObserveError> {
    let mut off = start;
    let mut next_after = None;
    let mut hops = 0usize;
    let mut labels: Vec<String> = Vec::new();
    let mut total_len = 0usize;

    loop {
        if off >= buf.len() {
            return Err(ObserveError::Malformed);
        }
        let len = buf[off];
        if len == 0 {
            let end = next_after.unwrap_or(off + 1);
            return Ok((labels.join("."), end));
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= buf.len() {
                return Err(ObserveError::Malformed);
            }
            hops += 1;
            if hops > MAX_POINTER_HOPS {
                return Err(ObserveError::Malformed);
            }
            if next_after.is_none() {
                next_after = Some(off + 2);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (buf[off + 1] as usize);
            if ptr >= buf.len() {
                return Err(ObserveError::Malformed);
            }
            off = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err(ObserveError::Malformed);
        }
        let llen = len as usize;
        let label_start = off + 1;
        let label_end = label_start + llen;
        if label_end > buf.len() {
            return Err(ObserveError::Malformed);
        }
        total_len += llen + 1;
        if total_len > MAX_DNS_NAME_LEN {
            return Err(ObserveError::Malformed);
        }
        let label = std::str::from_utf8(&buf[label_start..label_end])
            .map_err(|_| ObserveError::Malformed)?
            .to_ascii_lowercase();
        labels.push(label);
        off = label_end;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.trim_end_matches('.').split('.') {
            if label.is_empty() {
                continue;
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    enum TestRr<'a> {
        A(&'a str, Ipv4Addr),
        Aaaa(&'a str, Ipv6Addr),
        Cname(&'a str, &'a str),
    }

    fn build_dns_response(qname: &str, answers: &[TestRr<'_>]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x1234u16.to_be_bytes()); // ID
        buf.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1
        buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        buf.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

        buf.extend_from_slice(&encode_name(qname));
        buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
        buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN

        for rr in answers {
            match *rr {
                TestRr::A(owner, ip) => {
                    buf.extend_from_slice(&encode_name(owner));
                    buf.extend_from_slice(&1u16.to_be_bytes());
                    buf.extend_from_slice(&1u16.to_be_bytes());
                    buf.extend_from_slice(&60u32.to_be_bytes());
                    buf.extend_from_slice(&4u16.to_be_bytes());
                    buf.extend_from_slice(&ip.octets());
                }
                TestRr::Aaaa(owner, ip) => {
                    buf.extend_from_slice(&encode_name(owner));
                    buf.extend_from_slice(&28u16.to_be_bytes());
                    buf.extend_from_slice(&1u16.to_be_bytes());
                    buf.extend_from_slice(&60u32.to_be_bytes());
                    buf.extend_from_slice(&16u16.to_be_bytes());
                    buf.extend_from_slice(&ip.octets());
                }
                TestRr::Cname(owner, target) => {
                    let rdata = encode_name(target);
                    buf.extend_from_slice(&encode_name(owner));
                    buf.extend_from_slice(&5u16.to_be_bytes());
                    buf.extend_from_slice(&1u16.to_be_bytes());
                    buf.extend_from_slice(&60u32.to_be_bytes());
                    buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    buf.extend_from_slice(&rdata);
                }
            }
        }
        buf
    }

    fn self_node_with_cap(cap_json: &str) -> ts_control::Node {
        let mut node = ts_control::Node {
            id: 1,
            stable_id: ts_control::StableNodeId("n1".into()),
            hostname: "conn".into(),
            user_id: 1,
            tailnet: None,
            tags: vec!["tag:prod".into()],
            addresses: vec![],
            tailnet_address: ts_control::TailnetAddress {
                ipv4: "100.64.0.1/32".parse().unwrap(),
                ipv6: "fd7a:115c:a1e0::1/128".parse().unwrap(),
            },
            node_key: [1u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            key_signature: vec![],
            machine_key: None,
            disco_key: None,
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
        };
        if !cap_json.is_empty() {
            node.cap_map
                .insert(APP_CONNECTORS_CAP.into(), vec![cap_json.to_owned()]);
        }
        node
    }

    /// Limits that no test reaches by accident.
    const WIDE: Limits = Limits {
        domains: 100,
        addrs: 100,
        addrs_per_domain: 100,
    };

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn cap(domains: &[&str], routes: &[&str]) -> String {
        serde_json::json!({"domains": domains, "routes": routes, "connectors": ["*"]}).to_string()
    }

    pub(crate) fn configure(ac: &AppConnector, domains: &[&str], routes: &[&str]) {
        ac.reconfig_from_self_node(&self_node_with_cap(&cap(domains, routes)));
    }

    impl AppConnector {
        /// Learn from an answer whose question started now.
        pub(crate) fn learn(&self, res: &[u8]) {
            self.observe_dns_response(self.generation(), res).unwrap();
        }
    }

    pub(crate) fn connector(domains: &[&str], routes: &[&str]) -> AppConnector {
        limited(WIDE, domains, routes)
    }

    fn limited(limits: Limits, domains: &[&str], routes: &[&str]) -> AppConnector {
        let ac = AppConnector::with_limits(limits, None);
        configure(&ac, domains, routes);
        ac
    }

    /// An answer that gives `name` the addresses `192.0.2.<last>`.
    pub(crate) fn answer(name: &str, last: &[u8]) -> Vec<u8> {
        let rrs: Vec<_> = last
            .iter()
            .map(|l| TestRr::A(name, Ipv4Addr::new(192, 0, 2, *l)))
            .collect();
        build_dns_response(name, &rrs)
    }

    fn learned(last: &[u8]) -> Vec<IpNet> {
        last.iter()
            .map(|l| net(&format!("192.0.2.{l}/32")))
            .collect()
    }

    #[test]
    fn learns_exact_wildcard_and_cname_answers_for_ipv4_and_ipv6() {
        let ac = connector(&["example.com", "*.corp.example"], &["2001:db8::/32"]);
        let answers = [
            build_dns_response(
                "example.com",
                &[
                    TestRr::A("Example.COM.", Ipv4Addr::new(192, 0, 2, 1)),
                    // Covered by the control route `2001:db8::/32`, so stored under the domain
                    // but deduplicated out of `ac.routes(&[])`.
                    TestRr::Aaaa("example.com", "2001:db8::5".parse().unwrap()),
                    // Outside the control route, so advertised as `/128`.
                    TestRr::Aaaa("example.com", "2001:db9::10".parse().unwrap()),
                ],
            ),
            build_dns_response(
                "example.com",
                &[
                    TestRr::Cname("example.com", "cdn.edge.net"),
                    TestRr::Cname("cdn.edge.net", "origin.edge.net"),
                    TestRr::A("origin.edge.net", Ipv4Addr::new(192, 0, 2, 2)),
                ],
            ),
            build_dns_response(
                "api.corp.example",
                &[
                    TestRr::A("api.corp.example", Ipv4Addr::new(192, 0, 2, 3)),
                    TestRr::A("notcorp.example", Ipv4Addr::new(192, 0, 2, 99)),
                ],
            ),
        ];
        for a in &answers {
            ac.learn(a);
        }
        assert_eq!(
            ac.routes(&[]),
            vec![
                net("2001:db8::/32"),
                net("192.0.2.1/32"),
                net("192.0.2.2/32"),
                net("192.0.2.3/32"),
                net("2001:db9::10/128"),
            ]
        );
        let addr = |l| IpAddr::V4(Ipv4Addr::new(192, 0, 2, l));
        assert_eq!(
            ac.domain_routes(),
            BTreeMap::from([
                ("api.corp.example".to_owned(), vec![addr(3)]),
                (
                    "example.com".to_owned(),
                    vec![
                        addr(1),
                        addr(2),
                        "2001:db8::5".parse().unwrap(),
                        "2001:db9::10".parse().unwrap(),
                    ],
                ),
            ])
        );
    }

    #[test]
    fn ipv6_aaaa_learning_and_4via6_policy_routes_and_disallowed_ipv6_refusals() {
        let ac = connector(
            &["app.example", "*.v6.example"],
            &["fd7a:115c:a1e0:b1a:0:7::/96"],
        );
        let before = ac.state().refused_disallowed;
        let resp = build_dns_response(
            "app.example",
            &[
                TestRr::Aaaa("app.example", "2001:db8::42".parse().unwrap()),
                // Non-tailnet ULA is permitted like RFC 1918.
                TestRr::Aaaa("app.example", "fd00:1234::5".parse().unwrap()),
                // Disallowed learned IPv6 addresses (7 total):
                TestRr::Aaaa("app.example", "fe80::1".parse().unwrap()),
                TestRr::Aaaa("app.example", "fd7a:115c:a1e0::1".parse().unwrap()),
                TestRr::Aaaa("app.example", "fd7a:115c:a1e0:b1a::9".parse().unwrap()),
                TestRr::Aaaa("app.example", "::ffff:127.0.0.1".parse().unwrap()),
                TestRr::Aaaa("app.example", "::1".parse().unwrap()),
                TestRr::Aaaa("app.example", "::".parse().unwrap()),
                TestRr::Aaaa("app.example", "ff02::1".parse().unwrap()),
            ],
        );
        ac.learn(&resp);
        assert_eq!(
            ac.routes(&[]),
            vec![
                net("fd7a:115c:a1e0:b1a:0:7::/96"),
                net("2001:db8::42/128"),
                net("fd00:1234::5/128"),
            ]
        );
        assert_eq!(ac.state().refused_disallowed - before, 7);

        // Seed round-trip preserves both IPv6 learned addresses and 4via6 admin routes.
        let seeded = AppConnector::from_initial_routes(Some(ac.route_info()));
        assert_eq!(seeded.routes(&[]), ac.routes(&[]));
    }

    #[test]
    fn domain_names_with_control_characters_are_not_learned_or_seeded() {
        let ac = connector(&["*.example.com"], &[]);
        let before = ac.state().refused_disallowed;
        let ctrl_name = "bad\x1b[31m.example.com";
        let c1_name = "csi\u{009b}2j.example.com";
        let nul_name = "nul\x00byte.example.com";
        let good_name = "clean.example.com";
        let resp = build_dns_response(
            good_name,
            &[
                TestRr::A(ctrl_name, Ipv4Addr::new(192, 0, 2, 11)),
                TestRr::A(c1_name, Ipv4Addr::new(192, 0, 2, 12)),
                TestRr::A(nul_name, Ipv4Addr::new(192, 0, 2, 13)),
                TestRr::A(good_name, Ipv4Addr::new(192, 0, 2, 14)),
            ],
        );
        ac.learn(&resp);
        assert_eq!(ac.routes(&[]), vec![net("192.0.2.14/32")]);
        assert_eq!(ac.domain_routes().len(), 1);
        assert!(ac.domain_routes().contains_key(good_name));
        assert_eq!(ac.state().refused_disallowed - before, 3);

        // Persisted seed with control chars is also rejected on load.
        let initial = ts_control::AppConnectorRouteInfo {
            control: vec![],
            domains: BTreeMap::from([
                (
                    ctrl_name.to_owned(),
                    vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 21))],
                ),
                (
                    good_name.to_owned(),
                    vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 22))],
                ),
            ]),
            wildcards: vec!["bad\x07.example".to_owned(), "*.good.example".to_owned()],
        };
        let seeded = AppConnector::from_initial_routes(Some(initial));
        assert_eq!(seeded.routes(&[]), vec![net("192.0.2.22/32")]);
        assert_eq!(
            seeded.route_info().wildcards,
            vec!["good.example".to_owned()]
        );
        assert_eq!(seeded.state().refused_disallowed, 1);
    }

    /// `*.apps.example` covers the names under `apps.example` and not that name itself
    /// (Go v1.106.0 `util/dnsname/dnsname.go:207-212`).
    #[test]
    fn a_wildcard_does_not_cover_its_base_name() {
        let base = answer("apps.example", &[1]);
        let through_cname = build_dns_response(
            "apps.example",
            &[
                TestRr::Cname("apps.example", "edge.net"),
                TestRr::A("edge.net", Ipv4Addr::new(192, 0, 2, 2)),
            ],
        );
        let ac = connector(&["*.apps.example"], &[]);
        ac.learn(&base);
        ac.learn(&through_cname);
        ac.learn(&answer("notapps.example", &[3]));
        assert!(ac.routes(&[]).is_empty());

        // An exact entry for the base name covers it, and a map without that entry drops it.
        configure(&ac, &["apps.example", "*.apps.example"], &[]);
        ac.learn(&base);
        ac.learn(&answer("a.apps.example", &[4]));
        assert_eq!(ac.routes(&[]), learned(&[1, 4]));
        configure(&ac, &["*.apps.example"], &[]);
        assert_eq!(ac.routes(&[]), learned(&[4]));
    }

    /// A new name can need a domain slot and an address slot. Dropping one idle name frees both.
    #[test]
    fn a_new_name_at_two_limits_drops_one_idle_entry() {
        let limits = Limits {
            domains: 2,
            addrs: 2,
            ..WIDE
        };
        let ac = limited(limits, &["exact.example", "*.wc.example"], &[]);
        let start = Instant::now();
        let ask = |name: &str, last: u8, at| {
            ac.observe_at(ac.generation(), &answer(name, &[last]), start + at)
                .unwrap();
        };
        ask("exact.example", 1, Duration::ZERO);
        ask("a.wc.example", 2, Duration::from_secs(1));
        ask("b.wc.example", 3, 2 * IDLE);
        assert_eq!(ac.routes(&[]), learned(&[1, 3]));
    }

    #[test]
    fn a_cname_cycle_ends_the_search() {
        let ac = connector(&["example.com"], &[]);
        let cycle = build_dns_response(
            "a.loop",
            &[
                TestRr::Cname("a.loop", "b.loop"),
                TestRr::Cname("b.loop", "a.loop"),
                TestRr::A("a.loop", Ipv4Addr::new(192, 0, 2, 55)),
            ],
        );
        ac.learn(&cycle);
        assert!(ac.routes(&[]).is_empty());
    }

    /// A policy route that contains a refused range is refused as a whole.
    #[test]
    fn a_policy_route_around_a_refused_range_is_refused() {
        for (route, want) in [
            ("168.0.0.0/6", Some("link_local_v4")),
            ("fe00::/8", Some("link_local_v6")),
            ("10.0.0.0/8", None),
            ("168.0.0.0/8", None),
            ("10.1.2.3/8", Some("host_bits_set")),
        ] {
            assert_eq!(control_route_refusal_reason(net(route)), want, "{route}");
        }
        let ac = connector(&[], &["168.0.0.0/6", "10.0.0.0/8"]);
        assert_eq!(ac.routes(&[]), vec![net("10.0.0.0/8")]);
    }

    /// Go v1.106.0 `ipn/ipnlocal/local.go:9164-9190`.
    #[test]
    fn disallowed_routes_are_neither_learned_nor_advertised() {
        for bad in [
            "0.0.0.0/32",
            "0.0.0.0/0",
            "::/128",
            "::/0",
            "::1/128",
            "127.0.0.1/32",
            "127.0.0.0/8",
            "224.0.0.1/32",
            "239.255.255.250/32",
            "ff02::1/128",
            "192.0.2.5/24", // host bits set
        ] {
            assert!(!allowed_auto_route(net(bad)), "{bad}");
        }
        for good in ["192.0.2.5/32", "192.0.2.0/24", "2001:db8::1/128"] {
            assert!(allowed_auto_route(net(good)), "{good}");
        }

        let ac = connector(&["*.evil.example"], &["127.0.0.0/8", "0.0.0.0/0"]);
        let evil = build_dns_response(
            "a.evil.example",
            &[
                TestRr::A("a.evil.example", Ipv4Addr::new(127, 0, 0, 1)),
                TestRr::A("a.evil.example", Ipv4Addr::new(224, 0, 0, 1)),
            ],
        );
        ac.learn(&evil);
        assert!(ac.routes(&[]).is_empty());
        assert!(ac.domain_routes().is_empty(), "no entry without an address");
    }

    #[test]
    fn covered_routes_are_left_out_and_a_default_route_covers_nothing() {
        let ac = connector(
            &["app.example"],
            &["10.1.0.0/16", "10.1.2.0/24", "198.51.100.0/24"],
        );
        ac.learn(&answer("app.example", &[1, 200]));
        let user = [
            net("0.0.0.0/0"),
            net("192.0.2.0/25"),
            net("198.51.100.0/24"),
        ];
        assert_eq!(
            ac.routes(&user),
            vec![net("10.1.0.0/16"), net("192.0.2.200/32")]
        );
    }

    /// The forwarder takes a 4via6 address only with a 4via6 route, so a wide route must not hide one.
    #[test]
    fn only_a_4via6_route_covers_a_4via6_route() {
        let (wide, site) = ("fd00::/8", "fd7a:115c:a1e0:b1a:0:7::/96");
        let host = "fd7a:115c:a1e0:b1a:0:7:10.1.2.3/128";
        let ac = connector(&[], &[wide, site, host]);
        let routes = ac.routes(&[]);
        assert_eq!(routes, vec![net(wide), net(site)]);
        let forwarded = ts_forwarder::RouteTable::new(routes);
        let via = "fd7a:115c:a1e0:b1a:0:7:10.1.2.3".parse().unwrap();
        assert!(forwarded.classify(via).is_some());

        // The same for the routes of the user. The node does not advertise the last one.
        let ac = connector(&[], &[site]);
        assert!(ac.routes(&[net(site)]).is_empty());
        for user in [wide, "fd7a:115c:a1e0:b1a::/64"] {
            assert_eq!(ac.routes(&[net(user)]), vec![net(site)], "{user}");
        }
        // Other routes are still covered.
        let ac = connector(&[], &["fd00:1::/32"]);
        assert!(ac.routes(&[net(wide)]).is_empty());
    }

    /// A late publisher must not put its older state over what another answer taught since.
    #[test]
    fn a_late_publisher_sends_the_newest_state() {
        let ac = connector(&["app.example"], &[]);
        let rx = ac.watch();
        std::thread::scope(|scope| {
            // While the value is borrowed, the first answer is learned but not published.
            let held = rx.borrow();
            scope.spawn(|| ac.learn(&answer("app.example", &[1])));
            while ac.state().total_addrs == 0 {
                std::thread::yield_now();
            }
            let second = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
            assert!(
                ac.state()
                    .learn("app.example", second, Instant::now(), ac.limits)
            );
            drop(held);
        });
        assert_eq!(rx.borrow().route_info.domains["app.example"].len(), 2);
        assert_eq!(rx.borrow().route_info, ac.route_info());
    }

    /// The connector never owns a route of the user, so a logout cannot take it away.
    #[test]
    fn a_route_of_the_user_is_not_a_connector_route() {
        let ac = connector(&[], &["10.0.0.0/24"]);
        assert_eq!(ac.routes(&[]), vec![net("10.0.0.0/24")]);
        assert!(ac.routes(&[net("10.0.0.0/24")]).is_empty());
    }

    /// Go v1.106.0 `ipn/ipnlocal/local.go:6365-6395`.
    #[test]
    fn a_learned_address_returns_when_control_drops_the_route_over_it() {
        let ac = connector(&["app.example"], &[]);
        ac.learn(&answer("app.example", &[5]));
        configure(&ac, &["app.example"], &["192.0.2.0/24"]);
        assert_eq!(ac.routes(&[]), vec![net("192.0.2.0/24")]);
        configure(&ac, &["app.example"], &[]);
        assert_eq!(ac.routes(&[]), learned(&[5]));
    }

    #[test]
    fn a_removed_domain_loses_its_addresses() {
        let ac = connector(&["app.example", "*.wc.example"], &[]);
        for (name, last) in [("app.example", 1), ("a.wc.example", 2)] {
            ac.learn(&answer(name, &[last]));
        }
        configure(&ac, &["*.wc.example"], &[]);
        assert_eq!(ac.routes(&[]), learned(&[2]));
        ac.reconfig_from_self_node(&self_node_with_cap(""));
        assert!(ac.routes(&[]).is_empty());
        assert_eq!(ac.state().total_addrs, 0);
    }

    #[test]
    fn an_edit_of_the_users_routes_forgets_addresses_and_keeps_the_configuration() {
        let ac = connector(&["app.example", "*.wc.example"], &["198.51.100.0/24"]);
        for name in ["app.example", "a.wc.example"] {
            ac.learn(&answer(name, &[1]));
        }
        ac.forget_learned();
        assert_eq!(ac.routes(&[]), vec![net("198.51.100.0/24")]);
        for name in ["app.example", "a.wc.example"] {
            ac.learn(&answer(name, &[2]));
        }
        assert_eq!(ac.domain_routes().len(), 2);
        assert_eq!(ac.state().total_addrs, 2);
    }

    /// One peer asks for many fresh names. A wildcard zone answers each with one shared address.
    #[test]
    fn one_peer_cannot_push_out_the_route_of_another() {
        let ac = AppConnector::default();
        configure(&ac, &["*.apps.example"], &[]);
        ac.learn(&answer("crm.apps.example", &[5]));
        for i in 0..Limits::default().domains {
            ac.learn(&answer(&format!("r{i}.apps.example"), &[9]));
        }
        assert_eq!(ac.routes(&[]), learned(&[5, 9]));
        assert_eq!(ac.domain_routes().len(), Limits::default().domains);
        assert_eq!(ac.state().refused, 0, "the first refusal is logged");
        assert!(ac.state().refused_logged.is_some());
    }

    /// Each limit refuses a new address while its entries are in use, and later replaces the one
    /// idle for the longest time.
    #[test]
    fn a_full_connector_replaces_only_idle_entries() {
        let names = ["a.wc.example", "b.wc.example", "c.wc.example"];
        // The limits, and the name that brings the third address.
        for (limits, third) in [
            (Limits { domains: 3, ..WIDE }, names[2]),
            (Limits { addrs: 2, ..WIDE }, names[2]),
            (Limits { addrs: 2, ..WIDE }, names[0]),
        ] {
            let ac = limited(limits, &["exact.example", "*.wc.example"], &[]);
            let start = Instant::now();
            let ask = |name: &str, last: u8, at: Duration| {
                ac.observe_at(ac.generation(), &answer(name, &[last]), start + at)
                    .unwrap();
            };
            let second = Duration::from_secs(1);
            ask(names[0], 1, Duration::ZERO);
            ask(names[1], 2, second);
            // Asked again, so the second entry is now the oldest.
            ask(names[0], 1, 2 * second);

            ask(third, 3, second + IDLE - second / 2);
            assert_eq!(ac.routes(&[]), learned(&[1, 2]), "{limits:?} in use");
            ask(third, 3, second + IDLE);
            assert_eq!(ac.routes(&[]), learned(&[1, 3]), "{limits:?} idle");
            assert!(ac.domain_routes().contains_key("exact.example"));
        }
    }

    #[test]
    fn a_full_domain_keeps_the_addresses_in_use() {
        let limits = Limits {
            addrs_per_domain: 3,
            ..WIDE
        };
        let ac = limited(limits, &["s3.example"], &[]);
        let start = Instant::now();
        let ask = |last: &[u8], at| {
            ac.observe_at(ac.generation(), &answer("s3.example", last), start + at)
        };
        ask(&[50, 60, 70, 80], Duration::ZERO).unwrap();
        ask(&[10], Duration::from_secs(1)).unwrap();
        assert_eq!(ac.routes(&[]), learned(&[50, 60, 70]));
        // One address stays in use; one new address replaces one of the other two.
        ask(&[50], IDLE / 2).unwrap();
        ask(&[10], IDLE).unwrap();
        assert_eq!(ac.routes(&[]), learned(&[10, 50, 70]));
    }

    #[test]
    fn refused_addresses_are_logged_once_per_period() {
        let ac = limited(Limits { addrs: 1, ..WIDE }, &["app.example"], &[]);
        let start = Instant::now();
        let ask = |last: &[u8], at| {
            // Also keeps the first address in use.
            ac.observe_at(ac.generation(), &answer("app.example", last), start + at)
                .unwrap();
            ac.state().refused
        };
        assert_eq!(ask(&[1, 2], Duration::ZERO), 0);
        assert_eq!(ask(&[1, 3, 4], Duration::from_secs(1)), 2);
        assert_eq!(ask(&[1, 5], REFUSED_LOG_PERIOD), 0);
        assert_eq!(ac.routes(&[]), learned(&[1]));
    }

    /// A CNAME whose name does not fill its record exactly is malformed: read past the end, it would
    /// take the next record's owner as its target.
    #[test]
    fn a_cname_has_to_fill_its_record() {
        let ac = connector(&["app.example"], &[]);
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let owner = encode_name("app.example").len();
        let name = encode_name("edge.example").len();
        let good = build_dns_response(
            "app.example",
            &[
                TestRr::Cname("app.example", "edge.example"),
                TestRr::A("edge.example", ip),
            ],
        );
        // The header, the question, then the CNAME's owner, type, class and TTL.
        let len_at = 12 + owner + 4 + owner + 8;
        assert_eq!(good[len_at..len_at + 2], (name as u16).to_be_bytes());
        // An empty CNAME: the owner of the A record follows it.
        let mut empty = good.clone();
        empty[len_at..len_at + 2].fill(0);
        empty.drain(len_at + 2..len_at + 2 + name);
        // One byte more than the name.
        let mut long = good.clone();
        long[len_at + 1] += 1;
        long.insert(len_at + 2 + name, 0);
        for bad in [&empty, &long] {
            assert_eq!(
                ac.observe_dns_response(ac.generation(), bad),
                Err(ObserveError::Malformed)
            );
        }
        // Compressed, the target is a pointer to the question.
        let mut pointer = good.clone();
        pointer[len_at..len_at + 2].copy_from_slice(&2u16.to_be_bytes());
        pointer.splice(len_at + 2..len_at + 2 + name, [0xc0, 12]);
        for fine in [&good, &pointer] {
            assert!(ac.observe_dns_response(ac.generation(), fine).is_ok());
        }
    }

    #[tokio::test]
    async fn only_a_new_address_and_a_self_node_signal_a_change() {
        use futures::FutureExt as _;
        let ac = connector(&["app.example"], &[]);
        assert!(ac.changed().now_or_never().is_some());
        ac.learn(&answer("app.example", &[5]));
        assert!(ac.changed().now_or_never().is_some());
        ac.learn(&answer("app.example", &[5]));
        assert!(ac.changed().now_or_never().is_none());
        configure(&ac, &["app.example"], &[]);
        assert!(ac.changed().now_or_never().is_some());
    }

    #[test]
    fn malformed_and_pointer_loop_dns_packets_are_rejected() {
        let ac = connector(&["example.com"], &[]);
        assert_eq!(
            ac.observe_dns_response(ac.generation(), &[0u8; 5]),
            Err(ObserveError::InvalidLength)
        );
        // Compression pointer loop at question offset 12 pointing back to 12.
        let mut loop_pkt = vec![0u8; 16];
        loop_pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
        loop_pkt[12] = 0xC0;
        loop_pkt[13] = 12;
        assert_eq!(
            ac.observe_dns_response(ac.generation(), &loop_pkt),
            Err(ObserveError::Malformed)
        );
    }

    #[test]
    fn extract_config_filters_by_mode_and_tags() {
        let mut node = self_node_with_cap("");
        node.cap_map.insert(
            APP_CONNECTORS_CAP.into(),
            vec![
                r#"{"name":"all","domains":["a.example"],"routes":["192.0.2.0/24"],"connectors":["*"]}"#.into(),
                r#"{"name":"prod","domains":["*.prod.example"],"connectors":["tag:prod"],"mode":"subnet"}"#.into(),
                r#"{"name":"other","domains":["other.example"],"connectors":["tag:dev"]}"#.into(),
                r#"{"name":"conn25","domains":["magic.example"],"connectors":["*"],"mode":"magicip"}"#.into(),
            ],
        );

        let (domains, routes) = extract_config_from_self_node(&node).unwrap();
        assert_eq!(domains, vec!["*.prod.example", "a.example"]);
        assert_eq!(routes, vec!["192.0.2.0/24".parse::<IpNet>().unwrap()]);
    }

    #[test]
    fn rfc1918_and_4via6_policy_routes_are_allowed_while_disallowed_ranges_are_refused_and_counted()
    {
        // Disallowed on both control routes and DNS answers.
        for bad in [
            "0.0.0.0/0",
            "0.0.0.0/8",
            "0.1.2.3/32",
            "127.0.0.1/32",
            "169.254.0.0/16",
            "169.254.169.254/32",
            "224.0.0.1/32",
            "240.0.0.1/32",
            "255.255.255.255/32",
            "::/0",
            "::/128",
            "::1/128",
            "fe80::1/128",
            "ff02::1/128",
            // The forwarder refuses these: no site, a site ID over 16 bits, a target on the host itself.
            "fd7a:115c:a1e0:b1a::/64",
            "fd7a:115c:a1e0:b1a::/95",
            "fd7a:115c:a1e0:b1a:1:7::/96",
            "fd7a:115c:a1e0:b1a:0:7:127.0.0.0/104",
            "fd7a:115c:a1e0::/48",
            "::ffff:10.0.0.0/104",
        ] {
            assert!(!allowed_auto_route(net(bad)), "{bad} must be disallowed");
        }
        // Admin policy routes allow RFC 1918 and tailnet/4via6 prefixes (Go parity).
        for good in [
            "10.1.0.0/16",
            "172.16.0.0/12",
            "192.168.10.0/24",
            "100.64.0.0/10",
            "fd00::/8",
            "fd7a:115c:a1e0:b1a:0:7::/96",
            "fd7a:115c:a1e0:b1a:0:7:10.1.0.0/112",
        ] {
            assert!(allowed_auto_route(net(good)), "{good} must be allowed");
        }

        // Tailnet ranges and IPv4-mapped IPv6 are refused ONLY for learned DNS addresses.
        for (ip, expected_reason) in [
            ("100.64.0.5", "tailnet_cgnat_v4"),
            ("100.100.100.100", "tailnet_cgnat_v4"),
            ("fd7a:115c:a1e0::1", "tailnet_ula_v6"),
            ("fd7a:115c:a1e0:b1a::1", "tailnet_ula_v6"),
            ("::ffff:127.0.0.1", "ipv4_mapped_v6"),
            ("fe80::1", "link_local_v6"),
            ("169.254.169.254", "link_local_v4"),
            ("0.1.2.3", "unspecified_v4"),
            ("240.0.0.1", "reserved_v4"),
            ("255.255.255.255", "reserved_v4"),
        ] {
            assert_eq!(
                learned_refusal_reason(ip.parse().unwrap()),
                Some(expected_reason),
                "{ip}"
            );
        }

        // Untrusted DNS answers learn RFC 1918 + public addresses, and refuse & count disallowed ones.
        let ac = connector(&["*.corp.example"], &[]);
        let before = ac.state().refused_disallowed;
        let mix = build_dns_response(
            "a.corp.example",
            &[
                TestRr::A("a.corp.example", Ipv4Addr::new(10, 0, 0, 1)),
                TestRr::A("a.corp.example", Ipv4Addr::new(172, 16, 0, 1)),
                TestRr::A("a.corp.example", Ipv4Addr::new(192, 168, 1, 1)),
                TestRr::A("a.corp.example", Ipv4Addr::new(198, 51, 100, 7)),
                // Disallowed (5 addresses):
                TestRr::A("a.corp.example", Ipv4Addr::new(100, 64, 0, 5)),
                TestRr::A("a.corp.example", Ipv4Addr::new(100, 100, 100, 100)),
                TestRr::A("a.corp.example", Ipv4Addr::new(169, 254, 169, 254)),
                TestRr::A("a.corp.example", Ipv4Addr::new(0, 1, 2, 3)),
                TestRr::A("a.corp.example", Ipv4Addr::new(255, 255, 255, 255)),
            ],
        );
        ac.learn(&mix);
        assert_eq!(
            ac.routes(&[]),
            vec![
                net("10.0.0.1/32"),
                net("172.16.0.1/32"),
                net("192.168.1.1/32"),
                net("198.51.100.7/32"),
            ]
        );
        assert_eq!(
            ac.state().refused_disallowed - before,
            5,
            "every refused address must be counted"
        );
    }

    #[test]
    fn initial_routes_seed_sanitize_reconcile_and_watch_store_knob() {
        let initial = ts_control::AppConnectorRouteInfo {
            control: vec![
                net("198.51.100.0/24"),
                net("169.254.0.0/16"),
                net("fd7a:115c:a1e0:b1a::/64"),
            ],
            domains: BTreeMap::from([
                (
                    "app.example".to_owned(),
                    vec![
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), // RFC 1918 kept
                        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)), // tailnet CGNAT dropped on load
                    ],
                ),
                (
                    "sub.wc.example".to_owned(),
                    vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20))],
                ),
                (
                    "stale.old.example".to_owned(),
                    vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30))],
                ),
            ]),
            wildcards: vec!["*.wc.example".to_owned()],
        };
        let ac = AppConnector::from_initial_routes(Some(initial));
        let rx = ac.watch();

        // Seeded state filters out disallowed control/learned routes right away and counts them.
        assert_eq!(ac.route_info().control, vec![net("198.51.100.0/24")]);
        assert_eq!(
            ac.route_info().domains.get("app.example"),
            Some(&vec![
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            ])
        );
        assert_eq!(ac.state().refused_disallowed, 3);
        assert!(!rx.borrow().should_store);

        // First netmap reconciles: keeps `app.example` & `sub.wc.example`, drops `stale.old.example`,
        // and turns on `should_store` from `store-appc-routes`.
        let mut node =
            self_node_with_cap(&cap(&["app.example", "*.wc.example"], &["198.51.100.0/24"]));
        node.cap_map.insert("store-appc-routes".into(), vec![]);
        ac.reconfig_from_self_node(&node);

        let snap = rx.borrow().clone();
        assert!(snap.should_store);
        assert_eq!(snap.route_info.control, vec![net("198.51.100.0/24")]);
        assert_eq!(snap.route_info.wildcards, vec!["wc.example".to_owned()]);
        assert_eq!(
            snap.route_info.domains,
            BTreeMap::from([
                (
                    "app.example".to_owned(),
                    vec![
                        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                    ],
                ),
                (
                    "sub.wc.example".to_owned(),
                    vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20))],
                ),
            ])
        );
        assert_eq!(
            ac.routes(&[]),
            vec![
                net("198.51.100.0/24"),
                net("10.0.0.1/32"),
                net("192.0.2.10/32"),
                net("192.0.2.20/32"),
            ]
        );
    }
}

//! The client's folded map: Go `mapSession`'s state (`control/controlclient/map.go:368-672`),
//! owned by the run loop, and the immutable [`FoldedMap`] snapshot every map status carries.
//!
//! The fold is the one place a live map response is applied to what came before. The run loop
//! folds each non-keep-alive response as it decodes it and hands the result on as
//! [`MapChange::Rebuild`](super::MapChange::Rebuild). The netmap cache keeps its own raw aggregate
//! of the same frames (`netmap_aggregate.rs`), which shares this fold's peer-overlap rule
//! ([`resolve_peer_overlap`]) and is checked against the fold after every frame
//! ([`NetmapCacheWriter`](super::NetmapCacheWriter)); a cold start replays the cached frame through
//! the legacy decoder ([`NetmapCache::load_state_update_vouched`](super::NetmapCache::load_state_update_vouched))
//! until the typed cache store replaces it.

use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};

use chrono::{DateTime, Utc};
use ts_capabilityversion::CapabilityVersion;
use ts_control_serde::{MapResponse, NodeId, UserId};
use ts_packetfilter as pf;
use ts_packetfilter_state::{self as pf_state, CapGrant};

use super::status::FoldCursor;
use crate::{DnsConfig, Node, NodeCapMap, PeerChange, SshPolicy, TkaStatus, UserProfile};

/// Control's peers by node id, as the fold holds them (Go `mapSession.peers`). A row is shared by
/// `Arc` between the fold, its snapshots and their consumers, and is replaced, never mutated, so
/// two snapshots share every row neither frame changed.
pub type PeerMap = Arc<BTreeMap<NodeId, Arc<Node>>>;

/// One named packet-filter chunk (Go `mapSession.namedPacketFilters` value), in the client's parsed
/// form: the network rules compiled as the packet filter enforces them, and the capability grants
/// of the application rules (Go `filter.MatchesFromFilterRules` over the chunk).
#[derive(Clone, Debug, PartialEq)]
pub struct FilterChunk {
    /// The network rules.
    pub rules: Arc<pf::Ruleset>,
    /// The application rules' capability grants (Go `tailcfg.FilterRule.CapGrant`).
    pub cap_grants: Arc<[CapGrant]>,
    /// The chunk's rules as control sent them (Go keeps the `[]tailcfg.FilterRule` beside the
    /// parsed filter, `map.go:89-90,447-480`, for its netmap cache and LocalAPI): a JSON array,
    /// compact and with each rule's members in key order (review 88 M3).
    pub raw_rules: Arc<str>,
    /// Whether the chunk has a rule that makes Go refuse the whole filter, every chunk included
    /// ([`PacketFilterRules::is_refused`]).
    refused: bool,
}

/// Go's packet filter input: the named chunks, with the legacy `PacketFilter` as the chunk named
/// `"base"`, exactly as `mapSession` keeps them. Go concatenates them in name order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PacketFilterRules {
    /// The chunks, by name. Private, so that nothing outside reads the rules of a refused filter:
    /// [`chunks`](Self::chunks) gives none then.
    named: BTreeMap<String, FilterChunk>,
}

impl PacketFilterRules {
    /// The chunks to enforce, in name order. None while the filter [is refused](Self::is_refused),
    /// whatever the other chunks allow.
    pub fn chunks(&self) -> impl Iterator<Item = (&str, &FilterChunk)> {
        let enforced = (!self.is_refused()).then_some(&self.named);
        enforced
            .into_iter()
            .flatten()
            .map(|(name, chunk)| (name.as_str(), chunk))
    }

    /// Every chunk's rules as control sent them, a refused one's too, concatenated in name order: Go's
    /// `NetworkMap.PacketFilterRules`, as one JSON array.
    pub fn raw_rules(&self) -> String {
        let rules: Vec<serde_json::Value> = self
            .named
            .values()
            .filter_map(|chunk| {
                serde_json::from_str::<Vec<serde_json::Value>>(&chunk.raw_rules).ok()
            })
            .flatten()
            .collect();
        serde_json::to_string(&rules).unwrap_or_default()
    }

    /// Whether some chunk has a rule that Go refuses (`wgengine/filter/tailcfg.go:38-40,76-78`).
    /// Go parses all chunks together and is left with no filter then, so nothing is allowed until
    /// that chunk is replaced.
    pub fn is_refused(&self) -> bool {
        self.named.values().any(|chunk| chunk.refused)
    }

    /// Every chunk's capability grants, in name order (Go's concatenation order). None while the
    /// filter [is refused](Self::is_refused).
    pub fn cap_grants(&self) -> Vec<CapGrant> {
        self.chunks()
            .flat_map(|(_, chunk)| chunk.cap_grants.iter().cloned())
            .collect()
    }
}

/// Go `tailcfg.DERPMap` as the map session folds it (`map.go:389-445`): a `nil` field in a later
/// map keeps the previous value, an empty one replaces it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FoldedDerpMap {
    /// The regions as the runtime connects to them (the connection subset of
    /// [`go_regions`](Self::go_regions)); `None` while control has sent none this session (Go's
    /// `nil`), `Some` of an empty map when it sent an empty one.
    pub regions: Option<Arc<crate::DerpMap>>,
    /// The regions with every field Go's `tailcfg.DERPRegion` and `DERPNode` have, `None` and
    /// `Some` with [`regions`](Self::regions) (review 88 M2).
    pub go_regions: Option<Arc<BTreeMap<ts_derp::RegionId, GoDerpRegion>>>,
    /// Go `DERPMap.OmitDefaultRegions`, kept with the regions it came with.
    pub omit_default_regions: bool,
    /// Go `DERPMap.HomeParams`.
    pub home_params: Option<DerpHomeParams>,
}

/// Go `tailcfg.DERPRegion`, every field, as control sent it.
#[derive(Clone, Debug, PartialEq)]
pub struct GoDerpRegion {
    /// Go `RegionID`.
    pub region_id: ts_derp::RegionId,
    /// Go `RegionCode`.
    pub region_code: String,
    /// Go `RegionName`.
    pub region_name: String,
    /// Go `Latitude`.
    pub latitude: f64,
    /// Go `Longitude`.
    pub longitude: f64,
    /// Go `Avoid` (deprecated in Go for `NoMeasureNoHome`, still carried).
    pub avoid: bool,
    /// Go `NoMeasureNoHome`.
    pub no_measure_no_home: bool,
    /// Go `Nodes`, in control's order.
    pub nodes: Vec<GoDerpNode>,
}

/// Go `tailcfg.DERPNode`, every field, as this client decodes it: `IPv4`/`IPv6` as DNS, disabled
/// (`"none"`) or a fixed address, and `STUNPort` with Go's `0` read as the default port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoDerpNode {
    /// Go `Name`.
    pub name: String,
    /// Go `RegionID`.
    pub region_id: ts_derp::RegionId,
    /// Go `HostName`.
    pub host_name: String,
    /// Go `CertName`, empty for none.
    pub cert_name: String,
    /// Go `IPv4`.
    pub ipv4: ts_control_serde::DerpIpUsage<core::net::Ipv4Addr>,
    /// Go `IPv6`.
    pub ipv6: ts_control_serde::DerpIpUsage<core::net::Ipv6Addr>,
    /// Go `STUNPort`.
    pub stun_port: ts_control_serde::DerpStunPort,
    /// Go `STUNOnly`.
    pub stun_only: bool,
    /// Go `DERPPort`, `0` for the default, and for a number that is no port on a STUN-only server.
    pub derp_port: u16,
    /// Go `InsecureForTests`.
    pub insecure_for_tests: bool,
    /// Go `STUNTestIP`.
    pub stun_test_ip: Option<core::net::IpAddr>,
    /// Go `CanPort80`.
    pub can_port_80: bool,
}

impl From<&ts_control_serde::DerpRegion<'_>> for GoDerpRegion {
    fn from(region: &ts_control_serde::DerpRegion<'_>) -> Self {
        Self {
            region_id: ts_derp::RegionId(region.id.into()),
            region_code: region.code.to_string(),
            region_name: region.name.to_string(),
            latitude: region.latitude,
            longitude: region.longitude,
            #[allow(deprecated)]
            avoid: region.avoid,
            no_measure_no_home: region.no_measure_no_home,
            nodes: region
                .nodes
                .iter()
                .map(|node| GoDerpNode {
                    name: node.name.to_string(),
                    region_id: ts_derp::RegionId(node.region_id.into()),
                    host_name: node.hostname.to_string(),
                    cert_name: node.cert_name.as_deref().unwrap_or_default().into(),
                    ipv4: node.ipv4,
                    ipv6: node.ipv6,
                    stun_port: node.stun_port,
                    stun_only: node.stun_only,
                    derp_port: node.derp_port,
                    insecure_for_tests: node.insecure_for_tests,
                    stun_test_ip: node.stun_test_ip,
                    can_port_80: node.can_port_80,
                })
                .collect(),
        }
    }
}

/// Go `tailcfg.DERPHomeParams`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DerpHomeParams {
    /// Go `RegionScore`: `None` for Go's `nil` (keep the previous scores), `Some` of an empty map
    /// to reset every score.
    pub region_score: Option<BTreeMap<ts_derp::RegionId, f64>>,
}

/// Go `controlknobs.Knobs`, from the self node's attributes (`UpdateFromNodeAttributes`), the
/// legacy `Capabilities` list included ([`Node::from_self`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ControlKnobs {
    /// `debug-disable-upnp`.
    pub disable_upnp: bool,
    /// `randomize-client-port`.
    pub randomize_client_port: bool,
    /// `one-cgnat?v=true` / `one-cgnat?v=false`; `None` when neither (Go `opt.Bool` unset).
    pub one_cgnat: Option<bool>,
    /// `debug-always-stun`.
    pub force_background_stun: bool,
    /// `disable-delta-updates`.
    pub disable_delta_updates: bool,
    /// `peer-mtu-enable`.
    pub peer_mtu_enable: bool,
    /// `dns-forwarder-disable-tcp-retries`.
    pub disable_dns_forwarder_tcp_retries: bool,
    /// `silent-disco`.
    pub silent_disco: bool,
    /// `linux-netfilter?v=iptables`.
    pub linux_force_iptables: bool,
    /// `linux-netfilter?v=nftables`.
    pub linux_force_nftables: bool,
    /// `probe-udp-lifetime`.
    pub probe_udp_lifetime: bool,
    /// `store-appc-routes`.
    pub appc_store_routes: bool,
    /// `user-dial-routes`.
    pub user_dial_use_routes: bool,
    /// `disable-split-dns-when-no-custom-resolvers`.
    pub disable_split_dns_when_no_custom_resolvers: bool,
    /// `disable-local-dns-override-via-nrpt`.
    pub disable_local_dns_override_via_nrpt: bool,
    /// `disable-captive-portal-detection`.
    pub disable_captive_portal_detection: bool,
    /// `disable-skip-status-queue`: keep every queued map status (Go `canSkipStatus`).
    pub disable_skip_status_queue: bool,
    /// `disable-hosts-file-updates`.
    pub disable_hosts_file_updates: bool,
    /// `force-register-magicdns-ipv4-only`.
    pub force_register_magicdns_ipv4_only: bool,
    /// `emit-runtime-metrics`.
    pub emit_runtime_metrics: bool,
    /// `disable-udp-gro`.
    pub disable_udp_gro: bool,
    /// `disable-udp-gso`.
    pub disable_udp_gso: bool,
    /// `disable-tun-udp-gro`.
    pub disable_tun_udp_gro: bool,
    /// `disable-tun-tcp-gro`.
    pub disable_tun_tcp_gro: bool,
    /// `never-gso-equal-tail`.
    pub never_gso_equal_tail: bool,
    /// `cache-network-maps`.
    pub cache_network_maps: bool,
    /// `scope-quad100-macos`.
    pub scope_quad100_on_macos: bool,
}

impl ControlKnobs {
    /// Go `UpdateFromNodeAttributes` over a self node's capability map.
    pub fn from_cap_map(caps: &NodeCapMap) -> Self {
        let has = |cap: &str| caps.contains_key(cap);
        Self {
            disable_upnp: has("debug-disable-upnp"),
            randomize_client_port: has("randomize-client-port"),
            one_cgnat: if has("one-cgnat?v=true") {
                Some(true)
            } else if has("one-cgnat?v=false") {
                Some(false)
            } else {
                None
            },
            force_background_stun: has("debug-always-stun"),
            disable_delta_updates: has("disable-delta-updates"),
            peer_mtu_enable: has("peer-mtu-enable"),
            disable_dns_forwarder_tcp_retries: has("dns-forwarder-disable-tcp-retries"),
            silent_disco: has("silent-disco"),
            linux_force_iptables: has("linux-netfilter?v=iptables"),
            linux_force_nftables: has("linux-netfilter?v=nftables"),
            probe_udp_lifetime: has("probe-udp-lifetime"),
            appc_store_routes: has("store-appc-routes"),
            user_dial_use_routes: has("user-dial-routes"),
            disable_split_dns_when_no_custom_resolvers: has(
                "disable-split-dns-when-no-custom-resolvers",
            ),
            disable_local_dns_override_via_nrpt: has("disable-local-dns-override-via-nrpt"),
            disable_captive_portal_detection: has("disable-captive-portal-detection"),
            disable_skip_status_queue: has(NODE_ATTR_DISABLE_SKIP_STATUS_QUEUE),
            disable_hosts_file_updates: has("disable-hosts-file-updates"),
            force_register_magicdns_ipv4_only: has("force-register-magicdns-ipv4-only"),
            emit_runtime_metrics: has("emit-runtime-metrics"),
            disable_udp_gro: has("disable-udp-gro"),
            disable_udp_gso: has("disable-udp-gso"),
            disable_tun_udp_gro: has("disable-tun-udp-gro"),
            disable_tun_tcp_gro: has("disable-tun-tcp-gro"),
            never_gso_equal_tail: has("never-gso-equal-tail"),
            cache_network_maps: has("cache-network-maps"),
            scope_quad100_on_macos: has("scope-quad100-macos"),
        }
    }
}

/// A message control asks the client to show (Go `tailcfg.DisplayMessage`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisplayMessage {
    /// The title.
    pub title: String,
    /// The text.
    pub text: String,
    /// Go's severity string (`"high"`, `"medium"`, `"low"`).
    pub severity: String,
    /// Whether the condition affects connectivity.
    pub impacts_connectivity: bool,
    /// The action offered with it: its URL and label.
    pub primary_action: Option<(String, String)>,
}

/// Go `mapSession`'s state after a response, as an immutable snapshot.
///
/// Peers are control's rows, unfiltered: a peer the runtime's Tailnet-Lock filter rejects, or one
/// whose key expired, is still here. [`NetmapView`](crate::NetmapView) reads it as Go's netmap.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FoldedMap {
    /// The response this snapshot was taken after.
    pub cursor: FoldCursor,
    /// The self node (without its log-upload token). `None` only before control sent one.
    pub self_node: Option<Arc<Node>>,
    /// The peers.
    pub peers: PeerMap,
    /// Every user profile control sent this session (Go `mapSession.lastUserProfile`).
    pub user_profiles: Arc<BTreeMap<UserId, Arc<UserProfile>>>,
    /// The DERP map; `None` until control sent one this session.
    pub derp_map: Option<Arc<FoldedDerpMap>>,
    /// The packet filter.
    pub packet_filter: Arc<PacketFilterRules>,
    /// The DNS configuration.
    pub dns: Option<Arc<DnsConfig>>,
    /// The Tailscale SSH policy.
    pub ssh_policy: Option<Arc<SshPolicy>>,
    /// The Tailnet Lock state control reported last.
    pub tka: Option<TkaStatus>,
    /// The tailnet's domain, once control named one.
    pub domain: Option<String>,
    /// The tailnet's data-plane audit log id (Go `DomainDataPlaneAuditLogID`), once control sent
    /// one.
    pub domain_audit_log_id: Option<String>,
    /// Whether control asked for the services in Hostinfo, once it said.
    pub collect_services: Option<bool>,
    /// Control's health problems (`MapResponse.Health`), once it sent the list.
    pub health: Option<Arc<[String]>>,
    /// Control's display messages, by id.
    pub display_messages: Arc<BTreeMap<String, DisplayMessage>>,
    /// The control knobs the self node's attributes set.
    pub knobs: ControlKnobs,
}

/// The node attribute that keeps every queued map status (Go `nodecap.DisableSkipStatusQueue`).
pub(super) const NODE_ATTR_DISABLE_SKIP_STATUS_QUEUE: &str = "disable-skip-status-queue";

impl FoldedMap {
    /// The display messages the netmap reports (Go `mapSession.netmap`): control's display
    /// messages, or, when it sent none, one per health problem.
    pub fn display_messages_with_health(&self) -> BTreeMap<String, DisplayMessage> {
        if !self.display_messages.is_empty() {
            return (*self.display_messages).clone();
        }
        let mut out = BTreeMap::new();
        for problem in self.health.iter().flat_map(|h| h.iter()) {
            let digest = ring::digest::digest(&ring::digest::SHA256, problem.as_bytes());
            let hex: String = digest
                .as_ref()
                .iter()
                .map(|b| alloc::format!("{b:02x}"))
                .collect();
            out.insert(
                alloc::format!("health-{hex}"),
                DisplayMessage {
                    title: "Coordination server reports an issue".into(),
                    text: alloc::format!(
                        "The coordination server is reporting a health issue: {problem}"
                    ),
                    severity: "medium".into(),
                    ..DisplayMessage::default()
                },
            );
        }
        out
    }

    /// The DERP regions, empty while control has sent none.
    pub fn derp_regions(&self) -> Option<&Arc<crate::DerpMap>> {
        self.derp_map.as_ref()?.regions.as_ref()
    }

    /// This map with one more response folded in, as the run loop folds a continuing session's
    /// next response; `None` for bytes that are not a `MapResponse`. A keep-alive leaves the map
    /// as it is, as it does in the run loop.
    ///
    /// **Unstable test seam**: `#[doc(hidden)]`, no semver guarantee. It bypasses the run loop's
    /// session checks (the first-frame decision, the self-node requirement of a fresh session) and
    /// keeps the cursor. The runtime's tests build folded maps with it.
    #[doc(hidden)]
    pub fn with_response(&self, frame: &[u8]) -> Option<Self> {
        let resp: MapResponse = serde_json::from_slice(frame).ok()?;
        let mut fold = MapSessionFold {
            map: self.clone(),
            peer_exit_dns_resolvers: BTreeMap::new(),
        };
        if !resp.keep_alive.unwrap_or(false) {
            fold.fold(&resp, frame, super::netmap_cache_writer::now());
        }
        Some(fold.map)
    }

    /// The whole map as one legacy [`StateUpdate`](super::StateUpdate): every peer as a full set,
    /// every other field present, the filter replacing whatever was installed. A DERP map, DNS
    /// configuration or SSH policy the fold does not hold goes out as an explicit empty value, as
    /// the runtime's projection sends it, so a consumer never keeps an earlier session's. The four-argument
    /// `connect` builds on it until `StateUpdate` is retired; it carries no per-frame metadata
    /// (`session_handle`, `seq`, `ping`, `pop_browser_url`, `dial_plan`, `control_time` are
    /// empty): the client acts on those itself and reports them through the sideband.
    pub fn state_update(&self) -> super::StateUpdate {
        let mut packetfilter: BTreeMap<String, Option<pf::Ruleset>> =
            BTreeMap::from([(pf::CLEAR_MAP_KEY.into(), None)]);
        for (name, chunk) in self.packet_filter.chunks() {
            packetfilter.insert(name.into(), Some((*chunk.rules).clone()));
        }
        super::StateUpdate {
            session_handle: None,
            seq: 0,
            keep_alive: false,
            derp: Some(
                self.derp_regions()
                    .map(|regions| (**regions).clone())
                    .unwrap_or_default(),
            ),
            node: self.self_node.as_deref().cloned(),
            peer_update: Some(super::PeerUpdate::Full(
                self.peers.values().map(|n| (**n).clone()).collect(),
            )),
            peer_patches: Vec::new(),
            user_profiles: self.user_profiles.values().map(|p| (**p).clone()).collect(),
            ping: None,
            packetfilter: Some((None, packetfilter)),
            cap_grants: Some(self.packet_filter.cap_grants()),
            pop_browser_url: None,
            dial_plan: None,
            dns_config: Some(self.dns.as_deref().cloned().unwrap_or_default()),
            ssh_policy: Some(self.ssh_policy.as_deref().cloned().unwrap_or_default()),
            tka: self.tka.clone(),
            online_change: BTreeMap::new(),
            peer_seen_change: BTreeMap::new(),
            control_time: None,
            netmap_cache: None,
        }
    }
}

/// Wire-level representation of one `tailcfg.Node.ExitNodeDNSResolvers` entry, kept for
/// [`can_patch_peer`] eligibility checking so changes to encrypted resolvers or
/// `BootstrapResolution` lists are detected just like Go's `peerChangeDiff`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WireExitDnsResolver {
    addr: WireExitDnsResolverAddr,
    bootstrap_resolution: Vec<core::net::IpAddr>,
    use_with_exit_node: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum WireExitDnsResolverAddr {
    Plaintext(core::net::SocketAddr),
    Https(String),
    HttpWireguard(String),
    Tls(String),
    Other(String),
}

impl WireExitDnsResolver {
    fn from_serde(r: &ts_control_serde::DnsResolver<'_>) -> Self {
        let addr = match &r.addr {
            ts_control_serde::DnsResolverAddr::Plaintext(addr) => {
                WireExitDnsResolverAddr::Plaintext(*addr)
            }
            ts_control_serde::DnsResolverAddr::Https(url) => {
                WireExitDnsResolverAddr::Https(url.to_string())
            }
            ts_control_serde::DnsResolverAddr::HttpWireguard(url) => {
                WireExitDnsResolverAddr::HttpWireguard(url.to_string())
            }
            ts_control_serde::DnsResolverAddr::Tls(url) => {
                WireExitDnsResolverAddr::Tls(url.to_string())
            }
            ts_control_serde::DnsResolverAddr::Other(text) => {
                WireExitDnsResolverAddr::Other(text.to_string())
            }
        };
        Self {
            addr,
            bootstrap_resolution: r.bootstrap_resolution.clone(),
            use_with_exit_node: r.use_with_exit_node,
        }
    }
}

pub(crate) fn wire_exit_dns_resolvers(
    resolvers: &[ts_control_serde::DnsResolver<'_>],
) -> Vec<WireExitDnsResolver> {
    resolvers
        .iter()
        .map(WireExitDnsResolver::from_serde)
        .collect()
}

/// Go `mapSession`: the folded map of one map session, owned by the client's run loop.
#[derive(Debug, Default)]
pub(crate) struct MapSessionFold {
    map: FoldedMap,
    /// Wire-level `ExitNodeDNSResolvers` for peers that carried a non-empty list, so
    /// [`can_patch_peer`] sees encrypted resolvers and `BootstrapResolution` entries that
    /// [`Node::exit_node_dns_resolvers`] omits.
    peer_exit_dns_resolvers: BTreeMap<NodeId, Vec<WireExitDnsResolver>>,
}

impl MapSessionFold {
    /// Start a new map session: nothing of the previous one is kept.
    pub(crate) fn reset(&mut self) {
        self.map = FoldedMap::default();
        self.peer_exit_dns_resolvers.clear();
    }

    /// The folded map as of the last response.
    pub(crate) fn map(&self) -> &FoldedMap {
        &self.map
    }

    /// Whether control asked to keep every queued map status (Go
    /// `controlKnobs.DisableSkipStatusQueue`).
    pub(crate) fn skip_disabled(&self) -> bool {
        self.map.knobs.disable_skip_status_queue
    }

    /// The map as of the last folded response, at `cursor`.
    pub(crate) fn snapshot(&self, cursor: FoldCursor) -> Arc<FoldedMap> {
        Arc::new(FoldedMap {
            cursor,
            ..self.map.clone()
        })
    }

    /// Fold one non-keep-alive response, in Go's `updateStateFromResponse` order. `now` is what a
    /// `PeerSeenChange: true` records (Go `clock.Now()`).
    /// `frame` is the response's bytes, which the packet filter's rules are kept from as sent.
    pub(crate) fn fold(&mut self, resp: &MapResponse<'_>, frame: &[u8], now: DateTime<Utc>) {
        let m = &mut self.map;
        fold_peers(&mut m.peers, &mut self.peer_exit_dns_resolvers, resp, now);
        if let Some(node) = &resp.node {
            let node = Node::from_self(node);
            m.knobs = ControlKnobs::from_cap_map(&node.cap_map);
            m.self_node = Some(Arc::new(node));
        }
        if !resp.user_profiles.is_empty() {
            let profiles = Arc::make_mut(&mut m.user_profiles);
            for profile in &resp.user_profiles {
                profiles.insert(profile.id, Arc::new(UserProfile::from(profile)));
            }
        }
        if let Some(dm) = &resp.derp_map {
            m.derp_map = Some(Arc::new(fold_derp_map(m.derp_map.as_deref(), dm)));
        }
        fold_packet_filters(&mut m.packet_filter, resp, frame);
        if let Some(dns) = &resp.dns_config {
            m.dns = Some(Arc::new(DnsConfig::from_serde(dns)));
        }
        if let Some(policy) = &resp.ssh_policy {
            m.ssh_policy = Some(Arc::new(SshPolicy::from_serde(policy)));
        }
        if let Some(collect) = resp.collect_services {
            m.collect_services = Some(collect);
        }
        if !resp.domain.is_empty() {
            m.domain = Some(resp.domain.to_string());
        }
        if let Some(id) = resp
            .domain_data_plane_audit_log_id
            .as_deref()
            .filter(|id| !id.is_empty())
        {
            m.domain_audit_log_id = Some(id.into());
        }
        if let Some(health) = &resp.health {
            if health.len() > MAX_MESSAGES {
                tracing::warn!(
                    count = health.len(),
                    "control sent too many health problems"
                );
            }
            let kept = health.iter().take(MAX_MESSAGES);
            m.health = Some(kept.map(|problem| capped(problem)).collect());
        }
        if !resp.display_messages.is_empty() {
            let messages = Arc::make_mut(&mut m.display_messages);
            if matches!(resp.display_messages.get("*"), Some(None)) {
                messages.clear();
            }
            for (id, msg) in resp.display_messages.iter().filter(|(id, _)| **id != "*") {
                match msg {
                    Some(msg) if keeps_message_id(id) => {
                        messages.insert(id.to_string(), display_message(msg));
                    }
                    Some(_) => tracing::warn!(len = id.len(), "control sent too long a message ID"),
                    None => {
                        messages.remove(&**id);
                    }
                }
            }
            drop_excess_messages(messages);
        }
        if let Some(tka) = &resp.tka_info {
            m.tka = Some(TkaStatus::from_serde(tka));
        }
    }
}

/// Go's DERP-map fold (`map.go:389-445`): `nil` regions keep the previous regions and their
/// `OmitDefaultRegions`; `nil` home parameters keep the previous ones, and a `nil` region score
/// inside new home parameters keeps the previous scores. A null region is dropped by the decode.
pub(super) fn fold_derp_map(
    last: Option<&FoldedDerpMap>,
    dm: &ts_control_serde::DerpMap<'_>,
) -> FoldedDerpMap {
    let mut new = FoldedDerpMap {
        regions: dm.regions.as_ref().map(|regions| {
            Arc::new(
                regions
                    .iter()
                    .map(|(id, region)| (ts_derp::RegionId((*id).into()), region.into()))
                    .collect(),
            )
        }),
        go_regions: dm.regions.as_ref().map(|regions| {
            Arc::new(
                regions
                    .iter()
                    .map(|(id, region)| (ts_derp::RegionId((*id).into()), region.into()))
                    .collect(),
            )
        }),
        omit_default_regions: dm.omit_default_regions,
        home_params: dm.home_params.as_ref().map(|hp| DerpHomeParams {
            region_score: hp.region_score.as_ref().map(|scores| {
                scores
                    .iter()
                    .map(|(id, score)| (ts_derp::RegionId((*id).into()), *score))
                    .collect()
            }),
        }),
    };
    if let Some(last) = last {
        if new.regions.is_none() {
            new.regions = last.regions.clone();
            new.go_regions = last.go_regions.clone();
            new.omit_default_regions = last.omit_default_regions;
        }
        match (&mut new.home_params, &last.home_params) {
            (None, _) => new.home_params = last.home_params.clone(),
            (Some(new_hp), Some(old_hp)) if new_hp.region_score.is_none() => {
                new_hp.region_score = old_hp.region_score.clone();
            }
            _ => {}
        }
    }
    new
}

/// Whether a response carries any peer operation (`map.go:550-672`); one that does not leaves the
/// peer index as it is, shared with every snapshot that holds it.
fn touches_peers(resp: &MapResponse<'_>) -> bool {
    resp.peers.as_ref().is_some_and(|p| !p.is_empty())
        || resp.peers_removed.as_ref().is_some_and(|p| !p.is_empty())
        || resp.peers_changed.as_ref().is_some_and(|p| !p.is_empty())
        || !resp.peer_seen_change.is_empty()
        || !resp.online_change.is_empty()
        || resp.peers_changed_patch.iter().flatten().next().is_some()
}

/// Go `updatePeersStateFromResponse` (`map.go:550-672`): a non-empty `Peers` replaces every peer
/// and precludes the frame's other peer fields; otherwise removals, then upserts, then
/// `PeerSeenChange`, `OnlineChange` and the patches, each only for a known peer.
fn fold_peers(
    peers: &mut PeerMap,
    peer_exit_dns_resolvers: &mut BTreeMap<NodeId, Vec<WireExitDnsResolver>>,
    resp: &MapResponse<'_>,
    now: DateTime<Utc>,
) {
    if !touches_peers(resp) {
        return;
    }
    if let Some(full) = resp.peers.as_ref().filter(|p| !p.is_empty()) {
        // A new index, borrowing the old one's rows: an unchanged row stays the same `Arc`.
        let old = &**peers;
        let mut new = BTreeMap::new();
        peer_exit_dns_resolvers.clear();
        for wire in full {
            let node = Node::from(wire);
            let wire_resolvers = wire_exit_dns_resolvers(&wire.exit_node_dns_resolvers);
            if !wire_resolvers.is_empty() {
                peer_exit_dns_resolvers.insert(node.id, wire_resolvers);
            }
            let row = keep_if_equal(old.get(&node.id).cloned(), node);
            new.insert(row.id, row);
        }
        *peers = Arc::new(new);
        return;
    }
    let before = peers.clone();
    apply_peer_deltas(Arc::make_mut(peers), peer_exit_dns_resolvers, resp, now);
    // A frame whose operations changed nothing (an unknown id, a restated value) keeps the index
    // its snapshots already share.
    if before.len() == peers.len()
        && before
            .iter()
            .zip(peers.iter())
            .all(|((a_id, a), (b_id, b))| a_id == b_id && Arc::ptr_eq(a, b))
    {
        *peers = before;
    }
}

/// The delta half of [`fold_peers`], over an index this fold owns.
fn apply_peer_deltas(
    peers: &mut BTreeMap<NodeId, Arc<Node>>,
    peer_exit_dns_resolvers: &mut BTreeMap<NodeId, Vec<WireExitDnsResolver>>,
    resp: &MapResponse<'_>,
    now: DateTime<Utc>,
) {
    let changed: Vec<(Node, Vec<WireExitDnsResolver>)> = resp
        .peers_changed
        .iter()
        .flatten()
        .map(|wire| {
            (
                Node::from(wire),
                wire_exit_dns_resolvers(&wire.exit_node_dns_resolvers),
            )
        })
        .collect();
    let mut removed_ids: alloc::collections::BTreeSet<NodeId> =
        resp.peers_removed.iter().flatten().copied().collect();
    for id in resolve_peer_overlap(
        removed_ids.iter().copied(),
        changed.iter().map(|(node, _)| node.id),
    ) {
        peers.remove(&id);
        peer_exit_dns_resolvers.remove(&id);
    }
    for (mut node, next_resolvers) in changed {
        let prev = peers.remove(&node.id);
        let prev_resolvers = peer_exit_dns_resolvers.remove(&node.id).unwrap_or_default();
        if !removed_ids.remove(&node.id)
            && let Some(was) = prev.as_deref()
        {
            preserve_cap_on_restatement(was, &prev_resolvers, &mut node, &next_resolvers);
        }
        if !next_resolvers.is_empty() {
            peer_exit_dns_resolvers.insert(node.id, next_resolvers);
        }
        let row = keep_if_equal(prev, node);
        peers.insert(row.id, row);
    }
    let mut edit = |id: &NodeId, f: &dyn Fn(&mut Node)| {
        if let Some(row) = peers.get_mut(id) {
            let mut node = (**row).clone();
            f(&mut node);
            if node != **row {
                *row = Arc::new(node);
            }
        }
    };
    for (id, seen) in &resp.peer_seen_change {
        edit(id, &|n| n.last_seen = seen.then_some(now));
    }
    for (id, online) in &resp.online_change {
        edit(id, &|n| n.online = Some(*online));
    }
    for patch in resp.peers_changed_patch.iter().flatten() {
        let patch = PeerChange::from(patch);
        edit(&patch.id, &|n| patch.apply_to(n));
    }
}

/// Whether `next` can be applied to an existing peer `was` as a patch rather than a whole-row
/// replacement, matching Go `peerChangeDiff` (`control/controlclient/map.go:758-972`).
///
/// Every non-patchable field of `tailcfg.Node` must match: `ID`, `StableID`, `Name`, `User`,
/// `Sharer`, `Machine`, `Addresses`, `AllowedIPs` (clamped as `upgradeNode` does into
/// [`Node::accepted_routes`]), `Hostinfo`, `Created`, `Tags`, `PrimaryRoutes`,
/// `MachineAuthorized`, `UnsignedPeerAPIOnly`, `IsWireGuardOnly`, `IsJailed`, `Expired`,
/// `SelfNodeV4MasqAddrForThisPeer`, `SelfNodeV6MasqAddrForThisPeer`, and `ExitNodeDNSResolvers`.
///
/// Patchable fields (`Key`, `KeyExpiry`, `KeySignature`, `DiscoKey`, `Endpoints`, `HomeDERP`,
/// `Cap`, `CapMap`, `Online`, `LastSeen`) and fields `peerChangeDiff` ignores
/// (`DataPlaneAuditLogID`, `StableTailnetID`, `Capabilities`) may differ.
///
/// `was_exit_resolvers` and `next_exit_resolvers` carry the wire-level `ExitNodeDNSResolvers`
/// lists so changes to encrypted resolvers or `BootstrapResolution` entries are detected even
/// though [`Node::exit_node_dns_resolvers`] projects only plaintext resolvers.
pub(crate) fn can_patch_peer(
    was: &Node,
    was_exit_resolvers: &[WireExitDnsResolver],
    next: &Node,
    next_exit_resolvers: &[WireExitDnsResolver],
) -> bool {
    was.id == next.id
        && was.stable_id == next.stable_id
        && was.extra.name == next.extra.name
        && was.user_id == next.user_id
        && was.extra.sharer == next.extra.sharer
        && was.machine_key == next.machine_key
        && was.addresses == next.addresses
        && was.accepted_routes == next.accepted_routes
        && was.extra.hostinfo == next.extra.hostinfo
        && was.extra.created == next.extra.created
        && was.tags == next.tags
        && was.extra.primary_routes == next.extra.primary_routes
        && was.extra.machine_authorized == next.extra.machine_authorized
        && was.unsigned_peer_api_only == next.unsigned_peer_api_only
        && was.is_wireguard_only == next.is_wireguard_only
        && was.extra.is_jailed == next.extra.is_jailed
        && was.expired == next.expired
        && was.extra.self_node_v4_masq_addr_for_this_peer
            == next.extra.self_node_v4_masq_addr_for_this_peer
        && was.extra.self_node_v6_masq_addr_for_this_peer
            == next.extra.self_node_v6_masq_addr_for_this_peer
        && was_exit_resolvers == next_exit_resolvers
}

/// Go `patchifyPeersChanged` + `updatePeersStateFromResponse`
/// (`control/controlclient/map.go:210-214, 621-666, 694-752, 758-972`;
/// `tailcfg/tailcfg.go:3067-3071`): when `next` is a patch-eligible `PeersChanged` restatement of
/// an existing peer `was` and omits `Cap` (or sends `0`/`null`, which decode to
/// [`CapabilityVersion::ZERO`]), keep `was.cap` instead of dropping it to zero.
///
/// Shared between the live fold and [`NetmapAggregate`](super::NetmapAggregate) so installed and
/// cold-replayed peer rows always agree. Returns `true` when `next.cap` was updated.
pub(crate) fn preserve_cap_on_restatement(
    was: &Node,
    was_exit_resolvers: &[WireExitDnsResolver],
    next: &mut Node,
    next_exit_resolvers: &[WireExitDnsResolver],
) -> bool {
    if next.cap == CapabilityVersion::ZERO
        && was.cap != CapabilityVersion::ZERO
        && can_patch_peer(was, was_exit_resolvers, next, next_exit_resolvers)
    {
        next.cap = was.cap;
        true
    } else {
        false
    }
}

/// DS1's overlap rule for one frame's `PeersRemoved` and `PeersChanged`, the one decision the
/// fold and the netmap cache's aggregate share: every removal before
/// every upsert (Go `map.go:577-603`), so a node a frame both removes and upserts is kept, with the
/// upserted row, and stays one row per control node id. Returns the removals to apply first: the
/// removed ids the frame does not also upsert, each once. The caller then applies every upsert in
/// order (the last row for an id wins, as Go's `ms.peers[n.ID] = n`).
///
/// Skipping a removal that an upsert restates leaves the same map as applying it would, and lets a
/// caller that keys more than the node id (the tracker's peer ids, its tunnel sessions) update the
/// row in place instead of tearing it down and rebuilding it.
pub fn resolve_peer_overlap(
    removed: impl IntoIterator<Item = NodeId>,
    upserted: impl IntoIterator<Item = NodeId>,
) -> Vec<NodeId> {
    let upserted: alloc::collections::BTreeSet<NodeId> = upserted.into_iter().collect();
    let mut seen = alloc::collections::BTreeSet::new();
    removed
        .into_iter()
        .filter(|id| !upserted.contains(id) && seen.insert(*id))
        .collect()
}

/// The new row, or the old one when they are equal, so a restated row stays the same `Arc`.
fn keep_if_equal(old: Option<Arc<Node>>, node: Node) -> Arc<Node> {
    match old {
        Some(old) if *old == node => old,
        _ => Arc::new(node),
    }
}

/// Go's packet-filter fold (`map.go:438-480`): `PacketFilter` is the chunk `"base"`; in
/// `PacketFilters`, `"*": null` clears every chunk first, `name: null` removes one and
/// `name: rules` sets it.
/// A response's packet-filter members as control sent them.
#[derive(serde::Deserialize, Default)]
struct RawFilters<'a> {
    #[serde(borrow, default, rename = "PacketFilter")]
    packet_filter: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow, default, rename = "PacketFilters")]
    packet_filters: Option<BTreeMap<String, Option<&'a serde_json::value::RawValue>>>,
}

fn fold_packet_filters(filter: &mut Arc<PacketFilterRules>, resp: &MapResponse<'_>, frame: &[u8]) {
    if resp.packet_filter.is_none() && resp.packet_filters.is_empty() {
        return;
    }
    // The frame again, for the rules as sent; only a frame that carries a filter pays for it.
    let raw: RawFilters<'_> = serde_json::from_slice(frame).unwrap_or_default();
    fn chunk<'r>(
        rules: &[ts_packetfilter_serde::FilterRule<'r>],
        raw: Option<&serde_json::value::RawValue>,
    ) -> FilterChunk {
        let raw_rules = raw
            .and_then(|raw| serde_json::from_str(raw.get()).ok())
            .or_else(|| serde_json::to_value(rules).ok())
            .map(crate::node::normalized_json)
            .unwrap_or_default();
        FilterChunk {
            rules: Arc::new(pf_state::rules_to_pf(rules).collect()),
            cap_grants: pf_state::retain_cap_grants(rules).into(),
            raw_rules: raw_rules.into(),
            refused: rules.iter().any(|rule| rule.is_refused()),
        }
    }
    if let Some(base) = &resp.packet_filter {
        Arc::make_mut(filter).named.insert(
            pf::DEFAULT_RULESET_NAME.into(),
            chunk(base, raw.packet_filter),
        );
    }
    if resp.packet_filters.is_empty() {
        return;
    }
    let named = &mut Arc::make_mut(filter).named;
    if pf_state::should_clear_storage(&resp.packet_filters) {
        named.clear();
    }
    for (name, rules) in &resp.packet_filters {
        match rules {
            _ if name == pf::CLEAR_MAP_KEY => {}
            Some(rules) => {
                let sent = raw
                    .packet_filters
                    .as_ref()
                    .and_then(|named| named.get(&**name).copied().flatten());
                named.insert(name.to_string(), chunk(rules, sent));
            }
            None => {
                named.remove(&**name);
            }
        }
    }
}

/// How many health problems, and how many display messages, the map keeps: the first in the list,
/// and the first by ID. Go has no limit (`control/controlclient/map.go:501-512`); this one is far
/// above what a person can read.
pub(super) const MAX_MESSAGES: usize = 256;

/// How many bytes of a health problem, or of one text of a display message, the map keeps.
const MAX_MESSAGE_TEXT: usize = 4096;

/// Whether the map keeps a display message with this ID.
pub(super) fn keeps_message_id(id: &str) -> bool {
    id.len() <= MAX_MESSAGE_TEXT
}

/// Remove the display messages past the first [`MAX_MESSAGES`]. The netmap cache does the same after
/// each frame, so that it holds the messages of the folded map.
pub(super) fn drop_excess_messages<M>(messages: &mut BTreeMap<String, M>) {
    if messages.len() > MAX_MESSAGES {
        tracing::warn!(count = messages.len(), "control sent too many messages");
        while messages.len() > MAX_MESSAGES {
            messages.pop_last();
        }
    }
}

/// The start of `text`, at most [`MAX_MESSAGE_TEXT`] bytes of it.
fn capped(text: &str) -> String {
    text[..text.floor_char_boundary(MAX_MESSAGE_TEXT)].into()
}

fn display_message(msg: &ts_control_serde::DisplayMessage<'_>) -> DisplayMessage {
    DisplayMessage {
        title: capped(&msg.title),
        text: capped(&msg.text),
        severity: capped(&msg.severity),
        impacts_connectivity: msg.impacts_connectivity,
        primary_action: msg
            .primary_action
            .as_ref()
            // The start of a URL is another URL.
            .filter(|a| a.url.len() <= MAX_MESSAGE_TEXT)
            .map(|a| (a.url.to_string(), capped(&a.label))),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// Fold `frames` in order into a fresh session, keep-alives skipped as the run loop skips them.
    pub(crate) fn folded(frames: &[&str], now: DateTime<Utc>) -> FoldedMap {
        let mut fold = MapSessionFold::default();
        for frame in frames {
            let resp: MapResponse = serde_json::from_str(frame).expect("a MapResponse");
            if !resp.keep_alive.unwrap_or(false) {
                fold.fold(&resp, frame.as_bytes(), now);
            }
        }
        fold.map
    }

    /// The whole legacy update clears what the fold does not hold. A fresh session that sends only
    /// a self node must not leave a `connect` consumer with the previous session's DERP map, DNS
    /// configuration or SSH policy: `None` in a `StateUpdate` means "no change".
    #[test]
    fn the_whole_legacy_update_clears_what_the_fold_lacks() {
        let fresh = folded(&[r#"{"Node": {"ID": 1}}"#], DateTime::<Utc>::UNIX_EPOCH);
        let update = fresh.state_update();
        assert!(
            update.derp.as_ref().is_some_and(BTreeMap::is_empty),
            "an empty DERP map"
        );
        assert_eq!(
            update.dns_config,
            Some(DnsConfig::default()),
            "an empty DNS config"
        );
        assert_eq!(
            update.ssh_policy,
            Some(SshPolicy::default()),
            "an empty SSH policy"
        );

        let held = folded(
            &[
                r#"{"Node": {"ID": 1}, "DNSConfig": {"Domains": ["example.ts.net"]}}"#,
                r#"{"PeersChanged": []}"#,
            ],
            DateTime::<Utc>::UNIX_EPOCH,
        );
        assert!(
            held.state_update()
                .dns_config
                .is_some_and(|dns| dns != DnsConfig::default()),
            "a value the fold kept from an earlier response is still sent"
        );
    }

    /// Go `TestUpgradeNode`, every case, through the node decode the fold runs (Go upgrades the
    /// wire node in place; the Rust decode applies the same rules). Go's `nil` case has no
    /// counterpart (a row is never absent here). Go's `0.0.0.x` prefixes are `192.0.2.x`.
    #[test]
    fn upgrade_node_matches_go() {
        let node = |extra: &str| {
            let json = format!(r#"{{"ID": 1{extra}}}"#);
            let wire: ts_control_serde::Node = serde_json::from_str(&json).unwrap();
            Node::from(&wire)
        };
        let derp = |n: &Node| n.derp_region.map(|r| r.0.get());
        assert_eq!(node("").derp_region, None, "empty");
        assert_eq!(node("").accepted_routes, [], "empty");
        assert_eq!(
            derp(&node(r#", "HomeDERP": 1, "DERP": "127.3.3.40:2""#)),
            Some(1),
            "derp-both"
        );
        assert_eq!(
            derp(&node(r#", "DERP": "127.3.3.40:2""#)),
            Some(2),
            "derp-str-only"
        );
        assert_eq!(derp(&node(r#", "HomeDERP": 2"#)), Some(2), "derp-int-only");
        let (a12, a34) = (
            r#""Addresses": ["192.0.2.1/32", "192.0.2.2/32"]"#,
            r#"["192.0.2.3/32", "192.0.2.4/32"]"#,
        );
        let routes = |n: Node| {
            n.accepted_routes
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
        };
        let cases: [(&str, String, &[&str]); 6] = [
            (
                "implicit-allowed-ips-all-set",
                format!(r#", {a12}, "AllowedIPs": {a34}"#),
                &["192.0.2.3/32", "192.0.2.4/32"],
            ),
            (
                "implicit-allowed-ips-only-address-set",
                format!(", {a12}"),
                &["192.0.2.1/32", "192.0.2.2/32"],
            ),
            (
                "implicit-allowed-ips-set-empty-slice",
                format!(r#", {a12}, "AllowedIPs": []"#),
                &[],
            ),
            (
                "unsigned-peer-strips-extra-allowed-ips",
                format!(
                    r#", {a12}, "AllowedIPs": ["192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32"],
                    "UnsignedPeerAPIOnly": true"#
                ),
                &["192.0.2.1/32", "192.0.2.2/32"],
            ),
            (
                "unsigned-peer-allowed-ips-equal-addresses",
                format!(
                    r#", {a12}, "AllowedIPs": ["192.0.2.1/32", "192.0.2.2/32"],
                    "UnsignedPeerAPIOnly": true"#
                ),
                &["192.0.2.1/32", "192.0.2.2/32"],
            ),
            (
                "signed-peer-keeps-extra-allowed-ips",
                format!(
                    r#", {a12}, "AllowedIPs": ["192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32"]"#
                ),
                &["192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32"],
            ),
        ];
        let addresses: Vec<ipnet::IpNet> = vec![
            "192.0.2.1/32".parse().unwrap(),
            "192.0.2.2/32".parse().unwrap(),
        ];
        for (name, extra, want) in cases {
            let upgraded = node(&extra);
            assert_eq!(upgraded.addresses, addresses, "{name}: addresses unchanged");
            assert_eq!(
                upgraded.unsigned_peer_api_only,
                extra.contains("UnsignedPeerAPIOnly"),
                "{name}: the unsigned bit is kept"
            );
            assert_eq!(routes(upgraded), want, "{name}");
        }
        // Go's empty case (review 88 M12): the zero node upgrades to the zero node. The whole row
        // decoded from `{}` is the representable zero row: Go's zero for every field, with the
        // unspecified placeholder addresses the infallible `TailnetAddress` stands for "none".
        let wire: ts_control_serde::Node = serde_json::from_str("{}").unwrap();
        let empty = Node {
            id: 0,
            stable_id: crate::node::StableId(String::new()),
            hostname: String::new(),
            user_id: 0,
            tailnet: None,
            tags: Vec::new(),
            addresses: Vec::new(),
            tailnet_address: crate::TailnetAddress {
                ipv4: "0.0.0.0/32".parse().unwrap(),
                ipv6: "::/128".parse().unwrap(),
            },
            node_key: [0u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            key_signature: Vec::new(),
            machine_key: None,
            disco_key: None,
            unsigned_peer_api_only: false,
            accepted_routes: Vec::new(),
            underlay_addresses: Vec::new(),
            ssh_host_keys: Vec::new(),
            derp_region: None,
            cap: ts_capabilityversion::CapabilityVersion::ZERO,
            cap_map: NodeCapMap::new(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: Vec::new(),
            peer_relay: false,
            service_vips: BTreeMap::new(),
            stable_tailnet_id: None,
            extra: crate::NodeExtra::default(),
        };
        assert_eq!(Node::from(&wire), empty, "empty");
    }

    /// Review 88 M3: each packet-filter chunk keeps its rules as control sent them beside the
    /// parsed form, as Go keeps `PacketFilterRules` beside the parsed filter: a member the parsed
    /// rules drop is kept, and changing only it changes the snapshot. The whole input reads back in
    /// Go's name order, the legacy `PacketFilter` as `"base"`.
    #[test]
    fn packet_filter_chunks_keep_their_rules_as_sent() {
        let at = DateTime::<Utc>::UNIX_EPOCH;
        let rule = |extra: &str| {
            format!(
                r#"{{"SrcIPs": ["198.51.100.1"], "DstPorts": [{{"IP": "*", "Ports": {{"First": 22,
                "Last": 22}}}}]{extra}}}"#
            )
        };
        let frame = |extra: &str| {
            format!(
                r#"{{"PacketFilter": [{}], "PacketFilters": {{"z": [{}]}}}}"#,
                rule(extra),
                rule("")
            )
        };
        let plain = folded(&[&frame("")], at);
        let marked = folded(&[&frame(r#", "FutureGoField": 1"#)], at);
        assert_eq!(
            plain.packet_filter.named["base"].rules, marked.packet_filter.named["base"].rules,
            "the parsed rules do not see the member"
        );
        assert_ne!(
            plain.packet_filter, marked.packet_filter,
            "the rules as sent do"
        );
        assert!(
            marked.packet_filter.named["base"]
                .raw_rules
                .contains(r#""FutureGoField":1"#)
        );
        let all: Vec<serde_json::Value> =
            serde_json::from_str(&marked.packet_filter.raw_rules()).unwrap();
        assert_eq!(all.len(), 2, "base, then z");
        assert_eq!(all[0]["FutureGoField"], 1);
        assert!(all[1].get("FutureGoField").is_none());
    }

    /// Review 88 M2: the folded DERP map keeps every field of Go's regions and nodes, so a map that
    /// changes only one the runtime does not connect with (`Avoid`, a coordinate, a node's
    /// `STUNTestIP`) changes the snapshot, while the connection subset stays as it was.
    #[test]
    fn the_folded_derp_map_keeps_every_go_field() {
        let at = DateTime::<Utc>::UNIX_EPOCH;
        let region = |extra: &str, node_extra: &str| {
            format!(
                r#"{{"DERPMap": {{"Regions": {{"1": {{"RegionID": 1, "RegionCode": "r1",
                "RegionName": "R1"{extra}, "Nodes": [{{"Name": "1a", "RegionID": 1,
                "HostName": "derp.example.com", "IPv4": "192.0.2.1"{node_extra}}}]}}}}}}}}"#
            )
        };
        let base = folded(&[&region("", "")], at);
        let go = &base.derp_map.as_ref().unwrap().go_regions.as_ref().unwrap()
            [&ts_derp::RegionId(1.try_into().unwrap())];
        assert_eq!(
            (go.region_code.as_str(), go.region_name.as_str()),
            ("r1", "R1")
        );
        assert_eq!(go.nodes[0].host_name, "derp.example.com");

        for (extra, node_extra) in [
            (r#", "Avoid": true"#, ""),
            (r#", "Latitude": 1.5"#, ""),
            (r#", "Longitude": -2.5"#, ""),
            ("", r#", "STUNTestIP": "192.0.2.9""#),
            ("", r#", "CertName": "derp.example.net""#),
        ] {
            let changed = folded(&[&region("", ""), &region(extra, node_extra)], at);
            assert_ne!(changed.derp_map, base.derp_map, "{extra}{node_extra}");
            assert_eq!(
                changed.derp_regions().map(|r| r.len()),
                base.derp_regions().map(|r| r.len())
            );
        }
        let sticky = folded(
            &[&region(r#", "Avoid": true"#, ""), r#"{"DERPMap": {}}"#],
            at,
        );
        assert!(
            sticky
                .derp_map
                .as_ref()
                .unwrap()
                .go_regions
                .as_ref()
                .unwrap()[&ts_derp::RegionId(1.try_into().unwrap())]
                .avoid,
            "nil regions keep the previous Go values too"
        );
    }

    /// Go `TestDeltaDERPMap`, every case, asserted on the typed fold (review 88 M2): `nil`
    /// regions keep the previous ones; `nil` home parameters keep the previous ones; a `nil`
    /// `RegionScore` inside new home parameters keeps the previous scores, and an empty one
    /// clears them. Go's link-local example address is `192.0.2.254` here. Plus `OmitDefaultRegions`
    /// travelling with its regions (`map.go:427-431`).
    #[test]
    fn delta_derp_map_matches_go_on_the_typed_fold() {
        let at = DateTime::<Utc>::UNIX_EPOCH;
        let region = |ip: &str| {
            format!(
                r#""1": {{"RegionID": 1, "RegionCode": "", "RegionName": "", "Nodes": [{{
                "Name": "derp1a", "RegionID": 1, "HostName": "derp1a.invalid",
                "IPv4": "{ip}", "IPv6": "none"}}]}}"#
            )
        };
        let (regions1, regions2) = (region("192.0.2.254"), region("127.0.0.1"));
        let dm = |body: &str| format!(r#"{{"DERPMap": {{{body}}}}}"#);
        let ipv4 = |m: &FoldedMap| {
            m.derp_regions().map(|r| {
                alloc::format!(
                    "{:?}",
                    r[&ts_derp::RegionId(1.try_into().unwrap())].servers[0].ipv4
                )
            })
        };
        let score = |m: &FoldedMap| {
            m.derp_map
                .as_ref()
                .and_then(|d| d.home_params.as_ref())
                .map(|hp| hp.region_score.clone())
        };
        let one_half = Some(Some(BTreeMap::from([(
            ts_derp::RegionId(1.try_into().unwrap()),
            0.5,
        )])));

        // nothing-to-nothing
        let m = folded(&["{}", "{}"], at);
        assert_eq!(m.derp_map, None, "nothing-to-nothing");

        // regions-sticky
        let with1 = dm(&format!(r#""Regions": {{{regions1}}}"#));
        let m1 = folded(&[&with1], at);
        let m = folded(&[&with1, &dm("")], at);
        assert_eq!(m.derp_regions(), m1.derp_regions(), "regions-sticky");
        assert!(m.derp_regions().is_some());

        // regions-change
        let m = folded(&[&with1, &dm(&format!(r#""Regions": {{{regions2}}}"#))], at);
        assert_eq!(
            ipv4(&m),
            ipv4(&folded(
                &[&dm(&format!(r#""Regions": {{{regions2}}}"#))],
                at
            )),
            "regions-change"
        );
        assert_ne!(ipv4(&m), ipv4(&m1));

        // home-params
        let m = folded(
            &[&with1, &dm(r#""HomeParams": {"RegionScore": {"1": 0.5}}"#)],
            at,
        );
        assert_eq!(
            m.derp_regions(),
            m1.derp_regions(),
            "home-params keeps the regions"
        );
        assert_eq!(score(&m), one_half, "home-params");

        // home-params-sub-fields
        let scored = dm(&format!(
            r#""Regions": {{{regions1}}}, "HomeParams": {{"RegionScore": {{"1": 0.5}}}}"#
        ));
        let m = folded(
            &[&scored, &dm(r#""HomeParams": {"RegionScore": null}"#)],
            at,
        );
        assert_eq!(score(&m), one_half, "a nil RegionScore keeps the scores");
        assert_eq!(m.derp_regions(), m1.derp_regions());
        let m = folded(
            &[
                &scored,
                &dm(r#""HomeParams": {"RegionScore": null}"#),
                &dm(r#""HomeParams": {"RegionScore": {}}"#),
            ],
            at,
        );
        assert_eq!(
            score(&m),
            Some(Some(BTreeMap::new())),
            "an empty RegionScore clears them"
        );
        assert_eq!(m.derp_regions(), m1.derp_regions());

        // OmitDefaultRegions rides with the regions it came with.
        let omit = dm(&format!(
            r#""Regions": {{{regions1}}}, "omitDefaultRegions": true"#
        ));
        let m = folded(&[&omit, &dm(r#""HomeParams": {}"#)], at);
        assert!(
            m.derp_map.as_ref().unwrap().omit_default_regions,
            "kept with nil regions"
        );
        let m = folded(&[&omit, &with1], at);
        assert!(
            !m.derp_map.as_ref().unwrap().omit_default_regions,
            "replaced with new regions"
        );
        let m = folded(&[&with1, &dm(r#""Regions": {}"#)], at);
        assert_eq!(
            m.derp_regions().map(|r| r.len()),
            Some(0),
            "an empty map clears the regions"
        );
    }

    /// Review 88 M15: a response with no peer operation shares the peer index with the previous
    /// map, and one whose operations change nothing (an unknown id) does too.
    #[test]
    fn a_peer_free_response_shares_the_peer_index() {
        let at = DateTime::<Utc>::UNIX_EPOCH;
        let base = folded(
            &[r#"{"Node": {"ID": 1}, "Peers": [{"ID": 2}, {"ID": 3}]}"#],
            at,
        );
        for frame in [
            r#"{"DNSConfig": {"Domains": ["example.com"]}}"#,
            r#"{"OnlineChange": {"404": true}}"#,
        ] {
            let next = base.with_response(frame.as_bytes()).unwrap();
            assert!(Arc::ptr_eq(&next.peers, &base.peers), "{frame}");
        }
        let changed = base
            .with_response(br#"{"OnlineChange": {"2": true}}"#)
            .unwrap();
        assert!(!Arc::ptr_eq(&changed.peers, &base.peers));
        assert!(
            Arc::ptr_eq(&changed.peers[&3], &base.peers[&3]),
            "unchanged rows are shared"
        );
        let restated = base
            .with_response(br#"{"Peers": [{"ID": 2}, {"ID": 3, "Online": true}]}"#)
            .unwrap();
        assert!(
            Arc::ptr_eq(&restated.peers[&2], &base.peers[&2]),
            "a restated row is kept"
        );
    }

    /// Review 88 M4 (design §2d.5, DS1): one frame that removes and upserts the same node keeps
    /// the upserted row, once; [`resolve_peer_overlap`] is the shared decision.
    #[test]
    fn a_removed_and_upserted_node_keeps_the_upsert() {
        assert_eq!(resolve_peer_overlap([5, 6, 6, 7], [5, 9]), [6, 7]);
        let at = DateTime::<Utc>::UNIX_EPOCH;
        let m = folded(
            &[
                r#"{"Node": {"ID": 1}, "Peers": [{"ID": 5, "StableID": "old"}, {"ID": 6}]}"#,
                r#"{"PeersRemoved": [5, 6], "PeersChanged": [{"ID": 5, "StableID": "new"}]}"#,
            ],
            at,
        );
        assert_eq!(m.peers.keys().copied().collect::<Vec<_>>(), [5]);
        assert_eq!(m.peers[&5].stable_id.0, "new");
    }

    /// `tsr-5u0`, on the live fold (`map.go:584-672`): a frame that upserts a node and also
    /// carries liveness and a patch for it applies them on top of the row it just upserted, so
    /// the new peer is not left with the stale (empty) reachability the upsert carried.
    #[test]
    fn a_frames_patch_and_liveness_apply_to_the_node_it_upserts() {
        let at = DateTime::<Utc>::UNIX_EPOCH;
        let m = folded(
            &[
                r#"{"Node": {"ID": 1}, "Peers": [{"ID": 5}]}"#,
                r#"{"PeersChanged": [{"ID": 7, "StableID": "n7"}], "OnlineChange": {"7": true},
                    "PeersChangedPatch": [{"NodeID": 7, "DERPRegion": 9,
                        "Endpoints": ["192.0.2.7:41641"]}]}"#,
            ],
            at,
        );
        let row = &m.peers[&7];
        assert_eq!(row.underlay_addresses, ["192.0.2.7:41641".parse().unwrap()]);
        assert_eq!(row.derp_region.map(|r| r.0.get()), Some(9));
        assert_eq!(row.online, Some(true));
    }

    /// Review 88 M3: the packet filter's chunks and their capability grants in sequence, as Go's
    /// `namedPacketFilters` (`map.go:438-480`): the legacy `PacketFilter` replaces the `"base"`
    /// chunk, a named chunk is set and replaced with its grants, `name: null` removes it, and
    /// `"*": null` clears every chunk before the frame's others apply.
    #[test]
    fn packet_filter_chunks_and_grants_fold_in_sequence() {
        let at = DateTime::<Utc>::UNIX_EPOCH;
        let net = |port: u16| {
            format!(
                r#"[{{"SrcIPs": ["*"], "DstPorts": [{{"IP": "*", "Ports": {{"First": {port},
                "Last": {port}}}}}]}}]"#
            )
        };
        let app = |cap: &str| {
            format!(
                r#"[{{"SrcIPs": ["192.0.2.0/24"], "CapGrant": [{{"Dsts": ["192.0.2.1/32"],
                "CapMap": {{"{cap}": [{{"v": 1}}]}}}}]}}]"#
            )
        };
        let steps = [
            format!(r#"{{"PacketFilter": {}}}"#, net(22)),
            format!(
                r#"{{"PacketFilters": {{"grants": {}}}}}"#,
                app("example.com/cap/a")
            ),
            format!(
                r#"{{"PacketFilters": {{"grants": {}}}}}"#,
                app("example.com/cap/b")
            ),
            format!(
                r#"{{"PacketFilter": {}, "PacketFilters": {{"x": {}}}}}"#,
                net(80),
                net(443)
            ),
            r#"{"PacketFilters": {"x": null}}"#.to_string(),
            format!(r#"{{"PacketFilters": {{"*": null, "y": {}}}}}"#, net(53)),
        ];
        let mut fold = MapSessionFold::default();
        let mut seen = Vec::new();
        for step in &steps {
            let resp: MapResponse = serde_json::from_str(step).unwrap();
            fold.fold(&resp, step.as_bytes(), at);
            let filter = &fold.map.packet_filter;
            seen.push((
                filter.named.keys().cloned().collect::<Vec<_>>(),
                filter
                    .cap_grants()
                    .iter()
                    .flat_map(|g| g.caps.keys().cloned())
                    .collect::<Vec<_>>(),
            ));
        }
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            seen,
            [
                (names(&["base"]), names(&[])),
                (names(&["base", "grants"]), names(&["example.com/cap/a"])),
                (names(&["base", "grants"]), names(&["example.com/cap/b"])),
                (
                    names(&["base", "grants", "x"]),
                    names(&["example.com/cap/b"])
                ),
                (names(&["base", "grants"]), names(&["example.com/cap/b"])),
                (names(&["y"]), names(&[])),
            ]
        );
        let base_rules = |m: &FoldedMap| m.packet_filter.named["base"].rules.clone();
        let first = folded(&[&steps[0]], at);
        let replaced = folded(
            &steps[..4].iter().map(String::as_str).collect::<Vec<_>>(),
            at,
        );
        assert_ne!(
            base_rules(&first),
            base_rules(&replaced),
            "PacketFilter replaces base"
        );
    }

    /// Go `TestNetmapHealthIntegration`: two `Health` strings become two display messages with
    /// Go's ids, title, severity and text. A later response without `Health` keeps them; an empty
    /// one clears them.
    #[test]
    fn netmap_health_integration_matches_go() {
        let at = DateTime::<Utc>::UNIX_EPOCH;
        let map = folded(&[r#"{"Health": ["Test message", "Another message"]}"#], at);
        let got = map.display_messages_with_health();
        let want = |id: &str, text: &str| {
            (
                format!("health-{id}"),
                DisplayMessage {
                    title: "Coordination server reports an issue".into(),
                    text: format!("The coordination server is reporting a health issue: {text}"),
                    severity: "medium".into(),
                    ..DisplayMessage::default()
                },
            )
        };
        assert_eq!(
            got,
            BTreeMap::from([
                want(
                    "c0719e9a8d5d838d861dc6f675c899d2b309a3a65bb9fe6b11e5afcbf9a2c0b1",
                    "Test message"
                ),
                want(
                    "1dc7017a73a3c55c0d6a8423e3813c7ab6562d9d3064c2ec6ac7822f61b1db9c",
                    "Another message"
                ),
            ])
        );
        let kept = folded(&[r#"{"Health": ["Test message"]}"#, "{}"], at);
        assert_eq!(kept.display_messages_with_health().len(), 1, "absent keeps");
        let cleared = folded(
            &[r#"{"Health": ["Test message"]}"#, r#"{"Health": []}"#],
            at,
        );
        assert!(
            cleared.display_messages_with_health().is_empty(),
            "empty clears"
        );
    }

    /// However many messages control sends, and however long, the map keeps a bounded part of them.
    #[test]
    fn messages_from_control_are_bounded() {
        let at = DateTime::<Utc>::UNIX_EPOCH;
        // Three bytes each, so the limit falls inside a character.
        let long = "\u{20ac}".repeat(MAX_MESSAGE_TEXT);
        let cut = "\u{20ac}".repeat(MAX_MESSAGE_TEXT / 3);

        let mut health = alloc::vec![long.clone()];
        health.extend((0..MAX_MESSAGES * 2).map(|i| format!("problem {i}")));
        let map = folded(&[&serde_json::json!({ "Health": health }).to_string()], at);
        let kept = map.health.as_ref().expect("sent");
        assert_eq!(kept.len(), MAX_MESSAGES);
        assert_eq!(kept[0], cut);
        assert_eq!(kept[1], "problem 0");
        assert_eq!(map.display_messages_with_health().len(), MAX_MESSAGES);

        let message = |url: &str| {
            serde_json::json!({
                "Title": long, "Text": long, "Severity": long,
                "PrimaryAction": { "URL": url, "Label": long },
            })
        };
        let first = serde_json::json!({ "DisplayMessages": {
            "a": message("https://example.com/"),
            "b": message(&format!("https://example.com/{long}")),
            long.as_str(): message(""),
        }});
        let more: serde_json::Map<_, _> = (0..MAX_MESSAGES * 2)
            .map(|i| (format!("c{i:04}"), message("")))
            .collect();
        let map = folded(
            &[
                &first.to_string(),
                &serde_json::json!({ "DisplayMessages": more }).to_string(),
            ],
            at,
        );
        let kept = map.display_messages_with_health();
        assert_eq!(kept.len(), MAX_MESSAGES);
        assert_eq!(
            kept["a"],
            DisplayMessage {
                title: cut.clone(),
                text: cut.clone(),
                severity: cut.clone(),
                impacts_connectivity: false,
                primary_action: Some(("https://example.com/".into(), cut)),
            }
        );
        assert_eq!(kept["b"].primary_action, None);
        assert!(kept.contains_key("c0000") && !kept.contains_key(&long));
    }

    /// A rule Go refuses (`SrcBits`, or a destination's `Bits`) leaves Go with no filter at all, so
    /// no rule and no grant of any chunk counts while a chunk has one. The rules stay as sent, and
    /// count again once that chunk is replaced.
    #[test]
    fn a_refused_rule_empties_the_whole_filter() {
        let at = DateTime::<Utc>::UNIX_EPOCH;
        let good = r#"{"PacketFilters": {"good": [{
            "SrcIPs": ["*"],
            "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}],
            "CapGrant": [{"Dsts": ["0.0.0.0/0"], "CapMap": {"example.com/cap": null}}]
        }]}}"#;
        let refused = r#"{"PacketFilters": {"bad": [{
            "SrcIPs": ["10.0.0.0"], "SrcBits": [8],
            "DstPorts": [{"IP": "*", "Ports": {"First": 22, "Last": 22}}]
        }]}}"#;
        let removed = r#"{"PacketFilters": {"bad": null}}"#;

        let map = folded(&[good], at);
        assert!(!map.packet_filter.is_refused());
        // A rule with both kinds of members counts as both.
        assert_eq!(map.packet_filter.named["good"].rules.len(), 1);
        assert_eq!(map.packet_filter.cap_grants().len(), 1);

        let map = folded(&[good, refused], at);
        assert!(map.packet_filter.is_refused());
        assert!(map.packet_filter.cap_grants().is_empty());
        assert!(map.packet_filter.raw_rules().contains("SrcBits"));

        let map = folded(&[good, refused, removed], at);
        assert!(!map.packet_filter.is_refused());
        assert_eq!(map.packet_filter.cap_grants().len(), 1);
    }

    /// The whole map as an update carries no rule while one is refused, not even those of the other
    /// chunks, and carries them again once the refused chunk is replaced or removed.
    #[test]
    fn a_refused_filter_reaches_no_state_update() {
        const GOOD: &str = r#"{"SrcIPs": ["*"],
            "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}],
            "CapGrant": [{"Dsts": ["0.0.0.0/0"], "CapMap": {"example.com/cap": null}}]}"#;
        let first = |refused: &str| {
            format!(r#"{{"PacketFilters": {{"good": [{GOOD}], "bad": [{refused}]}}}}"#)
        };
        // The installed chunks with the number of their rules, and the number of grants.
        let installed = |frames: &[&str]| {
            let update = folded(frames, DateTime::<Utc>::UNIX_EPOCH).state_update();
            let (base, named) = update.packetfilter.expect("a filter");
            assert!(base.is_none());
            let named: Vec<_> = named
                .into_iter()
                .map(|(name, rules)| (name, rules.map(|rules| rules.len())))
                .collect();
            (named, update.cap_grants.expect("a filter").len())
        };
        let clear = || (String::from("*"), None);

        for refused in [
            r#"{"SrcIPs": ["10.0.0.0"], "SrcBits": [8],
                "DstPorts": [{"IP": "*", "Ports": {"First": 22, "Last": 22}}]}"#,
            r#"{"SrcIPs": ["*"],
                "DstPorts": [{"IP": "10.0.0.0", "Bits": 8, "Ports": {"First": 22, "Last": 22}}]}"#,
        ] {
            let first = first(refused);
            assert_eq!(installed(&[&first]), (alloc::vec![clear()], 0));
            let replaced = format!(r#"{{"PacketFilters": {{"bad": [{GOOD}]}}}}"#);
            assert_eq!(
                installed(&[&first, &replaced]),
                (
                    alloc::vec![clear(), ("bad".into(), Some(1)), ("good".into(), Some(1))],
                    2
                )
            );
            let removed = r#"{"PacketFilters": {"bad": null}}"#;
            assert_eq!(
                installed(&[&first, removed]),
                (alloc::vec![clear(), ("good".into(), Some(1))], 1)
            );
        }
    }

    /// `can_patch_peer` matches Go `peerChangeDiff` (`control/controlclient/map.go:758-972`):
    /// patchable fields (including `Key` and `DiscoKey`) may change, non-patchable fields force
    /// replacement, and a no-op restatement with omitted `Cap` preserves `Arc` sharing.
    #[test]
    fn can_patch_peer_matches_go_peer_change_diff() {
        let at = DateTime::<Utc>::UNIX_EPOCH;
        let k1 = format!("nodekey:{}", "11".repeat(32));
        let k2 = format!("nodekey:{}", "22".repeat(32));
        let d1 = format!("discokey:{}", "aa".repeat(32));
        let d2 = format!("discokey:{}", "bb".repeat(32));
        let init = format!(
            r#"{{"Node": {{"ID": 100}}, "Peers": [{{"ID": 1, "StableID": "p1",
                "Name": "p1.example.ts.net.", "User": 10, "Sharer": 20,
                "Key": "{k1}", "DiscoKey": "{d1}",
                "Addresses": ["100.64.0.2/32"], "AllowedIPs": ["100.64.0.2/32"],
                "Hostinfo": {{"OS": "linux"}}, "Tags": ["tag:a"],
                "Cap": 152}}]}}"#
        );
        let base = folded(&[&init], at);

        // Restating the same peer with Cap omitted preserves Cap 152 and keeps the Arc.
        let same_without_cap = format!(
            r#"{{"PeersChanged": [{{"ID": 1, "StableID": "p1",
                "Name": "p1.example.ts.net.", "User": 10, "Sharer": 20,
                "Key": "{k1}", "DiscoKey": "{d1}",
                "Addresses": ["100.64.0.2/32"], "AllowedIPs": ["100.64.0.2/32"],
                "Hostinfo": {{"OS": "linux"}}, "Tags": ["tag:a"]}}]}}"#
        );
        let restated = base.with_response(same_without_cap.as_bytes()).unwrap();
        assert_eq!(restated.peers[&1].cap, CapabilityVersion::V152);
        assert!(
            Arc::ptr_eq(&restated.peers[&1], &base.peers[&1]),
            "unchanged restatement with preserved Cap must reuse Arc"
        );

        // Changing Key and DiscoKey is still patchable (map.go:808-811, 825-828).
        let mut rotated = (*base.peers[&1]).clone();
        rotated.node_key = k2.parse().unwrap();
        rotated.disco_key = Some(d2.parse().unwrap());
        rotated.cap = CapabilityVersion::ZERO;
        assert!(can_patch_peer(&base.peers[&1], &[], &rotated, &[]));

        // Changing non-patchable fields forces replacement.
        let mut renamed = (*base.peers[&1]).clone();
        renamed.extra.name = "p1-renamed.example.ts.net.".into();
        assert!(!can_patch_peer(&base.peers[&1], &[], &renamed, &[]));

        let mut retagged = (*base.peers[&1]).clone();
        retagged.tags = vec!["tag:b".into()];
        assert!(!can_patch_peer(&base.peers[&1], &[], &retagged, &[]));

        let mut new_hostinfo = (*base.peers[&1]).clone();
        new_hostinfo.extra.hostinfo = Some(r#"{"OS":"macos"}"#.into());
        assert!(!can_patch_peer(&base.peers[&1], &[], &new_hostinfo, &[]));

        let mut expired = (*base.peers[&1]).clone();
        expired.expired = true;
        assert!(!can_patch_peer(&base.peers[&1], &[], &expired, &[]));
    }
}

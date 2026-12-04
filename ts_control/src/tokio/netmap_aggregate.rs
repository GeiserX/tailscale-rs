//! [`NetmapAggregate`]: the installed netmap as one value (capability versions 135 and 149).

use alloc::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use chrono::{DateTime, Utc};
use serde_json::value::RawValue;
use ts_control_serde::{MapResponse, NodeId, UserId};

use super::netmap_cache::{RawObject, raw_object, strip_log_upload_auth};

/// Why a frame could not be folded into a [`NetmapAggregate`], or why the aggregate has no netmap to
/// give.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetmapAggregateError {
    /// The frame is not a `MapResponse` this client decodes. Carries the parser's category and
    /// position only: a `serde_json` message quotes the value it rejected, which could be the
    /// self node's log-upload token.
    #[error("not a MapResponse ({category:?} at line {line}, column {column})")]
    NotAMapResponse {
        /// The kind of error the parser reported.
        category: serde_json::error::Category,
        /// The line it reported.
        line: usize,
        /// The column it reported.
        column: usize,
    },
    /// There is no self node: the aggregate is empty, or the frame would have left it without one
    /// (Go `ErrCacheNotAvailable`, and `UpdatePeers` on an empty cache).
    #[error("no self node in the netmap")]
    NoSelfNode,
}

impl From<serde_json::Error> for NetmapAggregateError {
    fn from(e: serde_json::Error) -> Self {
        NetmapAggregateError::NotAMapResponse {
            category: e.classify(),
            line: e.line(),
            column: e.column(),
        }
    }
}

/// What folding one frame did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoldOutcome {
    /// A keep-alive: nothing changed.
    KeepAlive,
    /// The first frame of a new map session: the aggregate now holds this frame's netmap alone.
    NewSession,
    /// A frame folded into the netmap the aggregate already held.
    Update,
}

/// A peer, as control last described it, with the two ids the user-profile list follows.
#[derive(Debug, Clone)]
struct Peer {
    raw: Box<RawValue>,
    user: UserId,
    sharer: UserId,
}

/// The self node, as control last sent it (without the log-upload token).
#[derive(Debug, Clone)]
struct SelfNode {
    raw: Box<RawValue>,
    user: UserId,
}

/// The installed netmap as one value: every map-poll frame folded into the network map it leaves
/// behind (capability versions 135 and 149).
///
/// Go's netmap cache stores the assembled `netmap.NetworkMap`, not the frames control sent:
/// `netmapcache.Cache.Store` writes the self node, DNS config, DERP map, packet filter, SSH policy,
/// TKA state and the other "misc" fields alongside the peers and user profiles
/// (`ipn/ipnlocal/netmapcache/netmapcache.go:223`), and peer deltas are written into that same
/// aggregate (`UpdatePeers`). The aggregate itself is built by `controlclient`'s `mapSession`, which
/// folds each `MapResponse` into the state it keeps (`updateStateFromResponse` and
/// `updatePeersStateFromResponse`, `control/controlclient/map.go:368-672`) and assembles the netmap
/// from it (`netmap()`, `map.go:1007`).
///
/// [`NetmapAggregate`] is that fold, at the wire level: it keeps each part of the netmap as the
/// JSON control sent for it, applies Go's rules for what each later frame changes, and hands back a
/// single self-contained `MapResponse` ([`to_frame`](Self::to_frame)) that the crate's one frame
/// decoder turns into the same netmap. Keeping JSON rather than decoded values means the frame it
/// produces is built from control's own bytes: a value the fold does not change keeps its exact
/// text, and a cold start replays it through the same decoder a live netmap takes.
///
/// It does no I/O and keeps no clock; the caller passes the time a `PeerSeenChange` stamps.
///
/// # What each frame changes
///
/// Go's rules, field by field. "Absent" and `null` are the same thing on the wire (Go decodes both
/// to `nil`); an *empty* value is not absent.
///
/// | Field | Absent or `null` | Empty | Otherwise |
/// |---|---|---|---|
/// | `Node` | no change | — | replaces the self node |
/// | `Peers` | not a full peer set | not a full peer set | replaces every peer; the frame's other peer fields are ignored |
/// | `PeersRemoved`, `PeersChanged` | no change | no change | removes, then upserts, whole nodes |
/// | `PeerSeenChange`, `OnlineChange` | no change | no change | sets `LastSeen` (now, or none) / `Online` on known peers |
/// | `PeersChangedPatch` | no change | no change | patches known peers ([`PeerChange::apply_to`](crate::PeerChange::apply_to)'s rules) |
/// | `UserProfiles` | no change | no change | upserts by id; only the profiles of the netmap's users are emitted |
/// | `DERPMap` | no change | — | replaces it, except that a `null` `Regions` keeps the old regions and `OmitDefaultRegions`, and a `null` `HomeParams` (or its `RegionScore`) keeps the old one |
/// | `PacketFilter` | no change | `base` = no rules | `base` = these rules |
/// | `PacketFilters` | no change | no change | `"*": null` clears; `name: null` removes; `name: rules` sets |
/// | `DNSConfig`, `SSHPolicy`, `TKAInfo` | no change | replaces | replaces |
/// | `Domain`, `DomainDataPlaneAuditLogID` | no change | no change | replaces |
/// | `CollectServices` | no change | — | replaces |
/// | `Health` | no change | replaces (all good) | replaces |
/// | `DisplayMessages` | no change | no change | `"*": null` clears; `id: null` removes; `id: msg` sets |
///
/// A keep-alive frame changes nothing. Session fields (`MapSessionHandle`, `Seq`, `PingRequest`,
/// `PopBrowserURL`, `ControlDialPlan`, `ControlTime`, `ClientVersion`, `Debug`) are not part of the
/// netmap and are never kept.
///
/// # Sessions
///
/// Go starts every map poll with a new, empty `mapSession` (`newMapSession`), so the first response
/// of a poll defines the whole netmap: a DNS config, SSH policy or peer the previous session had and
/// this one does not send is gone. In particular a session whose opening netmap has **no peers**
/// leaves the netmap with no peers, which a frame alone cannot say (`Peers: []` is not a full set).
/// The caller marks each new poll with [`begin_stream`](Self::begin_stream), and the first frame of the
/// poll starts the aggregate afresh unless it resumes the session the aggregate already holds (it
/// carries the same `MapSessionHandle` this client asked to resume).
///
/// # The self node
///
/// The aggregate needs a self node, as Go's cache does (`Store` refuses a netmap without a user,
/// `Load` reports `ErrCacheNotAvailable` without a `self` entry). A frame that would leave it without
/// one is refused and changes nothing, so a peer delta can never start an aggregate (Go
/// `UpdatePeers`: "no netmap is cached to apply an update").
///
/// The self node's log-upload bearer token (capability version 151) is removed from every frame
/// before it is folded in, so no aggregate, and no frame made from one, holds it.
#[derive(Debug, Clone)]
pub struct NetmapAggregate {
    /// The map session the aggregate holds, when control named one.
    session: Option<String>,
    /// The next frame is the first of a poll ([`begin_stream`](Self::begin_stream)).
    stream_start: bool,
    /// The next non-keep-alive frame starts a new session.
    reset_pending: bool,

    node: Option<SelfNode>,
    peers: BTreeMap<NodeId, Peer>,
    /// Every profile control sent this session; [`to_frame`](Self::to_frame) emits the netmap's.
    user_profiles: BTreeMap<UserId, Box<RawValue>>,
    derp_map: Option<Box<RawValue>>,
    dns_config: Option<Box<RawValue>>,
    ssh_policy: Option<Box<RawValue>>,
    tka_info: Option<Box<RawValue>>,
    /// The named packet filters (`PacketFilter` is the one named `base`). `None` until a frame
    /// states a filter at all.
    packet_filters: Option<BTreeMap<String, Box<RawValue>>>,
    domain: String,
    domain_audit_log_id: String,
    collect_services: Option<bool>,
    health: Option<Box<RawValue>>,
    display_messages: BTreeMap<String, Box<RawValue>>,
}

impl Default for NetmapAggregate {
    fn default() -> Self {
        Self::new()
    }
}

/// The parts of a frame the fold reads as raw JSON. Member names are matched exactly, as the
/// frame decoder matches them, and a member `null` reads as absent.
#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawFrame<'a> {
    #[serde(borrow, default)]
    node: Option<&'a RawValue>,
    #[serde(borrow, default, rename = "DERPMap")]
    derp_map: Option<&'a RawValue>,
    #[serde(borrow, default)]
    peers: Option<Vec<&'a RawValue>>,
    #[serde(borrow, default)]
    peers_changed: Option<Vec<&'a RawValue>>,
    #[serde(borrow, default)]
    peers_changed_patch: Option<Vec<&'a RawValue>>,
    #[serde(borrow, default)]
    user_profiles: Option<Vec<&'a RawValue>>,
    #[serde(borrow, default, rename = "DNSConfig")]
    dns_config: Option<&'a RawValue>,
    #[serde(borrow, default, rename = "SSHPolicy")]
    ssh_policy: Option<&'a RawValue>,
    #[serde(borrow, default, rename = "TKAInfo")]
    tka_info: Option<&'a RawValue>,
    #[serde(borrow, default)]
    packet_filter: Option<&'a RawValue>,
    #[serde(borrow, default)]
    packet_filters: Option<BTreeMap<String, &'a RawValue>>,
    #[serde(borrow, default)]
    health: Option<&'a RawValue>,
    #[serde(borrow, default)]
    display_messages: Option<BTreeMap<String, &'a RawValue>>,
}

/// `PeersChangedPatch` field → the `Node` field it replaces, and whether the decoded patch carries
/// it. Which values count as carried is [`PeerChange`](crate::PeerChange)'s decision, so the
/// wire-level patch below and [`PeerChange::apply_to`](crate::PeerChange::apply_to) cannot disagree
/// on it.
fn patch_fields(pc: &crate::PeerChange) -> [(&'static str, &'static str, bool); 10] {
    [
        ("DERPRegion", "HomeDERP", pc.derp_region.is_some()),
        ("Cap", "Cap", pc.cap.is_some()),
        ("Endpoints", "Endpoints", pc.underlay_addresses.is_some()),
        ("Key", "Key", pc.node_key.is_some()),
        ("DiscoKey", "DiscoKey", pc.disco_key.is_some()),
        ("Online", "Online", pc.online.is_some()),
        ("LastSeen", "LastSeen", pc.last_seen.is_some()),
        ("KeyExpiry", "KeyExpiry", pc.node_key_expiry.is_some()),
        ("KeySignature", "KeySignature", pc.key_signature.is_some()),
        ("CapMap", "CapMap", pc.cap_map.is_some()),
    ]
}

impl NetmapAggregate {
    /// An empty aggregate, waiting for the first frame of a session.
    pub fn new() -> Self {
        Self {
            session: None,
            stream_start: true,
            reset_pending: true,
            node: None,
            peers: BTreeMap::new(),
            user_profiles: BTreeMap::new(),
            derp_map: None,
            dns_config: None,
            ssh_policy: None,
            tka_info: None,
            packet_filters: None,
            domain: String::new(),
            domain_audit_log_id: String::new(),
            collect_services: None,
            health: None,
            display_messages: BTreeMap::new(),
        }
    }

    /// An aggregate holding the netmap in `frame`, a self-contained `MapResponse` such as
    /// [`to_frame`](Self::to_frame) produces (Go `Cache.Load`).
    ///
    /// [`NetmapAggregateError::NoSelfNode`] when the frame has no self node (Go `ErrCacheNotAvailable`):
    /// everything else may be missing, but not that.
    pub fn from_frame(frame: &[u8], now: DateTime<Utc>) -> Result<Self, NetmapAggregateError> {
        let mut aggregate = Self::new();
        aggregate.apply(frame, now)?;
        if aggregate.node.is_none() {
            return Err(NetmapAggregateError::NoSelfNode);
        }
        Ok(aggregate)
    }

    /// Mark the start of a new map poll. Its first frame starts the aggregate afresh, unless it
    /// carries the `MapSessionHandle` of the session the aggregate holds (control resumed it).
    pub fn begin_stream(&mut self) {
        self.stream_start = true;
    }

    /// Forget everything (Go `Cache.Clear`).
    pub fn clear(&mut self) {
        *self = Self::new();
    }

    /// Whether the aggregate holds a self node, i.e. whether it is a netmap at all.
    pub fn has_self_node(&self) -> bool {
        self.node.is_some()
    }

    /// The control ids of the peers in the netmap, ascending.
    pub fn peer_ids(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.peers.keys().copied()
    }

    /// Fold one decompressed map-poll frame into the aggregate. `now` is the time a
    /// `PeerSeenChange: true` records as the peer's `LastSeen` (Go `clock.Now()`).
    ///
    /// The frame is checked whole before anything changes: one that does not decode as a
    /// `MapResponse`, or that would leave the aggregate without a self node, is an error and the
    /// aggregate is exactly as it was.
    pub fn apply(
        &mut self,
        frame: &[u8],
        now: DateTime<Utc>,
    ) -> Result<FoldOutcome, NetmapAggregateError> {
        let stripped = strip_log_upload_auth(frame)?;
        let frame = stripped.as_deref().unwrap_or(frame);
        let typed: MapResponse = serde_json::from_slice(frame)?;
        let raw: RawFrame = serde_json::from_slice(frame)?;

        // Which session this frame belongs to. Decided by the first frame of a poll, keep-alive or
        // not, since that is the one control puts the session handle on.
        let mut session = self.session.clone();
        let mut reset = self.reset_pending;
        if self.stream_start {
            let handle = typed.map_session_handle;
            let resumed = !handle.is_empty() && session.as_deref() == Some(handle);
            reset = !resumed;
            if !handle.is_empty() {
                session = Some(handle.to_string());
            }
        }

        if typed.keep_alive.unwrap_or(false) {
            self.session = session;
            self.stream_start = false;
            self.reset_pending = reset;
            return Ok(FoldOutcome::KeepAlive);
        }

        if raw.node.is_none() && (reset || self.node.is_none()) {
            return Err(NetmapAggregateError::NoSelfNode);
        }

        // Build the new state aside, so a malformed member found below changes nothing either.
        let mut next = if reset { Self::new() } else { self.clone() };
        next.fold(&typed, &raw, now)?;
        next.session = session;
        next.stream_start = false;
        next.reset_pending = false;
        *self = next;

        Ok(if reset {
            FoldOutcome::NewSession
        } else {
            FoldOutcome::Update
        })
    }

    /// Go `updateStateFromResponse`, in its order.
    fn fold(
        &mut self,
        typed: &MapResponse<'_>,
        raw: &RawFrame<'_>,
        now: DateTime<Utc>,
    ) -> Result<(), NetmapAggregateError> {
        self.fold_peers(typed, raw, now)?;

        if let (Some(node), Some(raw_node)) = (typed.node.as_ref(), raw.node) {
            self.node = Some(SelfNode {
                raw: raw_node.to_owned(),
                user: node.user,
            });
        }

        // Go keeps every profile of the session (`lastUserProfile`) and puts the netmap's users'
        // into the netmap (`addUserProfile`); `to_frame` does the second half.
        for (profile, raw_profile) in typed
            .user_profiles
            .iter()
            .zip(raw.user_profiles.iter().flatten())
        {
            self.user_profiles
                .insert(profile.id, (*raw_profile).to_owned());
        }

        if let Some(derp_map) = raw.derp_map {
            self.derp_map = Some(merge_derp_map(self.derp_map.as_deref(), derp_map)?);
        }

        self.fold_packet_filters(raw);

        if let Some(dns) = raw.dns_config {
            self.dns_config = Some(dns.to_owned());
        }
        if let Some(ssh) = raw.ssh_policy {
            self.ssh_policy = Some(ssh.to_owned());
        }
        if let Some(collect) = typed.collect_services {
            self.collect_services = Some(collect);
        }
        if !typed.domain.is_empty() {
            self.domain = typed.domain.to_string();
        }
        if let Some(id) = typed
            .domain_data_plane_audit_log_id
            .filter(|id| !id.is_empty())
        {
            self.domain_audit_log_id = id.to_string();
        }
        if let Some(health) = raw.health {
            self.health = Some(health.to_owned());
        }
        if let Some(messages) = &raw.display_messages {
            if messages.get("*").is_some_and(|v| is_null(v)) {
                self.display_messages.clear();
            }
            for (id, message) in messages {
                if id == "*" {
                    continue;
                }
                if is_null(message) {
                    self.display_messages.remove(id);
                } else {
                    self.display_messages
                        .insert(id.clone(), (*message).to_owned());
                }
            }
        }
        if let Some(tka) = raw.tka_info {
            self.tka_info = Some(tka.to_owned());
        }
        Ok(())
    }

    /// Go `updatePeersStateFromResponse`.
    fn fold_peers(
        &mut self,
        typed: &MapResponse<'_>,
        raw: &RawFrame<'_>,
        now: DateTime<Utc>,
    ) -> Result<(), NetmapAggregateError> {
        let peer = |node: &ts_control_serde::Node<'_>, raw: &RawValue| Peer {
            raw: raw.to_owned(),
            user: node.user,
            sharer: node.sharer,
        };

        if let Some(peers) = typed.peers.as_ref().filter(|p| !p.is_empty()) {
            // "Peers precludes all other delta operations so just return."
            self.peers = peers
                .iter()
                .zip(raw.peers.iter().flatten())
                .map(|(node, raw)| (node.id, peer(node, raw)))
                .collect();
            return Ok(());
        }

        for id in typed.peers_removed.iter().flatten() {
            self.peers.remove(id);
        }
        for (node, raw) in typed
            .peers_changed
            .iter()
            .flatten()
            .zip(raw.peers_changed.iter().flatten())
        {
            self.peers.insert(node.id, peer(node, raw));
        }

        for (id, seen) in &typed.peer_seen_change {
            if let Some(peer) = self.peers.get_mut(id) {
                let last_seen = if *seen {
                    Some(serde_json::value::to_raw_value(&now)?)
                } else {
                    None
                };
                peer.raw = set_members(&peer.raw, [("LastSeen", last_seen)])?;
            }
        }
        for (id, online) in &typed.online_change {
            if let Some(peer) = self.peers.get_mut(id) {
                let online = serde_json::value::to_raw_value(online)?;
                peer.raw = set_members(&peer.raw, [("Online", Some(online))])?;
            }
        }

        for (patch, raw_patch) in typed
            .peers_changed_patch
            .iter()
            .zip(raw.peers_changed_patch.iter().flatten())
        {
            let Some(patch) = patch else { continue };
            // A patch never creates a node.
            let Some(peer) = self.peers.get_mut(&patch.node_id) else {
                continue;
            };
            let Some(patch_members) = raw_object(raw_patch)? else {
                continue;
            };
            let carried = patch_fields(&crate::PeerChange::from(patch));
            let updates = carried
                .into_iter()
                .filter(|(_, _, carried)| *carried)
                .filter_map(|(from, to, _)| {
                    member(&patch_members, from).map(|value| (to, Some(value.to_owned())))
                });
            peer.raw = set_members(&peer.raw, updates)?;
        }
        Ok(())
    }

    /// Go's named packet filters (`map.go:447-479`): `PacketFilter` is the filter named `base`,
    /// and `PacketFilters` patches the set, `"*": null` clearing it first.
    fn fold_packet_filters(&mut self, raw: &RawFrame<'_>) {
        if raw.packet_filter.is_none() && raw.packet_filters.is_none() {
            return;
        }
        let filters = self.packet_filters.get_or_insert_with(BTreeMap::new);
        if let Some(rules) = raw.packet_filter {
            filters.insert(
                ts_packetfilter::DEFAULT_RULESET_NAME.to_string(),
                rules.to_owned(),
            );
        }
        if let Some(named) = &raw.packet_filters {
            if named.get("*").is_some_and(|v| is_null(v)) {
                filters.clear();
            }
            for (name, rules) in named {
                if name == "*" {
                    continue;
                }
                if is_null(rules) {
                    filters.remove(name);
                } else {
                    filters.insert(name.clone(), (*rules).to_owned());
                }
            }
        }
    }

    /// The netmap as one self-contained `MapResponse`: the frame a cold start replays (Go
    /// `Cache.Store`). Peers are in ascending id order, and the user profiles are those of the self
    /// node's user and the peers' users and sharers (Go `netmap()`).
    ///
    /// The named packet filters are emitted as `PacketFilters` led by `"*": null`, so a replay
    /// installs exactly this set; an aggregate that never saw a filter emits none.
    ///
    /// [`NetmapAggregateError::NoSelfNode`] for an aggregate without a self node.
    pub fn to_frame(&self) -> Result<Vec<u8>, NetmapAggregateError> {
        let node = self.node.as_ref().ok_or(NetmapAggregateError::NoSelfNode)?;

        let mut members: Vec<(String, Cow<'_, RawValue>)> = Vec::new();
        let mut push = |name: &str, value| members.push((name.to_string(), value));

        push("Node", borrowed(&node.raw));
        if let Some(derp_map) = &self.derp_map {
            push("DERPMap", borrowed(derp_map));
        }
        if !self.peers.is_empty() {
            let peers: Vec<&RawValue> = self.peers.values().map(|p| &*p.raw).collect();
            push(
                "Peers",
                Cow::Owned(serde_json::value::to_raw_value(&peers)?),
            );
        }
        let users: BTreeSet<UserId> = core::iter::once(node.user)
            .chain(self.peers.values().flat_map(|p| [p.user, p.sharer]))
            .filter(|id| *id != 0)
            .collect();
        let profiles: Vec<&RawValue> = users
            .iter()
            .filter_map(|id| self.user_profiles.get(id).map(|p| &**p))
            .collect();
        if !profiles.is_empty() {
            push(
                "UserProfiles",
                Cow::Owned(serde_json::value::to_raw_value(&profiles)?),
            );
        }
        if let Some(dns) = &self.dns_config {
            push("DNSConfig", borrowed(dns));
        }
        if let Some(filters) = &self.packet_filters {
            let null = RawValue::NULL;
            let named: Vec<(String, Cow<'_, RawValue>)> =
                core::iter::once(("*".to_string(), Cow::Borrowed(null)))
                    .chain(
                        filters
                            .iter()
                            .map(|(name, rules)| (name.clone(), borrowed(rules))),
                    )
                    .collect();
            push(
                "PacketFilters",
                Cow::Owned(serde_json::value::to_raw_value(&RawObject(named))?),
            );
        }
        if let Some(ssh) = &self.ssh_policy {
            push("SSHPolicy", borrowed(ssh));
        }
        if let Some(tka) = &self.tka_info {
            push("TKAInfo", borrowed(tka));
        }
        if !self.domain.is_empty() {
            push(
                "Domain",
                Cow::Owned(serde_json::value::to_raw_value(&self.domain)?),
            );
        }
        if !self.domain_audit_log_id.is_empty() {
            push(
                "DomainDataPlaneAuditLogID",
                Cow::Owned(serde_json::value::to_raw_value(&self.domain_audit_log_id)?),
            );
        }
        if let Some(collect) = self.collect_services {
            push(
                "CollectServices",
                Cow::Owned(serde_json::value::to_raw_value(&collect)?),
            );
        }
        if let Some(health) = &self.health {
            push("Health", borrowed(health));
        }
        if !self.display_messages.is_empty() {
            let messages: Vec<(String, Cow<'_, RawValue>)> = self
                .display_messages
                .iter()
                .map(|(id, message)| (id.clone(), borrowed(message)))
                .collect();
            push(
                "DisplayMessages",
                Cow::Owned(serde_json::value::to_raw_value(&RawObject(messages))?),
            );
        }

        Ok(serde_json::to_vec(&RawObject(members))?)
    }
}

/// `raw`, borrowed into a frame being built.
fn borrowed(raw: &RawValue) -> Cow<'_, RawValue> {
    Cow::Borrowed(raw)
}

/// The member of `object` named exactly `name`, unless it is absent or `null` (Go's `nil`).
fn present<'a>(object: &'a RawObject<'_>, name: &str) -> Option<&'a RawValue> {
    member(object, name).filter(|v| !is_null(v))
}

/// Whether `raw` is the JSON `null`.
fn is_null(raw: &RawValue) -> bool {
    raw.get().trim() == "null"
}

/// The first member of `object` named exactly `name`, if any.
fn member<'a>(object: &'a RawObject<'_>, name: &str) -> Option<&'a RawValue> {
    object
        .0
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| &**value)
}

/// `object` (a JSON object) with each named member replaced by the given value, added if it was not
/// there, or removed when the value is `None`. Every other member keeps its exact text.
fn set_members(
    object: &RawValue,
    updates: impl IntoIterator<Item = (&'static str, Option<Box<RawValue>>)>,
) -> Result<Box<RawValue>, NetmapAggregateError> {
    let Some(mut members) = raw_object(object)? else {
        return Ok(object.to_owned());
    };
    for (name, value) in updates {
        let mut value = value.map(Cow::Owned);
        let mut kept = false;
        members.0.retain_mut(|(key, slot)| {
            if key != name {
                return true;
            }
            if kept {
                return false;
            }
            match value.take() {
                Some(v) => {
                    *slot = v;
                    kept = true;
                    true
                }
                None => false,
            }
        });
        if let Some(value) = value {
            members.0.push((name.to_string(), value));
        }
    }
    Ok(serde_json::value::to_raw_value(&members)?)
}

/// Go's DERP-map fold (`map.go:389-445`): drop `null` regions; a `null` `Regions` keeps the old
/// regions and `OmitDefaultRegions`; a `null` `HomeParams` keeps the old one, and a `null`
/// `RegionScore` inside a new one keeps the old score.
fn merge_derp_map(
    old: Option<&RawValue>,
    new: &RawValue,
) -> Result<Box<RawValue>, NetmapAggregateError> {
    let Some(new_members) = raw_object(new)? else {
        return Ok(new.to_owned());
    };
    let mut updates: Vec<(&'static str, Option<Box<RawValue>>)> = Vec::new();

    if let Some(regions) = present(&new_members, "Regions")
        && let Some(mut regions) = raw_object(regions)?
    {
        regions.0.retain(|(_, region)| !is_null(region));
        updates.push(("Regions", Some(serde_json::value::to_raw_value(&regions)?)));
    }

    if let Some(old) = old
        && let Some(old_members) = raw_object(old)?
    {
        if present(&new_members, "Regions").is_none() {
            updates.push((
                "Regions",
                present(&old_members, "Regions").map(ToOwned::to_owned),
            ));
            updates.push((
                "OmitDefaultRegions",
                member(&old_members, "OmitDefaultRegions").map(ToOwned::to_owned),
            ));
        }
        match present(&new_members, "HomeParams") {
            None => {
                updates.push((
                    "HomeParams",
                    present(&old_members, "HomeParams").map(ToOwned::to_owned),
                ));
            }
            Some(home) => {
                if let Some(old_home) = present(&old_members, "HomeParams")
                    && let Some(old_home) = raw_object(old_home)?
                    && let Some(new_home) = raw_object(home)?
                    && present(&new_home, "RegionScore").is_none()
                    && let Some(score) = present(&old_home, "RegionScore")
                {
                    updates.push((
                        "HomeParams",
                        Some(set_members(
                            home,
                            [("RegionScore", Some(score.to_owned()))],
                        )?),
                    ));
                }
            }
        }
    }

    set_members(new, updates)
}

#[cfg(test)]
pub(super) mod tests {
    //! Go's `ipn/ipnlocal/netmapcache/netmapcache_test.go` (v1.106.0), case for case where the
    //! aggregate has the behaviour it tests, then the fold rules of `control/controlclient/map.go`
    //! the cache's input depends on.

    use super::{super::map_stream::state_update_from_frame, *};

    /// The time a `PeerSeenChange: true` records in these tests.
    pub(in super::super) fn t0() -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000, 0).unwrap()
    }

    const NODE_KEY: &str =
        "nodekey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const OTHER_NODE_KEY: &str =
        "nodekey:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const DISCO_KEY: &str =
        "discokey:1111111111111111111111111111111111111111111111111111111111111111";
    const AUM_HASH: &str = "APPLEPEARPLUMCHERRYAPPLEPEARPLUMCHERRYAPPLEPEARPLUMA";

    /// Go's `testNode1`, owned by user 12345 so the netmap carries that profile.
    const TEST_NODE_1: &str = r#"{"ID": 99001, "StableID": "n99001FAKE", "Name": "test1.example.com.",
        "User": 12345, "Addresses": ["100.64.0.11/32"]}"#;
    /// Go's `testNode2`, owned by user 67890.
    const TEST_NODE_2: &str = r#"{"ID": 99002, "StableID": "n99002FAKE", "Name": "test2.example.com.",
        "User": 67890, "Addresses": ["100.64.0.12/32"]}"#;

    /// The top-level members a full aggregate emits: Go's `checkFieldCoverage` list. The fixture
    /// must make every one of them non-empty, so a member added to the aggregate without a test
    /// value fails [`round_trip_matches_go`].
    const CACHED_MEMBERS: &[&str] = &[
        "Node",
        "DERPMap",
        "Peers",
        "UserProfiles",
        "DNSConfig",
        "PacketFilters",
        "SSHPolicy",
        "TKAInfo",
        "Domain",
        "DomainDataPlaneAuditLogID",
        "CollectServices",
        "Health",
        "DisplayMessages",
    ];

    /// Go's `testMap`, as control's opening netmap: a non-empty value for every member the
    /// aggregate keeps, plus session fields it must drop.
    pub(in super::super) fn test_map() -> String {
        format!(
            r#"{{
                "MapSessionHandle": "sess-1",
                "Seq": 1,
                "PingRequest": {{"URL": "https://control.example/ping/abc", "URLIsNoise": false, "Types": "disco"}},
                "Node": {{
                    "ID": 12345, "StableID": "n12345FAKE", "User": 30337, "Name": "test.example.com.",
                    "Key": "{NODE_KEY}", "Addresses": ["100.64.0.1/32"],
                    "Capabilities": ["cap1"], "CapMap": {{"cap2": null}}
                }},
                "Peers": [{TEST_NODE_1}, {TEST_NODE_2}],
                "UserProfiles": [
                    {{"ID": 12345, "LoginName": "me@example.com", "DisplayName": "me"}},
                    {{"ID": 67890, "LoginName": "you@example.com", "DisplayName": "you"}}
                ],
                "DERPMap": {{
                    "HomeParams": {{"RegionScore": {{"10": 0.31, "20": 0.141, "30": 0.592}}}},
                    "OmitDefaultRegions": true,
                    "Regions": {{"10": {{"RegionID": 10, "RegionCode": "tst", "RegionName": "Test", "Nodes": []}}}}
                }},
                "DNSConfig": {{"Domains": ["example1.com", "example2.ac.uk"]}},
                "PacketFilter": [{{
                    "SrcIPs": ["192.168.0.0/16"],
                    "DstPorts": [{{"IP": "*", "Ports": {{"First": 2000, "Last": 9999}}}}],
                    "IPProto": [1, 6, 17]
                }}],
                "SSHPolicy": {{"rules": [{{
                    "principals": [{{"any": true}}],
                    "sshUsers": {{"amelie": "ubuntu"}},
                    "action": {{"message": "hello", "accept": true}},
                    "acceptEnv": ["MAGIC_SSH_*"]
                }}]}},
                "TKAInfo": {{"Head": "{AUM_HASH}"}},
                "Domain": "example.com",
                "DomainDataPlaneAuditLogID": "0f1e2d3c4b5a67890f1e2d3c4b5a67890f1e2d3c4b5a67890f1e2d3c4b5a6789",
                "CollectServices": true,
                "Health": ["the coordination server sees a problem"],
                "DisplayMessages": {{
                    "test-message-1": {{"Title": "hello", "Text": "this is your wakeup call"}},
                    "test-message-2": {{"Title": "goodbye", "Text": "good night", "ImpactsConnectivity": true}}
                }}
            }}"#
        )
    }

    /// An aggregate of `frames`, in order, each of which must fold.
    fn aggregate(frames: &[&str]) -> NetmapAggregate {
        let mut aggregate = NetmapAggregate::new();
        for frame in frames {
            aggregate
                .apply(frame.as_bytes(), t0())
                .unwrap_or_else(|e| panic!("frame must fold: {e}\n{frame}"));
        }
        aggregate
    }

    fn frame_of(aggregate: &NetmapAggregate) -> Vec<u8> {
        aggregate.to_frame().expect("the aggregate has a self node")
    }

    /// A frame's top-level member names, in order.
    fn members(frame: &[u8]) -> Vec<String> {
        let object: RawObject = serde_json::from_slice(frame).unwrap();
        object.0.into_iter().map(|(name, _)| name).collect()
    }

    /// One top-level member of a frame, as a JSON value (`Null` when absent).
    fn value(frame: &[u8], name: &str) -> serde_json::Value {
        let object: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(frame).unwrap();
        object.get(name).cloned().unwrap_or_default()
    }

    /// The aggregate's peers as the runtime gets them from a replay.
    fn peers(aggregate: &NetmapAggregate) -> Vec<crate::Node> {
        aggregate
            .peers
            .values()
            .map(|p| peer_node(&p.raw))
            .collect()
    }

    fn peer_node(raw: &RawValue) -> crate::Node {
        let wire: ts_control_serde::Node = serde_json::from_str(raw.get()).unwrap();
        crate::Node::from_peer(&wire)
    }

    fn nodes(json: &[&str]) -> Vec<crate::Node> {
        json.iter()
            .map(|j| peer_node(&RawValue::from_string(j.to_string()).unwrap()))
            .collect()
    }

    /// Go `TestRoundTrip` (`MemStore`; `FileStore` is
    /// `netmap_cache::tests::aggregate_round_trips_through_the_file_store`): with
    /// `checkFieldCoverage`, the netmap a full frame leaves comes back whole from the frame the
    /// aggregate emits, through the decoder a cold start uses.
    #[test]
    fn round_trip_matches_go() {
        let original = test_map();
        let aggregate = aggregate(&[&original]);
        let frame = frame_of(&aggregate);

        // checkFieldCoverage: every member the aggregate keeps is populated by the fixture.
        assert_eq!(members(&frame), CACHED_MEMBERS);

        // Load: a fresh aggregate from the emitted frame emits the same frame.
        let loaded = NetmapAggregate::from_frame(&frame, t0()).expect("loads");
        assert_eq!(frame_of(&loaded), frame);

        // And it decodes to the netmap the original frame decoded to.
        let want = state_update_from_frame(original.as_bytes()).unwrap();
        let got = state_update_from_frame(&frame).unwrap();
        for (what, want, got) in [
            (
                "node",
                format!("{:?}", want.node),
                format!("{:?}", got.node),
            ),
            (
                "derp",
                format!("{:?}", want.derp),
                format!("{:?}", got.derp),
            ),
            (
                "peers",
                format!("{:?}", want.peer_update),
                format!("{:?}", got.peer_update),
            ),
            (
                "profiles",
                format!("{:?}", want.user_profiles),
                format!("{:?}", got.user_profiles),
            ),
            (
                "dns",
                format!("{:?}", want.dns_config),
                format!("{:?}", got.dns_config),
            ),
            (
                "ssh",
                format!("{:?}", want.ssh_policy),
                format!("{:?}", got.ssh_policy),
            ),
            ("tka", format!("{:?}", want.tka), format!("{:?}", got.tka)),
            (
                "cap grants",
                format!("{:?}", want.cap_grants),
                format!("{:?}", got.cap_grants),
            ),
        ] {
            assert_eq!(got, want, "{what} differs after the round trip");
        }
        let (want_base, want_named) = want.packetfilter.unwrap();
        let (got_base, got_named) = got.packetfilter.unwrap();
        assert!(want_named.is_empty() && got_base.is_none());
        assert_eq!(
            format!("{:?}", got_named.get(ts_packetfilter::DEFAULT_RULESET_NAME)),
            format!("{:?}", Some(want_base)),
        );
        assert!(
            ts_packetfilter_state::should_clear_storage(&got_named),
            "a replay installs exactly the aggregate's filters"
        );

        // The session fields are not part of the netmap.
        assert_eq!(got.session_handle, None);
        assert!(got.ping.is_none());
    }

    /// Go `TestRoundTrip/Twice`: folding the same netmap twice changes nothing.
    #[test]
    fn round_trip_twice_matches_go() {
        let once = aggregate(&[&test_map()]);
        let mut twice = once.clone();
        twice.apply(test_map().as_bytes(), t0()).unwrap();
        assert_eq!(frame_of(&twice), frame_of(&once));
    }

    /// Go `TestInvalidCache/Empty` and `TestPartial/Empty`: an empty aggregate has no netmap, and
    /// neither has a frame without a self node.
    #[test]
    fn empty_is_not_available_matches_go() {
        assert_eq!(
            NetmapAggregate::new().to_frame(),
            Err(NetmapAggregateError::NoSelfNode)
        );
        assert_eq!(
            NetmapAggregate::from_frame(b"{}", t0()).map(|_| ()),
            Err(NetmapAggregateError::NoSelfNode)
        );
    }

    /// Go `TestInvalidCache/Incomplete`: a stored netmap without its self node does not load.
    #[test]
    fn incomplete_is_not_available_matches_go() {
        let frame = frame_of(&aggregate(&[&test_map()]));
        let mut object: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&frame).unwrap();
        assert!(object.remove("Node").is_some());
        let without_self = serde_json::to_vec(&object).unwrap();
        assert_eq!(
            NetmapAggregate::from_frame(&without_self, t0()).map(|_| ()),
            Err(NetmapAggregateError::NoSelfNode)
        );
    }

    /// Go `TestUpdateSelfOnly`: a frame with a new self node and DNS config replaces those and
    /// keeps the peers and profiles it does not mention, and every other part of the netmap.
    #[test]
    fn update_self_only_matches_go() {
        let mut aggregate = aggregate(&[&test_map()]);
        let before = frame_of(&aggregate);

        let new_self = format!(
            r#"{{"ID": 23456, "StableID": "n23456FAKE", "User": 8675309, "Name": "alt.example.com.",
                "Key": "{NODE_KEY}", "HomeDERP": 6174, "Addresses": ["100.64.0.1/32"],
                "Capabilities": ["cap1", "cap3"]}}"#
        );
        let update = format!(
            r#"{{"Node": {new_self}, "DNSConfig": {{"Domains": ["example3.org", "example4.horse"]}}}}"#
        );
        assert_eq!(
            aggregate.apply(update.as_bytes(), t0()),
            Ok(FoldOutcome::Update)
        );
        let after = frame_of(&aggregate);

        let got = state_update_from_frame(&after).unwrap();
        let node = got.node.unwrap();
        assert_eq!(node.id, 23456);
        assert_eq!(node.user_id, 8675309);
        assert!(!node.cap_map.contains_key("cap2"));
        assert_eq!(
            value(&after, "Node")["Capabilities"],
            serde_json::json!(["cap1", "cap3"])
        );
        assert_eq!(
            value(&after, "DNSConfig"),
            serde_json::json!({"Domains": ["example3.org", "example4.horse"]})
        );

        // The same peers and profiles as before, and the rest of the netmap unchanged.
        for name in CACHED_MEMBERS {
            if !matches!(*name, "Node" | "DNSConfig") {
                assert_eq!(value(&after, name), value(&before, name), "{name} changed");
            }
        }
        assert_eq!(peers(&aggregate), nodes(&[TEST_NODE_1, TEST_NODE_2]));
    }

    /// Go `TestUpdatePeers`: a delta with no netmap to apply it to is refused and changes nothing;
    /// on a netmap it upserts and removes; and a removed peer that comes back is kept
    /// (tailscale/tailscale#20795).
    #[test]
    fn update_peers_matches_go() {
        let mod_node_1 = r#"{"ID": 99001, "StableID": "n99001FAKE", "Name": "test1altered.example.com.",
            "User": 12345, "Addresses": ["100.64.0.11/32"]}"#;
        let new_node_3 = r#"{"ID": 99003, "StableID": "n99003FAKE", "Name": "test3.example.com.",
            "Addresses": ["100.64.0.13/32"]}"#;
        let delta =
            format!(r#"{{"PeersChanged": [{mod_node_1}, {new_node_3}], "PeersRemoved": [99002]}}"#);

        let mut aggregate = NetmapAggregate::new();
        assert_eq!(
            aggregate.apply(delta.as_bytes(), t0()),
            Err(NetmapAggregateError::NoSelfNode),
            "a delta with no base netmap must be refused"
        );
        assert!(!aggregate.has_self_node() && aggregate.peer_ids().next().is_none());

        aggregate.apply(test_map().as_bytes(), t0()).unwrap();
        aggregate.apply(delta.as_bytes(), t0()).unwrap();
        assert_eq!(peers(&aggregate), nodes(&[mod_node_1, new_node_3]));
        let before = frame_of(&aggregate);
        for name in CACHED_MEMBERS {
            if !matches!(*name, "Peers" | "UserProfiles") {
                assert_eq!(
                    value(&before, name),
                    value(&frame_of(&self::aggregate(&[&test_map()])), name)
                );
            }
        }

        let readd = format!(r#"{{"PeersChanged": [{TEST_NODE_2}]}}"#);
        aggregate.apply(readd.as_bytes(), t0()).unwrap();
        assert_eq!(
            peers(&aggregate),
            nodes(&[mod_node_1, TEST_NODE_2, new_node_3]),
            "N.B. sorted by id"
        );
    }

    /// Go `TestPartial/SelfOnly`: a stored netmap that is only a self node loads, as only that.
    #[test]
    fn partial_self_only_matches_go() {
        let self_only = format!(
            r#"{{"Node": {{"ID": 24680, "StableID": "u24680FAKE", "User": 6174,
                "Name": "test.example.com.", "Key": "{NODE_KEY}", "Addresses": ["100.64.0.1/32"]}}}}"#
        );
        let loaded = NetmapAggregate::from_frame(self_only.as_bytes(), t0()).expect("loads");
        let frame = frame_of(&loaded);
        assert_eq!(members(&frame), ["Node"]);
        assert_eq!(value(&frame, "Node"), value(self_only.as_bytes(), "Node"));
        let node = state_update_from_frame(&frame).unwrap().node.unwrap();
        assert_eq!(node.node_key.to_string(), NODE_KEY);
    }

    /// Go `TestClearStore`: clearing a netmap that has peers leaves nothing.
    #[test]
    fn clear_store_matches_go() {
        let mut aggregate = aggregate(&[&test_map()]);
        assert_eq!(aggregate.peer_ids().count(), 2);
        aggregate.clear();
        assert!(!aggregate.has_self_node());
        assert_eq!(aggregate.peer_ids().count(), 0);
        assert_eq!(aggregate.to_frame(), Err(NetmapAggregateError::NoSelfNode));
        // Nothing of the old netmap survives into the next one.
        aggregate
            .apply(
                br#"{"Node": {"ID": 1, "Addresses": ["100.64.0.1/32"]}}"#,
                t0(),
            )
            .unwrap();
        assert_eq!(members(&frame_of(&aggregate)), ["Node"]);
    }

    /// `map.go` `updatePeersStateFromResponse`: "Peers precludes all other delta operations", so
    /// a frame with a full peer list ignores its other peer fields.
    #[test]
    fn a_full_peer_list_ignores_the_frames_peer_deltas() {
        let frame = format!(
            r#"{{"Peers": [{TEST_NODE_1}], "PeersRemoved": [99001],
                "PeersChanged": [{TEST_NODE_2}], "OnlineChange": {{"99001": true}},
                "PeersChangedPatch": [{{"NodeID": 99001, "DERPRegion": 9}}]}}"#
        );
        let aggregate = aggregate(&[&test_map(), &frame]);
        assert_eq!(peers(&aggregate), nodes(&[TEST_NODE_1]));
    }

    /// Within a delta, removals come first and upserts after them (`map.go:584-603`), so a peer
    /// both removed and changed in one frame stays.
    #[test]
    fn a_peer_removed_and_changed_in_one_frame_is_kept() {
        let frame = format!(r#"{{"PeersRemoved": [99002], "PeersChanged": [{TEST_NODE_2}]}}"#);
        let aggregate = aggregate(&[&test_map(), &frame]);
        assert_eq!(peers(&aggregate), nodes(&[TEST_NODE_1, TEST_NODE_2]));
    }

    /// `OnlineChange` sets `Online` and `PeerSeenChange` sets `LastSeen` to now (`true`) or none
    /// (`false`), on known peers only.
    #[test]
    fn online_and_seen_changes_fold_like_go() {
        let frame = r#"{"OnlineChange": {"99001": true, "99002": false, "5": true},
            "PeerSeenChange": {"99001": true, "99002": false, "5": true}}"#;
        let seen_before =
            r#"{"PeersChangedPatch": [{"NodeID": 99002, "LastSeen": "2020-01-01T00:00:00Z"}]}"#;
        let aggregate = aggregate(&[&test_map(), seen_before, frame]);
        let got = peers(&aggregate);
        assert_eq!(got.len(), 2, "an unknown id never creates a peer");
        assert_eq!((got[0].online, got[0].last_seen), (Some(true), Some(t0())));
        assert_eq!((got[1].online, got[1].last_seen), (Some(false), None));
    }

    /// A base peer carrying every field a patch can change.
    const PATCH_BASE: &str = r#"{"ID": 7, "StableID": "n7", "Name": "seven.example.com.",
        "Addresses": ["100.64.0.7/32"],
        "Key": "nodekey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "KeySignature": "AQID",
        "DiscoKey": "discokey:2222222222222222222222222222222222222222222222222222222222222222",
        "Endpoints": ["192.0.2.1:41641"], "HomeDERP": 3, "Cap": 100,
        "CapMap": {"a": null}, "Online": false, "LastSeen": "2020-01-01T00:00:00Z",
        "KeyExpiry": "2030-01-01T00:00:00Z"}"#;

    /// The wire-level patch leaves the node [`PeerChange::apply_to`](crate::PeerChange::apply_to)
    /// leaves, field by field, including Go's no-change values (a zero `DERPRegion` or `Cap`, a
    /// `null` field) and its replacing empties (`[]`, `{}`). This is what keeps one set of patch
    /// rules for the peer tracker and the aggregate.
    #[test]
    fn patches_fold_exactly_as_peer_change_apply_to() {
        let cases: &[(&str, bool)] = &[
            (r#""DERPRegion": 9"#, true),
            (r#""DERPRegion": 0"#, false),
            (r#""Cap": 152"#, true),
            (r#""Cap": 0"#, false),
            (r#""Cap": null"#, false),
            (r#""CapMap": {"b": null}"#, true),
            (r#""CapMap": {}"#, true),
            (r#""CapMap": null"#, false),
            (
                r#""Endpoints": ["192.0.2.9:41641", "[2001:db8::1]:41641"]"#,
                true,
            ),
            (r#""Endpoints": []"#, true),
            (r#""Endpoints": null"#, false),
            (&*format!(r#""Key": "{OTHER_NODE_KEY}""#), true),
            (r#""KeySignature": "BAUG""#, true),
            (&*format!(r#""DiscoKey": "{DISCO_KEY}""#), true),
            (r#""Online": true"#, true),
            (r#""Online": null"#, false),
            (r#""LastSeen": "2026-01-02T03:04:05Z""#, true),
            (r#""KeyExpiry": "2031-01-01T00:00:00Z""#, true),
            (
                &*format!(
                    r#""DERPRegion": 4, "Cap": 151, "CapMap": {{}}, "Endpoints": [],
                    "Key": "{OTHER_NODE_KEY}", "KeySignature": "BAUG", "DiscoKey": "{DISCO_KEY}",
                    "Online": true, "LastSeen": "2026-01-02T03:04:05Z",
                    "KeyExpiry": "2031-01-01T00:00:00Z""#
                ),
                true,
            ),
        ];
        let start = format!(
            r#"{{"Node": {{"ID": 1, "Addresses": ["100.64.0.1/32"]}}, "Peers": [{PATCH_BASE}]}}"#
        );
        let base = nodes(&[PATCH_BASE]).remove(0);
        for (fields, changes) in cases {
            let patch_json = format!(r#"{{"NodeID": 7, {fields}}}"#);
            let frame = format!(r#"{{"PeersChangedPatch": [{patch_json}]}}"#);
            let got = peers(&aggregate(&[&start, &frame])).remove(0);

            let wire: ts_control_serde::PeerChange = serde_json::from_str(&patch_json).unwrap();
            let mut want = base.clone();
            crate::PeerChange::from(&wire).apply_to(&mut want);

            assert_eq!(got, want, "patch {fields}");
            assert_eq!(
                got != base,
                *changes,
                "patch {fields} changes the peer: {changes}"
            );
        }
    }

    /// A patch, a `null` patch entry and the liveness maps never create a peer.
    #[test]
    fn a_patch_never_creates_a_peer() {
        let frame = r#"{"PeersChangedPatch": [null, {"NodeID": 5, "DERPRegion": 9}]}"#;
        let aggregate = aggregate(&[&test_map(), frame]);
        assert_eq!(aggregate.peer_ids().collect::<Vec<_>>(), [99001, 99002]);
    }

    /// Absent and `null` change nothing, for every part of the netmap.
    #[test]
    fn absent_and_null_change_nothing() {
        let before = frame_of(&aggregate(&[&test_map()]));
        for frame in [
            "{}",
            r#"{"Node": null, "DERPMap": null, "Peers": null, "PeersChanged": null,
                "PeersRemoved": null, "PeersChangedPatch": null, "UserProfiles": null,
                "DNSConfig": null, "PacketFilter": null, "PacketFilters": null, "SSHPolicy": null,
                "TKAInfo": null, "Domain": "", "DomainDataPlaneAuditLogID": "",
                "CollectServices": null, "Health": null, "DisplayMessages": null,
                "OnlineChange": null, "PeerSeenChange": null}"#,
            // Empty is not absent, but for these Go reads empty as no change too.
            r#"{"Peers": [], "PeersChanged": [], "PeersRemoved": [], "PeersChangedPatch": [],
                "UserProfiles": [], "DisplayMessages": {}, "PacketFilters": {}}"#,
            // A keep-alive changes nothing, whatever else it carries.
            r#"{"KeepAlive": true, "Peers": [{"ID": 3, "Addresses": ["100.64.0.3/32"]}], "DNSConfig": {}}"#,
        ] {
            let after = frame_of(&aggregate(&[&test_map(), frame]));
            assert_eq!(
                String::from_utf8(after).unwrap(),
                String::from_utf8(before.clone()).unwrap(),
                "{frame}"
            );
        }
    }

    /// An empty value replaces where Go's does: an empty DNS config, SSH policy, TKA info, base
    /// filter or health list.
    #[test]
    fn empty_values_replace_like_go() {
        let frame = r#"{"DNSConfig": {}, "SSHPolicy": {"rules": []}, "TKAInfo": {"Disabled": true},
            "PacketFilter": [], "Health": [], "CollectServices": false, "Domain": "other.example",
            "DomainDataPlaneAuditLogID": "abc"}"#;
        let after = frame_of(&aggregate(&[&test_map(), frame]));
        assert_eq!(value(&after, "DNSConfig"), serde_json::json!({}));
        assert_eq!(value(&after, "SSHPolicy"), serde_json::json!({"rules": []}));
        assert_eq!(
            value(&after, "TKAInfo"),
            serde_json::json!({"Disabled": true})
        );
        assert_eq!(
            value(&after, "PacketFilters"),
            serde_json::json!({"*": null, "base": []})
        );
        assert_eq!(value(&after, "Health"), serde_json::json!([]));
        assert_eq!(value(&after, "CollectServices"), serde_json::json!(false));
        assert_eq!(value(&after, "Domain"), serde_json::json!("other.example"));
        assert_eq!(
            value(&after, "DomainDataPlaneAuditLogID"),
            serde_json::json!("abc")
        );
        // The replay reads the disabled lock and the empty policy.
        let update = state_update_from_frame(&after).unwrap();
        assert!(!update.tka.unwrap().is_enabled());
        assert!(update.ssh_policy.is_some());
    }

    /// Go's named packet filters: a name sets, `null` removes, `"*": null` clears first, and
    /// `PacketFilter` is the filter named `base`.
    #[test]
    fn packet_filters_fold_like_go() {
        let rule = r#"[{"SrcIPs": ["192.0.2.0/24"], "DstPorts": [{"IP": "*", "Ports": {"First": 22, "Last": 22}}]}]"#;
        let filters = |frames: &[&str]| {
            let mut all = vec![test_map()];
            all.extend(frames.iter().map(|f| f.to_string()));
            let all: Vec<&str> = all.iter().map(String::as_str).collect();
            let frame = frame_of(&aggregate(&all));
            let mut names: Vec<String> = value(&frame, "PacketFilters")
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect();
            names.sort();
            names
        };
        let set_x = format!(r#"{{"PacketFilters": {{"x": {rule}}}}}"#);
        assert_eq!(filters(&[&set_x]), ["*", "base", "x"]);
        assert_eq!(
            filters(&[&set_x, r#"{"PacketFilters": {"x": null}}"#]),
            ["*", "base"]
        );
        let clear_then_y = format!(r#"{{"PacketFilters": {{"*": null, "y": {rule}}}}}"#);
        assert_eq!(filters(&[&set_x, &clear_then_y]), ["*", "y"]);
        // In one frame, `PacketFilter` is set before `"*"` clears it (Go `map.go:449-469`).
        let both = format!(r#"{{"PacketFilter": {rule}, "PacketFilters": {{"*": null}}}}"#);
        assert_eq!(filters(&[&both]), ["*"]);

        // A netmap that never stated a filter emits none.
        let no_filter = r#"{"Node": {"ID": 1, "Addresses": ["100.64.0.1/32"]}}"#;
        let frame = frame_of(&aggregate(&[no_filter]));
        assert_eq!(value(&frame, "PacketFilters"), serde_json::Value::Null);
    }

    /// Go's display messages: an id sets, `null` removes, `"*": null` clears first.
    #[test]
    fn display_messages_fold_like_go() {
        let ids = |frame: &str| {
            let frame = frame_of(&aggregate(&[&test_map(), frame]));
            value(&frame, "DisplayMessages")
                .as_object()
                .map(|m| m.keys().cloned().collect::<Vec<_>>())
                .unwrap_or_default()
        };
        assert_eq!(
            ids(r#"{"DisplayMessages": {"test-message-1": null, "m3": {"Title": "t"}}}"#),
            ["m3", "test-message-2"]
        );
        assert_eq!(
            ids(r#"{"DisplayMessages": {"*": null, "m3": {"Title": "t"}}}"#),
            ["m3"]
        );
        assert!(ids(r#"{"DisplayMessages": {"*": null}}"#).is_empty());
    }

    /// Go's DERP-map fold: a `null` `Regions` keeps the old regions and `OmitDefaultRegions`, a
    /// `null` `HomeParams` keeps the old one and a `null` `RegionScore` keeps the old score, while
    /// an empty `Regions` replaces them.
    #[test]
    fn derp_map_merges_like_go() {
        let derp = |frame: &str| value(&frame_of(&aggregate(&[&test_map(), frame])), "DERPMap");
        let old_regions = serde_json::json!({"10": {"RegionID": 10, "RegionCode": "tst", "RegionName": "Test", "Nodes": []}});
        let old_score = serde_json::json!({"10": 0.31, "20": 0.141, "30": 0.592});

        let kept = derp(r#"{"DERPMap": {"HomeParams": {"RegionScore": {"10": 1.5}}}}"#);
        assert_eq!(kept["Regions"], old_regions);
        assert_eq!(kept["OmitDefaultRegions"], serde_json::json!(true));
        assert_eq!(
            kept["HomeParams"]["RegionScore"],
            serde_json::json!({"10": 1.5})
        );

        let kept = derp(r#"{"DERPMap": {"Regions": null, "HomeParams": null}}"#);
        assert_eq!(kept["Regions"], old_regions);
        assert_eq!(kept["HomeParams"]["RegionScore"], old_score);

        let kept = derp(r#"{"DERPMap": {"HomeParams": {}}}"#);
        assert_eq!(kept["HomeParams"]["RegionScore"], old_score);

        let replaced = derp(
            r#"{"DERPMap": {"Regions": {"20": {"RegionID": 20, "RegionCode": "two", "RegionName": "Two", "Nodes": []}}}}"#,
        );
        assert_eq!(replaced["Regions"].as_object().unwrap().len(), 1);
        assert_eq!(replaced["Regions"]["20"]["RegionCode"], "two");
        assert_eq!(
            replaced["OmitDefaultRegions"],
            serde_json::Value::Null,
            "new regions bring their own OmitDefaultRegions"
        );
        assert_eq!(replaced["HomeParams"]["RegionScore"], old_score);

        let emptied = derp(r#"{"DERPMap": {"Regions": {}}}"#);
        assert_eq!(emptied["Regions"], serde_json::json!({}));
    }

    /// A new map session starts the netmap afresh: what the old session had and the new one does
    /// not send is gone, peers included when the opening netmap has none (Go `newMapSession`). A
    /// resumed session continues it.
    #[test]
    fn a_new_session_replaces_the_netmap_even_without_peers() {
        let opening = r#"{"MapSessionHandle": "sess-2", "Node": {"ID": 12345, "Addresses": ["100.64.0.1/32"]},
            "DERPMap": {"Regions": {}}}"#;
        let mut aggregate = aggregate(&[&test_map()]);
        aggregate.begin_stream();
        assert_eq!(
            aggregate.apply(opening.as_bytes(), t0()),
            Ok(FoldOutcome::NewSession)
        );
        assert_eq!(aggregate.peer_ids().count(), 0);
        assert_eq!(
            members(&frame_of(&aggregate)),
            ["Node", "DERPMap"],
            "nothing of the old session survives"
        );

        // A control plane without session handles (Headscale): every poll is a new session.
        let mut aggregate = self::aggregate(&[&test_map()]);
        aggregate.begin_stream();
        let no_handle = r#"{"Node": {"ID": 12345, "Addresses": ["100.64.0.1/32"]}}"#;
        assert_eq!(
            aggregate.apply(no_handle.as_bytes(), t0()),
            Ok(FoldOutcome::NewSession)
        );
        assert_eq!(members(&frame_of(&aggregate)), ["Node"]);

        // Without a new poll, a frame is part of the session.
        let mut aggregate = self::aggregate(&[&test_map()]);
        assert_eq!(
            aggregate.apply(no_handle.as_bytes(), t0()),
            Ok(FoldOutcome::Update)
        );
        assert_eq!(members(&frame_of(&aggregate)), CACHED_MEMBERS);
    }

    /// A poll that resumes the session the aggregate holds continues it, also when its first frame
    /// is a keep-alive.
    #[test]
    fn a_resumed_session_continues_the_netmap() {
        let full = members(&frame_of(&aggregate(&[&test_map()])));
        for frames in [
            &[r#"{"MapSessionHandle": "sess-1", "PeersRemoved": [99002]}"#][..],
            &[
                r#"{"MapSessionHandle": "sess-1", "KeepAlive": true}"#,
                r#"{"PeersRemoved": [99002]}"#,
            ][..],
        ] {
            let mut aggregate = aggregate(&[&test_map()]);
            aggregate.begin_stream();
            for frame in frames {
                aggregate.apply(frame.as_bytes(), t0()).unwrap();
            }
            assert_eq!(aggregate.peer_ids().collect::<Vec<_>>(), [99001]);
            assert_eq!(members(&frame_of(&aggregate)), full);
        }

        // A first frame without the self node that is not a resumption is refused, and the old
        // netmap stays.
        let mut aggregate = aggregate(&[&test_map()]);
        aggregate.begin_stream();
        assert_eq!(
            aggregate.apply(
                br#"{"MapSessionHandle": "sess-9", "PeersRemoved": [99002]}"#,
                t0()
            ),
            Err(NetmapAggregateError::NoSelfNode)
        );
        assert_eq!(aggregate.peer_ids().count(), 2);
    }

    /// The emitted profiles are those of the netmap's users (self, and each peer's user and
    /// sharer), from every profile the session sent (Go `netmap()` and `addUserProfile`).
    #[test]
    fn user_profiles_follow_the_netmaps_users() {
        let profile_ids = |aggregate: &NetmapAggregate| {
            value(&frame_of(aggregate), "UserProfiles")
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|p| p["ID"].as_i64().unwrap())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        let mut aggregate = aggregate(&[&test_map()]);
        aggregate
            .apply(
                br#"{"UserProfiles": [{"ID": 555, "LoginName": "sharer@example.com"},
                    {"ID": 30337, "LoginName": "self@example.com"}]}"#,
                t0(),
            )
            .unwrap();
        assert_eq!(profile_ids(&aggregate), [12345, 30337, 67890]);

        aggregate
            .apply(
                br#"{"PeersChanged": [{"ID": 99004, "Sharer": 555, "Addresses": ["100.64.0.14/32"]}],
                    "PeersRemoved": [99002]}"#,
                t0(),
            )
            .unwrap();
        assert_eq!(profile_ids(&aggregate), [555, 12345, 30337]);
    }

    /// No aggregate holds the self node's log-upload bearer token (capability version 151): not
    /// from a full netmap, and not from a self-only frame that rotates it.
    #[test]
    fn the_aggregate_never_holds_the_log_upload_token() {
        let node = |token: &str| {
            format!(
                r#"{{"ID": 1, "Addresses": ["100.64.0.1/32"], "Capabilities": ["log-upload-auth"],
                    "CapMap": {{"log-upload-auth": ["\"{token}\""], "cap2": null}}}}"#
            )
        };
        let full = format!(
            r#"{{"Node": {}, "Peers": [{TEST_NODE_1}]}}"#,
            node("token-one")
        );
        let rotated = format!(r#"{{"Node": {}}}"#, node("token-two"));
        let mut aggregate = aggregate(&[&full]);
        for frame in [&full, &rotated] {
            aggregate.apply(frame.as_bytes(), t0()).unwrap();
            let emitted = String::from_utf8(frame_of(&aggregate)).unwrap();
            assert!(!emitted.contains("token-"), "{emitted}");
            assert!(!format!("{aggregate:?}").contains("token-"));
            assert!(!emitted.contains("log-upload-auth"), "{emitted}");
            assert!(emitted.contains("cap2"));
        }
    }

    /// A frame that does not decode changes nothing, and its error does not quote it.
    #[test]
    fn an_undecodable_frame_changes_nothing() {
        let mut aggregate = aggregate(&[&test_map()]);
        let before = frame_of(&aggregate);
        for frame in [
            &b"{"[..],
            br#"{"Peers": 5}"#,
            br#"{"PeersChanged": [{"ID": "secret-value"}]}"#,
        ] {
            let err = aggregate.apply(frame, t0()).unwrap_err();
            assert!(matches!(err, NetmapAggregateError::NotAMapResponse { .. }));
            assert!(!err.to_string().contains("secret-value"));
            assert_eq!(frame_of(&aggregate), before);
        }
    }
}

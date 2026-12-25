//! [`NetmapAggregate`]: the installed netmap as one value (capability versions 135 and 149).
//!
//! Crate-internal until the netmap cache stores it; only the cache's tests use it so far.
#![cfg_attr(not(test), allow(dead_code))]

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
pub(crate) enum NetmapAggregateError {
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
    /// There is no self node: the aggregate is empty (Go `Load`'s `ErrCacheNotAvailable`), or the
    /// frame would have left it without one (Go `UpdatePeers` on an empty cache: "no netmap is
    /// cached to apply an update").
    #[error("no self node in the netmap")]
    NoSelfNode,
    /// An earlier frame of this poll did not decode, so the poll is over: Go stops reading it
    /// (`direct.go:1295-1297`). Nothing folds until the next poll begins
    /// ([`begin_stream`](NetmapAggregate::begin_stream)).
    #[error("an earlier frame of this map poll did not decode")]
    PollEnded,
    /// Control resumed the session the aggregate holds, but a frame of that session did not
    /// decode, so the aggregate cannot tell what the resumed frames build on. The whole poll is
    /// refused; the aggregate waits for a poll that opens a new session.
    #[error("a map session with an undecodable frame cannot be resumed")]
    ResumedAfterRefusal,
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
pub(crate) enum FoldOutcome {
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
/// (`ipn/ipnlocal/netmapcache/netmapcache.go:153-182`, and `updateSelfOnly` at `:225-261`), and peer
/// deltas are written into that same aggregate (`UpdatePeers`, `:191-221`). The aggregate itself is built by `controlclient`'s `mapSession`, which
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
/// | `PeersRemoved`, `PeersChanged` | no change | no change | removes, then upserts, whole nodes (see below) |
/// | `PeerSeenChange`, `OnlineChange` | no change | no change | sets `LastSeen` (now, or none) / `Online` on known peers |
/// | `PeersChangedPatch` | no change | no change | patches known peers ([`PeerChange::apply_to`](crate::PeerChange::apply_to)'s rules) |
/// | `UserProfiles` | no change | no change | upserts by id; only the profiles of the netmap's users are emitted |
/// | `DERPMap` | no change | — | replaces it, except that a `null` `Regions` keeps the old regions and `omitDefaultRegions`, and a `null` `HomeParams` (or its `RegionScore`) keeps the old one; a `null` region is dropped |
/// | `PacketFilter` | no change | `base` = no rules | `base` = these rules |
/// | `PacketFilters` | no change | no change | `"*": null` clears; `name: null` removes; `name: rules` sets |
/// | `DNSConfig`, `SSHPolicy`, `TKAInfo` | no change | replaces | replaces |
/// | `Domain`, `DomainDataPlaneAuditLogID` | no change | no change | replaces |
/// | `CollectServices` | no change | — | replaces |
/// | `Health` | no change | replaces (all good) | replaces |
/// | `DisplayMessages` | no change | no change | `"*": null` clears; `id: null` removes; `id: msg` sets |
///
/// A `PeersChanged` node replaces the whole peer, except that a patch-eligible restatement of a
/// known peer (Go `peerChangeDiff`, `control/controlclient/map.go:758-972`) whose `Cap` is absent
/// or zero keeps the peer's prior `Cap` (Go `map.go:210, 632-635`). The aggregate shares that
/// eligibility rule with the live fold (`fold::preserve_cap_on_restatement`), so installed and
/// cold-replayed rows agree. General patchification of the other omitted fields (`Online`,
/// `LastSeen`, `Endpoints`, `HomeDERP`, `KeySignature`) is not ported yet; porting it means
/// changing both.
///
/// The `DERPMap` rules are Go's, as are the live fold's: the runtime withdraws a region a map
/// drops (its DERP task is parked until a map restores it), so a replay names the regions the
/// running node had.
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
/// poll starts the aggregate afresh unless control resumed the session the aggregate holds: the
/// frame carries the `MapSessionHandle` the poll asked to resume, and that is the aggregate's
/// session. A fresh session without a handle leaves the aggregate holding no session, so a later
/// poll cannot resume an older one onto it.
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
pub(crate) struct NetmapAggregate {
    /// The map session the aggregate holds, when control named one with a handle this client
    /// would offer back.
    session: Option<String>,
    /// The next frame is the first of a poll ([`begin_stream`](Self::begin_stream)): `Some` with
    /// the handle the poll asked to resume (empty for none).
    stream_start: Option<String>,
    /// The next non-keep-alive frame starts a new session.
    reset_pending: bool,
    /// A frame of this poll did not decode: every later frame of the poll is refused.
    poll_ended: bool,
    /// A frame of the held session did not decode: a poll that resumes the session is refused
    /// whole, and only a poll that opens a new session folds again.
    needs_fresh_session: bool,
    /// The next non-keep-alive frame opens a map session. Set at the start of a poll that control
    /// did not resume (it returned a handle other than the one offered); cleared by a folded frame
    /// and by a refused one, so after a refusal only a later poll that control does not resume
    /// opens a session.
    opening_pending: bool,
    /// The last frame folded opened such a session, rather than restarting the netmap after a
    /// refused frame. See [`opened_a_session`](Self::opened_a_session).
    opened_session: bool,
    /// This poll has refused a frame, so none of its later frames opens a session.
    refused_in_poll: bool,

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

/// The elements of a raw list that [`MapResponse`] keeps when it decodes the same list: it leaves
/// out the `null` ones, so each element pairs up with the decoded one.
fn elements<'a>(list: &Option<Vec<&'a RawValue>>) -> impl Iterator<Item = &'a RawValue> {
    list.iter().flatten().copied().filter(|raw| !is_null(raw))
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
            stream_start: Some(String::new()),
            reset_pending: true,
            poll_ended: false,
            needs_fresh_session: false,
            opening_pending: false,
            opened_session: false,
            refused_in_poll: false,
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

    /// Mark the start of a new map poll that asked to resume the session `requested` (the
    /// `MapRequest.MapSessionHandle` it sent; empty for none). The poll's first frame starts the
    /// aggregate afresh unless control resumed: the frame carries `requested`, and `requested` is
    /// the session the aggregate holds.
    pub fn begin_stream(&mut self, requested: &str) {
        self.stream_start = Some(requested.to_string());
        self.poll_ended = false;
        self.refused_in_poll = false;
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
    /// netmap is exactly as it was.
    ///
    /// A frame that does not decode ends the poll, as Go stops reading a poll at such a frame
    /// (`direct.go:1295-1297`): every later frame of the poll is refused with
    /// [`NetmapAggregateError::PollEnded`], self-only updates and full netmaps included (a
    /// keep-alive, which folds nothing, is still [`FoldOutcome::KeepAlive`]). Otherwise
    /// later frames would fold onto a netmap that missed the refused frame's changes. The netmap
    /// stays as it was. A later poll that resumes the session is refused whole with
    /// [`NetmapAggregateError::ResumedAfterRefusal`]: its frames build on a session state the
    /// aggregate does not hold, and a resumed frame need not restate what it leaves out. A poll
    /// that opens a new session folds as usual. Go never resumes a session, so it never meets this
    /// case. A frame refused for want of a self node ends nothing: it had no netmap to fold onto,
    /// and neither does the next delta.
    pub fn apply(
        &mut self,
        frame: &[u8],
        now: DateTime<Utc>,
    ) -> Result<FoldOutcome, NetmapAggregateError> {
        if self.poll_ended {
            // A keep-alive folds nothing, so it is not refused either: like every keep-alive it
            // gets no cache acknowledgement and leaves the acknowledgement generation as it was
            // (GeiserX #724).
            if serde_json::from_slice::<MapResponse>(frame)
                .is_ok_and(|r| r.keep_alive == Some(true))
            {
                return Ok(FoldOutcome::KeepAlive);
            }
            return Err(NetmapAggregateError::PollEnded);
        }
        let outcome = self.fold_frame(frame, now);
        if outcome.is_err() {
            // Whatever the reason, nothing later in this poll opens a session.
            self.opening_pending = false;
            self.opened_session = false;
            self.refused_in_poll = true;
        }
        match outcome {
            Err(NetmapAggregateError::NotAMapResponse { .. }) => {
                self.poll_ended = true;
                self.needs_fresh_session = true;
            }
            Err(NetmapAggregateError::ResumedAfterRefusal) => {
                self.poll_ended = true;
                // A keep-alive that confirms the refused resume folds nothing: like every
                // keep-alive it gets no cache acknowledgement (GeiserX #724). The poll's later
                // frames are refused.
                if serde_json::from_slice::<MapResponse>(frame)
                    .is_ok_and(|r| r.keep_alive == Some(true))
                {
                    return Ok(FoldOutcome::KeepAlive);
                }
            }
            _ => {}
        }
        outcome
    }

    /// Whether the last frame [`apply`](Self::apply) folded opened a map session that its poll
    /// did not resume. A [`FoldOutcome::NewSession`] in a poll that resumes a session the aggregate
    /// never held (a refused frame carried its handle), or later in a poll that refused a frame,
    /// restarts the netmap from a frame that need not be a session's opening netmap; this is
    /// `false` for it.
    pub fn opened_a_session(&self) -> bool {
        self.opened_session
    }

    /// Whether a frame of the session held did not decode, so a poll that resumes the session
    /// would be refused whole ([`NetmapAggregateError::ResumedAfterRefusal`]). Cleared by the
    /// first frame of a poll that opens a new session.
    pub fn needs_fresh_session(&self) -> bool {
        self.needs_fresh_session
    }

    /// [`apply`](Self::apply), without ending the poll after an undecodable frame.
    fn fold_frame(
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
        let mut needs_fresh_session = self.needs_fresh_session;
        let mut opening = self.opening_pending;
        if let Some(requested) = &self.stream_start {
            let handle = &*typed.map_session_handle;
            let resumed =
                !handle.is_empty() && handle == requested && session.as_deref() == Some(handle);
            if resumed && needs_fresh_session {
                return Err(NetmapAggregateError::ResumedAfterRefusal);
            }
            needs_fresh_session = false;
            // A reset still pending from an earlier poll that saw only keep-alives stays pending:
            // the aggregate never received that session's netmap, so it has nothing to resume.
            reset = self.reset_pending || !resumed;
            // Whether this poll opens a session is control's answer alone: it resumed when it
            // returned the handle the poll offered. The aggregate may not hold that session (a
            // refused frame can have carried its handle), and then it restarts the netmap, but that
            // is not an opening. A session opened by an earlier poll that saw only keep-alives
            // still opens with its first netmap.
            let resumed_by_control = !handle.is_empty() && handle == requested;
            opening = (self.opening_pending || !resumed_by_control) && !self.refused_in_poll;
            if !resumed {
                // A fresh session: it is named by its own handle, or by none. A handle this client
                // would not offer back can never be resumed, so it is not kept either.
                session =
                    super::client::is_valid_session_handle(handle).then(|| handle.to_string());
            }
        }

        if typed.keep_alive.unwrap_or(false) {
            self.session = session;
            self.stream_start = None;
            self.reset_pending = reset;
            self.needs_fresh_session = needs_fresh_session;
            self.opening_pending = opening;
            return Ok(FoldOutcome::KeepAlive);
        }

        if raw.node.is_none() && (reset || self.node.is_none()) {
            return Err(NetmapAggregateError::NoSelfNode);
        }

        // Build the new state aside, so a malformed member found below changes nothing either.
        let mut next = if reset { Self::new() } else { self.clone() };
        next.fold(&typed, &raw, now)?;
        next.session = session;
        next.stream_start = None;
        next.reset_pending = false;
        next.needs_fresh_session = needs_fresh_session;
        next.opening_pending = false;
        next.opened_session = reset && opening;
        next.refused_in_poll = self.refused_in_poll;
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
        for (profile, raw_profile) in typed.user_profiles.iter().zip(elements(&raw.user_profiles)) {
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
            .as_deref()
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
                } else if super::fold::keeps_message_id(id) {
                    self.display_messages
                        .insert(id.clone(), (*message).to_owned());
                }
            }
            super::fold::drop_excess_messages(&mut self.display_messages);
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
            // "Peers precludes all other delta operations so just return." Go returns here
            // (`map.go:578`) and drops the frame's patches too, and so does the client's fold,
            // whose rows the runtime installs.
            self.peers = peers
                .iter()
                .zip(elements(&raw.peers))
                .map(|(node, raw)| (node.id, peer(node, raw)))
                .collect();
            return Ok(());
        } else {
            // DS1's overlap rule, shared with the fold and the peer tracker.
            let mut removed_ids: BTreeSet<NodeId> =
                typed.peers_removed.iter().flatten().copied().collect();
            for id in super::fold::resolve_peer_overlap(
                removed_ids.iter().copied(),
                typed.peers_changed.iter().flatten().map(|node| node.id),
            ) {
                self.peers.remove(&id);
            }
            for (wire, raw) in typed
                .peers_changed
                .iter()
                .flatten()
                .zip(elements(&raw.peers_changed))
            {
                let mut row = peer(wire, raw);
                // Only a restated known peer needs its decoded rows, decoded from the row this
                // aggregate holds (which carries every patch so far), so the decision is the
                // fold's, made on the same fields.
                if !removed_ids.remove(&wire.id)
                    && let Some(prev) = self.peers.get(&wire.id)
                {
                    let was: ts_control_serde::Node<'_> = serde_json::from_str(prev.raw.get())?;
                    let mut node = crate::Node::from(wire);
                    let was_resolvers =
                        super::fold::wire_exit_dns_resolvers(&was.exit_node_dns_resolvers);
                    let next_resolvers =
                        super::fold::wire_exit_dns_resolvers(&wire.exit_node_dns_resolvers);
                    if super::fold::preserve_cap_on_restatement(
                        &crate::Node::from(&was),
                        &was_resolvers,
                        &mut node,
                        &next_resolvers,
                    ) {
                        let cap = serde_json::value::to_raw_value(&node.cap)?;
                        row.raw = set_members(&row.raw, [("Cap", Some(cap))])?;
                    }
                }
                self.peers.insert(wire.id, row);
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
    ///
    /// A frame with no `PacketFilter` and an empty `PacketFilters` changes nothing, as the live
    /// decoder reads it (`packet_filter` in `map_stream.rs`): left in, it would start an empty
    /// set that [`to_frame`](Self::to_frame) emits as an explicit clear.
    fn fold_packet_filters(&mut self, raw: &RawFrame<'_>) {
        if raw.packet_filter.is_none() && raw.packet_filters.as_ref().is_none_or(BTreeMap::is_empty)
        {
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
        self.frame_with_self_node(node, &node.raw, None)
    }

    /// [`to_frame`](Self::to_frame), with the self node's `HomeDERP` set to `home` (and its
    /// legacy `DERP` string removed): the frame the netmap cache writes (Go
    /// `patchNetmapHomeDERPLocked`, `ipn/ipnlocal/diskcache.go`).
    ///
    /// Go stores this node's own home DERP region on the cached self node, because a cold start
    /// reads it back from there (`local.go:2172`). `0` means none, and the field is then omitted, as
    /// Go's `omitzero` does. The aggregate itself is not changed: like Go, which patches a copy of
    /// the self node, the netmap it holds keeps the self node control sent.
    pub fn to_frame_with_home_derp(&self, home: u32) -> Result<Vec<u8>, NetmapAggregateError> {
        self.to_frame_for_cache(home, None)
    }

    /// [`to_frame_with_home_derp`](Self::to_frame_with_home_derp), keeping only the peers in
    /// `installed` when it is given: the peers the runtime kept when it installed the netmap, after
    /// its Tailnet-Lock filter. Go writes the netmap `setNetMapLocked` installed, which
    /// `tkaFilterNetmapLocked` has already filtered (`ipn/ipnlocal/local.go`), so a peer the runtime
    /// rejected never reaches the cache. The user profiles follow the peers that are kept.
    pub fn to_frame_for_cache(
        &self,
        home: u32,
        installed: Option<&BTreeSet<NodeId>>,
    ) -> Result<Vec<u8>, NetmapAggregateError> {
        let node = self.node.as_ref().ok_or(NetmapAggregateError::NoSelfNode)?;
        let home = (home != 0)
            .then(|| serde_json::value::to_raw_value(&home))
            .transpose()?;
        let patched = set_members(&node.raw, [("HomeDERP", home), ("DERP", None)])?;
        self.frame_with_self_node(node, &patched, installed)
    }

    /// The self node as this client decodes it (without the log-upload token), or `None` for an
    /// aggregate without one. The netmap cache reads its node attributes from here, so the
    /// decision to cache follows the installed self node, including a self-only `CapMap` update
    /// (Go `SelfHasCap` on the current netmap).
    pub fn self_node(&self) -> Option<crate::Node> {
        let node = self.node.as_ref()?;
        let wire: ts_control_serde::Node<'_> = serde_json::from_str(node.raw.get()).ok()?;
        Some(crate::Node::from_self(&wire))
    }

    /// Peer `id` as this client decodes it, or `None` when the aggregate has no such peer (or its
    /// row no longer decodes).
    pub fn peer_node(&self, id: NodeId) -> Option<crate::Node> {
        let peer = self.peers.get(&id)?;
        let wire: ts_control_serde::Node<'_> = serde_json::from_str(peer.raw.get()).ok()?;
        Some(crate::Node::from(&wire))
    }

    /// User profile `id` as this client decodes it, or `None` when the session has none (or it no
    /// longer decodes).
    pub fn user_profile(&self, id: UserId) -> Option<crate::UserProfile> {
        let raw = self.user_profiles.get(&id)?;
        let wire: ts_control_serde::UserProfile<'_> = serde_json::from_str(raw.get()).ok()?;
        Some(crate::UserProfile::from(&wire))
    }

    /// Replace the stored profile `id` and DNS configuration with values this client cannot
    /// decode, for a test of what a reader does with them.
    #[cfg(test)]
    pub(crate) fn corrupt_for_test(&mut self, profile: Option<UserId>, dns: bool) {
        let garbage = || RawValue::from_string(r#""not an object""#.into()).unwrap();
        if let Some(id) = profile {
            self.user_profiles.insert(id, garbage());
        }
        if dns {
            self.dns_config = Some(garbage());
        }
    }

    /// The number of peers in the netmap.
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Whether the netmap has peer `id`.
    pub fn has_peer(&self, id: NodeId) -> bool {
        self.peers.contains_key(&id)
    }

    /// Everything but the peers, folded as a fresh map session would fold the frame
    /// [`to_frame`](Self::to_frame) emits: what the netmap cache's non-peer state reads as. `None`
    /// without a self node.
    pub fn non_peer_fold(&self) -> Option<super::fold::FoldedMap> {
        let frame = self.to_frame_for_cache(0, Some(&BTreeSet::new())).ok()?;
        let resp: ts_control_serde::MapResponse<'_> = serde_json::from_slice(&frame).ok()?;
        let mut fold = super::fold::MapSessionFold::default();
        fold.fold(&resp, &frame, DateTime::<Utc>::UNIX_EPOCH);
        Some(fold.map().clone())
    }

    /// The self node's `HomeDERP` member, `0` when it has none: what a cold start reads back as the
    /// home DERP region this node last used (Go `SelfNode.HomeDERP()`, `local.go:2172`). Only the
    /// field the cache writes is read; a legacy `DERP` string or the Hostinfo's preferred region,
    /// which the decoder falls back to, is not this node's own record of its home.
    pub fn self_home_derp(&self) -> u32 {
        #[derive(serde::Deserialize)]
        struct HomeDerp {
            #[serde(default, rename = "HomeDERP")]
            home_derp: Option<u32>,
        }
        self.node
            .as_ref()
            .and_then(|node| serde_json::from_str::<HomeDerp>(node.raw.get()).ok())
            .and_then(|node| node.home_derp)
            .unwrap_or(0)
    }

    /// Whether the netmap's DERP map has a region `id` (Go `DERPMap().Regions[id]`, the check
    /// `onHomeDERPUpdateLocked` makes before it records a new home region).
    pub fn has_derp_region(&self, id: u32) -> bool {
        self.derp_region_ids().contains(&id)
    }

    /// The ids of the regions in the netmap's DERP map, empty without one.
    pub fn derp_region_ids(&self) -> BTreeSet<u32> {
        #[derive(serde::Deserialize)]
        struct Regions<'a> {
            #[serde(borrow, default, rename = "Regions")]
            regions: Option<BTreeMap<String, &'a RawValue>>,
        }
        let Some(derp_map) = &self.derp_map else {
            return BTreeSet::new();
        };
        let Ok(map) = serde_json::from_str::<Regions<'_>>(derp_map.get()) else {
            return BTreeSet::new();
        };
        map.regions
            .into_iter()
            .flatten()
            .filter(|(_, region)| !is_null(region))
            .filter_map(|(key, _)| key.parse::<u32>().ok())
            .collect()
    }

    /// The netmap with `node_raw` as its self node: the body of [`to_frame`](Self::to_frame).
    fn frame_with_self_node(
        &self,
        node: &SelfNode,
        node_raw: &RawValue,
        installed: Option<&BTreeSet<NodeId>>,
    ) -> Result<Vec<u8>, NetmapAggregateError> {
        let mut members: Vec<(String, Cow<'_, RawValue>)> = Vec::new();
        let mut push = |name: &str, value| members.push((name.to_string(), value));

        // In id order either way; a given set is looked up rather than filtered, so a frame for
        // a few peers (or none) does not walk the whole netmap.
        let kept: Vec<&Peer> = match installed {
            Some(ids) => ids.iter().filter_map(|id| self.peers.get(id)).collect(),
            None => self.peers.values().collect(),
        };

        push("Node", borrowed(node_raw));
        if let Some(derp_map) = &self.derp_map {
            push("DERPMap", borrowed(derp_map));
        }
        if !kept.is_empty() {
            let peers: Vec<&RawValue> = kept.iter().map(|p| &*p.raw).collect();
            push(
                "Peers",
                Cow::Owned(serde_json::value::to_raw_value(&peers)?),
            );
        }
        let users: BTreeSet<UserId> = core::iter::once(node.user)
            .chain(kept.iter().flat_map(|p| [p.user, p.sharer]))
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
/// regions and `omitDefaultRegions`; a `null` `HomeParams` keeps the old one, and a `null`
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
                "omitDefaultRegions",
                member(&old_members, "omitDefaultRegions").map(ToOwned::to_owned),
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
        "User": 12345, "Addresses": ["192.0.2.11/32"]}"#;
    /// Go's `testNode2`, owned by user 67890.
    const TEST_NODE_2: &str = r#"{"ID": 99002, "StableID": "n99002FAKE", "Name": "test2.example.com.",
        "User": 67890, "Addresses": ["192.0.2.12/32"]}"#;

    /// The top-level members a full aggregate emits, in order. Go's `checkFieldCoverage` walks
    /// `NetworkMap` by reflection; this is a hand-kept list instead: [`round_trip_matches_go`]
    /// requires the fixture to make every one of them non-empty and the emitted frame to carry
    /// exactly these, so a new member that `to_frame` emits fails until the fixture covers it. (A
    /// field added to the aggregate but never emitted is not caught.)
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
                    "Key": "{NODE_KEY}", "Addresses": ["192.0.2.1/32"],
                    "Capabilities": ["cap1"], "CapMap": {{"cap2": null}}
                }},
                "Peers": [{TEST_NODE_1}, {TEST_NODE_2}],
                "UserProfiles": [
                    {{"ID": 12345, "LoginName": "me@example.com", "DisplayName": "me"}},
                    {{"ID": 67890, "LoginName": "you@example.com", "DisplayName": "you"}}
                ],
                "DERPMap": {{
                    "HomeParams": {{"RegionScore": {{"10": 0.31, "20": 0.141, "30": 0.592}}}},
                    "omitDefaultRegions": true,
                    "Regions": {{"10": {{"RegionID": 10, "RegionCode": "tst", "RegionName": "Test", "Nodes": []}}}}
                }},
                "DNSConfig": {{"Domains": ["example1.com", "example2.ac.uk"]}},
                "PacketFilter": [{{
                    "SrcIPs": ["198.51.100.0/24"],
                    "DstPorts": [{{"IP": "*", "Ports": {{"First": 2000, "Last": 9999}}}}],
                    "IPProto": [1, 6, 17]
                }}, {{
                    "SrcIPs": ["198.51.100.0/24"],
                    "CapGrant": [{{
                        "Dsts": ["203.0.113.0/24"],
                        "CapMap": {{"tailscale.com/testcap": ["apple", "pear"]}}
                    }}]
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

    /// An aggregate of `frames`, in order, each of which must fold. Every port of a Go test that
    /// builds one also checks the client's typed fold against it ([`live_fold_matches_replay`]).
    fn aggregate(frames: &[&str]) -> NetmapAggregate {
        let mut aggregate = NetmapAggregate::new();
        for frame in frames {
            aggregate
                .apply(frame.as_bytes(), t0())
                .unwrap_or_else(|e| panic!("frame must fold: {e}\n{frame}"));
        }
        live_fold_matches_replay(frames, &aggregate, t0());
        aggregate
    }

    /// Design §5.2 F2a: the client's fold of `frames` (the live map) equals the fold of the one
    /// frame the cache writes for them (the replay), so a cold start installs what the live session
    /// had. User profiles are compared by the netmap's users (self, and each peer's user and
    /// sharer): Go's netmap, and so the cache, keeps only those, while the session keeps every
    /// profile control sent. [`upsert_replays_user_profiles_matches_go`] has a sharer that owns no
    /// node.
    fn live_fold_matches_replay(frames: &[&str], aggregate: &NetmapAggregate, now: DateTime<Utc>) {
        let live = super::super::fold::tests::folded(frames, now);
        let frame = String::from_utf8(frame_of(aggregate)).unwrap();
        let replay = super::super::fold::tests::folded(&[&frame], now);
        let users = |m: &super::super::FoldedMap| {
            let mut users: BTreeSet<_> = m
                .peers
                .values()
                .flat_map(|p| [p.user_id, p.extra.sharer])
                .collect();
            users.extend(m.self_node.iter().map(|n| n.user_id));
            users.remove(&0);
            m.user_profiles
                .iter()
                .filter(|(id, _)| users.contains(*id))
                .map(|(id, p)| (*id, p.clone()))
                .collect::<BTreeMap<_, _>>()
        };
        assert_eq!(users(&live), users(&replay), "profiles: {frames:?}");
        let without_profiles = |m: super::super::FoldedMap| super::super::FoldedMap {
            user_profiles: Default::default(),
            ..m
        };
        assert_eq!(
            without_profiles(live),
            without_profiles(replay),
            "live fold vs cache replay: {frames:?}"
        );
    }

    /// The decoder leaves out a `null` row, and the raw rows after it still belong to the right
    /// peers and users.
    #[test]
    fn a_null_row_does_not_shift_the_rows_after_it() {
        let mut aggregate = aggregate(&[r#"{"Node": {"ID": 1, "User": 7},
            "Peers": [null, {"ID": 2, "User": 8, "Name": "two."}, {"ID": 3, "Name": "three."}],
            "UserProfiles": [null, {"ID": 7, "LoginName": "seven"}, {"ID": 8, "LoginName": "eight"}]}"#]);
        aggregate
            .apply(
                br#"{"PeersChanged": [null, {"ID": 4, "Name": "four."}]}"#,
                t0(),
            )
            .unwrap();
        let frame = frame_of(&aggregate);
        let rows = |list: &str, text: &str| {
            let rows = value(&frame, list);
            let row = |row: &serde_json::Value| format!("{} {}", row["ID"], row[text]);
            rows.as_array().unwrap().iter().map(row).collect::<Vec<_>>()
        };
        assert_eq!(
            rows("Peers", "Name"),
            [r#"2 "two.""#, r#"3 "three.""#, r#"4 "four.""#]
        );
        assert_eq!(
            rows("UserProfiles", "LoginName"),
            [r#"7 "seven""#, r#"8 "eight""#]
        );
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
        crate::Node::from(&wire)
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
        assert!(
            want.cap_grants.as_ref().is_some_and(|g| !g.is_empty()),
            "the fixture carries a cap grant, as Go's does"
        );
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

    /// The text of the member at `path` inside the JSON object `raw`.
    fn member_text(raw: &RawValue, path: &[&str]) -> String {
        let mut current = raw.to_owned();
        for name in path {
            let next = {
                let object = raw_object(&current).unwrap().expect("an object");
                member(&object, name)
                    .unwrap_or_else(|| panic!("no member {name}"))
                    .to_owned()
            };
            current = next;
        }
        current.get().to_string()
    }

    /// The aggregate keeps control's bytes, as its `RawValue` fields promise: an unknown self-node
    /// member and a capability payload, with unusual whitespace, escapes and numbers no `f64`
    /// holds, come back with their exact text through `apply`, `to_frame` and `from_frame`. So do
    /// an unpatched peer's members, and the untouched members of a patched one. A fold that
    /// re-encodes through `serde_json::Value` fails this.
    #[test]
    fn control_bytes_are_kept_exactly() {
        const FUTURE: &str =
            r#"{ "a" :  "xA\"y\n" ,"n":0.1000000000000000000000000001 , "e": 1E+2 }"#;
        const CAP: &str = r#"[ {"v" : 1.0000000000000000000001,"w":"\/"} ]"#;
        let opening = format!(
            r#"{{"Node": {{"ID": 1, "Name": "self.example.com.", "Future":  {FUTURE},
                    "CapMap": {{"example.com/cap": {CAP}}}}},
                "Peers": [{{"ID": 2, "Name": "a", "Future": {FUTURE}}},
                          {{"ID": 3, "Name": "b", "Future": {FUTURE}}}]}}"#
        );
        let patch = r#"{"PeersChangedPatch": [{"NodeID": 3, "DERPRegion": 9}]}"#;
        let aggregate = aggregate(&[&opening, patch]);

        let check = |aggregate: &NetmapAggregate, when: &str| {
            let node = &aggregate.node.as_ref().expect("a self node").raw;
            assert_eq!(member_text(node, &["Future"]), FUTURE, "self node, {when}");
            assert_eq!(
                member_text(node, &["CapMap", "example.com/cap"]),
                CAP,
                "self capability, {when}"
            );
            for id in [2, 3] {
                let peer = &aggregate.peers[&id].raw;
                assert_eq!(member_text(peer, &["Future"]), FUTURE, "peer {id}, {when}");
            }
            let patched = &aggregate.peers[&3].raw;
            assert_eq!(
                member_text(patched, &["HomeDERP"]),
                "9",
                "the patch, {when}"
            );
        };
        check(&aggregate, "after apply");

        // The emitted frame carries the same text, and so does an aggregate loaded from it.
        let frame = frame_of(&aggregate);
        let emitted = RawValue::from_string(String::from_utf8(frame.clone()).unwrap()).unwrap();
        assert_eq!(member_text(&emitted, &["Node", "Future"]), FUTURE);
        assert_eq!(
            member_text(&emitted, &["Node", "CapMap", "example.com/cap"]),
            CAP
        );
        let loaded = NetmapAggregate::from_frame(&frame, t0()).expect("loads");
        check(&loaded, "after from_frame");
        assert_eq!(frame_of(&loaded), frame);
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
                "Key": "{NODE_KEY}", "HomeDERP": 6174, "Addresses": ["192.0.2.1/32"],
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
            "User": 12345, "Addresses": ["192.0.2.11/32"]}"#;
        let new_node_3 = r#"{"ID": 99003, "StableID": "n99003FAKE", "Name": "test3.example.com.",
            "Addresses": ["192.0.2.13/32"]}"#;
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
                "Name": "test.example.com.", "Key": "{NODE_KEY}", "Addresses": ["192.0.2.1/32"]}}}}"#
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
                br#"{"Node": {"ID": 1, "Addresses": ["192.0.2.1/32"]}}"#,
                t0(),
            )
            .unwrap();
        assert_eq!(members(&frame_of(&aggregate)), ["Node"]);
    }

    /// `map.go` `updatePeersStateFromResponse`: "Peers precludes all other delta operations", so
    /// a frame with a full peer list ignores its other peer deltas, its patches included
    /// (`map.go:578`), as the client's fold does.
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
        "Addresses": ["192.0.2.7/32"],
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
            r#"{{"Node": {{"ID": 1, "Addresses": ["192.0.2.1/32"]}}, "Peers": [{PATCH_BASE}]}}"#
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
            r#"{"KeepAlive": true, "Peers": [{"ID": 3, "Addresses": ["192.0.2.3/32"]}], "DNSConfig": {}}"#,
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
        let no_filter = r#"{"Node": {"ID": 1, "Addresses": ["192.0.2.1/32"]}}"#;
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

    /// The cached netmap keeps the display messages that the folded map keeps, also when control
    /// removes some after it sent more than the limit.
    #[test]
    fn display_messages_have_the_limits_of_the_fold() {
        let title = serde_json::json!({ "Title": "t" });
        let mut many: serde_json::Map<_, _> = (0..super::super::fold::MAX_MESSAGES + 10)
            .map(|i| (format!("m{i:04}"), title.clone()))
            .collect();
        many.insert("a".repeat(5000), title);
        let frames = [
            test_map(),
            serde_json::json!({ "DisplayMessages": many }).to_string(),
            r#"{"DisplayMessages": {"m0000": null}}"#.to_string(),
        ];
        let frames: Vec<&str> = frames.iter().map(String::as_str).collect();
        for sent in 1..=frames.len() {
            let live = super::super::fold::tests::folded(&frames[..sent], t0());
            let cached = aggregate(&frames[..sent]).non_peer_fold().expect("decodes");
            assert_eq!(
                cached.display_messages, live.display_messages,
                "{sent} frames"
            );
        }
    }

    /// Go's DERP-map fold: a `null` `Regions` keeps the old regions and `omitDefaultRegions`, a
    /// `null` `HomeParams` keeps the old one and a `null` `RegionScore` keeps the old score, while
    /// an empty `Regions` replaces them.
    #[test]
    fn derp_map_merges_like_go() {
        let derp = |frame: &str| value(&frame_of(&aggregate(&[&test_map(), frame])), "DERPMap");
        let old_regions = serde_json::json!({"10": {"RegionID": 10, "RegionCode": "tst", "RegionName": "Test", "Nodes": []}});
        let old_score = serde_json::json!({"10": 0.31, "20": 0.141, "30": 0.592});

        let kept = derp(r#"{"DERPMap": {"HomeParams": {"RegionScore": {"10": 1.5}}}}"#);
        assert_eq!(kept["Regions"], old_regions);
        assert_eq!(kept["omitDefaultRegions"], serde_json::json!(true));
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
            replaced["omitDefaultRegions"],
            serde_json::Value::Null,
            "new regions bring their own omitDefaultRegions"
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
        let opening = r#"{"MapSessionHandle": "sess-2", "Node": {"ID": 12345, "Addresses": ["192.0.2.1/32"]},
            "DERPMap": {"Regions": {}}}"#;
        let mut aggregate = aggregate(&[&test_map()]);
        aggregate.begin_stream("sess-1");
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
        aggregate.begin_stream("");
        let no_handle = r#"{"Node": {"ID": 12345, "Addresses": ["192.0.2.1/32"]}}"#;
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
            aggregate.begin_stream("sess-1");
            for frame in frames {
                aggregate.apply(frame.as_bytes(), t0()).unwrap();
            }
            assert_eq!(aggregate.peer_ids().collect::<Vec<_>>(), [99001]);
            assert_eq!(members(&frame_of(&aggregate)), full);
        }

        // A first frame without the self node that is not a resumption is refused, and the old
        // netmap stays.
        let mut aggregate = aggregate(&[&test_map()]);
        aggregate.begin_stream("sess-1");
        assert_eq!(
            aggregate.apply(
                br#"{"MapSessionHandle": "sess-9", "PeersRemoved": [99002]}"#,
                t0()
            ),
            Err(NetmapAggregateError::NoSelfNode)
        );
        assert_eq!(aggregate.peer_ids().count(), 2);

        // A frame carrying the held session's handle is not a resumption unless the poll asked
        // for it.
        let mut aggregate = self::aggregate(&[&test_map()]);
        aggregate.begin_stream("");
        let same_handle_with_node = r#"{"MapSessionHandle": "sess-1", "Node": {"ID": 12345, "Addresses": ["192.0.2.1/32"]}}"#;
        assert_eq!(
            aggregate.apply(same_handle_with_node.as_bytes(), t0()),
            Ok(FoldOutcome::NewSession)
        );
        assert_eq!(aggregate.peer_ids().count(), 0);
    }

    /// A fresh session without a handle retires the held one, so a later poll that offers the old
    /// handle cannot fold that session's deltas onto the new netmap; and a handle this client
    /// would never offer back (over 256 bytes, or not `ascii_graphic`) is never resumed.
    #[test]
    fn a_retired_or_invalid_session_is_never_resumed() {
        let mut aggregate = aggregate(&[&test_map()]);
        aggregate.begin_stream("sess-1");
        aggregate
            .apply(
                format!(r#"{{"Node": {{"ID": 12345, "Addresses": ["192.0.2.1/32"]}}, "Peers": [{TEST_NODE_2}]}}"#)
                    .as_bytes(),
                t0(),
            )
            .unwrap();
        assert_eq!(
            aggregate.session, None,
            "the handleless session retires sess-1"
        );
        aggregate.begin_stream("sess-1");
        assert_eq!(
            aggregate.apply(
                br#"{"MapSessionHandle": "sess-1", "PeersRemoved": [99002]}"#,
                t0()
            ),
            Err(NetmapAggregateError::NoSelfNode),
            "a delta of the retired session must not land on the new netmap"
        );
        assert_eq!(aggregate.peer_ids().collect::<Vec<_>>(), [99002]);

        for bad in [
            "x".repeat(257),
            "sess 1".to_string(),
            "sess\u{7f}".to_string(),
        ] {
            let mut aggregate = NetmapAggregate::new();
            let opening = format!(
                r#"{{"MapSessionHandle": "{bad}", "Node": {{"ID": 1, "Addresses": ["192.0.2.1/32"]}}}}"#
            );
            aggregate.apply(opening.as_bytes(), t0()).unwrap();
            assert_eq!(aggregate.session, None, "{bad:?} is not kept");
        }

        // A poll that saw only a keep-alive of a new session leaves its reset pending, so resuming
        // that session later still starts afresh.
        let mut aggregate = self::aggregate(&[&test_map()]);
        aggregate.begin_stream("sess-1");
        aggregate
            .apply(
                br#"{"MapSessionHandle": "sess-2", "KeepAlive": true}"#,
                t0(),
            )
            .unwrap();
        aggregate.begin_stream("sess-2");
        assert_eq!(
            aggregate.apply(
                br#"{"MapSessionHandle": "sess-2", "PeersRemoved": [99002]}"#,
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
                br#"{"PeersChanged": [{"ID": 99004, "Sharer": 555, "Addresses": ["192.0.2.14/32"]}],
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
                r#"{{"ID": 1, "Addresses": ["192.0.2.1/32"], "Capabilities": ["log-upload-auth"],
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
            aggregate.begin_stream("");
            let err = aggregate.apply(frame, t0()).unwrap_err();
            assert!(matches!(err, NetmapAggregateError::NotAMapResponse { .. }));
            assert!(!err.to_string().contains("secret-value"));
            assert_eq!(frame_of(&aggregate), before);
        }
    }

    /// A frame that does not decode ends the poll, as Go stops reading a poll at such a frame:
    /// nothing more of that poll folds, not a peer delta, not a self-only update and not a full
    /// netmap, and the netmap held stays as it was. The next poll starts a new session, even one
    /// that control resumes.
    #[test]
    fn a_refused_frame_ends_the_poll() {
        let mut aggregate = aggregate(&[&test_map()]);
        aggregate.begin_stream("sess-1");
        let before = frame_of(&aggregate);
        assert!(aggregate.apply(b"{", t0()).is_err());
        assert_eq!(frame_of(&aggregate), before);

        let delta = br#"{"PeersRemoved": [99001]}"#;
        let self_only = br#"{"Node": {"ID": 1, "Addresses": ["192.0.2.1/32"]}}"#;
        for frame in [&delta[..], self_only, test_map().as_bytes()] {
            assert!(aggregate.apply(frame, t0()).is_err());
            assert_eq!(frame_of(&aggregate), before);
        }

        // The next poll folds again once control opens a new session.
        aggregate.begin_stream("sess-1");
        assert!(aggregate.apply(delta, t0()).is_err());
        assert_eq!(frame_of(&aggregate), before);
        let fresh = test_map().replace(r#""sess-1""#, r#""sess-2""#);
        assert_eq!(
            aggregate.apply(fresh.as_bytes(), t0()),
            Ok(FoldOutcome::NewSession)
        );
        assert_eq!(aggregate.apply(delta, t0()), Ok(FoldOutcome::Update));
    }

    /// After a frame that did not decode, a later poll that resumes the session is refused whole:
    /// its frames build on a session state the aggregate does not hold, and a resumed self-only
    /// frame must not drop the peers, DERP map and filters. A poll that opens a new session folds
    /// as usual, a self-only opening netmap included, and can be resumed in turn.
    #[test]
    fn a_resumed_poll_after_a_refused_frame_keeps_the_netmap() {
        let self_only = |handle: &str| {
            format!(
                r#"{{"MapSessionHandle": "{handle}", "Node": {{"ID": 12345, "Addresses": ["192.0.2.1/32"]}}}}"#
            )
        };
        let mut aggregate = aggregate(&[&test_map()]);
        let before = frame_of(&aggregate);
        aggregate.begin_stream("sess-1");
        assert!(aggregate.apply(b"{", t0()).is_err());

        for opening in [
            self_only("sess-1"),
            r#"{"MapSessionHandle": "sess-1", "KeepAlive": true}"#.to_string(),
            test_map(),
        ] {
            aggregate.begin_stream("sess-1");
            let opened = aggregate.apply(opening.as_bytes(), t0());
            if opening.contains("KeepAlive") {
                // A keep-alive folds nothing, so it is not refused: it takes no cache
                // acknowledgement (GeiserX #724), and the poll still ends.
                assert_eq!(opened, Ok(FoldOutcome::KeepAlive));
            } else {
                assert!(opened.is_err(), "{opening}");
            }
            // The rest of the poll carries no handle, and is refused too.
            for later in [
                &br#"{"PeersRemoved": [99002]}"#[..],
                self_only("").as_bytes(),
            ] {
                assert!(aggregate.apply(later, t0()).is_err());
            }
            assert_eq!(frame_of(&aggregate), before, "{opening}");
        }

        aggregate.begin_stream("sess-1");
        assert_eq!(
            aggregate.apply(self_only("sess-2").as_bytes(), t0()),
            Ok(FoldOutcome::NewSession)
        );
        assert_eq!(members(&frame_of(&aggregate)), ["Node"]);
        aggregate.begin_stream("sess-2");
        assert_eq!(
            aggregate.apply(
                br#"{"MapSessionHandle": "sess-2", "Peers": [{"ID": 7, "Name": "p"}]}"#,
                t0()
            ),
            Ok(FoldOutcome::Update)
        );
        assert_eq!(aggregate.peer_ids().collect::<Vec<_>>(), [7]);
    }

    /// After a frame that did not decode, a poll that opens a new session with a keep-alive clears
    /// the refusal, as an opening netmap does: the new session's netmap folds, and a later poll can
    /// resume that session.
    #[test]
    fn a_new_session_opened_by_a_keep_alive_after_a_refused_frame_can_be_resumed() {
        let mut aggregate = aggregate(&[&test_map()]);
        aggregate.begin_stream("sess-1");
        assert!(aggregate.apply(b"{", t0()).is_err());

        aggregate.begin_stream("sess-1");
        assert_eq!(
            aggregate.apply(
                br#"{"MapSessionHandle": "sess-2", "KeepAlive": true}"#,
                t0()
            ),
            Ok(FoldOutcome::KeepAlive)
        );
        let netmap = test_map().replace(r#""MapSessionHandle": "sess-1","#, "");
        assert!(!netmap.contains("MapSessionHandle"));
        assert_eq!(
            aggregate.apply(netmap.as_bytes(), t0()),
            Ok(FoldOutcome::NewSession)
        );

        aggregate.begin_stream("sess-2");
        assert_eq!(
            aggregate.apply(
                br#"{"MapSessionHandle": "sess-2", "PeersRemoved": [99002]}"#,
                t0()
            ),
            Ok(FoldOutcome::Update)
        );
        assert_eq!(aggregate.peer_ids().collect::<Vec<_>>(), [99001]);
    }

    /// A frame with no `PacketFilter` and an empty `PacketFilters` changes no filter, as the live
    /// decoder reads it, so the emitted frame carries no filter either. An explicit `"*": null`
    /// still clears.
    #[test]
    fn an_empty_packet_filters_object_changes_nothing() {
        let mut aggregate = aggregate(&[SELF]);
        aggregate.apply(br#"{"PacketFilters": {}}"#, t0()).unwrap();
        let emitted = frame_of(&aggregate);
        assert!(!members(&emitted).contains(&"PacketFilters".to_string()));
        assert!(!members(&emitted).contains(&"PacketFilter".to_string()));

        aggregate
            .apply(br#"{"PacketFilters": {"*": null}}"#, t0())
            .unwrap();
        let emitted = String::from_utf8(frame_of(&aggregate)).unwrap();
        assert!(
            emitted.contains(r#""PacketFilters":{"*":null}"#),
            "{emitted}"
        );
    }

    /// Review 67: the netmap a refused frame's reset restarts from is not a session's opening
    /// netmap, so it does not count as opening a session: not when the next poll resumes, and not
    /// from a whole netmap later in a poll that refused a frame. Only a later poll that control
    /// does not resume opens one.
    #[test]
    fn only_a_poll_opens_a_session_after_a_refused_frame() {
        let self_only = br#"{"Node": {"ID": 1, "User": 1}}"#;
        let delta = br#"{"PeersRemoved": [99001]}"#;

        let mut aggregate = NetmapAggregate::new();
        aggregate.begin_stream("");
        assert_eq!(
            aggregate.apply(test_map().as_bytes(), t0()),
            Ok(FoldOutcome::NewSession)
        );
        assert!(aggregate.opened_a_session(), "a fresh poll opens a session");
        assert_eq!(aggregate.apply(delta, t0()), Ok(FoldOutcome::Update));
        assert!(!aggregate.opened_a_session());

        // Same poll: a frame that does not decode ends the poll.
        assert!(aggregate.apply(b"{", t0()).is_err());
        assert_eq!(
            aggregate.apply(self_only, t0()),
            Err(NetmapAggregateError::PollEnded)
        );

        // The next poll resumes, and is refused whole.
        aggregate.begin_stream("sess-1");
        let resumed = br#"{"MapSessionHandle": "sess-1", "Node": {"ID": 1, "User": 1}}"#;
        assert_eq!(
            aggregate.apply(resumed, t0()),
            Err(NetmapAggregateError::ResumedAfterRefusal)
        );

        // A fresh poll whose first frame is refused for want of a self node, which ends nothing.
        aggregate.begin_stream("");
        assert_eq!(
            aggregate.apply(delta, t0()),
            Err(NetmapAggregateError::NoSelfNode)
        );
        assert_eq!(
            aggregate.apply(test_map().as_bytes(), t0()),
            Ok(FoldOutcome::NewSession)
        );
        assert!(
            !aggregate.opened_a_session(),
            "nothing in a poll that refused a frame opens a session"
        );

        // A keep-alive, then the netmap, in a later poll control did not resume.
        aggregate.begin_stream("sess-1");
        assert_eq!(
            aggregate.apply(
                br#"{"MapSessionHandle": "sess-2", "KeepAlive": true}"#,
                t0()
            ),
            Ok(FoldOutcome::KeepAlive)
        );
        assert_eq!(
            aggregate.apply(test_map().as_bytes(), t0()),
            Ok(FoldOutcome::NewSession)
        );
        assert!(aggregate.opened_a_session(), "a later fresh poll opens one");

        // A fresh poll that sees a keep-alive and then refuses a delta that has no netmap to fold
        // onto (which does not end the poll); the next poll resumes it.
        aggregate.begin_stream("");
        let keep_alive = br#"{"MapSessionHandle": "sess-3", "KeepAlive": true}"#;
        assert_eq!(
            aggregate.apply(keep_alive, t0()),
            Ok(FoldOutcome::KeepAlive)
        );
        assert_eq!(
            aggregate.apply(delta, t0()),
            Err(NetmapAggregateError::NoSelfNode)
        );
        aggregate.begin_stream("sess-3");
        let resumed = br#"{"MapSessionHandle": "sess-3", "Node": {"ID": 1, "User": 1}}"#;
        assert_eq!(aggregate.apply(resumed, t0()), Ok(FoldOutcome::NewSession));
        assert!(
            !aggregate.opened_a_session(),
            "the refusal ended the opening the keep-alive left pending"
        );

        // A fresh poll that sees only a keep-alive: the next poll resumes that session, and its
        // first netmap is the session's opening one.
        aggregate.begin_stream("");
        let keep_alive = br#"{"MapSessionHandle": "sess-4", "KeepAlive": true}"#;
        assert_eq!(
            aggregate.apply(keep_alive, t0()),
            Ok(FoldOutcome::KeepAlive)
        );
        aggregate.begin_stream("sess-4");
        let opening = br#"{"MapSessionHandle": "sess-4", "Node": {"ID": 1, "User": 1}}"#;
        assert_eq!(aggregate.apply(opening, t0()), Ok(FoldOutcome::NewSession));
        assert!(
            aggregate.opened_a_session(),
            "a session whose netmap never came opens with it"
        );

        // A fresh poll whose first frame, refused here, carried a new handle that the client took
        // (the live decoder reads it), and a reconnect that resumes that session, with or without a
        // keep-alive first. The aggregate never held the session, so it restarts, but control
        // resumed: nothing opens.
        for (keep_alive_first, handle) in [(false, "sess-5"), (true, "sess-6")] {
            aggregate.begin_stream("");
            let refused = format!(
                r#"{{"MapSessionHandle": "{handle}", "Node": {{"ID": 1, "User": 1}}, "node": {{"\ud800": null}}}}"#
            );
            assert!(aggregate.apply(refused.as_bytes(), t0()).is_err());
            aggregate.begin_stream(handle);
            if keep_alive_first {
                let keep_alive =
                    format!(r#"{{"MapSessionHandle": "{handle}", "KeepAlive": true}}"#);
                assert_eq!(
                    aggregate.apply(keep_alive.as_bytes(), t0()),
                    Ok(FoldOutcome::KeepAlive)
                );
            }
            let resumed =
                format!(r#"{{"MapSessionHandle": "{handle}", "Node": {{"ID": 1, "User": 1}}}}"#);
            assert_eq!(
                aggregate.apply(resumed.as_bytes(), t0()),
                Ok(FoldOutcome::NewSession)
            );
            assert!(
                !aggregate.opened_a_session(),
                "control resumed the refused frame's session (keep-alive first: {keep_alive_first})"
            );
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Go `control/controlclient/map_test.go` (v1.106.0), case for case where it tests a fold rule.
    // Go's map session needs no self node; every port here starts from `SELF` because the aggregate
    // does.

    /// A minimal self node, for the `map_test.go` ports.
    const SELF: &str = r#"{"Node": {"ID": 1, "Addresses": ["192.0.2.1/32"]}}"#;

    /// Go's `n(id, name, mods...)`: a peer with `extra` JSON members.
    fn n(id: i64, name: &str, extra: &str) -> String {
        format!(r#"{{"ID": {id}, "Name": "{name}"{extra}}}"#)
    }

    /// `nodekey:`/`discokey:` of 31 zero bytes and `'A'` (Go `append(make([]byte, 31), 'A')`).
    fn key_a(prefix: &str) -> String {
        format!("{prefix}:{}41", "00".repeat(31))
    }

    /// Go `TestUpdatePeersStateFromResponse`, every case; the resulting peers are compared as the
    /// runtime decodes them. Go's `updateStats` counters have no counterpart here. Go's example
    /// endpoint is `192.0.2.4` here.
    #[test]
    fn update_peers_state_from_response_matches_go() {
        let at = |secs: i64| DateTime::from_timestamp(secs, 0).unwrap();
        let derp = |r: u16| format!(r#", "HomeDERP": {r}"#);
        let ep = |e: &str| format!(r#", "Endpoints": ["{e}"]"#);
        /// Name, the peers before, the response, the clock (`None`: [`t0`]), the peers after.
        type Case<'a> = (
            &'a str,
            Vec<String>,
            String,
            Option<DateTime<Utc>>,
            Vec<String>,
        );
        let cases: Vec<Case<'_>> = vec![
            (
                "full_peers",
                vec![],
                format!(r#"{{"Peers": [{}, {}]}}"#, n(1, "foo", ""), n(2, "bar", "")),
                None,
                vec![n(1, "foo", ""), n(2, "bar", "")],
            ),
            (
                "full_peers_ignores_deltas",
                vec![],
                format!(
                    r#"{{"Peers": [{}, {}], "PeersRemoved": [2]}}"#,
                    n(1, "foo", ""),
                    n(2, "bar", "")
                ),
                None,
                vec![n(1, "foo", ""), n(2, "bar", "")],
            ),
            (
                "add_and_update",
                vec![n(1, "foo", ""), n(2, "bar", "")],
                format!(
                    r#"{{"PeersChanged": [{}, {}, {}]}}"#,
                    n(0, "zero", ""),
                    n(2, "bar2", ""),
                    n(3, "three", "")
                ),
                None,
                vec![
                    n(0, "zero", ""),
                    n(1, "foo", ""),
                    n(2, "bar2", ""),
                    n(3, "three", ""),
                ],
            ),
            (
                "remove",
                vec![n(1, "foo", ""), n(2, "bar", "")],
                r#"{"PeersRemoved": [1, 3, 4]}"#.to_string(),
                None,
                vec![n(2, "bar", "")],
            ),
            (
                "add_and_remove",
                vec![n(1, "foo", ""), n(2, "bar", "")],
                format!(r#"{{"PeersChanged": [{}], "PeersRemoved": [2]}}"#, n(1, "foo2", "")),
                None,
                vec![n(1, "foo2", "")],
            ),
            (
                "unchanged",
                vec![n(1, "foo", ""), n(2, "bar", "")],
                "{}".to_string(),
                None,
                vec![n(1, "foo", ""), n(2, "bar", "")],
            ),
            (
                "online_change",
                vec![n(1, "foo", ""), n(2, "bar", "")],
                r#"{"OnlineChange": {"1": true, "404": true}}"#.to_string(),
                None,
                vec![n(1, "foo", r#", "Online": true"#), n(2, "bar", "")],
            ),
            (
                "online_change_offline",
                vec![n(1, "foo", ""), n(2, "bar", "")],
                r#"{"OnlineChange": {"1": false, "2": true}}"#.to_string(),
                None,
                vec![
                    n(1, "foo", r#", "Online": false"#),
                    n(2, "bar", r#", "Online": true"#),
                ],
            ),
            (
                "peer_seen_at",
                vec![
                    n(1, "foo", r#", "LastSeen": "1970-01-01T00:01:51Z""#),
                    n(2, "bar", ""),
                ],
                r#"{"PeerSeenChange": {"1": false, "2": true}}"#.to_string(),
                Some(at(123)),
                vec![
                    n(1, "foo", ""),
                    n(2, "bar", r#", "LastSeen": "1970-01-01T00:02:03Z""#),
                ],
            ),
            (
                "ep_change_derp",
                vec![n(1, "foo", &derp(3))],
                r#"{"PeersChangedPatch": [{"NodeID": 1, "DERPRegion": 4}]}"#.to_string(),
                None,
                vec![n(1, "foo", &derp(4))],
            ),
            (
                "ep_change_udp",
                vec![n(1, "foo", &ep("192.0.2.4:111"))],
                r#"{"PeersChangedPatch": [{"NodeID": 1, "Endpoints": ["192.0.2.4:56"]}]}"#
                    .to_string(),
                None,
                vec![n(1, "foo", &ep("192.0.2.4:56"))],
            ),
            (
                "ep_change_udp_2",
                vec![n(1, "foo", &(derp(3) + &ep("192.0.2.4:111")))],
                r#"{"PeersChangedPatch": [{"NodeID": 1, "Endpoints": ["192.0.2.4:56"]}]}"#
                    .to_string(),
                None,
                vec![n(1, "foo", &(derp(3) + &ep("192.0.2.4:56")))],
            ),
            (
                "ep_change_both",
                vec![n(1, "foo", &(derp(3) + &ep("192.0.2.4:111")))],
                r#"{"PeersChangedPatch": [{"NodeID": 1, "DERPRegion": 2, "Endpoints": ["192.0.2.4:56"]}]}"#
                    .to_string(),
                None,
                vec![n(1, "foo", &(derp(2) + &ep("192.0.2.4:56")))],
            ),
            (
                "change_key",
                vec![n(1, "foo", "")],
                format!(
                    r#"{{"PeersChangedPatch": [{{"NodeID": 1, "Key": "{}"}}]}}"#,
                    key_a("nodekey")
                ),
                None,
                vec![n(1, "foo", &format!(r#", "Key": "{}""#, key_a("nodekey")))],
            ),
            (
                "change_key_signature",
                vec![n(1, "foo", "")],
                r#"{"PeersChangedPatch": [{"NodeID": 1, "KeySignature": "AwQ="}]}"#.to_string(),
                None,
                vec![n(1, "foo", r#", "KeySignature": "AwQ=""#)],
            ),
            (
                "change_disco_key",
                vec![n(1, "foo", "")],
                format!(
                    r#"{{"PeersChangedPatch": [{{"NodeID": 1, "DiscoKey": "{}"}}]}}"#,
                    key_a("discokey")
                ),
                None,
                vec![n(1, "foo", &format!(r#", "DiscoKey": "{}""#, key_a("discokey")))],
            ),
            (
                "change_online",
                vec![n(1, "foo", "")],
                r#"{"PeersChangedPatch": [{"NodeID": 1, "Online": true}]}"#.to_string(),
                None,
                vec![n(1, "foo", r#", "Online": true"#)],
            ),
            (
                "change_last_seen",
                vec![n(1, "foo", "")],
                r#"{"PeersChangedPatch": [{"NodeID": 1, "LastSeen": "1970-01-01T00:02:03Z"}]}"#
                    .to_string(),
                None,
                vec![n(1, "foo", r#", "LastSeen": "1970-01-01T00:02:03Z""#)],
            ),
            (
                "change_key_expiry",
                vec![n(1, "foo", "")],
                r#"{"PeersChangedPatch": [{"NodeID": 1, "KeyExpiry": "1970-01-01T00:02:03Z"}]}"#
                    .to_string(),
                None,
                vec![n(1, "foo", r#", "KeyExpiry": "1970-01-01T00:02:03Z""#)],
            ),
        ];
        for (name, prev, response, now, want) in cases {
            let mut aggregate = NetmapAggregate::new();
            let opening = format!(
                r#"{{"Node": {{"ID": 1000, "Addresses": ["192.0.2.1/32"]}}, "Peers": [{}]}}"#,
                prev.join(", ")
            );
            aggregate.apply(opening.as_bytes(), t0()).unwrap();
            let now = now.unwrap_or_else(t0);
            aggregate
                .apply(response.as_bytes(), now)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            let want: Vec<&str> = want.iter().map(String::as_str).collect();
            assert_eq!(peers(&aggregate), nodes(&want), "{name}");
            // The client's typed fold, case for case (Go's test drives `mapSession` itself).
            let live = super::super::fold::tests::folded(&[&opening, &response], now);
            let live: Vec<_> = live.peers.values().map(|p| (**p).clone()).collect();
            assert_eq!(live, nodes(&want), "{name}: the fold");
            live_fold_matches_replay(&[&opening, &response], &aggregate, now);
        }
    }

    /// Go `TestNetmapForResponse`, every subtest: an omitted filter, DNS config, domain and self node
    /// keep the last ones; `CollectServices` is false until set and kept when unset; and the
    /// named-filter sequence, compared by content and in Go's sorted-by-name order.
    #[test]
    fn netmap_for_response_matches_go() {
        // implicit_packetfilter (Go's example destination is `192.0.2.4` here)
        let rule = r#"[{"SrcIPs": ["*"], "DstPorts": [{"IP": "192.0.2.4", "Ports": {"First": 22, "Last": 22}}]}]"#;
        let nm1 = frame_of(&aggregate(&[&format!(
            r#"{{"Node": {{"ID": 1}}, "PacketFilter": {rule}}}"#
        )]));
        let nm2 = frame_of(&aggregate(&[
            &format!(r#"{{"Node": {{"ID": 1}}, "PacketFilter": {rule}}}"#),
            r#"{"Node": {"ID": 1}, "PacketFilter": null}"#,
        ]));
        let base = |frame: &[u8]| value(frame, "PacketFilters")["base"].clone();
        assert_eq!(
            base(&nm1),
            serde_json::from_str::<serde_json::Value>(rule).unwrap()
        );
        assert_eq!(base(&nm2), base(&nm1), "implicit_packetfilter");

        // implicit_dnsconfig
        let nm2 = frame_of(&aggregate(&[
            r#"{"Node": {"ID": 1}, "DNSConfig": {"Domains": ["foo", "bar"]}}"#,
            r#"{"Node": {"ID": 1}, "DNSConfig": null}"#,
        ]));
        assert_eq!(
            value(&nm2, "DNSConfig"),
            serde_json::json!({"Domains": ["foo", "bar"]}),
            "implicit_dnsconfig"
        );

        // collect_services: unset is false, then false, true, and unset keeps true.
        let mut aggregate = NetmapAggregate::new();
        let mut collect = |frame: &str| {
            aggregate.apply(frame.as_bytes(), t0()).unwrap();
            value(&frame_of(&aggregate), "CollectServices")
                .as_bool()
                .unwrap_or(false)
        };
        assert!(!collect(r#"{"Node": {"ID": 1}}"#));
        assert!(!collect(r#"{"Node": {"ID": 1}, "CollectServices": false}"#));
        assert!(collect(r#"{"Node": {"ID": 1}, "CollectServices": true}"#));
        assert!(collect(r#"{"Node": {"ID": 1}}"#), "collect_services");

        // implicit_domain, and a `null` Domain (Go's zero string) alongside a real change.
        let mut aggregate = self::aggregate(&[
            &format!(
                r#"{{"Node": {{"ID": 1}}, "Domain": "foo.com", "Peers": [{TEST_NODE_1}, {TEST_NODE_2}]}}"#
            ),
            r#"{"Node": {"ID": 1}}"#,
        ]);
        assert_eq!(
            value(&frame_of(&aggregate), "Domain"),
            "foo.com",
            "implicit_domain"
        );
        aggregate
            .apply(br#"{"Domain": null, "PeersRemoved": [99002]}"#, t0())
            .expect("a null Domain is Go's empty string, not an error");
        assert_eq!(value(&frame_of(&aggregate), "Domain"), "foo.com");
        assert_eq!(aggregate.peer_ids().collect::<Vec<_>>(), [99001]);

        // implicit_node
        let nm1 = frame_of(&self::aggregate(&[r#"{"Node": {"Name": "foo"}}"#]));
        let nm2 = frame_of(&self::aggregate(&[r#"{"Node": {"Name": "foo"}}"#, "{}"]));
        assert_eq!(value(&nm1, "Node"), serde_json::json!({"Name": "foo"}));
        assert_eq!(value(&nm2, "Node"), value(&nm1, "Node"), "implicit_node");

        // named_packetfilter (Go's two example sources are `192.0.2.1`/`192.0.2.2` here)
        let pf = |src: &str| {
            format!(
                r#"[{{"SrcIPs": ["{src}"], "DstPorts": [{{"IP": "192.0.2.4", "Ports": {{"First": 22, "Last": 22}}}}]}}]"#
            )
        };
        let (pf_a, pf_b) = (pf("192.0.2.1"), pf("192.0.2.2"));
        let rules = |j: &str| serde_json::from_str::<serde_json::Value>(j).unwrap();
        let mut aggregate = NetmapAggregate::new();
        let mut step = |frame: String| {
            aggregate.apply(frame.as_bytes(), t0()).unwrap();
            named_filters(&frame_of(&aggregate))
        };
        assert_eq!(
            step(format!(
                r#"{{"Node": {{"ID": 1}}, "PacketFilter": {pf_a}, "PacketFilters": {{"pf-b": {pf_b}}}}}"#
            )),
            [
                ("*".to_string(), serde_json::Value::Null),
                ("base".to_string(), rules(&pf_a)),
                ("pf-b".to_string(), rules(&pf_b)),
            ],
            "mix of old and new style: A then B"
        );
        let nm2 =
            step(r#"{"Node": {"ID": 1}, "PacketFilter": null, "PacketFilters": null}"#.into());
        assert_eq!(
            nm2,
            [
                ("*".to_string(), serde_json::Value::Null),
                ("base".to_string(), rules(&pf_a)),
                ("pf-b".to_string(), rules(&pf_b)),
            ],
            "no-op change keeps both, rules included"
        );
        assert_eq!(
            step(format!(
                r#"{{"Node": {{"ID": 1}}, "PacketFilters": {{"*": null, "pf-b": {pf_b}}}}}"#
            )),
            [
                ("*".to_string(), serde_json::Value::Null),
                ("pf-b".to_string(), rules(&pf_b)),
            ],
            "new style with clear: B alone"
        );
        assert_eq!(
            step(format!(
                r#"{{"Node": {{"ID": 1}}, "PacketFilters": {{"pf-a": {pf_a}}}}}"#
            )),
            [
                ("*".to_string(), serde_json::Value::Null),
                ("pf-a".to_string(), rules(&pf_a)),
                ("pf-b".to_string(), rules(&pf_b)),
            ],
            "A added back by name, not as base: A then B"
        );
        // Same-name replacement replaces the rules; a non-null "*" is ignored.
        assert_eq!(
            step(format!(
                r#"{{"PacketFilters": {{"*": {pf_a}, "pf-a": {pf_b}}}}}"#
            )),
            [
                ("*".to_string(), serde_json::Value::Null),
                ("pf-a".to_string(), rules(&pf_b)),
                ("pf-b".to_string(), rules(&pf_b)),
            ],
        );
    }

    /// Go `TestNetmapForResponse`'s typed assertions on the fold itself (review 88 M12): the
    /// collect-services sequence, the DNS and domain stickiness, and the named filters in Go's
    /// concatenation (name) order, each chunk the compiled form of the rules control sent.
    #[test]
    fn netmap_for_response_matches_go_on_the_typed_fold() {
        use alloc::sync::Arc;

        use super::super::fold::tests::folded;
        let view = |frames: &[&str]| crate::NetmapView::new(Arc::new(folded(frames, t0())));

        let collect = [
            (vec![r#"{"Node": {"ID": 1}}"#], false),
            (
                vec![r#"{"Node": {"ID": 1}, "CollectServices": false}"#],
                false,
            ),
            (
                vec![r#"{"Node": {"ID": 1}, "CollectServices": true}"#],
                true,
            ),
            (
                vec![
                    r#"{"Node": {"ID": 1}, "CollectServices": true}"#,
                    r#"{"Node": {"ID": 1}}"#,
                ],
                true,
            ),
        ];
        for (frames, want) in collect {
            assert_eq!(
                view(&frames).collect_services(),
                want,
                "collect_services {frames:?}"
            );
        }
        // Go's `implicit_dnsconfig`: the opening map's whole DNS configuration, then the same one
        // after a response with none (review 88 M12: the opening output, not only the second).
        let opening = r#"{"Node": {"ID": 1}, "DNSConfig": {"Domains": ["foo", "bar"]}}"#;
        let want = crate::DnsConfig {
            search_domains: vec!["foo".to_string(), "bar".to_string()],
            ..Default::default()
        };
        assert_eq!(
            view(&[opening]).dns(),
            Some(&want),
            "implicit_dnsconfig, nm1"
        );
        let dns = view(&[opening, r#"{"Node": {"ID": 1}, "DNSConfig": null}"#]);
        assert_eq!(dns.dns(), Some(&want), "implicit_dnsconfig, nm2");
        let domain = view(&[
            r#"{"Node": {"ID": 1}, "Domain": "foo.com"}"#,
            r#"{"Domain": null}"#,
        ]);
        assert_eq!(domain.domain(), "foo.com", "implicit_domain");
        // Go's `implicit_node`: the whole self node, with its computed names, after the opening
        // map and again after a response without one (review 88 M12).
        let want = {
            let wire: ts_control_serde::Node = serde_json::from_str(r#"{"Name": "foo"}"#).unwrap();
            crate::Node::from_self(&wire)
        };
        assert_eq!(
            (want.id, want.hostname.as_str(), want.extra.name.as_str()),
            (0, "foo", "foo")
        );
        assert_eq!(want.extra.hostinfo, None);
        let names = crate::DisplayNames {
            name: "foo".into(),
            host_if_different: String::new(),
            name_with_host: "foo".into(),
        };
        for frames in [
            &[r#"{"Node": {"Name": "foo"}}"#][..],
            &[r#"{"Node": {"Name": "foo"}}"#, "{}"],
        ] {
            let node = view(frames);
            let self_node = node.self_node().expect("implicit_node: a self node");
            assert_eq!(self_node, &want, "implicit_node {frames:?}");
            assert_eq!(
                node.display_names(self_node),
                names,
                "implicit_node {frames:?}"
            );
        }

        let pf = |src: &str| {
            format!(
                r#"[{{"SrcIPs": ["{src}"], "DstPorts": [{{"IP": "192.0.2.4", "Ports": {{"First": 22, "Last": 22}}}}]}}]"#
            )
        };
        let (pf_a, pf_b) = (pf("192.0.2.1"), pf("192.0.2.2"));
        let compiled = |json: &str| {
            let rules: ts_packetfilter_serde::Ruleset<'_> = serde_json::from_str(json).unwrap();
            Arc::new(
                ts_packetfilter_state::rules_to_pf(&rules).collect::<ts_packetfilter::Ruleset>(),
            )
        };
        let chunks = |frames: &[&str]| {
            view(frames)
                .packet_filter()
                .chunks()
                .map(|(name, chunk)| (name.to_owned(), chunk.rules.clone()))
                .collect::<Vec<_>>()
        };
        let first = format!(
            r#"{{"Node": {{"ID": 1}}, "PacketFilter": {pf_a}, "PacketFilters": {{"pf-b": {pf_b}}}}}"#
        );
        let noop = r#"{"Node": {"ID": 1}, "PacketFilter": null, "PacketFilters": null}"#;
        let clear =
            format!(r#"{{"Node": {{"ID": 1}}, "PacketFilters": {{"*": null, "pf-b": {pf_b}}}}}"#);
        let add_a = format!(r#"{{"Node": {{"ID": 1}}, "PacketFilters": {{"pf-a": {pf_a}}}}}"#);
        let n = |s: &str| s.to_string();
        assert_eq!(
            chunks(&[&first]),
            [(n("base"), compiled(&pf_a)), (n("pf-b"), compiled(&pf_b))],
            "A then B"
        );
        assert_eq!(
            chunks(&[&first, noop]),
            chunks(&[&first]),
            "no-op change keeps both"
        );
        assert_eq!(
            chunks(&[&first, noop, &clear]),
            [(n("pf-b"), compiled(&pf_b))],
            "new style with clear: B alone"
        );
        assert_eq!(
            chunks(&[&first, noop, &clear, &add_a]),
            [(n("pf-a"), compiled(&pf_a)), (n("pf-b"), compiled(&pf_b))],
            "A added back by name, ordered before B"
        );
    }

    /// The emitted named filters, in emitted order, with their rules.
    fn named_filters(frame: &[u8]) -> Vec<(String, serde_json::Value)> {
        let object: RawObject = serde_json::from_slice(frame).unwrap();
        let raw = member(&object, "PacketFilters").expect("filters emitted");
        let named = raw_object(raw).unwrap().unwrap();
        named
            .0
            .iter()
            .map(|(name, rules)| (name.clone(), serde_json::from_str(rules.get()).unwrap()))
            .collect()
    }

    /// Go `TestDeltaDERPMap`, every case and step (Go's example DERP node address is `192.0.2.10`
    /// here), plus the two rules it has no case for: `omitDefaultRegions` is inherited with the
    /// regions, and a `null` region is dropped.
    #[test]
    fn delta_derp_map_matches_go() {
        let region = |ipv4: &str| {
            serde_json::json!({"1": {"RegionID": 1, "RegionCode": "", "RegionName": "", "Nodes": [{
                "Name": "derp1a", "RegionID": 1, "HostName": "derp1a.invalid",
                "IPv4": ipv4, "IPv6": "none"}]}})
        };
        let (regions1, regions2) = (region("192.0.2.10"), region("127.0.0.1"));
        let score = |s: serde_json::Value| serde_json::json!({"RegionScore": s});
        let cases: Vec<(&str, Vec<(serde_json::Value, serde_json::Value)>)> = vec![
            (
                "nothing-to-nothing",
                vec![
                    (serde_json::Value::Null, serde_json::Value::Null),
                    (serde_json::Value::Null, serde_json::Value::Null),
                ],
            ),
            (
                "regions-sticky",
                vec![
                    (
                        serde_json::json!({"Regions": regions1}),
                        serde_json::json!({"Regions": regions1}),
                    ),
                    (
                        serde_json::json!({}),
                        serde_json::json!({"Regions": regions1}),
                    ),
                ],
            ),
            (
                "regions-change",
                vec![
                    (
                        serde_json::json!({"Regions": regions1}),
                        serde_json::json!({"Regions": regions1}),
                    ),
                    (
                        serde_json::json!({"Regions": regions2}),
                        serde_json::json!({"Regions": regions2}),
                    ),
                ],
            ),
            (
                "home-params",
                vec![
                    (
                        serde_json::json!({"Regions": regions1}),
                        serde_json::json!({"Regions": regions1}),
                    ),
                    (
                        serde_json::json!({"HomeParams": score(serde_json::json!({"1": 0.5}))}),
                        serde_json::json!({"Regions": regions1, "HomeParams": score(serde_json::json!({"1": 0.5}))}),
                    ),
                ],
            ),
            (
                "home-params-sub-fields",
                vec![
                    (
                        serde_json::json!({"Regions": regions1, "HomeParams": score(serde_json::json!({"1": 0.5}))}),
                        serde_json::json!({"Regions": regions1, "HomeParams": score(serde_json::json!({"1": 0.5}))}),
                    ),
                    (
                        serde_json::json!({"HomeParams": {"RegionScore": null}}),
                        serde_json::json!({"Regions": regions1, "HomeParams": score(serde_json::json!({"1": 0.5}))}),
                    ),
                    (
                        serde_json::json!({"HomeParams": score(serde_json::json!({}))}),
                        serde_json::json!({"Regions": regions1, "HomeParams": score(serde_json::json!({}))}),
                    ),
                ],
            ),
            (
                "omit-default-regions-inherited",
                vec![
                    (
                        serde_json::json!({"Regions": {}, "omitDefaultRegions": true}),
                        serde_json::json!({"Regions": {}, "omitDefaultRegions": true}),
                    ),
                    (
                        serde_json::json!({"HomeParams": score(serde_json::json!({"1": 0.5}))}),
                        serde_json::json!({"Regions": {}, "omitDefaultRegions": true, "HomeParams": score(serde_json::json!({"1": 0.5}))}),
                    ),
                    (
                        serde_json::json!({"Regions": null, "omitDefaultRegions": false}),
                        serde_json::json!({"Regions": {}, "omitDefaultRegions": true, "HomeParams": score(serde_json::json!({"1": 0.5}))}),
                    ),
                    (
                        serde_json::json!({"Regions": regions1}),
                        serde_json::json!({"Regions": regions1, "HomeParams": score(serde_json::json!({"1": 0.5}))}),
                    ),
                ],
            ),
            (
                "null-region-dropped",
                vec![
                    (
                        serde_json::json!({"Regions": {"2": null, "1": regions1["1"]}}),
                        serde_json::json!({"Regions": regions1}),
                    ),
                    (
                        serde_json::json!({"Regions": {"1": null}}),
                        serde_json::json!({"Regions": {}}),
                    ),
                ],
            ),
        ];
        for (name, steps) in cases {
            let mut aggregate = NetmapAggregate::new();
            let mut frames = Vec::new();
            for (i, (got, want)) in steps.into_iter().enumerate() {
                let frame = serde_json::json!({"Node": {"ID": 1}, "DERPMap": got});
                aggregate
                    .apply(&serde_json::to_vec(&frame).unwrap(), t0())
                    .unwrap_or_else(|e| panic!("{name} step {i}: {e}"));
                frames.push(frame.to_string());
                let frames: Vec<&str> = frames.iter().map(String::as_str).collect();
                live_fold_matches_replay(&frames, &aggregate, t0());
                let emitted = frame_of(&aggregate);
                assert_eq!(value(&emitted, "DERPMap"), want, "{name} step {i}");
                // The emitted map is what a replay installs.
                let replayed = NetmapAggregate::from_frame(&emitted, t0()).unwrap();
                assert_eq!(
                    value(&frame_of(&replayed), "DERPMap"),
                    want,
                    "{name} step {i} replay"
                );
            }
        }
    }

    /// Go `TestNetmapDisplayMessage`, every case, comparing whole messages.
    #[test]
    fn netmap_display_message_matches_go() {
        let title = |t: &str| serde_json::json!({"Title": t});
        let ab = r#"{"DisplayMessages": {"message-a": {"Title": "Message A"}, "message-b": {"Title": "Message B"}}}"#;
        let full = serde_json::json!({
            "Title": "Testing", "Text": "This is a test message", "Severity": "high",
            "ImpactsConnectivity": true,
            "PrimaryAction": {"URL": "https://www.example.com", "Label": "Learn more"}
        });
        let cases: Vec<(&str, Option<&str>, String, serde_json::Value)> = vec![
            (
                "basic-set",
                None,
                serde_json::json!({"DisplayMessages": {"test-message": full}}).to_string(),
                serde_json::json!({"test-message": full}),
            ),
            (
                "delete-one",
                Some(ab),
                r#"{"DisplayMessages": {"message-a": null}}"#.into(),
                serde_json::json!({"message-b": title("Message B")}),
            ),
            (
                "update-one",
                Some(ab),
                r#"{"DisplayMessages": {"message-a": {"Title": "Message A updated"}}}"#.into(),
                serde_json::json!({"message-a": title("Message A updated"), "message-b": title("Message B")}),
            ),
            (
                "add-one",
                Some(r#"{"DisplayMessages": {"message-a": {"Title": "Message A"}}}"#),
                r#"{"DisplayMessages": {"message-b": {"Title": "Message B"}}}"#.into(),
                serde_json::json!({"message-a": title("Message A"), "message-b": title("Message B")}),
            ),
            (
                "delete-all",
                Some(ab),
                r#"{"DisplayMessages": {"*": null}}"#.into(),
                serde_json::Value::Null,
            ),
            (
                "delete-all-and-add",
                Some(ab),
                r#"{"DisplayMessages": {"*": null, "message-c": {"Title": "Message C"}}}"#.into(),
                serde_json::json!({"message-c": title("Message C")}),
            ),
        ];
        // Go's typed `DisplayMessage` for each golden, so the fold is held to the Go value directly
        // and not only to the cache's projection of it (review 88 M12).
        let typed = |want: &serde_json::Value| -> BTreeMap<String, super::super::DisplayMessage> {
            let s = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or_default().to_string();
            want.as_object()
                .into_iter()
                .flatten()
                .map(|(id, m)| {
                    (
                        id.clone(),
                        super::super::DisplayMessage {
                            title: s(m, "Title"),
                            text: s(m, "Text"),
                            severity: s(m, "Severity"),
                            impacts_connectivity: m["ImpactsConnectivity"]
                                .as_bool()
                                .unwrap_or(false),
                            primary_action: m
                                .get("PrimaryAction")
                                .map(|a| (s(a, "URL"), s(a, "Label"))),
                        },
                    )
                })
                .collect()
        };
        for (name, initial, response, want) in cases {
            let mut frames = vec![SELF];
            frames.extend(initial);
            frames.push(&response);
            let emitted = frame_of(&aggregate(&frames));
            assert_eq!(value(&emitted, "DisplayMessages"), want, "{name}");
            assert_eq!(
                super::super::fold::tests::folded(&frames, t0()).display_messages_with_health(),
                typed(&want),
                "{name}: the typed fold"
            );
        }
    }

    /// Go `TestUpsertReplaysUserProfiles`, adapted: the netmap's profiles are its users' (never id
    /// 0), they survive an upsert and a patch that carry no profiles, and a resent profile
    /// replaces the old one. Go's delivery counts and order are the runtime's, not the fold's.
    #[test]
    fn upsert_replays_user_profiles_matches_go() {
        let peer = r#"{"ID": 1, "StableID": "peer", "Name": "peer.example.ts.net.", "User": 100,
            "Sharer": 200, "Addresses": ["192.0.2.1/32"]}"#;
        let profiles = |aggregate: &NetmapAggregate| {
            value(&frame_of(aggregate), "UserProfiles")
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|p| {
                    (
                        p["ID"].as_i64().unwrap(),
                        p["LoginName"].as_str().unwrap().to_string(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let mut aggregate = aggregate(&[&format!(
            r#"{{"Node": {{"Name": "self.example.ts.net."}}, "Peers": [{peer}], "UserProfiles": [
                {{"ID": 0, "LoginName": "invalid@example.com"}},
                {{"ID": 100, "LoginName": "user@example.com"}},
                {{"ID": 200, "LoginName": "sharer@example.com"}}]}}"#
        )]);
        let want = vec![
            (100, "user@example.com".to_string()),
            (200, "sharer@example.com".to_string()),
        ];
        assert_eq!(profiles(&aggregate), want);

        let replacement = peer.replace(
            r#""192.0.2.1/32"]"#,
            r#""192.0.2.1/32"], "AllowedIPs": ["192.0.2.1/32", "192.0.2.2/32"]"#,
        );
        aggregate
            .apply(
                format!(r#"{{"PeersChanged": [{replacement}]}}"#).as_bytes(),
                t0(),
            )
            .unwrap();
        assert_eq!(
            profiles(&aggregate),
            want,
            "an upsert without profiles keeps them"
        );
        aggregate
            .apply(
                br#"{"PeersChangedPatch": [{"NodeID": 1, "Endpoints": ["192.0.2.9:1111"]}]}"#,
                t0(),
            )
            .unwrap();
        assert_eq!(profiles(&aggregate), want, "a patch keeps them");

        aggregate
            .apply(
                br#"{"UserProfiles": [{"ID": 100, "LoginName": "renamed@example.com"}]}"#,
                t0(),
            )
            .unwrap();
        assert_eq!(
            profiles(&aggregate),
            [
                (100, "renamed@example.com".to_string()),
                (200, "sharer@example.com".to_string())
            ]
        );
    }

    /// Cold-replaying the aggregate's frame through [`NetmapFrameDecoder`] must install the exact
    /// same peer rows as the live fold (`MapSessionFold`).
    fn assert_installed_and_replayed_peers_match(frames: &[&str]) -> Vec<crate::Node> {
        let agg = aggregate(frames);
        let live = super::super::fold::tests::folded(frames, t0());
        let live_peers: Vec<crate::Node> = live.peers.values().map(|p| (**p).clone()).collect();
        let replayed_frame = frame_of(&agg);
        let replayed = match state_update_from_frame(&replayed_frame)
            .expect("cached frame decodes")
            .peer_update
        {
            Some(crate::PeerUpdate::Full(rows)) => rows,
            other => panic!("cached frame must replay PeerUpdate::Full, got {other:?}"),
        };
        assert_eq!(
            live_peers, replayed,
            "installed live peers must match cold-replayed peers"
        );
        live_peers
    }

    /// Go `patchifyPeersChanged` + `peerChangeDiff` + `updatePeersStateFromResponse`
    /// (`control/controlclient/map.go:210, 632-635, 696-752, 758-972`): a patch-eligible
    /// `PeersChanged` row for an existing peer keeps its prior `Cap` when the restated row omits
    /// `Cap` or sends `0`/`null`, including when patchable fields such as `Key`, `DiscoKey`, or
    /// `Endpoints` change, and when the prior `Cap` came from a `PeersChangedPatch`.
    #[test]
    fn peer_cap_preserved_on_patchable_restatement() {
        use ts_capabilityversion::CapabilityVersion;

        let key1 = key_a("nodekey");
        let key2 = format!("nodekey:{}", "22".repeat(32));
        let disco1 = key_a("discokey");
        let disco2 = format!("discokey:{}", "33".repeat(32));
        let base_peer = |extra: &str| {
            format!(
                r#"{{"ID": 1, "StableID": "p1", "Name": "p1.example.ts.net.", "User": 10,
                    "Addresses": ["100.64.0.2/32"], "AllowedIPs": ["100.64.0.2/32"]{extra}}}"#
            )
        };
        let init = format!(
            r#"{{"Node": {{"ID": 100, "Name": "self.example.ts.net."}},
                "Peers": [{}]}}"#,
            base_peer(&format!(
                r#", "Cap": 152, "Key": "{key1}", "DiscoKey": "{disco1}""#
            ))
        );

        // Absent Cap, Cap: 0, and Cap: null in an otherwise patchable row all preserve 152.
        for cap_field in ["", r#", "Cap": 0"#, r#", "Cap": null"#] {
            let restate = format!(
                r#"{{"PeersChanged": [{}]}}"#,
                base_peer(&format!(
                    r#", "Key": "{key1}", "DiscoKey": "{disco1}",
                        "Endpoints": ["192.0.2.9:41641"]{cap_field}"#
                ))
            );
            let rows = assert_installed_and_replayed_peers_match(&[&init, &restate]);
            assert_eq!(rows.len(), 1);
            assert_eq!(
                rows[0].cap,
                CapabilityVersion::V152,
                "cap_field={cap_field:?}"
            );
        }

        // Go applies every number but zero, so a negative one replaces 152. It is held as 1.
        let negative = format!(
            r#"{{"PeersChanged": [{}]}}"#,
            base_peer(&format!(
                r#", "Key": "{key1}", "DiscoKey": "{disco1}", "Cap": -1"#
            ))
        );
        let rows = assert_installed_and_replayed_peers_match(&[&init, &negative]);
        assert_eq!(u16::from(rows[0].cap), 1);

        // Go patches Key and DiscoKey changes (`map.go:808-811, 825-828`), so rotating both while
        // omitting Cap still preserves Cap 152 and installs the new keys.
        let rotate_keys = format!(
            r#"{{"PeersChanged": [{}]}}"#,
            base_peer(&format!(r#", "Key": "{key2}", "DiscoKey": "{disco2}""#))
        );
        let rows = assert_installed_and_replayed_peers_match(&[&init, &rotate_keys]);
        assert_eq!(rows[0].cap, CapabilityVersion::V152);
        assert_eq!(rows[0].node_key.to_string(), key2);
        assert_eq!(
            rows[0].disco_key.as_ref().map(ToString::to_string),
            Some(disco2.clone())
        );

        // A Cap raised via PeersChangedPatch must also survive a subsequent patchable restatement
        // that omits Cap, proving the aggregate keeps its tracked peer Cap in sync across patches.
        let init_151 = format!(
            r#"{{"Node": {{"ID": 100, "Name": "self.example.ts.net."}},
                "Peers": [{}]}}"#,
            base_peer(r#", "Cap": 151"#)
        );
        let patch_152 = r#"{"PeersChangedPatch": [{"NodeID": 1, "Cap": 152}]}"#;
        let restate_no_cap = format!(r#"{{"PeersChanged": [{}]}}"#, base_peer(""));
        let rows =
            assert_installed_and_replayed_peers_match(&[&init_151, patch_152, &restate_no_cap]);
        assert_eq!(rows[0].cap, CapabilityVersion::V152);
    }

    /// Go `peerChangeDiff` (`control/controlclient/map.go:872-890`) replaces `CapMap` even when
    /// the restated row carries a new map, an empty `{}` map, or omits `CapMap`, while still
    /// preserving `Cap` when `Cap` is omitted.
    #[test]
    fn peer_cap_map_updates_and_clears_while_preserving_cap() {
        use ts_capabilityversion::CapabilityVersion;

        let base_peer = |extra: &str| {
            format!(
                r#"{{"ID": 1, "StableID": "p1", "Name": "p1.example.ts.net.",
                    "Addresses": ["100.64.0.2/32"]{extra}}}"#
            )
        };
        let init = format!(
            r#"{{"Node": {{"ID": 100, "Name": "self.example.ts.net."}},
                "Peers": [{}]}}"#,
            base_peer(r#", "Cap": 152, "CapMap": {"https://tailscale.com/cap/a": [true]}"#)
        );

        let change_map = format!(
            r#"{{"PeersChanged": [{}]}}"#,
            base_peer(r#", "CapMap": {"https://tailscale.com/cap/b": ["v"]}"#)
        );
        let rows = assert_installed_and_replayed_peers_match(&[&init, &change_map]);
        assert_eq!(rows[0].cap, CapabilityVersion::V152);
        assert!(!rows[0].has_node_attr("https://tailscale.com/cap/a"));
        assert!(rows[0].has_node_attr("https://tailscale.com/cap/b"));

        let empty_map = format!(
            r#"{{"PeersChanged": [{}]}}"#,
            base_peer(r#", "CapMap": {}"#)
        );
        let rows = assert_installed_and_replayed_peers_match(&[&init, &change_map, &empty_map]);
        assert_eq!(rows[0].cap, CapabilityVersion::V152);
        assert!(rows[0].cap_map.is_empty(), "empty CapMap must clear prior");

        let omitted_map = format!(r#"{{"PeersChanged": [{}]}}"#, base_peer(""));
        let rows = assert_installed_and_replayed_peers_match(&[&init, &omitted_map]);
        assert_eq!(rows[0].cap, CapabilityVersion::V152);
        assert!(
            rows[0].cap_map.is_empty(),
            "omitted CapMap must clear prior"
        );
    }

    /// An explicit non-zero `Cap` on a patchable restatement updates `Cap` in both directions:
    /// downgrade (`152 -> 151`) and upgrade (`151 -> 152`) (`control/controlclient/map.go:632-635`).
    #[test]
    fn peer_cap_explicit_downgrade_and_upgrade_on_restatement() {
        use ts_capabilityversion::CapabilityVersion;

        let base_peer = |extra: &str| {
            format!(
                r#"{{"ID": 1, "StableID": "p1", "Name": "p1.example.ts.net.",
                    "Addresses": ["100.64.0.2/32"]{extra}}}"#
            )
        };
        let init = format!(
            r#"{{"Node": {{"ID": 100, "Name": "self.example.ts.net."}},
                "Peers": [{}]}}"#,
            base_peer(r#", "Cap": 152"#)
        );
        let down = format!(r#"{{"PeersChanged": [{}]}}"#, base_peer(r#", "Cap": 151"#));
        let up = format!(r#"{{"PeersChanged": [{}]}}"#, base_peer(r#", "Cap": 152"#));
        let omitted = format!(r#"{{"PeersChanged": [{}]}}"#, base_peer(""));

        let rows = assert_installed_and_replayed_peers_match(&[&init, &down]);
        assert_eq!(rows[0].cap, CapabilityVersion::V151);

        let rows = assert_installed_and_replayed_peers_match(&[&init, &down, &up]);
        assert_eq!(rows[0].cap, CapabilityVersion::V152);

        let rows = assert_installed_and_replayed_peers_match(&[&init, &down, &up, &omitted]);
        assert_eq!(rows[0].cap, CapabilityVersion::V152);
    }

    /// Non-patchable changes (rename, address change), a newly added peer, a fresh full `Peers`
    /// set, and a peer removed and re-upserted in the same frame all replace the row wholesale
    /// (`control/controlclient/map.go:558-596, 793-797, 829-833`), so an absent `Cap` reads as
    /// `CapabilityVersion::ZERO`.
    #[test]
    fn peer_cap_not_preserved_on_replacement_new_row_or_full_set() {
        use ts_capabilityversion::CapabilityVersion;

        let init = r#"{"Node": {"ID": 100, "Name": "self.example.ts.net."},
            "Peers": [{"ID": 1, "StableID": "p1", "Name": "p1.example.ts.net.",
                "Addresses": ["100.64.0.2/32"], "Cap": 152}]}"#;

        // Rename forces replacement -> Cap drops to ZERO.
        let rename = r#"{"PeersChanged": [{"ID": 1, "StableID": "p1",
            "Name": "renamed.example.ts.net.", "Addresses": ["100.64.0.2/32"]}]}"#;
        let rows = assert_installed_and_replayed_peers_match(&[init, rename]);
        assert_eq!(rows[0].cap, CapabilityVersion::ZERO);
        assert_eq!(rows[0].extra.name, "renamed.example.ts.net.");

        // Address change forces replacement -> Cap drops to ZERO.
        let readdr = r#"{"PeersChanged": [{"ID": 1, "StableID": "p1",
            "Name": "p1.example.ts.net.", "Addresses": ["100.64.0.99/32"]}]}"#;
        let rows = assert_installed_and_replayed_peers_match(&[init, readdr]);
        assert_eq!(rows[0].cap, CapabilityVersion::ZERO);

        // New peer in PeersChanged with absent Cap -> ZERO.
        let new_peer = r#"{"PeersChanged": [{"ID": 2, "StableID": "p2",
            "Name": "p2.example.ts.net.", "Addresses": ["100.64.0.3/32"]}]}"#;
        let rows = assert_installed_and_replayed_peers_match(&[init, new_peer]);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].cap, CapabilityVersion::V152);
        assert_eq!(rows[1].cap, CapabilityVersion::ZERO);

        // Fresh full Peers list replaces wholesale -> absent Cap is ZERO.
        let full = r#"{"Peers": [{"ID": 1, "StableID": "p1", "Name": "p1.example.ts.net.",
            "Addresses": ["100.64.0.2/32"]}]}"#;
        let rows = assert_installed_and_replayed_peers_match(&[init, full]);
        assert_eq!(rows[0].cap, CapabilityVersion::ZERO);

        // Removed and re-upserted in the same frame -> prior row was removed, so Cap is ZERO.
        let removed_and_changed = r#"{"PeersRemoved": [1], "PeersChanged": [{"ID": 1,
            "StableID": "p1", "Name": "p1.example.ts.net.", "Addresses": ["100.64.0.2/32"]}]}"#;
        let rows = assert_installed_and_replayed_peers_match(&[init, removed_and_changed]);
        assert_eq!(rows[0].cap, CapabilityVersion::ZERO);
    }

    /// Every field of Go `tailcfg.Node`, changed alone in a restatement that omits `Cap`, against
    /// Go `peerChangeDiff` (`control/controlclient/map.go:758-972`): a field Go patches keeps the
    /// peer's `Cap`, a field Go compares forces a replacement and the omitted `Cap` reads as zero,
    /// and a field Go skips (`map.go:779-783`) changes nothing. The base row sets every compared
    /// field to a non-default value, so each case changes exactly one; a liveness change before
    /// the restatement checks the aggregate decides on the row it holds, patches included.
    #[test]
    fn peer_cap_restatement_follows_go_field_by_field() {
        use serde_json::{Value, json};
        use ts_capabilityversion::CapabilityVersion;

        let base = json!({
            "ID": 1, "StableID": "p1", "Name": "p1.example.ts.net.", "User": 10, "Sharer": 20,
            "Key": key_a("nodekey"), "KeyExpiry": "2030-01-01T00:00:00Z", "KeySignature": "AQID",
            "Machine": key_a("mkey"), "DiscoKey": key_a("discokey"),
            "Addresses": ["100.64.0.2/32"], "AllowedIPs": ["100.64.0.2/32", "10.0.0.0/24"],
            "Endpoints": ["192.0.2.4:41641"], "HomeDERP": 1, "Hostinfo": {"OS": "linux"},
            "Created": "2024-01-01T00:00:00Z", "Tags": ["tag:a"],
            "PrimaryRoutes": ["10.0.0.0/24"], "LastSeen": "2024-01-02T00:00:00Z",
            "Online": false, "MachineAuthorized": true,
            "CapMap": {"https://tailscale.com/cap/a": [true]},
            "SelfNodeV4MasqAddrForThisPeer": "100.64.0.9",
            "SelfNodeV6MasqAddrForThisPeer": "fd7a:115c:a1e0::9",
            "ExitNodeDNSResolvers": [{"Addr": "192.0.2.53"}],
        });
        let mut init_peer = base.clone();
        init_peer["Cap"] = json!(152);
        let init =
            json!({"Node": {"ID": 100, "Name": "self.example.ts.net."}, "Peers": [init_peer]})
                .to_string();
        let liveness = r#"{"OnlineChange": {"1": true}, "PeerSeenChange": {"1": true}}"#;

        let patched: &[(&str, Value)] = &[
            ("Key", json!(format!("nodekey:{}", "22".repeat(32)))),
            ("KeyExpiry", json!("2031-01-01T00:00:00Z")),
            ("KeySignature", json!("BAUG")),
            ("DiscoKey", json!(format!("discokey:{}", "33".repeat(32)))),
            ("Endpoints", json!(["192.0.2.5:41641"])),
            ("HomeDERP", json!(2)),
            ("CapMap", json!({"https://tailscale.com/cap/b": [true]})),
            ("Online", json!(true)),
            ("LastSeen", json!("2024-01-03T00:00:00Z")),
            ("DataPlaneAuditLogID", json!("audit")),
            ("StableTailnetID", json!("tailnet")),
            ("Capabilities", json!(["https://tailscale.com/cap/c"])),
        ];
        let replaced: &[(&str, Value)] = &[
            ("StableID", json!("p1b")),
            ("Name", json!("p1b.example.ts.net.")),
            ("User", json!(11)),
            ("Sharer", json!(21)),
            ("Machine", json!(format!("mkey:{}", "44".repeat(32)))),
            ("Addresses", json!(["100.64.0.3/32"])),
            ("AllowedIPs", json!(["100.64.0.2/32"])),
            ("Hostinfo", json!({"OS": "macos"})),
            ("Created", json!("2025-01-01T00:00:00Z")),
            ("Tags", json!(["tag:b"])),
            ("PrimaryRoutes", json!([])),
            ("MachineAuthorized", json!(false)),
            ("UnsignedPeerAPIOnly", json!(true)),
            ("IsWireGuardOnly", json!(true)),
            ("IsJailed", json!(true)),
            ("Expired", json!(true)),
            ("SelfNodeV4MasqAddrForThisPeer", json!("100.64.0.10")),
            ("SelfNodeV6MasqAddrForThisPeer", Value::Null),
            ("ExitNodeDNSResolvers", json!([{"Addr": "192.0.2.54"}])),
            (
                "ExitNodeDNSResolvers",
                json!([
                    {"Addr": "192.0.2.53"},
                    {"Addr": "https://dns.example/dns-query"}
                ]),
            ),
            (
                "ExitNodeDNSResolvers",
                json!([
                    {"Addr": "192.0.2.53", "BootstrapResolution": ["192.0.2.54"]}
                ]),
            ),
        ];
        let cases = patched
            .iter()
            .map(|case| (case, CapabilityVersion::V152))
            .chain(replaced.iter().map(|case| (case, CapabilityVersion::ZERO)));
        for ((member, value), want) in cases {
            let mut row = base.clone();
            row[*member] = value.clone();
            let restate = json!({"PeersChanged": [row]}).to_string();
            for frames in [&[&*init, &*restate][..], &[&*init, liveness, &*restate][..]] {
                let rows = assert_installed_and_replayed_peers_match(frames);
                assert_eq!(
                    rows[0].cap,
                    want,
                    "{member} changed, {} frames",
                    frames.len()
                );
            }
        }

        // Positive control: the base row restated unchanged keeps Cap.
        let restate = json!({"PeersChanged": [base]}).to_string();
        let rows = assert_installed_and_replayed_peers_match(&[&init, &restate]);
        assert_eq!(rows[0].cap, CapabilityVersion::V152);
    }
}

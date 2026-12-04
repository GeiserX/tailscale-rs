//! [`NetmapCacheWriter`]: the netmap cache, written from the installed netmap (capability versions
//! 135 and 149).
//!
//! Go writes its netmap cache from `ipn/ipnlocal`, after the netmap is installed:
//! `setNetMapLocked` stores the whole netmap once it has applied it (`local.go:7907-7928`: "we do
//! this after application to reduce the chance we will cache a QoD netmap"), and
//! `UpdateNetmapDelta` writes the changed peers once the node backend holds them (`local.go:2717`).
//! Both write views of the installed netmap, so a frame the client never installed is never
//! cached.
//!
//! Here the map poll decodes frames in `ts_control`, and the runtime installs them. The writer sits
//! between the two:
//!
//! 1. The map poll folds every frame into the writer's [`NetmapAggregate`] as it decodes it, and
//!    attaches a [`NetmapCacheAck`] to the [`StateUpdate`](super::StateUpdate) it yields.
//! 2. The runtime's peer tracker, its node backend, applies the update and then calls
//!    [`NetmapCacheAck::installed_with_peers`] with the peers it kept after its Tailnet-Lock
//!    filter.
//! 3. Only then does the writer persist the aggregate, with exactly those peers, and only if the
//!    aggregate is exactly the netmap the runtime has installed: every frame up to and including
//!    this one has been acknowledged, and no later frame has been folded yet. A later frame's
//!    acknowledgement writes the newer netmap instead.
//!
//! The decision to cache or discard is taken from the self node as of each frame, so a self-only
//! `CapMap` update that grants or withdraws `cache-network-maps` takes effect when it is installed
//! (Go `SelfHasCap` after `SetNetMap`). Discarding needs no complete history: a withdrawal, or a
//! frame the aggregate could not fold, drops the cache once installed even when an earlier update
//! was missed.
//!
//! The installed peer set can also shrink without a control update: when the runtime's Tailnet-Lock
//! authority arrives or changes, the peer tracker evicts the peers it no longer admits. Go never
//! sees this case, because it syncs the authority and filters the netmap before it installs it; here
//! the tracker reports the new set ([`NetmapCacheAck::installed_peers_changed`]) and the writer
//! rewrites the cache with it, or removes it when the netmap it holds is not the installed one.
//!
//! The writer also keeps this node's home DERP region (Go `nodeBackend.homeDERP`) and writes it on
//! the cached self node, so a cold start can rejoin its old home region before control answers. A
//! home-region change to a region that only a folded, not yet installed DERP map has is held, with
//! every change after it, in order, until that map's acknowledgement, and checked then.

use alloc::{
    collections::{BTreeSet, VecDeque},
    sync::Arc,
    vec::Vec,
};
use std::sync::{Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use ts_control_serde::NodeId;

use super::{
    netmap_aggregate::{FoldOutcome, NetmapAggregate},
    netmap_cache::{NetmapCache, netmap_caching_enabled},
};

/// The netmap cache, written from the netmap the runtime has installed.
///
/// Built by the control client from
/// [`Config::netmap_cache_dir`](crate::Config::netmap_cache_dir) and kept for the life of the
/// client, across map polls, so a resumed map session continues the netmap it holds. Cheap to
/// clone; every clone is the same writer.
#[derive(Clone)]
pub struct NetmapCacheWriter {
    cache: NetmapCache,
    state: Arc<Mutex<WriterState>>,
    /// Serialises the cache I/O, and holds the number of the newest operation performed, so an
    /// older operation that lost the race to the lock is dropped rather than undoing a newer one.
    io: Arc<tokio::sync::Mutex<u64>>,
}

impl core::fmt::Debug for NetmapCacheWriter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NetmapCacheWriter")
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
}

struct WriterState {
    /// Every frame of the map polls folded into one netmap.
    aggregate: NetmapAggregate,
    /// The number of frames folded that changed the netmap or could not be folded. Keep-alives do
    /// not count.
    generation: u64,
    /// Whether `aggregate` is the netmap control described. A frame the aggregate refuses leaves
    /// it behind the stream until the next map session starts it afresh, and nothing is written
    /// in between.
    in_step: bool,
    /// The newest generation the runtime has installed with every earlier frame of its session.
    installed: Option<u64>,
    /// The generation of the newest acknowledgement, whether or not every earlier frame was
    /// acknowledged too.
    acknowledged: Option<u64>,
    /// The DERP regions of the netmap the runtime installed last. A home-region change is checked
    /// against these, not against a netmap that is folded but not installed yet.
    installed_regions: Arc<BTreeSet<u32>>,
    /// The peers the runtime kept from the netmap it installed last, after its Tailnet-Lock filter;
    /// `None` when the acknowledgement did not say, and then every peer is kept.
    installed_peers: Option<BTreeSet<NodeId>>,
    /// This node's home DERP region, `0` for none (Go `nodeBackend.homeDERP`).
    home_derp: u32,
    /// Home-region changes waiting for a DERP map to be installed, oldest first: one to a region
    /// that only a folded, not yet installed map has, and every change after it, so they are
    /// checked in the order they came. At most [`MAX_HELD_HOMES`].
    held_home: VecDeque<HeldHome>,
    /// Whether a cache may be on disk. Starts `true`: an earlier process may have left one. Keeps a
    /// node that does not cache from removing two absent files on every netmap.
    maybe_on_disk: bool,
    /// The number of the newest operation handed out.
    next_op: u64,
}

/// The most home-region changes held at once. A home region changes when this node's latency to
/// the DERP regions changes, so a handful arrive while one netmap is being installed; past this the
/// oldest is dropped, and the changes after it then fail the old-region check, as a stale event
/// does in Go. A home region is a cold-start hint, so losing one costs a reconnect, not safety.
const MAX_HELD_HOMES: usize = 16;

/// A home-region change from `old` to `new`, waiting for the acknowledgement of `generation`, the
/// newest frame folded when it came.
#[derive(Debug, Clone, Copy)]
struct HeldHome {
    old: u32,
    new: u32,
    generation: u64,
}

/// What to do to the cache, numbered in the order it was decided.
enum Op {
    /// Write this frame as the cached netmap.
    Write(u64, Vec<u8>),
    /// Remove the cached netmap and the Tailnet-Lock chain beside it.
    Discard(u64),
}

/// A frame the map poll folded into the cache's netmap, to be acknowledged once the runtime has
/// installed it ([`installed_with_peers`](Self::installed_with_peers)).
///
/// Carried on [`StateUpdate::netmap_cache`](super::StateUpdate::netmap_cache). Exactly one
/// consumer, the one that installs the netmap, may acknowledge it, in the order the updates came.
#[derive(Clone)]
pub struct NetmapCacheAck {
    writer: NetmapCacheWriter,
    generation: u64,
    new_session: bool,
    /// Whether the netmap as of this frame lets the node cache. `false` for a frame the aggregate
    /// refused: nothing can say what it changed, so the cache is dropped once it is installed.
    grants: bool,
    /// The DERP regions of the netmap as of this frame.
    regions: Arc<BTreeSet<u32>>,
}

impl core::fmt::Debug for NetmapCacheAck {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NetmapCacheAck")
            .field("generation", &self.generation)
            .field("new_session", &self.new_session)
            .field("grants", &self.grants)
            .finish_non_exhaustive()
    }
}

impl NetmapCacheAck {
    /// The runtime has installed this frame's update and kept exactly the peers `installed` (by
    /// control node id), after its Tailnet-Lock filter. Persist the netmap with those peers if it
    /// is now the installed one, or discard the cache if the netmap as of this frame does not let
    /// the node cache (Go `setNetMapLocked` and `UpdateNetmapDelta`, `local.go:7907`, `:2717`; Go
    /// writes the netmap `tkaFilterNetmapLocked` has filtered).
    ///
    /// A withdrawn grant discards the cache even when an earlier update was missed: deleting is
    /// always safe, while writing needs every earlier frame installed.
    ///
    /// Awaited, so the write has happened by the time this returns. I/O errors are logged and
    /// swallowed: a cache is an optimisation.
    pub async fn installed_with_peers(&self, installed: BTreeSet<NodeId>) {
        let op = self.writer.on_installed(self, Some(installed));
        self.writer.perform(op).await;
    }

    /// [`installed_with_peers`](Self::installed_with_peers) for a consumer that keeps every peer
    /// control sent.
    pub async fn installed(&self) {
        let op = self.writer.on_installed(self, None);
        self.writer.perform(op).await;
    }

    /// The runtime changed the peers it keeps without a control update, after this, its newest
    /// acknowledged update: it now keeps exactly `installed`. Called when a new or changed
    /// Tailnet-Lock authority evicts peers the runtime had admitted. Go syncs the authority and
    /// filters the netmap before installing it (`tkaSyncIfNeeded`, then `tkaFilterNetmapLocked`,
    /// `local.go:2106-2131`), so its cache never holds such a peer.
    ///
    /// Rewrites the cache with the new peer set if the netmap is the installed one. Otherwise the
    /// cache on disk is an older netmap that may still hold an evicted peer, perhaps one written
    /// before the lock was on, which a cold start would replay unchecked; it is discarded, and a
    /// later acknowledgement writes the netmap again, with the peers the runtime reports then. If
    /// this is not the newest acknowledgement, the peer set cannot be matched to the netmap the
    /// writer holds, so the cache is discarded too.
    pub async fn installed_peers_changed(&self, installed: BTreeSet<NodeId>) {
        let op = self.writer.on_peers_changed(self, installed);
        self.writer.perform(op).await;
    }
}

impl NetmapCacheWriter {
    /// A writer over `cache`, holding no netmap yet and no home DERP region.
    pub fn new(cache: NetmapCache) -> Self {
        Self {
            cache,
            state: Arc::new(Mutex::new(WriterState {
                aggregate: NetmapAggregate::new(),
                generation: 0,
                in_step: false,
                installed: None,
                acknowledged: None,
                installed_regions: Arc::default(),
                installed_peers: None,
                home_derp: 0,
                held_home: VecDeque::new(),
                maybe_on_disk: true,
                next_op: 0,
            })),
            io: Arc::new(tokio::sync::Mutex::new(0)),
        }
    }

    /// The cache this writer writes.
    pub fn cache(&self) -> &NetmapCache {
        &self.cache
    }

    fn lock(&self) -> MutexGuard<'_, WriterState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Mark the start of a map poll that asked to resume the session `requested` (empty for none);
    /// see [`NetmapAggregate::begin_stream`].
    pub(crate) fn begin_stream(&self, requested: &str) {
        self.lock().aggregate.begin_stream(requested);
    }

    /// Fold one decompressed frame into the netmap, and return the acknowledgement the runtime
    /// sends once it has installed the frame's update. `None` for a keep-alive.
    ///
    /// A frame the aggregate refuses still gets an acknowledgement: once it is installed, the
    /// cache is discarded, because nothing can say what that frame changed, and nothing is written
    /// until the next map session starts the netmap afresh.
    ///
    /// The control client's map poll calls this for every frame it decodes, and puts the result on
    /// [`StateUpdate::netmap_cache`](super::StateUpdate::netmap_cache).
    pub fn fold(&self, frame: &[u8], now: DateTime<Utc>) -> Option<NetmapCacheAck> {
        let mut st = self.lock();
        let (new_session, grants) = match st.aggregate.apply(frame, now) {
            Ok(FoldOutcome::KeepAlive) => return None,
            Ok(outcome) => {
                let new_session = outcome == FoldOutcome::NewSession;
                if new_session {
                    st.in_step = true;
                }
                (new_session, st.caching_enabled())
            }
            Err(e) => {
                st.in_step = false;
                tracing::warn!(
                    error = %e,
                    "netmap cache: could not fold a map-poll frame; discarding the cache once it is \
                     installed, and not writing it until the next map session"
                );
                (false, false)
            }
        };
        st.generation += 1;
        Some(NetmapCacheAck {
            writer: self.clone(),
            generation: st.generation,
            new_session,
            grants,
            regions: Arc::new(st.aggregate.derp_region_ids()),
        })
    }

    /// This node's home DERP region as the cache records it, `0` for none.
    pub fn home_derp(&self) -> u32 {
        self.lock().home_derp
    }

    /// The home DERP region a cold start restored from the cache (Go publishes
    /// `HomeDERPChanged{Old: 0, New: cached}` when it seeds magicsock from the cached self node,
    /// `local.go:2172-2184`). Takes effect only while no home region is recorded. The caller has
    /// already checked the region against the cached DERP map.
    pub fn restore_home_derp(&self, region: u32) {
        let mut st = self.lock();
        if st.home_derp == 0 {
            st.home_derp = region;
        }
    }

    /// This node changed its home DERP region from `old` to `new` (Go `onHomeDERPUpdateLocked`,
    /// `local.go:832`).
    ///
    /// In Go's order: ignored unless the installed DERP map has region `new`; ignored unless the
    /// recorded region is still `old` (a stale event); then recorded; then written to the cache,
    /// without touching anything else, if the node may cache. Here the write is the installed
    /// netmap with the new home region, and it is left to the pending acknowledgement when a newer
    /// frame is still being installed.
    ///
    /// Go checks the DERP map synchronously with installing it. Here the home region is measured
    /// from the netmap as received, so a change can arrive before the runtime has installed the
    /// DERP map it comes from. A change to a region that only a folded, not yet installed DERP map
    /// has is therefore held, and checked against that map, region and old value, when its
    /// acknowledgement comes. Every later change is held behind it, so the changes are checked in
    /// the order they came, each against the region the one before it recorded.
    pub async fn on_home_derp_update(&self, old: u32, new: u32) {
        let op = self.lock().on_home_derp_update(old, new);
        self.perform(op).await;
    }

    /// Remove the cached netmap now (Go `ClearNetmapCache`). The netmap the writer holds stays, so
    /// the next installed update writes the cache again if the node may cache.
    pub async fn clear(&self) {
        let op = self.lock().clear();
        self.perform(op).await;
    }

    fn on_installed(&self, ack: &NetmapCacheAck, peers: Option<BTreeSet<NodeId>>) -> Option<Op> {
        let mut st = self.lock();
        st.installed_regions = ack.regions.clone();
        st.installed_peers = peers;
        st.acknowledged = Some(ack.generation);
        if ack.new_session || st.installed.is_some_and(|g| g + 1 == ack.generation) {
            st.installed = Some(ack.generation);
        }
        // Home-region changes held for this DERP map: checked now, in order, as Go checks each,
        // before the write below, which carries them.
        while let Some(&held) = st.held_home.front()
            && ack.generation >= held.generation
        {
            st.held_home.pop_front();
            if st.installed_regions.contains(&held.new) && st.home_derp == held.old {
                st.home_derp = held.new;
            }
        }
        if !ack.grants {
            // Go `setNetMapLocked`: "We treat [...] disabling the feature by policy" as a reason to
            // "clean up the cache".
            return st.discard();
        }
        if !st.in_step || st.installed != Some(ack.generation) || st.generation != ack.generation {
            // A frame was not installed, or a newer one is on its way: its acknowledgement writes.
            return None;
        }
        st.write()
    }

    fn on_peers_changed(&self, ack: &NetmapCacheAck, peers: BTreeSet<NodeId>) -> Option<Op> {
        let mut st = self.lock();
        if st.acknowledged != Some(ack.generation) {
            // The peer set belongs to a different installation than the one the writer recorded
            // last. Nothing can say which netmap it filters, so fail closed.
            tracing::warn!(
                "netmap cache: a peer-set change for an older installation; discarding the cache"
            );
            st.installed_peers = Some(BTreeSet::new());
            return st.discard();
        }
        st.installed_peers = Some(peers);
        if let Some(write) = st.write_if_installed() {
            return Some(write);
        }
        // The cache on disk was written from an older netmap: a newer frame is on its way, or one
        // was missed. It may hold a peer just evicted, under a lock state that admits it (one
        // written before the lock was on is replayed unchecked), so it goes; the next write
        // carries the peers the runtime reports then.
        st.discard()
    }

    async fn perform(&self, op: Option<Op>) {
        let Some(op) = op else {
            return;
        };
        let mut newest = self.io.lock().await;
        let number = match &op {
            Op::Write(n, _) | Op::Discard(n) => *n,
        };
        if number <= *newest {
            return;
        }
        *newest = number;
        match op {
            Op::Write(_, frame) => self.cache.store_netmap(&frame).await,
            Op::Discard(_) => self.cache.discard().await,
        }
    }
}

impl WriterState {
    fn caching_enabled(&self) -> bool {
        self.aggregate
            .self_node()
            .is_some_and(|node| netmap_caching_enabled(&node.cap_map))
    }

    /// See [`NetmapCacheWriter::on_home_derp_update`].
    fn on_home_derp_update(&mut self, old: u32, new: u32) -> Option<Op> {
        let installed = self.installed_regions.contains(&new);
        if self.held_home.is_empty() && installed {
            // Go's order: the installed map has the region, so check the recorded one and write.
            if self.home_derp != old {
                return None;
            }
            self.home_derp = new;
            return self.write_if_installed();
        }
        if !installed && !self.aggregate.has_derp_region(new) {
            // No map has the region: ignored, as Go ignores it.
            return None;
        }
        // Only a folded map can have a region the installed one lacks (once every frame is
        // installed, the two are the same map), and a change after a held one waits behind it.
        if self.held_home.len() == MAX_HELD_HOMES {
            self.held_home.pop_front();
            tracing::warn!("netmap cache: too many home-region changes held; dropping the oldest");
        }
        self.held_home.push_back(HeldHome {
            old,
            new,
            generation: self.generation,
        });
        None
    }

    fn clear(&mut self) -> Option<Op> {
        self.maybe_on_disk = false;
        self.next_op += 1;
        Some(Op::Discard(self.next_op))
    }

    /// Write the netmap if the node may cache and it is exactly the installed one; otherwise the
    /// pending acknowledgement decides.
    fn write_if_installed(&mut self) -> Option<Op> {
        if !self.caching_enabled() || !self.in_step || self.installed != Some(self.generation) {
            return None;
        }
        self.write()
    }

    /// Remove the cache, unless nothing can be on disk.
    fn discard(&mut self) -> Option<Op> {
        if !self.maybe_on_disk {
            return None;
        }
        self.maybe_on_disk = false;
        self.next_op += 1;
        Some(Op::Discard(self.next_op))
    }

    /// Write the installed netmap, with the installed peers and the recorded home region. The
    /// callers have checked that the netmap grants the cache.
    fn write(&mut self) -> Option<Op> {
        match self
            .aggregate
            .to_frame_for_cache(self.home_derp, self.installed_peers.as_ref())
        {
            Ok(frame) => {
                self.maybe_on_disk = true;
                self.next_op += 1;
                Some(Op::Write(self.next_op, frame))
            }
            Err(e) => {
                tracing::warn!(error = %e, "netmap cache: no netmap to write");
                None
            }
        }
    }
}

/// The current time, which a `PeerSeenChange: true` records as the peer's `LastSeen` (Go
/// `clock.Now()`). A clock before 1970 reads as 1970.
pub(super) fn now() -> DateTime<Utc> {
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    DateTime::from_timestamp(
        i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX),
        since_epoch.subsec_nanos(),
    )
    .unwrap_or(DateTime::<Utc>::MAX_UTC)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::tokio::map_stream::PeerUpdate;

    /// A unique, empty scratch directory (see the netmap cache's tests for why not `tempfile`).
    fn scratch_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ts-rs-netmap-cache-writer-{}-{label}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        dir
    }

    fn epoch() -> DateTime<Utc> {
        DateTime::<Utc>::UNIX_EPOCH
    }

    /// Fold `body` as the map poll does and acknowledge it as the runtime does once it has
    /// installed the update.
    async fn install(writer: &NetmapCacheWriter, body: &str) {
        if let Some(ack) = writer.fold(body.as_bytes(), epoch()) {
            ack.installed().await;
        }
    }

    /// The `HomeDERP` the cached self node records, `None` when nothing is cached.
    fn cached_home_derp(cache: &NetmapCache) -> Option<u32> {
        let frame = std::fs::read(cache.path()).ok()?;
        Some(
            NetmapAggregate::from_frame(&frame, epoch())
                .expect("a cached netmap")
                .self_home_derp(),
        )
    }

    fn region(id: u32) -> ts_derp::RegionId {
        ts_derp::RegionId(core::num::NonZeroU32::new(id).unwrap())
    }

    const GRANT: &str = r#"{"cache-network-maps": null}"#;

    /// Go `newCacheTestNetmap` (`diskcache_test.go`): a self node, its user's profile, and a DERP map
    /// with regions 1 to 11. `cap_map` decides whether the node may cache, and `home_derp` is the
    /// `HomeDERP` control sent on the self node, if any.
    fn cache_test_netmap(cap_map: &str, home_derp: Option<u32>) -> String {
        let regions = (1..=11)
            .map(|id| {
                format!(
                    r#""{id}": {{"RegionID": {id}, "RegionCode": "r{id}", "RegionName": "R{id}", "Nodes": []}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let home = home_derp
            .map(|id| format!(r#", "HomeDERP": {id}"#))
            .unwrap_or_default();
        format!(
            r#"{{
                "Node": {{
                    "ID": 1,
                    "StableID": "self-1",
                    "Name": "test-node.ts.net.",
                    "User": 1,
                    "Addresses": ["100.64.0.1/32"],
                    "CapMap": {cap_map}{home}
                }},
                "UserProfiles": [{{"ID": 1, "LoginName": "user@example.com", "DisplayName": "Test User"}}],
                "DERPMap": {{"Regions": {{{regions}}}}}
            }}"#
        )
    }

    /// Go `TestLoadCachedNetMap` (`local_test.go`): a stored netmap with a self node, its user's
    /// profile and two peers (one tagged) loads back as that netmap on a cold start, and the self
    /// node's attributes come with it, which is what Go feeds into its control knobs
    /// (`UpdateFromNodeAttributes`, `local.go:3414`). The runtime installs the loaded self node
    /// like any other, so its knobs follow; `ts_runtime` checks that half.
    #[tokio::test]
    async fn load_cached_netmap_matches_go() {
        let dir = scratch_dir("load");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(
            &writer,
            r#"{
                "Node": {
                    "ID": 1, "StableID": "self-1", "Name": "example.ts.net.", "User": 1,
                    "Addresses": ["100.64.2.4/32"],
                    "CapMap": {"cache-network-maps": null}
                },
                "UserProfiles": [
                    {"ID": 1, "LoginName": "amelie@example.com", "DisplayName": "Amelie du Pangoline"}
                ],
                "Peers": [
                    {"ID": 601, "StableID": "n601FAKE", "Name": "some-peer.example.ts.net.",
                     "User": 1,
                     "Key": "nodekey:0101010101010101010101010101010101010101010101010101010101010101",
                     "Addresses": ["100.64.2.5/32"]},
                    {"ID": 602, "StableID": "n602FAKE", "Name": "some-tagged-peer.example.ts.net.",
                     "Tags": ["tag:server", "tag:test"], "User": 1,
                     "Key": "nodekey:0202020202020202020202020202020202020202020202020202020202020202",
                     "Addresses": ["100.64.2.6/32"]}
                ]
            }"#,
        )
        .await;

        // A cold start: a new cache over the same directory.
        let loaded = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("the stored netmap loads");

        let node = loaded.node.as_ref().expect("self node");
        assert_eq!(node.id, 1);
        assert_eq!(node.stable_id.0, "self-1");
        assert_eq!(node.hostname, "example");
        assert_eq!(node.user_id, 1);
        assert_eq!(node.addresses, ["100.64.2.4/32".parse().unwrap()]);
        assert!(
            netmap_caching_enabled(&node.cap_map),
            "the cached self node carries the attributes the knobs are fed from"
        );

        let Some(PeerUpdate::Full(peers)) = loaded.peer_update.as_ref() else {
            panic!("the stored peers, got {:?}", loaded.peer_update);
        };
        let summary: Vec<_> = peers
            .iter()
            .map(|p| {
                (
                    p.id,
                    p.stable_id.0.as_str(),
                    p.hostname.as_str(),
                    p.user_id,
                    p.tags.clone(),
                    p.node_key.to_bytes(),
                    p.addresses.clone(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                (
                    601,
                    "n601FAKE",
                    "some-peer",
                    1,
                    Vec::<String>::new(),
                    [1u8; 32],
                    vec!["100.64.2.5/32".parse().unwrap()],
                ),
                (
                    602,
                    "n602FAKE",
                    "some-tagged-peer",
                    1,
                    vec!["tag:server".to_string(), "tag:test".to_string()],
                    [2u8; 32],
                    vec!["100.64.2.6/32".parse().unwrap()],
                ),
            ]
        );
        assert_eq!(
            loaded
                .user_profiles
                .iter()
                .map(|p| (p.id, p.login_name.as_str(), p.display_name.as_deref()))
                .collect::<Vec<_>>(),
            [(1, "amelie@example.com", Some("Amelie du Pangoline"))]
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Go `TestUpdateNetMapCache` (`local_test.go`), step for step: a netmap without the attribute
    /// writes nothing; with it, the cache fills; a delta that removes peer 602 reaches the cache;
    /// withdrawing the attribute empties the cache directory.
    #[tokio::test]
    async fn update_netmap_cache_matches_go() {
        let dir = scratch_dir("update");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let test_map = |cap_map: &str| {
            format!(
                r#"{{
                    "Node": {{"ID": 1, "StableID": "self-1", "Name": "example.ts.net.", "User": 1,
                              "Addresses": ["100.64.2.4/32"], "CapMap": {cap_map}}},
                    "UserProfiles": [{{"ID": 1, "LoginName": "amelie@example.com"}}],
                    "Peers": [
                        {{"ID": 601, "StableID": "n601FAKE", "User": 1,
                          "Addresses": ["100.64.2.5/32"]}},
                        {{"ID": 602, "StableID": "n602FAKE", "User": 1,
                          "Addresses": ["100.64.3.6/32"]}}
                    ]
                }}"#
            )
        };
        let entries = |dir: &PathBuf| match std::fs::read_dir(dir) {
            Ok(entries) => entries.count(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => panic!("list cache directory: {e}"),
        };

        install(&writer, &test_map("{}")).await;
        assert_eq!(entries(&dir), 0, "no attribute, no cache");

        install(&writer, &test_map(GRANT)).await;
        assert!(entries(&dir) > 0, "the cache is unexpectedly empty");

        install(&writer, r#"{"PeersRemoved": [602]}"#).await;
        let loaded = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("cached");
        let Some(PeerUpdate::Full(peers)) = loaded.peer_update.as_ref() else {
            panic!("the cached peers, got {:?}", loaded.peer_update);
        };
        assert!(
            peers.iter().all(|p| p.stable_id.0 != "n602FAKE"),
            "the cache did not get updated, 602 still present"
        );
        assert_eq!(peers.len(), 1);

        install(&writer, &test_map("{}")).await;
        assert_eq!(entries(&dir), 0, "withdrawing the attribute cleans up");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Go `TestWriteAndLoadHomeDERP` (`diskcache_test.go`): the home DERP region this node uses is
    /// written on the cached self node and read back from there.
    #[tokio::test]
    async fn write_and_load_home_derp_matches_go() {
        let dir = scratch_dir("home-derp");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());

        writer.restore_home_derp(7);
        install(&writer, &cache_test_netmap(GRANT, None)).await;

        assert_eq!(
            NetmapCache::new(&dir).load_home_derp().await,
            Some(region(7))
        );
        let loaded = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("cached");
        assert_eq!(
            loaded.node.as_ref().expect("self node").derp_region,
            Some(region(7))
        );

        // A Rust-only case: a recorded region the cached DERP map lacks is not restored. The relay
        // has no such region to connect to, and Go's `onHomeDERPUpdateLocked` would not record it.
        cache
            .store_netmap(cache_test_netmap(GRANT, Some(12)).as_bytes())
            .await;
        assert_eq!(cached_home_derp(&cache), Some(12));
        assert_eq!(NetmapCache::new(&dir).load_home_derp().await, None);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Go `TestOnHomeDERPUpdate` (`diskcache_test.go`), its four cases.
    #[tokio::test]
    async fn on_home_derp_update_matches_go() {
        // normal_derp_change: the netmap is installed but no cache is on disk (Go sets the netmap
        // on the node backend without writing it); the new region is recorded, and the update
        // creates a cache that has it.
        {
            let dir = scratch_dir("home-derp-normal");
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;
            writer.clear().await;
            assert!(!cache.path().exists(), "the update starts with no cache");

            writer.on_home_derp_update(0, 11).await;
            assert_eq!(writer.home_derp(), 11);
            assert!(
                cache.load_state_update().await.is_some(),
                "the update creates a loadable cache"
            );
            assert_eq!(cached_home_derp(&cache), Some(11));
            assert_eq!(cache.load_home_derp().await, Some(region(11)));
            std::fs::remove_dir_all(&dir).ok();
        }

        // A Rust-only variant of normal_derp_change: a cache already on disk is rewritten with the
        // new region.
        {
            let dir = scratch_dir("home-derp-rewrite");
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;
            assert_eq!(cached_home_derp(&cache), Some(0));

            writer.on_home_derp_update(0, 11).await;
            assert_eq!(writer.home_derp(), 11);
            assert_eq!(cache.load_home_derp().await, Some(region(11)));
            std::fs::remove_dir_all(&dir).ok();
        }

        // no_cache_cap: the region is recorded, but no cache is created.
        {
            let dir = scratch_dir("home-derp-no-cap");
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap("{}", None)).await;

            writer.on_home_derp_update(0, 11).await;
            assert_eq!(writer.home_derp(), 11);
            assert!(
                cache.load_state_update().await.is_none(),
                "without the attribute, the update must not create a cache"
            );
            assert!(!cache.path().exists());
            std::fs::remove_dir_all(&dir).ok();
        }

        // old_does_not_match and new_does_not_exist_in_map: nothing changes, and the cache keeps
        // the region it had.
        for (label, old, new) in [("old-mismatch", 5, 11), ("new-absent", 4, 111)] {
            let dir = scratch_dir(&format!("home-derp-{label}"));
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            writer.restore_home_derp(4);
            install(&writer, &cache_test_netmap(GRANT, Some(4))).await;
            assert_eq!(cached_home_derp(&cache), Some(4), "{label}");

            writer.on_home_derp_update(old, new).await;
            assert_eq!(writer.home_derp(), 4, "{label}: wanted no change");
            assert_eq!(cached_home_derp(&cache), Some(4), "{label}");
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// Go `TestDiscardDiskCacheLocked` (`diskcache_test.go`): a written cache loads, and after a
    /// discard it does not.
    #[tokio::test]
    async fn discard_disk_cache_matches_go() {
        let dir = scratch_dir("discard");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        assert!(
            cache.load_state_update().await.is_some(),
            "expected the cache to be loadable after the write"
        );

        cache.discard().await;
        assert!(
            cache.load_state_update().await.is_none(),
            "expected the cache to be gone after the discard"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Go `TestClearNetmapCache` (`diskcache_test.go`): clearing removes the cache, and here the
    /// Tailnet-Lock chain beside it too. `TestClearNetmapCacheMultiProfile` has no counterpart: this
    /// client has one profile and one cache directory.
    #[tokio::test]
    async fn clear_netmap_cache_matches_go() {
        let dir = scratch_dir("clear");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        cache.store_tka_chain(b"chain").await;

        writer.clear().await;
        assert!(
            cache.load_state_update().await.is_none(),
            "expected the cache to be gone after the clear"
        );
        assert!(cache.load_tka_chain().await.is_none());

        // The netmap is still installed, so the next installed update writes the cache again.
        install(&writer, r#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#).await;
        assert!(cache.load_state_update().await.is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Go `TestWriteNetmapDoesNotMutateOriginal` (`diskcache_test.go`): writing the home region on
    /// the cached self node leaves the netmap the writer holds as control sent it.
    #[tokio::test]
    async fn write_netmap_does_not_mutate_original_matches_go() {
        let dir = scratch_dir("no-mutate");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        writer.restore_home_derp(5);
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        assert_eq!(cached_home_derp(&cache), Some(5));

        let original = writer.lock().aggregate.self_home_derp();
        assert_eq!(original, 0, "the held netmap was mutated");
        let frame = writer.lock().aggregate.to_frame().expect("a netmap");
        assert!(!String::from_utf8(frame).unwrap().contains("HomeDERP"));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The point of acknowledging: a folded frame is not written until the runtime has installed
    /// it. Before, the cache wrote the frame as the map poll read it.
    #[tokio::test]
    async fn nothing_is_written_before_the_update_is_installed() {
        let dir = scratch_dir("before-install");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());

        let ack = writer
            .fold(cache_test_netmap(GRANT, None).as_bytes(), epoch())
            .expect("an acknowledgement");
        assert!(!cache.path().exists(), "written before it was installed");

        ack.installed().await;
        assert!(cache.path().exists(), "not written once installed");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// When a newer frame has been folded but not installed yet, an older frame's acknowledgement
    /// writes nothing: the aggregate is already ahead of what the runtime installed. The newer
    /// frame's acknowledgement writes both.
    #[tokio::test]
    async fn a_newer_frame_holds_the_write_until_it_is_installed() {
        let dir = scratch_dir("newer-frame");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        let written = std::fs::read(cache.path()).expect("cached");

        let first = writer
            .fold(
                br#"{"PeersChanged": [{"ID": 3, "StableID": "peer-3"}]}"#,
                epoch(),
            )
            .expect("an acknowledgement");
        let second = writer
            .fold(
                br#"{"PeersChanged": [{"ID": 4, "StableID": "peer-4"}]}"#,
                epoch(),
            )
            .expect("an acknowledgement");

        first.installed().await;
        assert_eq!(
            std::fs::read(cache.path()).expect("cached"),
            written,
            "peer 4 is not installed yet, so the netmap holding it is not written"
        );

        second.installed().await;
        let loaded = cache.load_state_update().await.expect("cached");
        let Some(PeerUpdate::Full(peers)) = loaded.peer_update.as_ref() else {
            panic!("peers, got {:?}", loaded.peer_update);
        };
        assert_eq!(peers.len(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// An update the runtime never acknowledged (it lagged and missed it) means the aggregate holds
    /// something the runtime did not install. Nothing is written until the next map session
    /// defines the netmap afresh.
    #[tokio::test]
    async fn a_missed_update_holds_writes_until_the_next_session() {
        let dir = scratch_dir("missed");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        let written = std::fs::read(cache.path()).expect("cached");

        let _missed = writer.fold(
            br#"{"PeersChanged": [{"ID": 3, "StableID": "peer-3"}]}"#,
            epoch(),
        );
        install(
            &writer,
            r#"{"PeersChanged": [{"ID": 4, "StableID": "peer-4"}]}"#,
        )
        .await;
        assert_eq!(std::fs::read(cache.path()).expect("cached"), written);

        writer.begin_stream("");
        let with_dns = cache_test_netmap(GRANT, None).replacen(
            '{',
            r#"{"DNSConfig": {"Domains": ["example.ts.net"]},"#,
            1,
        );
        install(&writer, &with_dns).await;
        let loaded = cache.load_state_update().await.expect("cached");
        assert!(
            loaded.dns_config.is_some(),
            "a new session's installed netmap is written again"
        );
        assert!(loaded.peer_update.is_none(), "the new session has no peers");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A frame the aggregate cannot fold (here a self node whose log-upload token it cannot check)
    /// leaves it behind the runtime. Nothing can say what the frame changed, possibly the grant, so
    /// once it is installed the cache is discarded, and nothing is written until the next map
    /// session.
    #[tokio::test]
    async fn a_refused_frame_drops_the_cache_until_the_next_session() {
        let dir = scratch_dir("refused");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        assert!(cache.path().exists());

        let refused = writer
            .fold(
                br#"{"Node": {"ID": 1, "User": 1}, "node": {"\ud800": null}}"#,
                epoch(),
            )
            .expect("an acknowledgement");
        assert!(
            cache.path().exists(),
            "nothing happens before it is installed"
        );
        refused.installed().await;
        assert!(
            !cache.path().exists(),
            "the installed refusal drops the cache"
        );

        install(
            &writer,
            r#"{"PeersChanged": [{"ID": 4, "StableID": "peer-4"}]}"#,
        )
        .await;
        assert!(
            !cache.path().exists(),
            "and nothing is written in this session"
        );

        writer.begin_stream("");
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        assert!(
            cache.load_state_update().await.is_some(),
            "the next session writes"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A withdrawn grant discards the cache once it is installed, even after an update the runtime
    /// missed (which stops writes): deleting needs no complete history. The Tailnet-Lock chain
    /// beside the netmap goes too. Before, a missed update kept the old cache on disk for the rest
    /// of the map session.
    #[tokio::test]
    async fn an_installed_withdrawal_discards_after_a_missed_update() {
        for (label, cap_map) in [
            ("dropped", "{}"),
            (
                "overridden",
                r#"{"cache-network-maps": null, "disable-cache-network-maps": null}"#,
            ),
        ] {
            let dir = scratch_dir(&format!("missed-withdrawal-{label}"));
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;
            cache.store_tka_chain(b"chain").await;

            let _missed = writer.fold(
                br#"{"PeersChanged": [{"ID": 3, "StableID": "peer-3"}]}"#,
                epoch(),
            );
            install(
                &writer,
                &format!(r#"{{"Node": {{"ID": 1, "User": 1, "CapMap": {cap_map}}}}}"#),
            )
            .await;
            assert!(
                !cache.path().exists(),
                "{label}: the installed withdrawal discards"
            );
            assert!(
                cache.load_tka_chain().await.is_none(),
                "{label}: with the chain"
            );
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// A home-region change is checked against the DERP map the runtime installed, not against one
    /// that is folded but not installed yet (Go checks the node backend's current map). Here the
    /// pending netmap replaces region 11 with region 12; the change to 11, which the installed map
    /// has, is recorded, and the later change from 11 to 12 then matches.
    #[tokio::test]
    async fn a_home_derp_update_uses_the_installed_derp_map() {
        let dir = scratch_dir("home-derp-installed-map");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;

        let pending = writer
            .fold(
                br#"{"DERPMap": {"Regions": {"12": {"RegionID": 12, "RegionCode": "r12", "RegionName": "R12", "Nodes": []}}}}"#,
                epoch(),
            )
            .expect("an acknowledgement");
        writer.on_home_derp_update(0, 11).await;
        assert_eq!(writer.home_derp(), 11, "11 is in the installed map");

        pending.installed().await;
        writer.on_home_derp_update(11, 12).await;
        assert_eq!(writer.home_derp(), 12);
        assert_eq!(cached_home_derp(&cache), Some(12));
        writer.on_home_derp_update(12, 11).await;
        assert_eq!(writer.home_derp(), 12, "11 left the installed map");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The cache holds the peers the runtime installed, not every peer control sent: a peer the
    /// runtime's Tailnet-Lock filter rejected is not written, and stays out when a later update
    /// turns the lock off without re-sending the peers (Go writes the netmap `setNetMapLocked`
    /// installed, after `tkaFilterNetmapLocked`).
    #[tokio::test]
    async fn the_cache_holds_the_peers_the_runtime_installed() {
        let dir = scratch_dir("installed-peers");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let netmap = cache_test_netmap(GRANT, None).replacen(
            '{',
            r#"{"Peers": [{"ID": 2, "StableID": "signed", "User": 1}, {"ID": 3, "StableID": "unsigned", "User": 2}],"#,
            1,
        );
        let installed = || BTreeSet::from([2]);

        let ack = writer
            .fold(netmap.as_bytes(), epoch())
            .expect("an acknowledgement");
        ack.installed_with_peers(installed()).await;
        let peers = |update: &crate::StateUpdate| match update.peer_update.as_ref() {
            Some(PeerUpdate::Full(peers)) => peers
                .iter()
                .map(|p| p.stable_id.0.clone())
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        };
        let loaded = cache.load_state_update().await.expect("cached");
        assert_eq!(peers(&loaded), ["signed"]);

        let ack = writer
            .fold(br#"{"TKAInfo": {"Head": "", "Disabled": true}}"#, epoch())
            .expect("an acknowledgement");
        ack.installed_with_peers(installed()).await;
        let loaded = cache.load_state_update().await.expect("cached");
        assert_eq!(
            peers(&loaded),
            ["signed"],
            "turning the lock off brings nothing back"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A home-region change while a newer frame is still being installed is recorded, and the
    /// pending acknowledgement writes it with that frame.
    #[tokio::test]
    async fn a_home_derp_update_waits_for_a_pending_install() {
        let dir = scratch_dir("home-derp-pending");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;

        let pending = writer
            .fold(
                br#"{"PeersChanged": [{"ID": 3, "StableID": "peer-3"}]}"#,
                epoch(),
            )
            .expect("an acknowledgement");
        writer.on_home_derp_update(0, 2).await;
        assert_eq!(writer.home_derp(), 2);
        assert_eq!(
            cached_home_derp(&cache),
            Some(0),
            "the netmap holding peer 3 is not installed yet"
        );

        pending.installed().await;
        assert_eq!(cached_home_derp(&cache), Some(2));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 62: a home-region change measured from a DERP map the runtime has not installed yet
    /// is held, and checked against that map once it is installed. Here it is the first netmap of
    /// all: the change from 0 to 11 comes before the netmap's acknowledgement, which then records
    /// and writes 11, and a later change from 11 still matches. Before, the change was dropped for
    /// good, and every later one failed the old-region check.
    #[tokio::test]
    async fn a_home_derp_update_before_the_first_install_is_held_for_it() {
        let dir = scratch_dir("home-derp-before-first-install");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());

        let first = writer
            .fold(cache_test_netmap(GRANT, None).as_bytes(), epoch())
            .expect("an acknowledgement");
        writer.on_home_derp_update(0, 11).await;
        assert_eq!(
            writer.home_derp(),
            0,
            "not recorded before the map is installed"
        );
        assert!(!cache.path().exists());

        first.installed().await;
        assert_eq!(writer.home_derp(), 11, "recorded once the map is installed");
        assert_eq!(cache.load_home_derp().await, Some(region(11)));

        writer.on_home_derp_update(11, 7).await;
        assert_eq!(writer.home_derp(), 7);
        assert_eq!(cache.load_home_derp().await, Some(region(7)));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 62: the same for a region that only a pending DERP map introduces. The installed map
    /// has regions 1 to 11; the pending one has only 12. The change to 12 is held, recorded and
    /// written when the pending map is installed, and a change that continues it (12 to 3, before
    /// that acknowledgement) waits behind it and is checked after it. A held change whose map, once
    /// installed, lacks the region is dropped, as Go drops it.
    #[tokio::test]
    async fn a_home_derp_update_to_a_pending_region_is_held_for_its_install() {
        let pending_map = |regions: &[u32]| {
            let regions = regions
                .iter()
                .map(|id| {
                    format!(
                        r#""{id}": {{"RegionID": {id}, "RegionCode": "r{id}", "RegionName": "R{id}", "Nodes": []}}"#
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!(r#"{{"DERPMap": {{"Regions": {{{regions}}}}}}}"#)
        };

        // Held, then recorded and written with the map's acknowledgement.
        {
            let dir = scratch_dir("home-derp-pending-region");
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;

            let pending = writer
                .fold(pending_map(&[12]).as_bytes(), epoch())
                .expect("an acknowledgement");
            writer.on_home_derp_update(0, 12).await;
            assert_eq!(writer.home_derp(), 0, "12 is not in the installed map yet");
            assert_eq!(cached_home_derp(&cache), Some(0));

            pending.installed().await;
            assert_eq!(writer.home_derp(), 12);
            assert_eq!(cache.load_home_derp().await, Some(region(12)));
            std::fs::remove_dir_all(&dir).ok();
        }

        // A change after a held one waits behind it: 0 to 12, then 12 to 3, with 3 in both maps,
        // records 12 and then 3 when the pending map is installed.
        {
            let dir = scratch_dir("home-derp-pending-chain");
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;

            let pending = writer
                .fold(pending_map(&[3, 12]).as_bytes(), epoch())
                .expect("an acknowledgement");
            writer.on_home_derp_update(0, 12).await;
            writer.on_home_derp_update(12, 3).await;
            assert_eq!(
                writer.home_derp(),
                0,
                "3 is in the installed map, but the change continues one that is still held"
            );
            pending.installed().await;
            assert_eq!(writer.home_derp(), 3);
            assert_eq!(cache.load_home_derp().await, Some(region(3)));
            std::fs::remove_dir_all(&dir).ok();
        }

        // A held change is checked against the map it waited for: here a newer map without the
        // region was folded and installed in between, so it is dropped.
        {
            let dir = scratch_dir("home-derp-pending-dropped");
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;

            let pending = writer
                .fold(pending_map(&[12]).as_bytes(), epoch())
                .expect("an acknowledgement");
            writer.on_home_derp_update(0, 12).await;
            let newer = writer
                .fold(pending_map(&[5]).as_bytes(), epoch())
                .expect("an acknowledgement");
            pending.installed().await;
            assert_eq!(writer.home_derp(), 12, "recorded with the map that has 12");
            newer.installed().await;
            assert_eq!(cached_home_derp(&cache), Some(12));

            let dropped = writer
                .fold(pending_map(&[13]).as_bytes(), epoch())
                .expect("an acknowledgement");
            writer.on_home_derp_update(12, 13).await;
            let without = writer
                .fold(pending_map(&[5]).as_bytes(), epoch())
                .expect("an acknowledgement");
            // The acknowledgement for the map with 13 was missed; the next one, without 13, is
            // what the runtime installed.
            drop(dropped);
            without.installed().await;
            assert_eq!(writer.home_derp(), 12, "13 never reached an installed map");
            std::fs::remove_dir_all(&dir).ok();
        }

        // A held change waits for the frame it was measured from, not an earlier one that happens
        // to have the region: maps {12}, {5} and {12} are folded, the change to 12 comes after the
        // third, and only the third's acknowledgement records it.
        {
            let dir = scratch_dir("home-derp-pending-own-frame");
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;

            let acks: Vec<_> = [&[12][..], &[5], &[12]]
                .into_iter()
                .map(|regions| {
                    writer
                        .fold(pending_map(regions).as_bytes(), epoch())
                        .expect("an acknowledgement")
                })
                .collect();
            writer.on_home_derp_update(0, 12).await;
            acks[0].installed().await;
            assert_eq!(
                writer.home_derp(),
                0,
                "measured from the third map, not the first"
            );
            acks[1].installed().await;
            assert_eq!(writer.home_derp(), 0);
            acks[2].installed().await;
            assert_eq!(writer.home_derp(), 12);
            assert_eq!(cache.load_home_derp().await, Some(region(12)));
            std::fs::remove_dir_all(&dir).ok();
        }

        // A held change is checked against the recorded region when it is resolved, as Go checks
        // `old`: here a cold start's restored region (3) is recorded while `0 → 12` is held, so the
        // held change is stale and dropped.
        {
            let dir = scratch_dir("home-derp-pending-stale");
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;

            let pending = writer
                .fold(pending_map(&[3, 12]).as_bytes(), epoch())
                .expect("an acknowledgement");
            writer.on_home_derp_update(0, 12).await;
            writer.restore_home_derp(3);
            pending.installed().await;
            assert_eq!(
                writer.home_derp(),
                3,
                "the held change's old region no longer matches"
            );
            assert_eq!(cache.load_home_derp().await, Some(region(3)));
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// Review 62: an operation decided earlier but reaching the cache I/O after a newer one is
    /// dropped, so the newest decision wins. The writer numbers its decisions under the state lock
    /// and performs them under the I/O lock; here two decisions are taken and then performed in
    /// reverse order.
    #[tokio::test]
    async fn an_older_operation_never_undoes_a_newer_one() {
        // An old write after a newer clear: the cache stays cleared.
        {
            let dir = scratch_dir("op-order-write-clear");
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;
            let old_write = writer.lock().write_if_installed();
            assert!(matches!(old_write, Some(Op::Write(..))));
            let clear = writer.lock().clear();

            writer.perform(clear).await;
            writer.perform(old_write).await;
            assert!(
                !cache.path().exists(),
                "the older write recreated a cache a newer clear removed"
            );
            std::fs::remove_dir_all(&dir).ok();
        }

        // An old write after a newer write: the newer netmap stays.
        {
            let dir = scratch_dir("op-order-write-write");
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;
            let old_write = writer.lock().write_if_installed();
            let ack = writer
                .fold(
                    br#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#,
                    epoch(),
                )
                .expect("an acknowledgement");
            let new_write = writer.on_installed(&ack, None);
            assert!(matches!(new_write, Some(Op::Write(..))));

            writer.perform(new_write).await;
            writer.perform(old_write).await;
            assert!(
                cache
                    .load_state_update()
                    .await
                    .expect("cached")
                    .dns_config
                    .is_some(),
                "the older write replaced the newer netmap"
            );
            std::fs::remove_dir_all(&dir).ok();
        }

        // An old discard after a newer write: the newer netmap stays.
        {
            let dir = scratch_dir("op-order-discard-write");
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;
            let old_clear = writer.lock().clear();
            let new_write = writer.lock().write();

            writer.perform(new_write).await;
            writer.perform(old_clear).await;
            assert!(
                cache.load_state_update().await.is_some(),
                "the older clear removed the newer write"
            );
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// Review 62: the runtime can drop peers without a control update (a new or changed
    /// Tailnet-Lock authority evicts peers it had admitted). The writer then rewrites the cache
    /// with the new peer set, and every later write (here a home-region change) uses it.
    #[tokio::test]
    async fn a_peer_set_change_outside_control_rewrites_the_cache() {
        let dir = scratch_dir("peers-changed");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let netmap = cache_test_netmap(GRANT, None).replacen(
            '{',
            r#"{"Peers": [{"ID": 2, "StableID": "signed", "User": 1}, {"ID": 3, "StableID": "unsigned", "User": 2}],"#,
            1,
        );
        let cached_peers = async || match cache.load_state_update().await {
            Some(crate::StateUpdate {
                peer_update: Some(PeerUpdate::Full(peers)),
                ..
            }) => peers
                .iter()
                .map(|p| p.stable_id.0.clone())
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        };

        let ack = writer
            .fold(netmap.as_bytes(), epoch())
            .expect("an acknowledgement");
        ack.installed_with_peers(BTreeSet::from([2, 3])).await;
        assert_eq!(cached_peers().await, ["signed", "unsigned"]);

        ack.installed_peers_changed(BTreeSet::from([2])).await;
        assert_eq!(cached_peers().await, ["signed"], "rewritten at once");
        writer.on_home_derp_update(0, 7).await;
        assert_eq!(cached_home_derp(&cache), Some(7));
        assert_eq!(cached_peers().await, ["signed"], "and later writes keep it");

        // While a newer frame is pending, the netmap the writer holds is not the installed one, so
        // the older cache on disk, which still has the evicted peer, is removed; that frame's
        // acknowledgement writes the peers the runtime reports then.
        let pending = writer
            .fold(
                br#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#,
                epoch(),
            )
            .expect("an acknowledgement");
        cache.store_tka_chain(b"chain").await;
        ack.installed_peers_changed(BTreeSet::new()).await;
        assert!(
            !cache.path().exists(),
            "a newer frame is pending, so the older cache cannot be rewritten and is removed"
        );
        assert!(cache.load_tka_chain().await.is_none(), "with its chain");
        pending.installed_with_peers(BTreeSet::new()).await;
        assert!(cached_peers().await.is_empty(), "written with the new set");
        assert!(cache.load_state_update().await.is_some());

        // A change reported against an acknowledgement that is no longer the newest cannot be
        // matched to the netmap the writer holds, so the cache is discarded.
        ack.installed_peers_changed(BTreeSet::from([2])).await;
        assert!(
            !cache.path().exists(),
            "an unmatched peer set discards the cache"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 62, round 2: when a frame was missed, nothing is written for the rest of the map
    /// session, so the cache on disk is the netmap installed before it. A peer the runtime then
    /// evicts (a lock turned on) must not stay in it: a cache written before the lock was on is
    /// replayed on a cold start without a lock check. The cache is removed.
    #[tokio::test]
    async fn a_peer_set_change_after_a_missed_frame_removes_the_older_cache() {
        let dir = scratch_dir("peers-changed-missed");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let netmap = cache_test_netmap(GRANT, None).replacen(
            '{',
            r#"{"Peers": [{"ID": 2, "StableID": "unsigned", "User": 1}],"#,
            1,
        );
        writer
            .fold(netmap.as_bytes(), epoch())
            .expect("an acknowledgement")
            .installed_with_peers(BTreeSet::from([2]))
            .await;
        assert!(cache.path().exists());

        let _missed = writer.fold(
            br#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#,
            epoch(),
        );
        let newest = writer
            .fold(br#"{"DNSConfig": {"Domains": ["other.ts.net"]}}"#, epoch())
            .expect("an acknowledgement");
        newest.installed_with_peers(BTreeSet::from([2])).await;
        assert!(
            cache.path().exists(),
            "a missed frame holds writes, and the older cache stays"
        );

        newest.installed_peers_changed(BTreeSet::new()).await;
        assert!(
            !cache.path().exists(),
            "the older cache still had the evicted peer"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 62, round 2: home-region changes measured from several folded DERP maps, while the
    /// runtime is still installing them, are checked in the order they came. Maps {12}, {13} and
    /// {12} are folded; the node moves 0 to 12, 12 to 13 and 13 to 12; then the maps are
    /// installed. It ends in 12, as Go, which sees each map installed before the change measured
    /// from it, ends. Before, the change to 13 (a region the newest map lacks) was ignored, and the
    /// change back to 12 replaced the held 0 to 12, so the node stayed at 0.
    #[tokio::test]
    async fn home_region_changes_across_pending_maps_keep_their_order() {
        let map = |id: u32| {
            format!(
                r#"{{"DERPMap": {{"Regions": {{"{id}": {{"RegionID": {id}, "RegionCode": "r{id}", "RegionName": "R{id}", "Nodes": []}}}}}}}}"#
            )
        };
        let dir = scratch_dir("home-derp-order");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;

        let acks: Vec<_> = [12, 13, 12]
            .into_iter()
            .map(|id| {
                writer
                    .fold(map(id).as_bytes(), epoch())
                    .expect("an acknowledgement")
            })
            .collect();
        writer.on_home_derp_update(0, 12).await;
        writer.on_home_derp_update(12, 13).await;
        writer.on_home_derp_update(13, 12).await;
        for ack in &acks {
            ack.installed().await;
        }
        assert_eq!(writer.home_derp(), 12);
        assert_eq!(cached_home_derp(&cache), Some(12));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 62, round 2: held home-region changes are bounded. Past [`MAX_HELD_HOMES`] the oldest
    /// is dropped, the changes after it fail the old-region check, and nothing more is held.
    #[tokio::test]
    async fn held_home_region_changes_are_bounded() {
        let dir = scratch_dir("home-derp-bounded");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        let pending = writer
            .fold(
                br#"{"DERPMap": {"Regions": {"12": {"RegionID": 12, "RegionCode": "r12", "RegionName": "R12", "Nodes": []}, "13": {"RegionID": 13, "RegionCode": "r13", "RegionName": "R13", "Nodes": []}}}}"#,
                epoch(),
            )
            .expect("an acknowledgement");
        writer.on_home_derp_update(0, 12).await;
        for i in 0..MAX_HELD_HOMES {
            let (old, new) = if i % 2 == 0 { (12, 13) } else { (13, 12) };
            writer.on_home_derp_update(old, new).await;
        }
        assert_eq!(writer.lock().held_home.len(), MAX_HELD_HOMES);
        pending.installed().await;
        assert!(writer.lock().held_home.is_empty());
        assert_eq!(
            writer.home_derp(),
            0,
            "the first change was dropped, so every later one is stale"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

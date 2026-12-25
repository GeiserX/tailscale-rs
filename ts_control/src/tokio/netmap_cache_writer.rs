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
//! 1. The client's run loop folds every frame into the writer's [`NetmapAggregate`] as it decodes
//!    it, checks it against its own folded map, and attaches a [`NetmapCacheAck`] to the map
//!    status ([`MapUpdate::cache_ack`](super::MapUpdate::cache_ack)).
//! 2. The runtime's peer tracker, its node backend, applies the update and then calls
//!    [`NetmapCacheAck::installed_with_peers`] with the peers it kept after its Tailnet-Lock
//!    filter.
//! 3. Only then does the writer persist the aggregate, with exactly those peers, and only if the
//!    aggregate is exactly the netmap the runtime has installed: every frame up to and including
//!    this one has been acknowledged, and no later frame has been folded yet. A later frame's
//!    acknowledgement writes the newer netmap instead, and until then the older cache on disk is
//!    removed: it may still hold a peer the installed netmap no longer has. The peer tracker
//!    submits its acknowledgements ([`NetmapCacheAck::submit_installed_with_peers`]): the decision
//!    is taken at once, with the installed peers and the frame's generation, and an ordered cache
//!    worker serializes and writes the netmap, outside the state lock, so the tracker never waits
//!    for a write. Only the removal on a withdrawn grant, a refused frame, a missed update or a
//!    disagreement with the client's fold is performed before the tracker moves on, as Go performs
//!    it in `setNetMapLocked`; a graceful shutdown waits for the queued writes
//!    ([`NetmapCacheAck::flush`]), and a runtime binds the writer to its profile lease
//!    ([`NetmapCacheWriter::bind_owner`]), so nothing is written once it has let the directory go.
//!
//! The decision to cache or discard is taken from the self node as of each frame, so a self-only
//! `CapMap` update that grants or withdraws `cache-network-maps` takes effect when it is installed
//! (Go `SelfHasCap` after `SetNetMap`). Discarding needs no complete history: a withdrawal, or a
//! frame the aggregate could not fold, drops the cache once installed even when an earlier update
//! was missed.
//!
//! The installed peer set can also shrink without a control update: when the runtime's Tailnet-Lock
//! authority arrives or changes, the peer tracker evicts the peers it no longer admits. Go never
//! sees this case, because it syncs the authority and filters the netmap before it installs it.
//! Here the runtime tries to remove the cache before it enforces a new authority
//! ([`NetmapCacheWriter::invalidate_peers`]), even before it has installed a live update, and the
//! writer writes no peer until the tracker reports the peers it kept. A removal that fails is
//! logged and does not hold the authority back: the next operation that discards tries it again,
//! and until then a cold start withholds cached peers the stored Tailnet-Lock chain does not
//! vouch for (GeiserX #723). The tracker then reports the peers it kept
//! ([`NetmapCacheAck::installed_peers_changed`]) and the writer writes the cache again with them,
//! once the netmap it holds is the installed one.
//!
//! The writer also keeps this node's home DERP region (Go `nodeBackend.homeDERP`) and writes it on
//! the cached self node, so a cold start can rejoin its old home region before control answers.

use alloc::{
    collections::BTreeSet,
    sync::{Arc, Weak},
};
use std::sync::{Mutex, MutexGuard, OnceLock};

use chrono::{DateTime, Utc};
use tokio::sync::mpsc;
use ts_control_serde::{NodeId, UserId};

use super::{
    fold::FoldedMap,
    netmap_aggregate::{FoldOutcome, NetmapAggregate, NetmapAggregateError},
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
    /// Serialises the cache I/O, and holds the numbers of the newest operation run and of the
    /// newest one that succeeded, so an older operation that lost the race to the lock is dropped
    /// rather than undoing a newer one. See [`perform_locked`](Self::perform_locked).
    io: Arc<tokio::sync::Mutex<Performed>>,
    /// The ordered cache worker: performs, in the order they were decided, the operations of the
    /// acknowledgements a consumer submits without waiting
    /// ([`NetmapCacheAck::submit_installed_with_peers`]). Started by the first one.
    worker: Arc<OnceLock<mpsc::UnboundedSender<Job>>>,
    /// The owner of the profile directory the cache lives in, once bound
    /// ([`bind_owner`](Self::bind_owner)): no cache I/O runs once it is gone.
    owner: Arc<OnceLock<Weak<dyn core::any::Any + Send + Sync>>>,
    /// One entry per netmap a write serialized: whether the state lock was free meanwhile.
    #[cfg(test)]
    serializations: Arc<Mutex<Vec<bool>>>,
}

/// What the ordered cache worker is handed.
enum Job {
    /// Perform this operation.
    Perform(Op),
    /// Report that every job before this one is done.
    Flush(tokio::sync::oneshot::Sender<()>),
}

impl core::fmt::Debug for NetmapCacheWriter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NetmapCacheWriter")
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
}

struct WriterState {
    /// Every frame of the map polls folded into one netmap. Shared, so a write can serialize it
    /// without holding the state lock: a fold while a write holds it copies it first.
    aggregate: Arc<NetmapAggregate>,
    /// The number of frames folded that changed the netmap or could not be folded. Keep-alives do
    /// not count.
    generation: u64,
    /// Whether `aggregate` is the netmap control described. A frame the aggregate refuses leaves
    /// it behind the stream until the next map session starts it afresh, and nothing is written
    /// in between.
    in_step: bool,
    /// Whether the client's folded map and `aggregate` differed after a frame
    /// ([`NetmapCacheWriter::check_agrees`]) and no poll has opened a session since; the client's
    /// next poll then opens one ([`NetmapCacheWriter::needs_fresh_session`]).
    disagreed: bool,
    /// The newest generation the runtime has installed with every earlier frame of its session.
    installed: Option<u64>,
    /// The generation of the newest acknowledgement, whether or not every earlier frame was
    /// acknowledged too.
    acknowledged: Option<u64>,
    /// The DERP regions of the netmap the runtime installed last. A home-region change is checked
    /// against these and against the newest folded netmap's.
    installed_regions: Arc<BTreeSet<u32>>,
    /// The peers the runtime kept from the netmap it installed last, after its Tailnet-Lock filter;
    /// `None` when the acknowledgement did not say, and then every peer is kept.
    installed_peers: Option<Arc<BTreeSet<NodeId>>>,
    /// This node's home DERP region, `0` for none (Go `nodeBackend.homeDERP`).
    home_derp: u32,
    /// The node's live home DERP region, `0` for none: the `new` of the last change reported, even
    /// one whose region was not recorded, or the region a cold start restored. A change is stale
    /// unless it starts from this region.
    live_home: u32,
    /// Whether a cache may be on disk. Starts `true`: an earlier process may have left one. Keeps a
    /// node that does not cache from removing two absent files on every netmap. Cleared only once a
    /// removal has run and found both files gone, so a removal that failed, or was cancelled before
    /// it ran, is tried again by the next one.
    maybe_on_disk: bool,
    /// The number of the newest operation handed out.
    next_op: u64,
}

/// What to do to the cache, numbered in the order it was decided.
enum Op {
    /// Write the installed netmap. It is serialized when the write is performed, from the netmap
    /// the writer holds then, and only if that is still the installed one; otherwise the cached
    /// netmap is removed, as a newer frame is on its way and its acknowledgement writes.
    Write(u64),
    /// Remove the cached netmap. The Tailnet-Lock chain beside it stays: only the runtime's
    /// authority path removes it.
    Discard(u64),
}

impl Op {
    /// The number this operation was decided with.
    fn number(&self) -> u64 {
        match self {
            Op::Write(n) | Op::Discard(n) => *n,
        }
    }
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
    /// The oldest generation this acknowledgement stands for: `generation` itself, or an earlier
    /// one when the client's outbox merged the statuses of several frames into this one
    /// ([`absorb`](Self::absorb)). Their folded map includes every one of them.
    first: u64,
    /// Whether the oldest frame it stands for opened a session.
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
            .field("first", &self.first)
            .field("new_session", &self.new_session)
            .field("grants", &self.grants)
            .finish_non_exhaustive()
    }
}

impl NetmapCacheAck {
    /// The number of the frame this acknowledges, in the order the writer folded them.
    #[cfg(test)]
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Stand also for `earlier`, the acknowledgement of an update merged into this one (Go
    /// `canSkipStatus`): by the client's outbox, or by a consumer that holds updates and merges
    /// them before it installs them, as the runtime does while a Tailnet-Lock sync runs. The map
    /// this one carries is folded from every frame both stand for, so installing it installs them
    /// all, and the writer must not take the merge for a missed update. An acknowledgement from
    /// another writer is ignored, and so is `earlier` when this one opened a new session.
    pub fn absorb(&mut self, earlier: &Self) {
        if !Arc::ptr_eq(&self.writer.state, &earlier.writer.state) || self.new_session {
            return;
        }
        self.first = earlier.first;
        self.new_session = earlier.new_session;
    }

    /// The runtime has installed this frame's update and kept exactly the peers `installed` (by
    /// control node id), after its Tailnet-Lock filter. Persist the netmap with those peers if it
    /// is now the installed one. Otherwise discard the cache: the netmap as of this frame does not
    /// let the node cache, or the cache on disk is older than the netmap just installed (Go `setNetMapLocked` and `UpdateNetmapDelta`, `local.go:7907`, `:2717`; Go
    /// writes the netmap `tkaFilterNetmapLocked` has filtered).
    ///
    /// A withdrawn grant discards the cache even when an earlier update was missed: deleting is
    /// always safe, while writing needs every earlier frame installed.
    ///
    /// Awaited, so the write has happened by the time this returns. I/O errors are logged and
    /// swallowed: a cache is an optimisation.
    pub async fn installed_with_peers(&self, installed: BTreeSet<NodeId>) {
        let (op, _) = self.writer.on_installed(self, Some(installed));
        self.writer.perform(op).await;
    }

    /// [`installed_with_peers`](Self::installed_with_peers), without waiting for a write: the
    /// decision is taken now, with `installed` and this acknowledgement's generation, and the
    /// serialization and the disk I/O are left to the writer's ordered cache worker, which performs
    /// the operations in the order they were decided. For the consumer that installs the netmap, so
    /// a large netmap's write does not hold up its next update.
    ///
    /// The removal on a withdrawn grant, a refused frame, a missed update or a cache that disagreed
    /// with the client's fold is performed before this returns, as Go removes the cache in
    /// `setNetMapLocked` itself: it is cheap, and a cache control said not
    /// to keep must not survive the process. It waits only for a write the worker is performing.
    ///
    /// Call it from within a Tokio runtime. An operation still queued when the runtime shuts down is
    /// not performed; [`flush`](Self::flush) waits for the queue.
    pub async fn submit_installed_with_peers(&self, installed: BTreeSet<NodeId>) {
        match self.writer.on_installed(self, Some(installed)) {
            (op, true) => {
                let _ = self.writer.perform(op).await;
            }
            (op, false) => self.writer.submit(op),
        }
    }

    /// [`installed_with_peers`](Self::installed_with_peers) for a consumer that keeps every peer
    /// control sent.
    pub async fn installed(&self) {
        let (op, _) = self.writer.on_installed(self, None);
        self.writer.perform(op).await;
    }

    /// The runtime changed the peers it keeps without a control update, after this, its newest
    /// acknowledged update: it now keeps exactly `installed`. Called whenever the runtime's
    /// Tailnet-Lock authority changes (a new one only after
    /// [`NetmapCacheWriter::invalidate_peers`]): a new or changed authority may evict peers the
    /// runtime had admitted. Go syncs the authority and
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

    /// [`installed_peers_changed`](Self::installed_peers_changed), without waiting for the cache,
    /// as [`submit_installed_with_peers`](Self::submit_installed_with_peers) is.
    pub fn submit_installed_peers_changed(&self, installed: BTreeSet<NodeId>) {
        let op = self.writer.on_peers_changed(self, installed);
        self.writer.submit(op);
    }

    /// Wait until the writer's ordered cache worker has performed every operation submitted
    /// before this, so the cache on disk matches the netmap installed last. For a graceful
    /// shutdown: an operation still queued when the Tokio runtime shuts down is lost.
    pub async fn flush(&self) {
        self.writer.flush().await;
    }
}

impl NetmapCacheWriter {
    /// A writer over `cache`, holding no netmap yet and no home DERP region.
    pub fn new(cache: NetmapCache) -> Self {
        Self {
            cache,
            state: Arc::new(Mutex::new(WriterState {
                aggregate: Arc::new(NetmapAggregate::new()),
                generation: 0,
                in_step: false,
                disagreed: false,
                installed: None,
                acknowledged: None,
                installed_regions: Arc::default(),
                installed_peers: None,
                home_derp: 0,
                live_home: 0,
                maybe_on_disk: true,
                next_op: 0,
            })),
            io: Default::default(),
            worker: Arc::default(),
            owner: Arc::default(),
            #[cfg(test)]
            serializations: Arc::default(),
        }
    }

    /// Tie the cache I/O to the owner of the profile directory, which `owner` points to. Once
    /// `owner` can no longer be upgraded (the owner released the directory, as a runtime whose
    /// graceful shutdown timed out does), the writer touches the cache no more, so an operation
    /// still queued cannot land in a directory that a new owner holds. An operation the writer
    /// performs holds the owner until its I/O is done. Only the first call binds. An unbound writer
    /// performs every operation.
    pub fn bind_owner(&self, owner: Weak<dyn core::any::Any + Send + Sync>) {
        if self.owner.set(owner).is_err() {
            tracing::debug!("netmap cache: the writer already has an owner");
        }
    }

    /// Hand `op` to the ordered cache worker, starting it if this is the first. The worker holds a
    /// copy of this writer without the queue, so it ends once every writer is dropped and the
    /// queue is drained.
    fn submit(&self, op: Option<Op>) {
        let Some(op) = op else {
            return;
        };
        let queue = self.worker.get_or_init(|| {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let worker = Self {
                worker: Arc::default(),
                ..self.clone()
            };
            tokio::spawn(async move {
                let mut next = None;
                loop {
                    let job = match next.take() {
                        Some(job) => job,
                        None => match rx.recv().await {
                            Some(job) => job,
                            None => break,
                        },
                    };
                    match job {
                        // A write serializes the netmap held when it is performed, so with a newer
                        // operation queued behind it, it is redundant: that one writes the same
                        // netmap or a newer one, or removes the cache. Skipping it spares a burst of
                        // updates one serialization each. The queue is checked once the I/O is
                        // held, so an operation queued while the write waited for it counts too.
                        // Concurrent submitters can queue an older operation behind it; the write
                        // goes first, and the older one is dropped.
                        Job::Perform(Op::Write(n)) => {
                            let io = worker.io.lock().await;
                            match rx.try_recv() {
                                Ok(Job::Perform(later)) if later.number() > n => {
                                    next = Some(Job::Perform(later));
                                }
                                later => {
                                    worker.perform_locked(io, Op::Write(n)).await;
                                    next = later.ok();
                                }
                            }
                        }
                        Job::Perform(op) => {
                            let _ = worker.perform(Some(op)).await;
                        }
                        Job::Flush(done) => drop(done.send(())),
                    }
                }
            });
            tx
        });
        if queue.send(Job::Perform(op)).is_err() {
            tracing::warn!("netmap cache: the cache worker has stopped; dropping an operation");
        }
    }

    /// Wait until the ordered cache worker has performed every operation submitted before this.
    ///
    /// **Unstable test seam**: `#[doc(hidden)]`, no semver guarantee.
    #[doc(hidden)]
    pub async fn flush(&self) {
        let Some(queue) = self.worker.get() else {
            return;
        };
        let (done, flushed) = tokio::sync::oneshot::channel();
        if queue.send(Job::Flush(done)).is_ok() {
            drop(flushed.await);
        }
    }

    /// Hold the cache I/O until the returned guard is dropped, as a slow disk would: no operation
    /// is performed meanwhile.
    ///
    /// **Unstable test seam**: `#[doc(hidden)]`, no semver guarantee. It is `pub` only so the
    /// runtime's tests can show that its peer tracker does not wait for the cache.
    #[doc(hidden)]
    pub async fn hold_io(&self) -> tokio::sync::OwnedMutexGuard<Performed> {
        self.io.clone().lock_owned().await
    }

    fn lock(&self) -> MutexGuard<'_, WriterState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Mark the start of a map poll that asked to resume the session `requested` (empty for none);
    /// see [`NetmapAggregate::begin_stream`].
    pub(crate) fn begin_stream(&self, requested: &str) {
        Arc::make_mut(&mut self.lock().aggregate).begin_stream(requested);
    }

    /// Fold one decompressed frame into the netmap, and return the acknowledgement the runtime
    /// sends once it has installed the frame's update. `None` for a keep-alive.
    ///
    /// A frame the aggregate refuses still gets an acknowledgement: once it is installed, the
    /// cache is discarded, because nothing can say what that frame changed, and nothing is written
    /// until a later map poll opens a session and starts the netmap afresh.
    ///
    /// The control client's run loop calls this for every frame it receives, keep-alives
    /// included, and attaches the result to the frame's map status
    /// ([`MapUpdate::cache_ack`](super::MapUpdate::cache_ack)); the runtime hands it on with the
    /// legacy [`StateUpdate::netmap_cache`](super::StateUpdate::netmap_cache). The frame is
    /// installed whatever the aggregate makes of it, as Go installs every frame it decodes; a
    /// refused one only stops the cache. The client's next poll then opens a new map session
    /// (`needs_fresh_session`).
    pub fn fold(&self, frame: &[u8], now: DateTime<Utc>) -> Option<NetmapCacheAck> {
        let mut st = self.lock();
        let (new_session, grants) = match Arc::make_mut(&mut st.aggregate).apply(frame, now) {
            Ok(FoldOutcome::KeepAlive) => return None,
            Ok(outcome) => {
                // Only a session a poll opens restores writing. After a refused frame the aggregate
                // can still restart from a frame that is not a whole netmap: a later frame of a poll
                // that refused one for want of a self node, or the first frame of a poll that
                // resumes a session the aggregate never held (a refused frame carried its handle).
                // Writes stay held until a poll that control does not resume opens a session.
                let new_session =
                    outcome == FoldOutcome::NewSession && st.aggregate.opened_a_session();
                if new_session {
                    st.in_step = true;
                    st.disagreed = false;
                }
                (new_session, st.caching_enabled())
            }
            Err(e) => {
                st.in_step = false;
                if e == NetmapAggregateError::PollEnded {
                    // Already reported for the frame that ended the poll.
                    tracing::debug!("netmap cache: skipping the rest of a refused map poll");
                } else {
                    tracing::warn!(
                        error = %e,
                        "netmap cache: could not fold a map-poll frame; discarding the cache once \
                         it is installed, and not writing it until a later map poll opens a session"
                    );
                }
                (false, false)
            }
        };
        st.generation += 1;
        Some(NetmapCacheAck {
            writer: self.clone(),
            generation: st.generation,
            first: st.generation,
            new_session,
            grants,
            regions: Arc::new(st.aggregate.derp_region_ids()),
        })
    }

    /// Check the cache's netmap against the client's fold after the same frame `resp` (design
    /// §2d.5, discard on disagreement), comparing each value as this client decodes it: the self
    /// row; the peer ids the frame added or removed (all of them after a full `Peers` list or at a
    /// session's first map, `opened`); every peer row the frame touched (every row after a full
    /// list); the user profiles the frame sent, and those of the self node and each touched peer's
    /// user and sharer; and, when the frame carried any, the replayed non-peer state. A value the
    /// cache cannot decode counts as a difference. Where they differ the cache could replay a row
    /// or a field the runtime never installed, so it is discarded once the frame is installed and
    /// nothing is written until a later map poll opens a session afresh; the client's next poll
    /// opens one ([`needs_fresh_session`](Self::needs_fresh_session)), as after a refused frame.
    /// The two agreed after the previous frame (or this check would no longer run), so outside a
    /// full list the work is O(frame), plus O(non-peer state) for a frame that changed it; a full
    /// list costs O(netmap).
    pub(crate) fn check_agrees(
        &self,
        resp: &ts_control_serde::MapResponse<'_>,
        fold: &FoldedMap,
        opened: bool,
    ) {
        let mut st = self.lock();
        if !st.in_step {
            return;
        }
        if let Some(what) = disagreement(&st.aggregate, resp, fold, opened) {
            tracing::warn!(
                differs = what,
                "netmap cache: the cached netmap and the folded map differ; discarding the cache \
                 until a new map session"
            );
            st.in_step = false;
            st.disagreed = true;
        }
    }

    /// Whether the netmap held is behind its map session: the aggregate refused a frame of it, or
    /// differed from the client's folded map after one ([`check_agrees`](Self::check_agrees)),
    /// and no poll has opened a new session since. The control client then offers no session
    /// handle and no sequence number on its next poll, so control opens a new session and the
    /// netmap cache follows the netmap again. Go opens a new session for every poll
    /// (`direct.go:1236`). Resuming would bring frames that build on that one: the aggregate
    /// refuses that whole poll after a refused frame
    /// ([`NetmapAggregateError::ResumedAfterRefusal`]), and after a disagreement nothing would be
    /// written again for as long as control resumes the session.
    pub(crate) fn needs_fresh_session(&self) -> bool {
        let st = self.lock();
        st.disagreed || st.aggregate.needs_fresh_session()
    }

    /// Replace the held netmap's stored profile `id` and DNS configuration with values this client
    /// cannot decode ([`NetmapAggregate::corrupt_for_test`]), for a test of a disagreement with
    /// the client's fold.
    #[cfg(test)]
    pub(crate) fn corrupt_for_test(&self, profile: Option<UserId>, dns: bool) {
        Arc::make_mut(&mut self.lock().aggregate).corrupt_for_test(profile, dns);
    }

    /// This node's home DERP region as the cache records it, `0` for none.
    #[cfg(test)]
    pub(crate) fn home_derp(&self) -> u32 {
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
            st.live_home = region;
        }
    }

    /// This node changed its home DERP region from `old` to `new` (Go `onHomeDERPUpdateLocked`,
    /// `local.go:832`).
    ///
    /// Ignored unless the node's live home region is `old` (a stale event); ignored unless the DERP
    /// map has region `new`; then recorded; then written to the cache, without touching anything
    /// else, if the node may cache. Here the write is the installed netmap with the new home region,
    /// and it is left to the pending acknowledgement when a newer frame is still being installed.
    ///
    /// The stale check compares `old` with the live home region, which every change moves, rather
    /// than with the recorded one as Go does (`homeDERP.CompareAndSwap`): the runtime has already
    /// moved to `new` when it reports a change, so after a change to a region the DERP map lacks,
    /// the recorded region is behind the live one. Compared with the recorded region, every later
    /// change would be stale, and the cached home region would never follow the node again.
    ///
    /// Go checks the DERP map its node backend holds when it handles the event, which can be newer
    /// than the map the change was measured from: its event bus does not order one subscriber
    /// against another (`util/eventbus/doc.go`), so Go can ignore such a change too, and accepts a
    /// less optimal home region until the next one (`local.go:822-831`). Here the home region
    /// is measured from the netmap as received, so a change can also come before the runtime has
    /// installed its DERP map. The DERP map checked is therefore either the installed one or the
    /// newest folded one; a change to a region neither has is ignored, as Go ignores it, and nothing
    /// is held for a later map.
    pub async fn on_home_derp_update(&self, old: u32, new: u32) {
        let op = self.lock().on_home_derp_update(old, new);
        self.perform(op).await;
    }

    /// The runtime is about to enforce a new Tailnet-Lock authority, which may reject peers the
    /// cache on disk holds. Try to remove the cached netmap now, and write no peer
    /// until the runtime reports the peers it keeps under the new authority (the next
    /// acknowledgement, or [`NetmapCacheAck::installed_peers_changed`]).
    ///
    /// Needs no acknowledgement, so it also covers a cold start, where the peers came from the
    /// cache itself and no live update has been installed yet: without it, a cache written before
    /// the lock was on would keep an evicted peer on disk, and the next cold start would replay it
    /// unchecked. Go has no such step because it syncs the authority, filters the netmap and writes
    /// the cache in one `setControlClientStatusLocked` call (`local.go:2106-2131`, `:7907-7928`), and
    /// its cold start filters the cached netmap with the persisted authority whatever lock state the
    /// cache recorded.
    ///
    /// A removal that fails is logged and tried again by the next operation that discards. One
    /// that a newer successful write overtakes is not run, as that write already holds no peer;
    /// one that a newer write overtook and that write failed still runs. Neither
    /// touches the Tailnet-Lock chain beside the netmap: that is the profile's own store, which
    /// only a newer verified chain replaces (GeiserX #725).
    pub async fn invalidate_peers(&self) {
        let op = self.invalidation();
        self.perform(op).await;
    }

    /// The operation [`invalidate_peers`](Self::invalidate_peers) performs.
    fn invalidation(&self) -> Option<Op> {
        let mut st = self.lock();
        st.installed_peers = Some(Arc::default());
        st.clear()
    }

    /// Remove the cached netmap and forget the current session's aggregate after a logout so the
    /// old account's netmap cannot survive on disk or be re-written by a late home-DERP update
    /// into the next login. Returns `true` if the cached netmap file is confirmed gone (removed or
    /// already absent), or `false` if removal failed.
    ///
    /// Keeps `home_derp` and `live_home` intact so a subsequent login in the same process stays in
    /// sync with the runtime's live home DERP watch.
    ///
    /// The Tailnet-Lock chain beside the netmap stays: only a verified disablement removes it.
    pub async fn reset_for_logout(&self) -> bool {
        let op = {
            let mut st = self.lock();
            st.aggregate = Arc::default();
            st.in_step = false;
            st.installed = None;
            st.installed_peers = None;
            st.installed_regions = Arc::default();
            st.clear()
        };
        self.perform(op).await
    }

    /// Remove the cached netmap now (Go `ClearNetmapCache`). The netmap the writer holds stays, so
    /// the next installed update writes the cache again if the node may cache. No caller outside
    /// tests yet: nothing in this tree exposes Go's LocalAPI route for it.
    #[cfg(test)]
    pub(crate) async fn clear(&self) {
        let op = self.lock().clear();
        self.perform(op).await;
    }

    /// The operation an installed update calls for, and whether a consumer that does not wait for
    /// writes must still wait for it: the removal on a withdrawn grant, a refused frame, a missed
    /// update or a cache that disagreed with the client's fold, which Go performs in
    /// `setNetMapLocked` itself. It is cheap, and the cache must not outlive it.
    fn on_installed(
        &self,
        ack: &NetmapCacheAck,
        peers: Option<BTreeSet<NodeId>>,
    ) -> (Option<Op>, bool) {
        let mut st = self.lock();
        st.installed_regions = ack.regions.clone();
        st.installed_peers = peers.map(Arc::new);
        st.acknowledged = Some(ack.generation);
        let follows = ack.new_session || st.installed.is_some_and(|g| g + 1 == ack.first);
        if follows {
            st.installed = Some(ack.generation);
        }
        if !ack.grants {
            // Go `setNetMapLocked`: "We treat [...] disabling the feature by policy" as a reason to
            // "clean up the cache".
            return (st.discard(), true);
        }
        if !follows {
            // An earlier update was never acknowledged (the runtime lagged and missed it). The
            // cache on disk is older than the installed netmap and may still hold a peer removed
            // since, so it goes. Go writes after every install, so its cache never lags. Nothing
            // is written again until a map poll opens a new session.
            tracing::debug!("netmap cache: an update was missed; discarding the cache");
            return (st.discard(), true);
        }
        if st.disagreed {
            // The cache's netmap differed from the client's fold after a frame of this session
            // (`check_agrees`): it may hold a row the runtime never installed, so it goes now, as
            // after a refused frame. Nothing is written again until a map poll opens a session.
            return (st.discard(), true);
        }
        if !st.in_step || st.installed != Some(ack.generation) || st.generation != ack.generation {
            // A frame was not installed, or a newer one is on its way: its acknowledgement writes.
            // The cache on disk is older than the netmap just installed and may still hold a peer
            // this update removed, so it goes until then. Go writes after every install, so its
            // cache never lags.
            return (st.discard(), false);
        }
        (st.write(), false)
    }

    fn on_peers_changed(&self, ack: &NetmapCacheAck, peers: BTreeSet<NodeId>) -> Option<Op> {
        let mut st = self.lock();
        if st.acknowledged != Some(ack.generation) {
            // The peer set belongs to a different installation than the one the writer recorded
            // last. Nothing can say which netmap it filters, so fail closed.
            tracing::warn!(
                "netmap cache: a peer-set change for an older installation; discarding the cache"
            );
            st.installed_peers = Some(Arc::default());
            return st.discard();
        }
        st.installed_peers = Some(Arc::new(peers));
        if let Some(write) = st.write_if_installed() {
            return Some(write);
        }
        // The cache on disk was written from an older netmap: a newer frame is on its way, or one
        // was missed. It may hold a peer just evicted, under a lock state that admits it (one
        // written before the lock was on is replayed unchecked), so it goes; the next write
        // carries the peers the runtime reports then.
        st.discard()
    }

    /// Perform `op` on a task of its own and wait for it. A caller dropped meanwhile (the peer
    /// tracker, killed when a graceful shutdown times out) does not cut the operation short: the
    /// task goes on and holds the bound owner until the I/O is done, so a file operation already
    /// handed to the blocking pool cannot outlast that hold and land in a directory a new owner
    /// holds.
    async fn perform(&self, op: Option<Op>) -> bool {
        let Some(op) = op else {
            return true;
        };
        let writer = Self {
            worker: Arc::default(),
            ..self.clone()
        };
        let task = tokio::spawn(async move {
            let io = writer.io.lock().await;
            writer.perform_locked(io, op).await
        });
        match task.await {
            Ok(ok) => ok,
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Err(_) => false,
        }
    }

    /// [`perform`](Self::perform), with the cache I/O already held. Nothing is performed once the
    /// bound owner is gone ([`bind_owner`](Self::bind_owner)).
    ///
    /// A write older than any operation run would put back what that one replaced. A removal
    /// only removes, so it is dropped only behind a newer operation that succeeded: one behind a
    /// failed write (a peer-free write after a new authority, say) still has an older netmap to
    /// remove.
    async fn perform_locked(
        &self,
        mut performed: tokio::sync::MutexGuard<'_, Performed>,
        op: Op,
    ) -> bool {
        // Held until the I/O is done, so the owner cannot release the directory meanwhile.
        let _owner = match self.owner.get().map(Weak::upgrade) {
            Some(None) => {
                tracing::debug!(
                    "netmap cache: the profile directory's owner has released it; dropping an \
                     operation"
                );
                return false;
            }
            owner => owner.flatten(),
        };
        let number = op.number();
        let newest = match op {
            Op::Write(_) => performed.run,
            Op::Discard(_) => performed.succeeded,
        };
        if number <= newest {
            return true;
        }
        performed.run = performed.run.max(number);
        let succeeded = match op {
            Op::Write(_) => match self.write_installed().await {
                Some(stored) => stored,
                // A newer frame was folded since the write was decided: this netmap is no longer
                // the installed one, and the cache is removed until that frame's acknowledgement
                // writes it, as it would have been had the frame come first.
                None => self.remove_netmap(number).await,
            },
            Op::Discard(_) => self.remove_netmap(number).await,
        };
        if succeeded {
            performed.succeeded = performed.succeeded.max(number);
        }
        succeeded
    }

    /// Serialize the netmap held now and store it, if it is still the installed one; `None` when
    /// it is not. Serialized here, off the consumer that installed the netmap: the state lock is
    /// held only to take the netmap, and it is serialized after the lock is dropped, so a fold or a
    /// decision taken meanwhile does not wait for it. Whether the store succeeded otherwise.
    async fn write_installed(&self) -> Option<bool> {
        let (aggregate, home, peers) = {
            let st = self.lock();
            if !st.writable() {
                return None;
            }
            (
                st.aggregate.clone(),
                st.home_derp,
                st.installed_peers.clone(),
            )
        };
        #[cfg(test)]
        self.serializations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(self.state.try_lock().is_ok());
        match aggregate.to_frame_for_cache(home, peers.as_deref()) {
            Ok(frame) => Some(self.cache.store_netmap(&frame).await),
            Err(e) => {
                tracing::warn!(error = %e, "netmap cache: no netmap to write");
                Some(false)
            }
        }
    }

    /// Remove the cached netmap, operation `number`; whether it is gone.
    async fn remove_netmap(&self, number: u64) -> bool {
        let removed = self.cache.remove_netmap().await;
        if removed {
            // The netmap is gone, unless a write was decided since.
            let mut st = self.lock();
            if st.next_op == number {
                st.maybe_on_disk = false;
            }
        }
        removed
    }
}

/// The cache I/O done so far, by operation number. Public only as the guard type of
/// [`NetmapCacheWriter::hold_io`]; it cannot be named outside this crate.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct Performed {
    /// The newest operation run, successful or not.
    run: u64,
    /// The newest operation that succeeded.
    succeeded: u64,
}

impl WriterState {
    fn caching_enabled(&self) -> bool {
        self.aggregate
            .self_node()
            .is_some_and(|node| netmap_caching_enabled(&node.cap_map))
    }

    /// See [`NetmapCacheWriter::on_home_derp_update`].
    fn on_home_derp_update(&mut self, old: u32, new: u32) -> Option<Op> {
        if self.live_home != old {
            return None;
        }
        self.live_home = new;
        if !self.installed_regions.contains(&new) && !self.aggregate.has_derp_region(new) {
            return None;
        }
        self.home_derp = new;
        self.write_if_installed()
    }

    fn clear(&mut self) -> Option<Op> {
        self.next_op += 1;
        Some(Op::Discard(self.next_op))
    }

    /// Whether the node may cache and the netmap is exactly the installed one.
    fn writable(&self) -> bool {
        self.caching_enabled() && self.in_step && self.installed == Some(self.generation)
    }

    /// Write the netmap if the node may cache and it is exactly the installed one; otherwise the
    /// pending acknowledgement decides.
    fn write_if_installed(&mut self) -> Option<Op> {
        if !self.writable() {
            return None;
        }
        self.write()
    }

    /// Remove the cache, unless nothing can be on disk.
    fn discard(&mut self) -> Option<Op> {
        if !self.maybe_on_disk {
            return None;
        }
        self.next_op += 1;
        Some(Op::Discard(self.next_op))
    }

    /// Write the installed netmap, with the installed peers and the recorded home region, when the
    /// write is performed. The callers have checked that the netmap grants the cache.
    fn write(&mut self) -> Option<Op> {
        self.maybe_on_disk = true;
        self.next_op += 1;
        Some(Op::Write(self.next_op))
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

/// The first part of the cache's netmap that differs from the client's fold after `resp`, or
/// `None` when they agree (see [`NetmapCacheWriter::check_agrees`]).
fn disagreement(
    aggregate: &NetmapAggregate,
    resp: &ts_control_serde::MapResponse<'_>,
    fold: &FoldedMap,
    opened: bool,
) -> Option<&'static str> {
    if aggregate.self_node().as_ref() != fold.self_node.as_deref() {
        return Some("self node");
    }
    let full = opened || resp.peers.as_ref().is_some_and(|p| !p.is_empty());
    if full {
        if !aggregate.peer_ids().eq(fold.peers.keys().copied()) {
            return Some("peer ids");
        }
    } else {
        // Both held the same ids before this frame, so they hold the same ids after it when they
        // hold as many and agree on every id the frame added or removed.
        let added = resp.peers_changed.iter().flatten().map(|node| node.id);
        let removed = resp.peers_removed.iter().flatten().copied();
        if aggregate.peer_count() != fold.peers.len()
            || added
                .chain(removed)
                .any(|id| aggregate.has_peer(id) != fold.peers.contains_key(&id))
        {
            return Some("peer ids");
        }
    }
    let touched: BTreeSet<NodeId> = if full {
        fold.peers.keys().copied().collect()
    } else {
        resp.peers_changed
            .iter()
            .flatten()
            .map(|node| node.id)
            .chain(resp.peers_changed_patch.iter().flatten().map(|p| p.node_id))
            .chain(resp.online_change.keys().copied())
            .chain(resp.peer_seen_change.keys().copied())
            .collect()
    };
    let mut users: BTreeSet<UserId> = resp
        .user_profiles
        .iter()
        .map(|profile| profile.id)
        .collect();
    users.extend(fold.self_node.as_ref().map(|node| node.user_id));
    for id in touched {
        let row = fold.peers.get(&id);
        if aggregate.peer_node(id).as_ref() != row.map(|row| &**row) {
            return Some("peer row");
        }
        users.extend(
            row.into_iter()
                .flat_map(|row| [row.user_id, row.extra.sharer]),
        );
    }
    users.remove(&0);
    for id in users {
        if aggregate.user_profile(id).as_ref() != fold.user_profiles.get(&id).map(|p| &**p) {
            return Some("user profile");
        }
    }
    let non_peer = opened
        || resp.derp_map.is_some()
        || resp.dns_config.is_some()
        || resp.ssh_policy.is_some()
        || resp.tka_info.is_some()
        || resp.packet_filter.is_some()
        || !resp.packet_filters.is_empty()
        || !resp.domain.is_empty()
        || resp.domain_data_plane_audit_log_id.is_some()
        || resp.collect_services.is_some()
        || resp.health.is_some()
        || !resp.display_messages.is_empty();
    if non_peer {
        let Some(cached) = aggregate.non_peer_fold() else {
            return Some("non-peer state (does not decode)");
        };
        let same = cached.derp_map == fold.derp_map
            && cached.packet_filter == fold.packet_filter
            && cached.dns == fold.dns
            && cached.ssh_policy == fold.ssh_policy
            && cached.tka == fold.tka
            && cached.domain == fold.domain
            && cached.domain_audit_log_id == fold.domain_audit_log_id
            && cached.collect_services == fold.collect_services
            && cached.health == fold.health
            && cached.display_messages == fold.display_messages;
        if !same {
            return Some("non-peer state");
        }
    }
    None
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

    /// One frame as the run loop handles it: the cache folds the raw bytes, the client folds
    /// `live` (the same bytes unless a test injects a divergence), and the cache is checked
    /// against the fold before the runtime acknowledges the install.
    async fn step(
        writer: &NetmapCacheWriter,
        fold: &mut super::super::fold::MapSessionFold,
        cached: &str,
        live: &str,
        opened: bool,
    ) {
        let ack = writer.fold(cached.as_bytes(), epoch());
        let resp: ts_control_serde::MapResponse<'_> = serde_json::from_str(live).unwrap();
        fold.fold(&resp, live.as_bytes(), epoch());
        writer.check_agrees(&resp, fold.map(), opened);
        if let Some(ack) = ack {
            ack.installed().await;
        }
    }

    const CACHED_SELF: &str = r#"{"Node": {"ID": 1, "CapMap": {"cache-network-maps": null}},
        "Peers": [{"ID": 2, "StableID": "p2", "Addresses": ["198.51.100.2/32"]}]}"#;

    /// Review 88 H5 (design §2d.5): the cache and the fold agree on the self node and the peer
    /// ids but not on peer 2's row. The cache is discarded rather than replaying the stale
    /// address, and nothing is written until a later poll opens a fresh session, which writes the
    /// agreed map again. Before the fix the guard compared only ids and replayed `198.51.100.2`.
    #[tokio::test]
    async fn a_same_id_peer_with_a_different_row_discards_the_cache() {
        let dir = scratch_dir("row-disagreement");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let mut fold = super::super::fold::MapSessionFold::default();
        writer.begin_stream("");
        step(&writer, &mut fold, CACHED_SELF, CACHED_SELF, true).await;
        assert!(cache.path().exists());

        step(
            &writer,
            &mut fold,
            r#"{"PeersChanged": [{"ID": 2, "StableID": "p2", "Addresses": ["198.51.100.2/32"]}]}"#,
            r#"{"PeersChanged": [{"ID": 2, "StableID": "p2", "Addresses": ["198.51.100.3/32"]}]}"#,
            false,
        )
        .await;
        assert!(!cache.path().exists(), "the disagreeing cache is discarded");
        step(
            &writer,
            &mut fold,
            r#"{"OnlineChange": {"2": true}}"#,
            r#"{"OnlineChange": {"2": true}}"#,
            false,
        )
        .await;
        assert!(
            !cache.path().exists(),
            "and stays suspended within the session"
        );

        let mut fresh = super::super::fold::MapSessionFold::default();
        writer.begin_stream("");
        step(&writer, &mut fresh, CACHED_SELF, CACHED_SELF, true).await;
        let replayed = cache.load_state_update().await.expect("written again");
        let Some(PeerUpdate::Full(peers)) = replayed.peer_update else {
            panic!("a full peer set");
        };
        assert_eq!(peers[0].addresses, ["198.51.100.2/32".parse().unwrap()]);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 88 H5, non-peer state: a cache whose replayed DNS configuration differs from the
    /// fold's is discarded too, while a sequence the two fold alike (a full map, a patch, a
    /// liveness change, a DNS change) keeps writing.
    #[tokio::test]
    async fn non_peer_disagreement_discards_and_agreement_keeps_writing() {
        let dir = scratch_dir("non-peer-disagreement");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let mut fold = super::super::fold::MapSessionFold::default();
        writer.begin_stream("");
        for (frame, opened) in [
            (CACHED_SELF, true),
            (
                r#"{"PeersChangedPatch": [{"NodeID": 2, "Endpoints": ["192.0.2.2:41641"]}]}"#,
                false,
            ),
            (
                r#"{"OnlineChange": {"2": true}, "PeerSeenChange": {"2": true}}"#,
                false,
            ),
            (
                r#"{"DNSConfig": {"Domains": ["example.com"]}, "Domain": "example.com"}"#,
                false,
            ),
            (r#"{"DomainDataPlaneAuditLogID": "audit-1"}"#, false),
            (
                r#"{"PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*",
                "Ports": {"First": 0, "Last": 65535}}], "FutureGoField": true}],
                "PacketFilters": {"n": [{"SrcIPs": ["198.51.100.2"], "CapGrant": []}]}}"#,
                false,
            ),
            (
                r#"{"DERPMap": {"Regions": {"1": {"RegionID": 1, "RegionCode": "r1",
                "RegionName": "R1", "Avoid": true, "Latitude": 1.5, "Nodes": []}}}}"#,
                false,
            ),
        ] {
            step(&writer, &mut fold, frame, frame, opened).await;
            assert!(cache.path().exists(), "agreement keeps the cache: {frame}");
        }
        step(
            &writer,
            &mut fold,
            r#"{"DNSConfig": {"Domains": ["example.com"]}}"#,
            r#"{"DNSConfig": {"Domains": ["example.net"]}}"#,
            false,
        )
        .await;
        assert!(
            !cache.path().exists(),
            "a differing DNS configuration discards it"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 88 R2-M1, profiles: the cache and the fold agree on every row but not on a profile
    /// the cache would write. A frame that sends only that profile, for a peer's user, and one for
    /// a peer's sharer, each discard the cache. Before the fix profiles were never compared and a
    /// profile-only frame was not checked at all.
    #[tokio::test]
    async fn a_profile_the_fold_does_not_have_discards_the_cache() {
        let opening = r#"{"Node": {"ID": 1, "User": 10, "CapMap": {"cache-network-maps": null}},
            "Peers": [{"ID": 2, "StableID": "p2", "User": 11, "Sharer": 12}],
            "UserProfiles": [{"ID": 10, "LoginName": "self@example.com"},
                {"ID": 11, "LoginName": "peer@example.com"},
                {"ID": 12, "LoginName": "sharer@example.com"}]}"#;
        for (label, cached, live) in [
            (
                "user",
                r#"{"UserProfiles": [{"ID": 11, "LoginName": "peer@example.com", "DisplayName": "P"}]}"#,
                r#"{"UserProfiles": [{"ID": 11, "LoginName": "peer@example.com", "DisplayName": "Q"}]}"#,
            ),
            (
                "sharer",
                r#"{"UserProfiles": [{"ID": 12, "LoginName": "sharer@example.com"}]}"#,
                r#"{"UserProfiles": [{"ID": 12, "LoginName": "other@example.com"}]}"#,
            ),
        ] {
            let dir = scratch_dir(&format!("profile-{label}"));
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            let mut fold = super::super::fold::MapSessionFold::default();
            writer.begin_stream("");
            step(&writer, &mut fold, opening, opening, true).await;
            step(&writer, &mut fold, cached, cached, false).await;
            assert!(cache.path().exists(), "{label}: agreement keeps writing");
            step(&writer, &mut fold, cached, live, false).await;
            assert!(
                !cache.path().exists(),
                "{label}: a differing profile discards"
            );
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// Review 88 R2-M1, a comparison the cache cannot make: a profile, or the non-peer state, that
    /// the cache holds but this client cannot decode counts as a difference, not as agreement.
    #[tokio::test]
    async fn a_cached_value_that_does_not_decode_discards_the_cache() {
        let opening = r#"{"Node": {"ID": 1, "User": 10, "CapMap": {"cache-network-maps": null}},
            "UserProfiles": [{"ID": 10, "LoginName": "self@example.com"}],
            "DNSConfig": {"Domains": ["example.com"]}}"#;
        for (label, profile, dns, frame) in [
            (
                "profile",
                Some(10),
                false,
                r#"{"OnlineChange": {}, "UserProfiles": []}"#,
            ),
            ("non-peer", None, true, r#"{"Domain": "example.com"}"#),
        ] {
            let dir = scratch_dir(&format!("undecodable-{label}"));
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            let mut fold = super::super::fold::MapSessionFold::default();
            writer.begin_stream("");
            step(&writer, &mut fold, opening, opening, true).await;
            assert!(cache.path().exists());
            writer.corrupt_for_test(profile, dns);
            step(&writer, &mut fold, frame, frame, false).await;
            assert!(
                !cache.path().exists(),
                "{label}: an undecodable value discards"
            );
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// Review 88 M11 (design §2d.5, the full-plus-patch cache test): through the real write and
    /// replay, a frame whose full `Peers` list comes with a patch caches the listed row (its key
    /// and address), not the patch (Go `map.go:578`); a later patch frame then caches the patched
    /// key and endpoints, in agreement with the live fold throughout.
    #[tokio::test]
    async fn the_cache_writes_a_full_list_without_its_patch_and_a_later_patch() {
        let dir = scratch_dir("full-plus-patch");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let mut fold = super::super::fold::MapSessionFold::default();
        let k = |b: u8| format!("nodekey:{}", format!("{b:02x}").repeat(32));
        writer.begin_stream("");
        let full = format!(
            r#"{{"Node": {{"ID": 1, "CapMap": {{"cache-network-maps": null}}}},
            "Peers": [{{"ID": 2, "StableID": "p2", "Key": "{}", "Addresses": ["198.51.100.2/32"]}}],
            "PeersChangedPatch": [{{"NodeID": 2, "Key": "{}", "Endpoints": ["192.0.2.9:1"]}}]}}"#,
            k(1),
            k(2)
        );
        step(&writer, &mut fold, &full, &full, true).await;
        let replayed = |update: Option<crate::StateUpdate>| {
            let Some(PeerUpdate::Full(peers)) = update.and_then(|u| u.peer_update) else {
                panic!("a cached peer");
            };
            (
                peers[0].node_key.to_string(),
                peers[0].addresses.clone(),
                peers[0].underlay_addresses.clone(),
            )
        };
        let addr: Vec<ipnet::IpNet> = vec!["198.51.100.2/32".parse().unwrap()];
        assert_eq!(
            replayed(cache.load_state_update().await),
            (k(1), addr.clone(), Vec::new()),
            "the full list wins over the frame's patch"
        );

        let patch = format!(
            r#"{{"PeersChangedPatch": [{{"NodeID": 2, "Key": "{}", "Endpoints": ["192.0.2.9:1"]}}]}}"#,
            k(2)
        );
        step(&writer, &mut fold, &patch, &patch, false).await;
        assert_eq!(
            replayed(cache.load_state_update().await),
            (k(2), addr, vec!["192.0.2.9:1".parse().unwrap()]),
            "a later patch is cached"
        );
        assert_eq!(
            fold.map().peers[&2].node_key.to_string(),
            k(2),
            "as the live fold has it"
        );
        std::fs::remove_dir_all(&dir).ok();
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

    /// Go `TestClearNetmapCache` (`diskcache_test.go`): clearing removes the cache and leaves the
    /// Tailnet-Lock chain beside it, which only the authority path removes (Go keeps it in its own
    /// store). `TestClearNetmapCacheMultiProfile` has no counterpart: this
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
        assert!(cache.load_tka_chain().await.is_some(), "the chain stays");

        // The netmap is still installed, so the next installed update writes the cache again.
        install(&writer, r#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#).await;
        assert!(cache.load_state_update().await.is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A logout removes the cached netmap from disk and forgets the old session's aggregate so a
    /// late home-DERP update cannot write the logged-out account's map back.
    #[tokio::test]
    async fn reset_for_logout_clears_disk_cache_and_blocks_stale_home_derp_rewrite() {
        let dir = scratch_dir("logout-reset");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        cache.store_tka_chain(b"chain").await;
        assert!(cache.load_state_update().await.is_some());

        writer.reset_for_logout().await;
        assert!(
            cache.load_state_update().await.is_none(),
            "cached netmap must be removed on logout"
        );
        assert!(
            cache.load_tka_chain().await.is_some(),
            "TKA chain stays until verified disablement"
        );

        // A late home-DERP update from the old session must not re-write the old netmap.
        writer.on_home_derp_update(0, 1).await;
        assert!(
            cache.load_state_update().await.is_none(),
            "late home-DERP update after logout must not recreate the cached netmap"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// After a logout and a new login in one process, a home DERP update from the pre-logout home
    /// (3) to a new home (5) must still update the cached home DERP to 5.
    #[tokio::test]
    async fn home_derp_updates_after_logout_and_relogin_in_one_process() {
        let dir = scratch_dir("logout-relogin-home");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let map_with_3_and_5 = r#"{
            "Node": {"ID": 1, "StableID": "s1", "Addresses": ["100.64.0.1/32"],
                     "Key": "nodekey:0101010101010101010101010101010101010101010101010101010101010101",
                     "CapMap": {"cache-network-maps": null}},
            "DERPMap": {"Regions": {
                "3": {"RegionID": 3, "RegionCode": "r3", "RegionName": "R3", "Nodes": []},
                "5": {"RegionID": 5, "RegionCode": "r5", "RegionName": "R5", "Nodes": []}
            }}
        }"#;
        install(&writer, map_with_3_and_5).await;
        writer.on_home_derp_update(0, 3).await;
        assert_eq!(cached_home_derp(&cache), Some(3));

        // Logout clears the cached netmap.
        writer.reset_for_logout().await;
        assert!(cache.load_state_update().await.is_none());

        // New login in the same process installs a new map, then home moves from 3 to 5.
        install(&writer, map_with_3_and_5).await;
        writer.on_home_derp_update(3, 5).await;
        assert_eq!(
            cached_home_derp(&cache),
            Some(5),
            "cached home DERP must update to 5 after logout + relogin"
        );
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
    /// writes nothing: the aggregate is already ahead of what the runtime installed. It removes the
    /// older cache instead, which is behind the installed netmap. The newer frame's acknowledgement
    /// writes both.
    #[tokio::test]
    async fn a_newer_frame_holds_the_write_until_it_is_installed() {
        let dir = scratch_dir("newer-frame");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        assert!(cache.path().exists());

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
        assert!(
            !cache.path().exists(),
            "peer 4 is not installed yet, so the netmap holding it is not written, and the older \
             one goes"
        );

        second.installed().await;
        let loaded = cache.load_state_update().await.expect("cached");
        let Some(PeerUpdate::Full(peers)) = loaded.peer_update.as_ref() else {
            panic!("peers, got {:?}", loaded.peer_update);
        };
        assert_eq!(peers.len(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The stable ids of the peers cached at `cache`, empty when nothing is cached.
    async fn cached_peer_ids(cache: &NetmapCache) -> Vec<String> {
        match cache
            .load_state_update()
            .await
            .and_then(|update| update.peer_update)
        {
            Some(PeerUpdate::Full(peers)) => peers.into_iter().map(|p| p.stable_id.0).collect(),
            _ => Vec::new(),
        }
    }

    /// An installed update that removes a peer, acknowledged while a newer frame is still on its
    /// way, cannot be written yet. The older cache on disk still holds the removed peer, so it is
    /// removed until the newer frame's acknowledgement writes the netmap again. Before, it stayed,
    /// and a stop before that acknowledgement left a cache that replays the removed peer.
    #[tokio::test]
    async fn a_removed_peer_is_not_left_on_disk_while_a_newer_frame_is_installed() {
        let dir = scratch_dir("removed-peer-pending");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let netmap = cache_test_netmap(GRANT, None).replacen(
            '{',
            r#"{"Peers": [{"ID": 2, "StableID": "kept", "User": 1}, {"ID": 3, "StableID": "removed", "User": 1}],"#,
            1,
        );
        install(&writer, &netmap).await;
        assert_eq!(cached_peer_ids(&cache).await, ["kept", "removed"]);

        let removal = writer
            .fold(br#"{"PeersRemoved": [3]}"#, epoch())
            .expect("an acknowledgement");
        let dns = writer
            .fold(
                br#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#,
                epoch(),
            )
            .expect("an acknowledgement");

        removal.installed().await;
        assert!(
            !cached_peer_ids(&cache)
                .await
                .contains(&"removed".to_string()),
            "a cold start now would replay the removed peer"
        );

        dns.installed().await;
        assert_eq!(cached_peer_ids(&cache).await, ["kept"]);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Make every removal of the cached netmap fail, as a directory that refuses writes would: the
    /// file moves aside and a directory takes its place, which `remove_file` cannot remove, even
    /// as root. [`allow_removal`] puts the file back.
    fn refuse_removal(cache: &NetmapCache) {
        let aside = cache.path().with_extension("aside");
        std::fs::rename(cache.path(), &aside).expect("move the cached netmap aside");
        std::fs::create_dir(cache.path()).expect("a directory in its place");
        std::fs::write(cache.path().join("entry"), b"x").expect("not empty");
    }

    /// Undo [`refuse_removal`]: the cached netmap is back, as it was, and removable again.
    fn allow_removal(cache: &NetmapCache) {
        std::fs::remove_dir_all(cache.path()).expect("remove the directory");
        std::fs::rename(cache.path().with_extension("aside"), cache.path())
            .expect("put the cached netmap back");
    }

    /// A removal that fails leaves the cache on disk, and the writer tries again on the next
    /// withdrawal. Before, the writer took the cache for gone once it had decided to remove it, so
    /// no later withdrawal removed it, and a cold start replayed the netmap of a node that is no
    /// longer granted the cache.
    #[tokio::test]
    async fn a_failed_removal_is_tried_again() {
        let dir = scratch_dir("failed-removal");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        let withdraw = r#"{"Node": {"ID": 1, "StableID": "self-1", "CapMap": {}}}"#;

        refuse_removal(&cache);
        install(&writer, withdraw).await;
        allow_removal(&cache);
        assert!(
            cache.load_state_update().await.is_some(),
            "the removal failed"
        );

        install(&writer, withdraw).await;
        assert!(
            cache.load_state_update().await.is_none(),
            "the next withdrawal left the cache on disk"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// [`NetmapCacheWriter::invalidate_peers`] before a new Tailnet-Lock authority is enforced may
    /// fail to remove a cache written before the lock was on, which a cold start replays without a
    /// lock check. The runtime's next report of the peers it keeps tries again. Before, the writer
    /// took the cache for gone and the report removed nothing.
    #[tokio::test]
    async fn a_failed_invalidation_is_tried_again() {
        let dir = scratch_dir("failed-invalidation");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let netmap = cache_test_netmap(GRANT, None).replacen(
            '{',
            r#"{"Peers": [{"ID": 2, "StableID": "unsigned", "User": 1}],"#,
            1,
        );
        let ack = writer
            .fold(netmap.as_bytes(), epoch())
            .expect("an acknowledgement");
        ack.installed_with_peers(BTreeSet::from([2])).await;
        // A newer frame is on its way, so the report below cannot write the cache again.
        let _pending = writer.fold(
            br#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#,
            epoch(),
        );

        refuse_removal(&cache);
        writer.invalidate_peers().await;
        allow_removal(&cache);
        assert_eq!(cached_peer_ids(&cache).await, ["unsigned"], "it failed");

        ack.installed_peers_changed(BTreeSet::new()).await;
        assert!(
            !cache.path().exists(),
            "the cache written before the lock outlived the eviction"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// CodeRabbit on #740: an invalidation that a newer peer-free write overtook still runs when
    /// that write failed. Before, the failed write had already taken the newer operation number,
    /// so the removal was dropped and the netmap from before the authority change stayed on disk.
    #[tokio::test]
    async fn an_invalidation_behind_a_failed_write_still_runs() {
        let dir = scratch_dir("invalidation-behind-failed-write");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let netmap = cache_test_netmap(GRANT, None).replacen(
            '{',
            r#"{"Peers": [{"ID": 2, "StableID": "unsigned", "User": 1}],"#,
            1,
        );
        let ack = writer
            .fold(netmap.as_bytes(), epoch())
            .expect("an acknowledgement");
        ack.installed_with_peers(BTreeSet::from([2])).await;
        assert_eq!(cached_peer_ids(&cache).await, ["unsigned"]);

        // The removal is decided, then a newer peer-free write runs first and fails: a directory
        // stands where it stages its file.
        let removal = writer.invalidation();
        let staging = dir.join("netmap.json.tmp");
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("entry"), b"x").unwrap();
        ack.installed_peers_changed(BTreeSet::new()).await;
        assert_eq!(
            cached_peer_ids(&cache).await,
            ["unsigned"],
            "the write failed"
        );
        writer.perform(removal).await;

        let gone = !cache.path().exists();
        std::fs::remove_dir_all(&dir).ok();
        assert!(
            gone,
            "the netmap from before the new authority stayed on disk"
        );
    }

    /// A removal whose acknowledgement is dropped while it waits for the cache I/O never runs, and
    /// the next withdrawal runs it. Before, the writer took the cache for gone as soon as it had
    /// decided to remove it.
    #[tokio::test]
    async fn a_cancelled_removal_is_tried_again() {
        let dir = scratch_dir("cancelled-removal");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        let withdraw = r#"{"Node": {"ID": 1, "StableID": "self-1", "CapMap": {}}}"#;

        let io = writer.io.lock().await;
        let ack = writer
            .fold(withdraw.as_bytes(), epoch())
            .expect("an acknowledgement");
        {
            let mut removal = std::pin::pin!(ack.installed());
            let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
            assert!(
                removal.as_mut().poll(&mut cx).is_pending(),
                "the removal waits for the cache I/O"
            );
        }
        drop(io);
        assert!(cache.path().exists(), "the cancelled removal never ran");

        install(&writer, withdraw).await;
        assert!(
            !cache.path().exists(),
            "the next withdrawal left the cache on disk"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A write decided while an older removal waits for the cache I/O keeps the writer's record of
    /// a cache on disk. The removal runs first and finds both files gone, but the write runs after
    /// it and puts the netmap back, so the next withdrawal must remove it again.
    #[tokio::test]
    async fn a_write_decided_during_a_removal_is_removed_by_the_next_withdrawal() {
        let dir = scratch_dir("write-during-removal");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let grant = cache_test_netmap(GRANT, None);
        install(&writer, &grant).await;
        let withdraw = r#"{"Node": {"ID": 1, "StableID": "self-1", "CapMap": {}}}"#;
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());

        let io = writer.io.lock().await;
        let withdrawn = writer
            .fold(withdraw.as_bytes(), epoch())
            .expect("an acknowledgement");
        let mut removal = std::pin::pin!(withdrawn.installed());
        assert!(
            removal.as_mut().poll(&mut cx).is_pending(),
            "the removal waits for the cache I/O"
        );
        let regranted = writer
            .fold(grant.as_bytes(), epoch())
            .expect("an acknowledgement");
        let mut write = std::pin::pin!(regranted.installed());
        assert!(
            write.as_mut().poll(&mut cx).is_pending(),
            "the write waits behind the removal"
        );
        drop(io);
        removal.await;
        write.await;
        assert!(cache.path().exists(), "the regrant wrote the netmap again");

        install(&writer, withdraw).await;
        assert!(
            !cache.path().exists(),
            "the next withdrawal left the cache on disk"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// An update the runtime never acknowledged (it lagged and missed it) means the aggregate holds
    /// something the runtime did not install. The cache on disk is older than the installed
    /// netmap, so it is removed, and nothing is written until the next map session defines the
    /// netmap afresh.
    #[tokio::test]
    async fn a_missed_update_holds_writes_until_the_next_session() {
        let dir = scratch_dir("missed");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        assert!(cache.path().exists(), "cached");

        let _missed = writer.fold(
            br#"{"PeersChanged": [{"ID": 3, "StableID": "peer-3"}]}"#,
            epoch(),
        );
        install(
            &writer,
            r#"{"PeersChanged": [{"ID": 4, "StableID": "peer-4"}]}"#,
        )
        .await;
        assert!(
            !cache.path().exists(),
            "the cache written before the missed update is removed, not kept"
        );
        install(
            &writer,
            r#"{"PeersChanged": [{"ID": 5, "StableID": "peer-5"}]}"#,
        )
        .await;
        assert!(
            !cache.path().exists(),
            "and nothing is written in the same session"
        );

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

    /// The client's outbox merges two adjacent map statuses when its consumer lags (Go
    /// `canSkipStatus`). The surviving status's acknowledgement stands for both frames, so the
    /// writer takes the install as the next one and writes the cache, instead of seeing a gap,
    /// discarding the cache and writing nothing more this session.
    #[tokio::test]
    async fn merged_map_statuses_still_write_the_cache() {
        use super::super::status::{Outbox, tests as status};

        let dir = scratch_dir("merged");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        assert!(cache.path().exists(), "cached");

        let mut outbox = Outbox::default();
        for (n, id) in [(2, 3), (3, 4)] {
            let mut st = status::with_map(status::status(), n);
            let frame = format!(r#"{{"PeersChanged": [{{"ID": {id}, "StableID": "peer-{id}"}}]}}"#);
            st.map.as_mut().expect("a map").cache_ack = writer.fold(frame.as_bytes(), epoch());
            outbox.push(st);
        }
        assert_eq!(outbox.len(), 1, "the two map statuses merged");
        let merged = outbox.pop().and_then(|st| st.map).expect("the merged map");
        merged
            .cache_ack
            .expect("an acknowledgement")
            .installed()
            .await;

        let Some(PeerUpdate::Full(peers)) = cache
            .load_state_update()
            .await
            .and_then(|update| update.peer_update)
        else {
            panic!("the merged install writes the cache");
        };
        let mut ids: Vec<_> = peers.iter().map(|peer| peer.id).collect();
        ids.sort_unstable();
        assert_eq!(ids, [3, 4], "with both frames' peers");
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

    /// Review 67: after an installed refusal, nothing that is not a new session's netmap is
    /// written: not the rest of that map poll, not a poll that resumes the session, and not a poll
    /// that resumes a session whose handle only the refused frame carried, which the aggregate
    /// restarts from a self-only update. Writing that would cache a netmap without the peers, DERP
    /// map or DNS the runtime still runs, so nothing is written until a later poll opens a session.
    #[tokio::test]
    async fn a_self_only_update_after_a_refused_frame_writes_nothing() {
        let dir = scratch_dir("refused-self-only");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        writer.begin_stream("");
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        assert!(cache.path().exists());

        install(
            &writer,
            r#"{"Node": {"ID": 1, "User": 1}, "node": {"\ud800": null}}"#,
        )
        .await;
        assert!(
            !cache.path().exists(),
            "the installed refusal drops the cache"
        );

        install(
            &writer,
            &format!(r#"{{"Node": {{"ID": 1, "User": 1, "CapMap": {GRANT}}}}}"#),
        )
        .await;
        assert!(
            !cache.path().exists(),
            "a self-only update after the refusal writes nothing"
        );
        install(
            &writer,
            r#"{"PeersChanged": [{"ID": 4, "StableID": "peer-4"}]}"#,
        )
        .await;
        assert!(!cache.path().exists(), "nor does a later delta");

        // A reconnect that resumes the session a refused first frame opened: the aggregate never
        // held it, so it restarts from the self node, and still writes nothing.
        for (keep_alive_first, handle) in [(false, "sess-9"), (true, "sess-10")] {
            writer.begin_stream("");
            install(
                &writer,
                &format!(r#"{{"MapSessionHandle": "{handle}", "Node": {{"ID": 1, "User": 1}}, "node": {{"\ud800": null}}}}"#),
            )
            .await;
            writer.begin_stream(handle);
            if keep_alive_first {
                install(
                    &writer,
                    &format!(r#"{{"MapSessionHandle": "{handle}", "KeepAlive": true}}"#),
                )
                .await;
            }
            install(
                &writer,
                &format!(
                    r#"{{"MapSessionHandle": "{handle}", "Node": {{"ID": 1, "User": 1, "CapMap": {GRANT}}}}}"#
                ),
            )
            .await;
            writer.on_home_derp_update(0, 3).await;
            assert!(
                !cache.path().exists(),
                "a resumed session after a refused first frame writes nothing \
                 (keep-alive first: {keep_alive_first})"
            );
        }

        writer.begin_stream("");
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        let cached = cache
            .load_state_update()
            .await
            .expect("the next session writes");
        assert!(cached.derp.is_some(), "the whole netmap is written");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A withdrawn grant discards the cache once it is installed, even after an update the runtime
    /// missed (which stops writes): deleting needs no complete history. The Tailnet-Lock chain
    /// beside the netmap stays. Before, a missed update kept the old cache on disk for the rest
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
                cache.load_tka_chain().await.is_some(),
                "{label}: the chain stays"
            );
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// A home-region change is checked against the DERP map the runtime installed as well as the
    /// newest folded one (Go checks the node backend's current map). Here the pending netmap
    /// replaces region 11 with region 12; the change to 11, which the installed map has, is
    /// recorded, and the later change from 11 to 12 then matches. Once the map without 11 is
    /// installed, a change back to 11 is ignored.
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

    /// A DERP map with exactly `regions`, as a map-poll frame that changes nothing else.
    fn derp_map_frame(regions: &[u32]) -> String {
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
    }

    /// Review 62: a home-region change measured from a DERP map the runtime has not installed yet
    /// is checked against that map, the newest folded one, and recorded at once; the map's
    /// acknowledgement then writes it. Here it is the first netmap of all, and a later change from
    /// 11 still matches. Before round 1 the change was dropped for good, and every later one failed
    /// the old-region check.
    #[tokio::test]
    async fn a_home_derp_update_before_the_first_install_is_written_by_it() {
        let dir = scratch_dir("home-derp-before-first-install");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());

        let first = writer
            .fold(cache_test_netmap(GRANT, None).as_bytes(), epoch())
            .expect("an acknowledgement");
        writer.on_home_derp_update(0, 11).await;
        assert_eq!(writer.home_derp(), 11, "the folded map has 11");
        assert!(!cache.path().exists(), "nothing is installed yet");

        first.installed().await;
        assert_eq!(cache.load_home_derp().await, Some(region(11)));

        writer.on_home_derp_update(11, 7).await;
        assert_eq!(writer.home_derp(), 7);
        assert_eq!(cache.load_home_derp().await, Some(region(7)));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The same for a region that only a pending DERP map introduces: the installed map has
    /// regions 1 to 11 and the pending one only 12 (or 3 and 12). Each change is checked and
    /// recorded when it comes, and the pending map's acknowledgement writes the region recorded
    /// then.
    #[tokio::test]
    async fn a_home_derp_update_to_a_pending_region_is_written_with_its_install() {
        {
            let dir = scratch_dir("home-derp-pending-region");
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;

            let pending = writer
                .fold(derp_map_frame(&[12]).as_bytes(), epoch())
                .expect("an acknowledgement");
            writer.on_home_derp_update(0, 12).await;
            assert_eq!(writer.home_derp(), 12);
            assert_eq!(
                cached_home_derp(&cache),
                Some(0),
                "the map with 12 is not installed yet"
            );

            pending.installed().await;
            assert_eq!(cache.load_home_derp().await, Some(region(12)));
            std::fs::remove_dir_all(&dir).ok();
        }

        {
            let dir = scratch_dir("home-derp-pending-chain");
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;

            let pending = writer
                .fold(derp_map_frame(&[3, 12]).as_bytes(), epoch())
                .expect("an acknowledgement");
            writer.on_home_derp_update(0, 12).await;
            writer.on_home_derp_update(12, 3).await;
            assert_eq!(writer.home_derp(), 3);
            assert_eq!(cached_home_derp(&cache), Some(0));
            pending.installed().await;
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
            let (new_write, _) = writer.on_installed(&ack, None);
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
        assert!(cache.load_tka_chain().await.is_some(), "the chain stays");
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
    /// session, and the cache on disk, the netmap installed before it, is removed at once. A peer
    /// the runtime then evicts (a lock turned on) cannot bring it back: a cache written before the
    /// lock was on is replayed on a cold start without a lock check.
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
            !cache.path().exists(),
            "a missed frame holds writes and removes the older cache"
        );

        newest.installed_peers_changed(BTreeSet::new()).await;
        assert!(
            !cache.path().exists(),
            "the older cache had the evicted peer, and it stays removed"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 62, rounds 2 and 3: home-region changes measured from several DERP maps that were
    /// all folded before the changes came are each checked against the DERP maps the writer holds
    /// then, the installed one (regions 1 to 11) and the newest folded one, as Go checks each
    /// `HomeDERPChanged` against the map its node backend holds when it handles the event
    /// (`onHomeDERPUpdateLocked`, `local.go:832-846`). A change to a region neither map has is
    /// ignored, and the next change, which starts from that region, is not stale: it is checked
    /// against the live home region (GeiserX #726).
    #[tokio::test]
    async fn home_region_changes_after_several_folded_maps() {
        for (label, maps, changes, want) in [
            // Maps {12}, {13}, {12}; 0 to 12, 12 to 13, 13 to 12. The newest map has 12, not 13,
            // so the second change is ignored and the third is stale.
            (
                "return-to-12",
                &[&[12][..], &[13], &[12]][..],
                &[(0, 12), (12, 13), (13, 12)][..],
                12,
            ),
            // review62_held_queue_does_not_skip_an_intervening_map: maps {12}, {13}, {12, 14};
            // 0 to 12, 12 to 13, 13 to 14. 13 is in neither map, so 12 stays until 13 to 14.
            (
                "intervening-map",
                &[&[12][..], &[13], &[12, 14]][..],
                &[(0, 12), (12, 13), (13, 14)][..],
                14,
            ),
            // review62_home_measurements_after_two_maps_were_folded: maps {12}, {13}; 0 to 12,
            // 12 to 13. 12 is in neither map, so the node keeps 0 until 12 to 13.
            (
                "two-folded-maps",
                &[&[12][..], &[13]][..],
                &[(0, 12), (12, 13)][..],
                13,
            ),
        ] {
            let dir = scratch_dir(&format!("home-derp-order-{label}"));
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;

            let acks: Vec<_> = maps
                .iter()
                .map(|regions| {
                    writer
                        .fold(derp_map_frame(regions).as_bytes(), epoch())
                        .expect("an acknowledgement")
                })
                .collect();
            for &(old, new) in changes {
                writer.on_home_derp_update(old, new).await;
            }
            for ack in &acks {
                ack.installed().await;
            }
            assert_eq!(writer.home_derp(), want, "{label}");
            assert_eq!(cached_home_derp(&cache), Some(want), "{label}");
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// GeiserX #715: a submitted acknowledgement is performed by the ordered cache worker, which
    /// serializes the netmap when it writes. Until then nothing is written; and if a newer frame was
    /// folded in between, the netmap the writer holds is not the installed one, so it is not
    /// written: the cache is removed until that frame's acknowledgement writes it.
    #[tokio::test]
    async fn the_cache_worker_writes_only_the_installed_netmap() {
        let dir = scratch_dir("worker");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        assert!(cache.path().exists());
        let dns = br#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#;
        let has_dns = async || {
            cache
                .load_state_update()
                .await
                .is_some_and(|update| update.dns_config.is_some())
        };

        // Installed while the I/O is held: written once it is released.
        let held = writer.hold_io().await;
        let ack = writer.fold(dns, epoch()).expect("an acknowledgement");
        ack.submit_installed_with_peers(BTreeSet::new()).await;
        tokio::task::yield_now().await;
        assert!(!has_dns().await, "nothing is written while the I/O is held");
        drop(held);
        writer.flush().await;
        assert!(has_dns().await, "the worker wrote the installed netmap");

        // Installed, then a newer frame folded before the worker writes: the uninstalled netmap is
        // never written, and the cache goes until its acknowledgement writes it.
        let held = writer.hold_io().await;
        let ack = writer
            .fold(br#"{"DNSConfig": null}"#, epoch())
            .expect("an acknowledgement");
        ack.submit_installed_with_peers(BTreeSet::new()).await;
        let pending = writer.fold(dns, epoch()).expect("an acknowledgement");
        drop(held);
        writer.flush().await;
        assert!(
            !cache.path().exists(),
            "the folded, uninstalled netmap was written"
        );
        pending.submit_installed_with_peers(BTreeSet::new()).await;
        writer.flush().await;
        assert!(has_dns().await, "its acknowledgement writes it");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// GeiserX #715, review: the worker takes the netmap under the state lock and serializes it
    /// after dropping the lock, so a fold, or the decision for the next update, does not wait for a
    /// large netmap's serialization.
    #[tokio::test]
    async fn the_cache_worker_serializes_outside_the_state_lock() {
        let dir = scratch_dir("worker-unlocked");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let ack = writer
            .fold(cache_test_netmap(GRANT, None).as_bytes(), epoch())
            .expect("an acknowledgement");
        ack.submit_installed_with_peers(BTreeSet::new()).await;
        writer.flush().await;
        assert!(cache.path().exists());
        assert_eq!(
            *writer.serializations.lock().unwrap(),
            [true],
            "the state lock was held while the netmap was serialized"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// GeiserX #715, review: a burst of installed updates queued behind a slow write serializes the
    /// netmap once, for the newest, rather than once per update.
    #[tokio::test]
    async fn a_burst_of_writes_serializes_the_netmap_once() {
        let dir = scratch_dir("worker-burst");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let held = writer.hold_io().await;
        for frame in [
            cache_test_netmap(GRANT, None),
            r#"{"PeersChanged": [{"ID": 2, "StableID": "peer-2", "User": 1}]}"#.to_string(),
            r#"{"PeersChanged": [{"ID": 3, "StableID": "peer-3", "User": 1}]}"#.to_string(),
        ] {
            let ack = writer
                .fold(frame.as_bytes(), epoch())
                .expect("an acknowledgement");
            ack.submit_installed_with_peers([2, 3].into_iter().collect())
                .await;
        }
        drop(held);
        writer.flush().await;
        assert_eq!(writer.serializations.lock().unwrap().len(), 1);
        let cached = match cache
            .load_state_update()
            .await
            .and_then(|update| update.peer_update)
        {
            Some(PeerUpdate::Full(peers)) => peers.into_iter().map(|p| p.id).collect::<Vec<_>>(),
            _ => Vec::new(),
        };
        assert_eq!(cached, [2, 3], "the newest installed netmap is written");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// GeiserX #743, review: a write the worker took from an empty queue, and that then waited for
    /// the I/O, is skipped for a newer operation queued while it waited: it would serialize the
    /// same netmap as that one.
    #[tokio::test]
    async fn a_write_waiting_for_the_io_is_skipped_for_a_newer_one() {
        let dir = scratch_dir("worker-waiting-write");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let held = writer.hold_io().await;
        let first = writer
            .fold(cache_test_netmap(GRANT, None).as_bytes(), epoch())
            .expect("an acknowledgement");
        first.submit_installed_with_peers(BTreeSet::new()).await;
        // The worker takes the write from the queue, finds nothing behind it, and waits for the I/O.
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let second = writer
            .fold(
                br#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#,
                epoch(),
            )
            .expect("an acknowledgement");
        second.submit_installed_with_peers(BTreeSet::new()).await;
        drop(held);
        writer.flush().await;
        assert_eq!(
            writer.serializations.lock().unwrap().len(),
            1,
            "the installed netmap was serialized once per queued write"
        );
        assert!(
            cache
                .load_state_update()
                .await
                .is_some_and(|update| update.dns_config.is_some()),
            "the newest installed netmap is written"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// GeiserX #743, review: two concurrent submitters can queue their operations out of order: a
    /// newer write, then an older removal decided before it. The worker performs the write, and the
    /// older removal is dropped by its number, so the installed netmap stays cached.
    #[tokio::test]
    async fn an_older_operation_queued_behind_a_write_does_not_skip_it() {
        let dir = scratch_dir("worker-out-of-order");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        assert!(cache.path().exists());

        let held = writer.hold_io().await;
        let older_discard = writer.lock().clear();
        let newer_write = writer.lock().write();
        writer.submit(newer_write);
        writer.submit(older_discard);
        drop(held);
        writer.flush().await;
        assert!(
            cache.path().exists(),
            "an older removal queued behind a newer write skipped the write and removed the cache"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// GeiserX #715, review: the removal on a withdrawn grant or a missed update is performed before
    /// the submission returns, as Go removes the cache in `setNetMapLocked`, so a process that ends
    /// at once does not leave the cache for the next cold start to replay.
    #[tokio::test]
    async fn a_withdrawn_grant_or_a_missed_update_removes_the_cache_at_once() {
        for case in ["withdrawn grant", "missed update"] {
            let dir = scratch_dir(&format!("worker-removal-{}", case.replace(' ', "-")));
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            install(&writer, &cache_test_netmap(GRANT, None)).await;
            assert!(cache.path().exists(), "{case}");

            let ack = if case == "withdrawn grant" {
                writer.fold(cache_test_netmap("{}", None).as_bytes(), epoch())
            } else {
                let dns = br#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#;
                let _missed = writer.fold(dns, epoch());
                writer.fold(br#"{"DNSConfig": null}"#, epoch())
            }
            .expect("an acknowledgement");
            // No await between the submission and the check: a queued removal has not run yet.
            ack.submit_installed_with_peers(BTreeSet::new()).await;
            assert!(
                !cache.path().exists(),
                "{case}: the cache outlived the submission"
            );
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// CodeRabbit on #740: a frame after which the cache's netmap disagrees with the client's fold
    /// removes the cache before the submission returns, as a refused frame does, so a process that
    /// ends at once does not leave the disagreeing netmap for the next cold start to replay. Before,
    /// the removal was queued behind the worker.
    #[tokio::test]
    async fn a_disagreement_removes_the_cache_at_once() {
        let dir = scratch_dir("worker-removal-disagreement");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let mut fold = super::super::fold::MapSessionFold::default();
        writer.begin_stream("");
        step(&writer, &mut fold, CACHED_SELF, CACHED_SELF, true).await;
        assert!(cache.path().exists());

        let cached =
            r#"{"PeersChanged": [{"ID": 2, "StableID": "p2", "Addresses": ["198.51.100.2/32"]}]}"#;
        let live =
            r#"{"PeersChanged": [{"ID": 2, "StableID": "p2", "Addresses": ["198.51.100.3/32"]}]}"#;
        let ack = writer
            .fold(cached.as_bytes(), epoch())
            .expect("an acknowledgement");
        let resp: ts_control_serde::MapResponse<'_> = serde_json::from_str(live).unwrap();
        fold.fold(&resp, live.as_bytes(), epoch());
        writer.check_agrees(&resp, fold.map(), false);
        // No await between the submission and the check: a queued removal has not run yet.
        ack.submit_installed_with_peers([2].into_iter().collect())
            .await;
        assert!(
            !cache.path().exists(),
            "the disagreeing cache outlived the submission"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// CodeRabbit on #740: a writer bound to the owner of its profile directory touches the cache
    /// only while that owner holds the directory. A write queued behind slow I/O whose owner then
    /// lets the directory go (a runtime whose graceful shutdown timed out) is never made, so it
    /// cannot replace the cache of a runtime that took the directory over. Before, the worker
    /// wrote it whenever the I/O came free.
    #[tokio::test]
    async fn a_released_owner_stops_the_cache_io() {
        let dir = scratch_dir("owner-released");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let owner: Arc<dyn core::any::Any + Send + Sync> = Arc::new(());
        writer.bind_owner(Arc::downgrade(&owner));
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        assert!(cache.path().exists(), "a live owner's writer writes");
        let has_dns = async || {
            cache
                .load_state_update()
                .await
                .is_some_and(|update| update.dns_config.is_some())
        };

        let held = writer.hold_io().await;
        let ack = writer
            .fold(
                br#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#,
                epoch(),
            )
            .expect("an acknowledgement");
        ack.submit_installed_with_peers(BTreeSet::new()).await;
        drop(owner);
        drop(held);
        writer.flush().await;
        assert!(
            cache.path().exists() && !has_dns().await,
            "a write queued before the owner let the directory go was made"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// CodeRabbit on #740: a removal performed before the submission returns runs on its own
    /// task. A caller dropped meanwhile (the peer tracker, killed when a shutdown times out) does
    /// not cut it short, so the operation, not its caller, holds the bound owner until its file
    /// I/O is done. Before, the removal went with its caller, and one already handed to the
    /// blocking pool could outlast the owner's hold.
    #[tokio::test]
    async fn a_dropped_caller_does_not_cut_a_removal_short() {
        let dir = scratch_dir("dropped-caller");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        let owner: Arc<dyn core::any::Any + Send + Sync> = Arc::new(());
        writer.bind_owner(Arc::downgrade(&owner));
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        assert!(cache.path().exists());

        let held = writer.hold_io().await;
        let ack = writer
            .fold(cache_test_netmap("{}", None).as_bytes(), epoch())
            .expect("an acknowledgement");
        let submission = ack.submit_installed_with_peers(BTreeSet::new());
        assert!(
            tokio::time::timeout(core::time::Duration::from_millis(20), submission)
                .await
                .is_err(),
            "the removal waits for the held I/O"
        );
        drop(held);
        for _ in 0..1000 {
            if !cache.path().exists() {
                break;
            }
            tokio::time::sleep(core::time::Duration::from_millis(5)).await;
        }
        assert!(
            !cache.path().exists(),
            "the removal went with its dropped caller"
        );
        drop(owner);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// GeiserX #726: a change to a region the DERP map lacks is ignored, but the node has moved
    /// there, so the next change starts from it. That change is not stale, and the cached home
    /// region follows the node again. A change that does not start from the live home region is
    /// still stale, and one to a region the map lacks is still ignored.
    #[tokio::test]
    async fn the_home_derp_recovers_after_an_ignored_region() {
        let dir = scratch_dir("home-derp-recovers");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        install(&writer, &cache_test_netmap(GRANT, None)).await;

        writer.on_home_derp_update(0, 11).await;
        assert_eq!(cached_home_derp(&cache), Some(11));
        writer.on_home_derp_update(11, 99).await;
        assert_eq!(writer.home_derp(), 11, "99 is not in the DERP map");
        assert_eq!(cached_home_derp(&cache), Some(11));

        writer.on_home_derp_update(11, 5).await;
        assert_eq!(
            writer.home_derp(),
            11,
            "the node is not at 11 any more: stale"
        );
        writer.on_home_derp_update(99, 5).await;
        assert_eq!(
            writer.home_derp(),
            5,
            "the change from the live region is recorded"
        );
        assert_eq!(cached_home_derp(&cache), Some(5));
        assert_eq!(cache.load_home_derp().await, Some(region(5)));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// GeiserX #726, on a cold start: the runtime starts from the home region it restored from the
    /// cache, so its first change starts from that region and is not stale.
    #[tokio::test]
    async fn the_first_home_derp_change_after_a_cold_start_is_recorded() {
        let dir = scratch_dir("home-derp-after-restore");
        let cache = NetmapCache::new(&dir);
        let writer = NetmapCacheWriter::new(cache.clone());
        writer.restore_home_derp(4);
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        assert_eq!(cached_home_derp(&cache), Some(4));

        writer.on_home_derp_update(4, 11).await;
        assert_eq!(
            writer.home_derp(),
            11,
            "the change from the restored region"
        );
        assert_eq!(cached_home_derp(&cache), Some(11));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Review 62, round 3: [`NetmapCacheWriter::invalidate_peers`] removes the cached netmap, not
    /// the chain beside it, with no acknowledgement in hand, as on a cold start before the first
    /// live update is installed, and writes no peer until the runtime reports the peers it kept.
    #[tokio::test]
    async fn invalidating_the_peers_removes_the_cache_without_an_acknowledgement() {
        let dir = scratch_dir("invalidate-peers");
        let cache = NetmapCache::new(&dir);
        let netmap = cache_test_netmap(GRANT, None).replacen(
            '{',
            r#"{"Peers": [{"ID": 2, "StableID": "peer-2", "User": 1}],"#,
            1,
        );
        let peers = async || match cache
            .load_state_update()
            .await
            .and_then(|update| update.peer_update)
        {
            Some(PeerUpdate::Full(peers)) => peers.into_iter().map(|p| p.id).collect::<Vec<_>>(),
            _ => Vec::new(),
        };

        // A cache an earlier process left, and a writer that has installed nothing yet.
        install(&NetmapCacheWriter::new(cache.clone()), &netmap).await;
        cache.store_tka_chain(b"chain").await;
        let writer = NetmapCacheWriter::new(cache.clone());
        writer.invalidate_peers().await;
        assert!(!cache.path().exists());
        assert!(cache.load_tka_chain().await.is_some(), "the chain stays");

        // With a netmap installed: a write before the runtime reports its peers holds none, and the
        // report writes the peers it kept.
        let ack = writer
            .fold(netmap.as_bytes(), epoch())
            .expect("an acknowledgement");
        ack.installed().await;
        assert_eq!(peers().await, [2]);
        writer.invalidate_peers().await;
        assert!(!cache.path().exists());
        writer.on_home_derp_update(0, 7).await;
        assert_eq!(cache.load_home_derp().await, Some(region(7)));
        assert!(
            peers().await.is_empty(),
            "no peer before the runtime reports"
        );
        ack.installed_peers_changed(BTreeSet::from([2])).await;
        assert_eq!(peers().await, [2]);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// GeiserX #724: after a frame that does not decode ends the poll, a keep-alive of the same
    /// poll gets no acknowledgement and leaves the generation as it was, like any keep-alive; the
    /// next substantive frame is refused and acknowledged with the generation after the refused
    /// one. Before, the keep-alive took an acknowledgement, and its generation, too.
    #[tokio::test]
    async fn a_keep_alive_after_a_refused_frame_gets_no_acknowledgement() {
        let dir = scratch_dir("keep-alive-after-refusal");
        let writer = NetmapCacheWriter::new(NetmapCache::new(&dir));
        install(&writer, &cache_test_netmap(GRANT, None)).await;
        let refused = writer
            .fold(b"{not json", epoch())
            .expect("a refused frame is acknowledged");
        assert!(
            writer.fold(br#"{"KeepAlive": true}"#, epoch()).is_none(),
            "a keep-alive after the refusal is not acknowledged"
        );
        let next = writer
            .fold(
                br#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#,
                epoch(),
            )
            .expect("a refused frame is acknowledged");
        assert_eq!(next.generation(), refused.generation() + 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// CodeRabbit on #740, the case of #724 at a poll's start: after a refused frame, the next
    /// poll asks to resume the session and control confirms it with a keep-alive. The keep-alive
    /// gets no acknowledgement; the poll's next frame is refused and acknowledged with the
    /// generation after the refused one.
    #[tokio::test]
    async fn a_keep_alive_resuming_a_refused_session_gets_no_acknowledgement() {
        let dir = scratch_dir("keep-alive-resuming-refusal");
        let writer = NetmapCacheWriter::new(NetmapCache::new(&dir));
        writer.begin_stream("");
        install(
            &writer,
            &cache_test_netmap(GRANT, None).replacen('{', r#"{"MapSessionHandle": "sess-1","#, 1),
        )
        .await;
        let refused = writer
            .fold(b"{not json", epoch())
            .expect("a refused frame is acknowledged");
        writer.begin_stream("sess-1");
        assert!(
            writer
                .fold(
                    br#"{"MapSessionHandle": "sess-1", "KeepAlive": true}"#,
                    epoch()
                )
                .is_none(),
            "the keep-alive that resumes is not acknowledged"
        );
        let next = writer
            .fold(
                br#"{"DNSConfig": {"Domains": ["example.ts.net"]}}"#,
                epoch(),
            )
            .expect("a refused frame is acknowledged");
        assert_eq!(next.generation(), refused.generation() + 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// GeiserX #725: an invalidation for a new authority and a newer write that holds no peer (a
    /// home-region change), in both I/O orders. Whichever runs first, the cache ends with no peer,
    /// and the Tailnet-Lock chain stored beside it is the one the authority committed, untouched:
    /// the chain is not the netmap cache's to remove. Before, the invalidation removed the chain
    /// too, and a newer write that took the I/O first skipped that removal.
    #[tokio::test]
    async fn an_invalidation_in_either_io_order_leaves_the_chain_and_no_peer() {
        for invalidation_first in [true, false] {
            let dir = scratch_dir(&alloc::format!("invalidate-order-{invalidation_first}"));
            let cache = NetmapCache::new(&dir);
            let writer = NetmapCacheWriter::new(cache.clone());
            let netmap = cache_test_netmap(GRANT, None).replacen(
                '{',
                r#"{"Peers": [{"ID": 2, "StableID": "peer-2", "User": 1}],"#,
                1,
            );
            install(&writer, &netmap).await;
            cache.store_tka_chain(b"chain H'").await;

            let invalidation = writer.invalidation();
            let newer_write = writer.lock().on_home_derp_update(0, 7);
            assert!(matches!(newer_write, Some(Op::Write(..))));
            if invalidation_first {
                writer.perform(invalidation).await;
                writer.perform(newer_write).await;
            } else {
                writer.perform(newer_write).await;
                writer.perform(invalidation).await;
            }

            let cached = cache.load_state_update().await.expect("the newer write");
            assert!(
                !matches!(cached.peer_update, Some(PeerUpdate::Full(ref peers)) if !peers.is_empty()),
                "invalidation first: {invalidation_first}: no peer before the runtime reports"
            );
            assert_eq!(
                cache.read_tka_chain().await.unwrap().as_deref(),
                Some(&b"chain H'"[..]),
                "invalidation first: {invalidation_first}: the chain stays as committed"
            );
            std::fs::remove_dir_all(&dir).ok();
        }
    }
}

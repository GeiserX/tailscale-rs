//! The installed side of Go's `nodeBackend` (`ipn/ipnlocal/node_backend.go`), with the passes Go's
//! `LocalBackend` runs on a netmap before it hands it over: `flagExpiredPeers`, then
//! `tkaFilterNetmapLocked`, then `setNetMapLocked`.
//!
//! A plain synchronous struct: no channels, no clock, no actor. The peer tracker hosts it and is
//! its one caller: the backend is the one installer of the tracker's rows. It owns no logic of its
//! own for what it decides: row identity is [`PeerDb`]'s, expiry is [`ExpiryManager`]'s and the
//! lock verdicts are the tracker's, the same code every whole-map admission runs.
//!
//! **Invariant.** After every operation the installed rows are exactly `admit(R)`, and the retained
//! map's other rows are the ones the lock filtered: `admit` projects each row of `R` for expiry at
//! the context's time, then runs the lock filter (per-row verdict, then the rotation filter) over
//! the projected set, and `R` is the map's rows as control sent them for [`NodeBackend::install_with`]
//! and [`NodeBackend::readmit_with`], and the installed views for an expiry pass under the same authority.
//! [`NodeBackend::update_delta`] installs the same set as `install_with` would, for a map that
//! changed only what Go's node mutations carry, while the last whole admission's verdicts hold.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use chrono::{DateTime, TimeDelta, Utc};
use ts_control::{CLOCK_SKEW_EXPIRY_FLOOR_SECS, ExpiryManager, FoldedMap, Node, PeerMap};
use ts_keys::DiscoPublicKey;
use ts_transport::PeerId;

use super::{ControlRow, PeerDb, PeerTracker, TkaVerdictMemo, Upsert};

/// What the host does to a row as `reconcile_full` installs it, given the row, and the row control
/// sent (the retained map's, never the installed view): its disco merge. The hook is the host's
/// only coupling to the backend.
pub(super) trait InstallHook: FnMut(&mut PeerDb, ControlRow<'_>, &Node) -> Upsert {}
impl<T: FnMut(&mut PeerDb, ControlRow<'_>, &Node) -> Upsert> InstallHook for T {}

/// What a pass is judged under, sampled by the host: Go's `b.tka`, the expiry manager's clock
/// delta, and the local time (`b.clock.Now()`).
pub(super) struct AdmitCtx<'a> {
    /// The lock's authority, or `None` with no lock.
    pub(super) authority: Option<&'a Arc<ts_tka::Authority>>,
    /// The clock delta to control's time; only its `&self` methods are used.
    pub(super) clock: &'a ExpiryManager,
    /// This node's wall clock.
    pub(super) local_now: DateTime<Utc>,
}

/// What a pass changed, in the shapes [`PeerState`](super::PeerState) publishes, and the soonest
/// key expiry of the rows it judged (Go's `nextPeerExpiry`, for the host's timer).
#[derive(Debug, Default)]
pub(super) struct Admission {
    /// Installed rows whose view changed, new ones included.
    pub(super) upserts: HashSet<PeerId>,
    /// Rows that left: filtered, absent, replaced under their control ID, or reset.
    pub(super) deletions: HashSet<PeerId>,
    /// The soonest future key expiry among the judged rows and the self node, in local time.
    pub(super) next_expiry: Option<DateTime<Utc>>,
}

/// [`NodeBackend::install_with`] refused a map without a self node; nothing changed.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct MissingSelf;

/// What the last whole admission judged, which a delta must still be inside of: the verdicts it
/// reached hold for rows a delta does not touch only while none of these moved.
struct WholeRecord {
    /// The authority the pass ran under, by identity (the verdict memo's own is rewritten by every
    /// pass, a refilter included).
    authority: Option<Arc<ts_tka::Authority>>,
    /// The clock delta the pass judged expiry under.
    clock_delta: TimeDelta,
    /// Control's time at the pass: before it, a key the pass found expired is not expired.
    judged_at: DateTime<Utc>,
    /// The earliest peer key expiry after `judged_at`, over every row the map offered, the lock's
    /// filtered ones too: from then on a key the pass did not flag is expired.
    judged_until: Option<DateTime<Utc>>,
    /// The pass's [`Admission::next_expiry`].
    deadline: Option<DateTime<Utc>>,
    /// Whether `deadline` is the skew floor, not an expiry.
    floored: bool,
}

impl WholeRecord {
    /// Whether a rescan at these times would find `deadline` again: nothing in it has passed, and
    /// no floor stands in for an expiry. A delta changes no expiry and no self node, and the scan
    /// only drops entries below control's time. The floor is recognised by its value, so a real
    /// expiry at exactly the floor's instant (`local_now + 30 s` at the pass) counts as the floor:
    /// the delta then declines and the map is admitted whole, which is only slower.
    fn deadline_holds(&self, control_now: DateTime<Utc>, local_now: DateTime<Utc>) -> bool {
        self.deadline
            .is_none_or(|d| !self.floored && d >= control_now && d >= local_now)
    }
}

/// Go's `nodeBackend`: the installed peers, and the map they were admitted from.
#[derive(Default)]
pub(super) struct NodeBackend {
    /// The last map installed, unfiltered: every row control sent, as it sent it.
    map: Option<Arc<FoldedMap>>,
    /// The admitted rows, as installed (expiry-projected), and their identity.
    peers: PeerDb,
    /// The lock verdicts of the last pass, reused while a row's key and signature stay the same.
    verdicts: TkaVerdictMemo,
    /// The last whole install's record; `None` while a delta may not skip the whole admission.
    last_whole: Option<WholeRecord>,
    /// Go's previouslyExpired (ipn/ipnlocal/expiry.go:100-114). Only for logging,
    /// including rows filtered by the lock. Never stores or restores a peer view.
    logged_expiry: HashMap<ts_control::NodeId, ts_control::StableNodeId>,
}

impl NodeBackend {
    /// Install a whole map: expiry, then the lock filter, over every row (Go's netmap branch of
    /// `setControlClientStatusLocked`, `local.go:1966-1983,2131-2134`, then `nb.SetNetMap`).
    pub(super) fn install_with(
        &mut self,
        map: Arc<FoldedMap>,
        ctx: &AdmitCtx<'_>,
        hook: &mut impl InstallHook,
    ) -> Result<Admission, MissingSelf> {
        if map.self_node.is_none() {
            return Err(MissingSelf);
        }
        self.logged_expiry.retain(|id, stable| {
            map.peers
                .get(id)
                .is_some_and(|row| row.stable_id == *stable)
        });
        self.map = Some(map.clone());
        let admission = self.admit_wire_rows(&map, ctx, hook);
        let control_now = ctx.clock.control_now(ctx.local_now);
        // A pass below the expiry clock floor flags nothing, so a delta may not lean on it.
        self.last_whole = (control_now >= ts_control::flag_expired_peers_epoch()).then(|| {
            let floor = ctx.local_now + TimeDelta::seconds(CLOCK_SKEW_EXPIRY_FLOOR_SECS);
            WholeRecord {
                authority: ctx.authority.cloned(),
                clock_delta: ctx.clock.clock_delta(),
                judged_at: control_now,
                judged_until: (map.peers.values())
                    .filter_map(|row| row.node_key_expiry)
                    .filter(|expiry| *expiry > control_now)
                    .min(),
                deadline: admission.next_expiry,
                floored: admission.next_expiry == Some(floor),
            }
        });
        Ok(admission)
    }

    /// Go's `UpdateNetmapDelta` (`node_backend.go:1117`): install `map`, which restates the
    /// retained one, in place, when it changed only what Go's node mutations carry (endpoints, home
    /// DERP, online, last seen) in rows this backend holds, and the last whole admission's verdicts
    /// still hold for every other row. `None` is Go's "not handled" (`local.go:2594`): the host
    /// installs the map whole, and nothing here changed. The fold is Rust's
    /// `updateStateFromResponse` (`map.go:368`), so the mutations are found by comparing the new
    /// rows with the retained ones, as Go's `patchifyPeer` does (`map.go:741-976`).
    ///
    /// The record holds when the authority is the one the whole pass ran under, control's clock
    /// offset is the one it ran under, control's time is within [`judged_at`, `judged_until`) (so
    /// no key the pass flagged is unflagged by a clock that stepped back, and none it did not flag
    /// has expired), and its deadline would be found again. A row this backend does not hold (the
    /// lock, the rotation filter or the expiry pass kept it out) stays out, as Go skips a mutation
    /// for a peer the lock filtered (`node_backend.go:1209-1214`); a held row goes through the
    /// same expiry projection and `hook` as `admit`. The record survives a delta.
    pub(super) fn update_delta(
        &mut self,
        map: Arc<FoldedMap>,
        ctx: &AdmitCtx<'_>,
        hook: &mut impl InstallHook,
    ) -> Option<Admission> {
        let (record, held) = (self.last_whole.as_ref()?, self.map.as_ref()?);
        // The deadline was found with the self node's key expiry among the rows': a map without a
        // self node, or with another expiry for it, is not the one the record judged.
        if !same_self_expiry(held.self_node.as_deref(), map.self_node.as_deref()) {
            return None;
        }
        let control_now = ctx.clock.control_now(ctx.local_now);
        if !same_authority(ctx.authority, record.authority.as_ref())
            || ctx.clock.clock_delta() != record.clock_delta
            || control_now < record.judged_at
            || record
                .judged_until
                .is_some_and(|until| control_now >= until)
            || !record.deadline_holds(control_now, ctx.local_now)
        {
            return None;
        }
        let mut rows = Vec::new();
        for row in patched_rows(&held.peers, &map.peers)? {
            match self.peers.has(&row.id) {
                // Kept out by the last admission; the same verdict keeps it out.
                None => {}
                Some(held) if self.peers.sent_key(held) == Some(row.node_key) => rows.push(row),
                // The installed row is not the map's: let the whole admission decide.
                Some(_) => return None,
            }
        }

        let mut admission = Admission {
            next_expiry: record.deadline,
            ..Admission::default()
        };
        for wire in rows {
            let row = match ctx.clock.expired_view(wire, ctx.local_now) {
                Some(view) => ControlRow::wire(wire).with_view(view),
                None => ControlRow::wire(wire),
            };
            let upsert = hook(&mut self.peers, row, wire);
            admission.deletions.extend(upsert.retired);
            if upsert.changed {
                admission.upserts.insert(upsert.id);
            }
        }
        self.map = Some(map);
        admission
            .upserts
            .retain(|id| !admission.deletions.contains(id));
        Some(admission)
    }

    /// With an unchanged authority, the timer and clock judge only installed rows, as Go's
    /// `handleNetmapExpiry` reruns with `netMapWithPeers` (`local.go:2255-2270`): a row whose key
    /// expired is flagged, and under a lock leaves with its broken key. It never adds a row, and a
    /// flagged row stays flagged until a map or [`readmit_with`](Self::readmit_with) judges control's row.
    /// A pass that changed the installed rows, or ran under another authority than the last whole
    /// admission's, ends that admission's record.
    pub(super) fn refilter_expiry_with(
        &mut self,
        ctx: &AdmitCtx<'_>,
        hook: &mut impl InstallHook,
    ) -> Admission {
        let Some(map) = self.map.clone() else {
            return Admission::default();
        };
        // The cell can change before the actor receives TkaAuthorityChanged. The memo
        // records every admission, even when no delta record survives. Apply that authority
        // change now (local.go:2106-2131), so one snapshot replaces the old peers with the new.
        if !same_authority(ctx.authority, self.verdicts.authority.as_ref()) {
            return self.readmit_with(ctx, hook);
        }
        let rows = map
            .peers
            .keys()
            .filter_map(|&id| Some(self.peers.control_row(id)?.1))
            .collect();
        let admission = self.admit(rows, &map, ctx, hook);
        if !admission.upserts.is_empty() || !admission.deletions.is_empty() {
            self.last_whole = None;
        }
        admission
    }

    /// The lock's authority changed: the whole map is judged again under it, as Go filters the
    /// netmap whose sync produced the authority (`local.go:2106-2131`), so a row the old verdicts
    /// kept out comes back once the new ones admit it. The map may have been installed under the
    /// authority already, so the last whole admission's record always ends: the next map is whole.
    pub(super) fn readmit_with(
        &mut self,
        ctx: &AdmitCtx<'_>,
        hook: &mut impl InstallHook,
    ) -> Admission {
        self.last_whole = None;
        match self.map.clone() {
            Some(map) => self.admit_wire_rows(&map, ctx, hook),
            None => Admission::default(),
        }
    }

    /// Drop the map and every installed row (Go's `nb.SetNetMap(nil)`). The `PeerId`s are never
    /// handed out again.
    pub(super) fn reset(&mut self) -> Admission {
        self.logged_expiry.clear();
        self.map = None;
        self.last_whole = None;
        let (_, gone) = self
            .peers
            .reconcile_full(Vec::new(), |db, row| db.upsert_admitted(&row));
        Admission {
            deletions: gone.into_iter().collect(),
            ..Admission::default()
        }
    }

    /// The installed rows.
    pub(super) fn peers(&self) -> &PeerDb {
        &self.peers
    }

    /// Record disco key state on the installed row `id`: the key it presents (control's, or a TSMP
    /// one that holds the active slot) and its other known key. The host's disco writes (TSMP,
    /// observed on receive) land here, through the index paths every row write takes.
    pub(super) fn store_disco(
        &mut self,
        id: PeerId,
        key: Option<DiscoPublicKey>,
        inactive: Option<DiscoPublicKey>,
    ) {
        self.peers.update_view(id, |view| view.disco_key = key);
        self.peers.set_inactive_disco_key(id, inactive);
    }

    /// The installed rows, for a test that seeds or reads them.
    #[cfg(test)]
    pub(super) fn peers_mut(&mut self) -> &mut PeerDb {
        &mut self.peers
    }

    /// The lock verdicts of the last pass, for the memo's tests.
    #[cfg(test)]
    pub(super) fn verdicts(&self) -> &TkaVerdictMemo {
        &self.verdicts
    }

    /// The last map installed, unfiltered.
    pub(super) fn map(&self) -> Option<&Arc<FoldedMap>> {
        self.map.as_ref()
    }

    /// `admit` over every row of `map` as control sent it.
    fn admit_wire_rows(
        &mut self,
        map: &FoldedMap,
        ctx: &AdmitCtx<'_>,
        hook: &mut impl InstallHook,
    ) -> Admission {
        let rows = map
            .peers
            .values()
            .map(|row| ControlRow::wire(row))
            .collect();
        self.admit(rows, map, ctx, hook)
    }

    /// `admit(rows)` (module docs), installed through [`PeerDb::reconcile_full`].
    fn admit(
        &mut self,
        rows: Vec<ControlRow<'_>>,
        map: &FoldedMap,
        ctx: &AdmitCtx<'_>,
        hook: &mut impl InstallHook,
    ) -> Admission {
        let projected = rows
            .into_iter()
            .map(
                |row| match ctx.clock.expired_view(row.view(), ctx.local_now) {
                    Some(view) => {
                        if self
                            .logged_expiry
                            .insert(view.id, view.stable_id.clone())
                            .is_none()
                        {
                            tracing::info!(
                                stable_id = ?view.stable_id,
                                "peer's node key has expired; clearing its endpoints and DERP \
                                 home and breaking its node key"
                            );
                        }
                        row.with_view(view)
                    }
                    None => {
                        if !row.view().expired {
                            self.logged_expiry.remove(&row.view().id);
                        }
                        row
                    }
                },
            )
            .collect::<Vec<_>>();
        let views = projected.iter().map(ControlRow::view).collect::<Vec<_>>();
        let self_node = map.self_node.as_deref();
        let next_expiry =
            ctx.clock
                .next_peer_expiry(views.iter().copied(), self_node, ctx.local_now);
        let verdicts = self.verdicts.verdicts(ctx.authority, &views);
        let keep = PeerTracker::keep_after_rotation(&views, &verdicts);
        let admitted = projected
            .into_iter()
            .zip(keep)
            .filter_map(|(row, keep)| keep.then_some(row))
            .collect();

        let (installed, absent) =
            self.peers
                .reconcile_full(admitted, |db, row| match map.peers.get(&row.view().id) {
                    Some(wire) => hook(db, row, wire),
                    None => db.upsert_admitted(&row),
                });
        let mut out = Admission {
            deletions: absent.into_iter().collect(),
            next_expiry,
            ..Admission::default()
        };
        for upsert in installed {
            out.deletions.extend(upsert.retired);
            if upsert.changed {
                out.upserts.insert(upsert.id);
            }
        }
        out
    }
}

/// Whether both maps have a self node and it expires as the other's does (the expiry pass reads
/// no other field of it).
fn same_self_expiry(old: Option<&Node>, new: Option<&Node>) -> bool {
    matches!((old, new), (Some(old), Some(new))
        if old.node_key_expiry == new.node_key_expiry && old.expired == new.expired)
}

/// Whether two authorities are the same one: both absent, or the same snapshot.
fn same_authority(
    now: Option<&Arc<ts_tka::Authority>>,
    judged: Option<&Arc<ts_tka::Authority>>,
) -> bool {
    match (now, judged) {
        (None, None) => true,
        (Some(now), Some(judged)) => Arc::ptr_eq(now, judged),
        _ => false,
    }
}

/// The rows of `new` that are not `old`'s, when `new` holds exactly `old`'s node ids and each of
/// those rows differs from `old`'s only in what Go's node mutations carry
/// ([`differs_only_in_mutations`]); `None` otherwise. Rows the fold left as they were are the same
/// `Arc`, so a set with a few patched rows costs one walk of pointer comparisons.
fn patched_rows<'a>(old: &PeerMap, new: &'a PeerMap) -> Option<Vec<&'a Node>> {
    if old.len() != new.len() {
        return None;
    }
    let mut patched = Vec::new();
    for ((old_id, old), (new_id, new)) in old.iter().zip(new.iter()) {
        if old_id != new_id {
            return None;
        }
        if Arc::ptr_eq(old, new) {
            continue;
        }
        if !differs_only_in_mutations(old, new) {
            return None;
        }
        patched.push(&**new);
    }
    Some(patched)
}

/// Whether `new` differs from `old` only in the fields Go's node mutations carry: the endpoints,
/// the home DERP region, the online state and the last-seen time (`NodeMutationsFromPatch`,
/// `nodemut.go:111-138`). Go's map session can patch a few more fields (the node key, its
/// signature and expiry, the disco key, the capability version and map, `map.go:620-668`), but
/// none of those has a mutation, so Go rebuilds its netmap for them; so does this backend. Any
/// other field, including one added to [`Node`] later, makes the rows differ here.
fn differs_only_in_mutations(old: &Node, new: &Node) -> bool {
    let mut patched = old.clone();
    patched
        .underlay_addresses
        .clone_from(&new.underlay_addresses);
    patched.derp_region = new.derp_region;
    patched.online = new.online;
    patched.last_seen = new.last_seen;
    patched == *new
}

/// The tests' row install: identity is the row's control ID and the key control sent.
#[cfg(test)]
pub(super) fn plain_hook(db: &mut PeerDb, row: ControlRow<'_>, _wire: &Node) -> Upsert {
    db.upsert_admitted(&row)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use chrono::TimeDelta;
    use ed25519_dalek::SigningKey;
    use ts_control::NodeId;
    use ts_tka::{AumHash, Authority, Key, KeyKind, NodeKeySignature, State, resign_nks};

    use super::*;
    use crate::peer_tracker::tka_tests::{
        authority_trusting, peer_node, rotation_with_expiring_successor, sign_with_rotation_pubkey,
    };

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).unwrap()
    }

    /// An unsigned row with control ID `id` and node key `[key; 32]`, which never expires.
    fn row(id: NodeId, key: u8) -> Node {
        let mut node = peer_node(&format!("n{id}"), [key; 32], Vec::new());
        node.id = id;
        node
    }

    fn with_expiry(mut node: Node, expiry: Option<DateTime<Utc>>) -> Node {
        node.node_key_expiry = expiry;
        node
    }

    fn map_with(self_node: Option<Node>, rows: Vec<Node>) -> Arc<FoldedMap> {
        Arc::new(FoldedMap {
            self_node: self_node.map(Arc::new),
            peers: Arc::new(rows.into_iter().map(|n| (n.id, Arc::new(n))).collect()),
            ..FoldedMap::default()
        })
    }

    fn map(rows: Vec<Node>) -> Arc<FoldedMap> {
        map_with(Some(row(1000, 0xee)), rows)
    }

    fn ctx<'a>(
        clock: &'a ExpiryManager,
        authority: Option<&'a Arc<Authority>>,
        local_now: DateTime<Utc>,
    ) -> AdmitCtx<'a> {
        AdmitCtx {
            authority,
            clock,
            local_now,
        }
    }

    /// The installed control IDs, once the invariant's partition is checked: the installed and
    /// the filtered rows are a disjoint union of the map's rows.
    fn installed(nb: &NodeBackend) -> BTreeSet<NodeId> {
        let installed = nb
            .peers()
            .peers()
            .values()
            .map(|n| n.id)
            .collect::<BTreeSet<_>>();
        let filtered = (nb.map().into_iter().flat_map(|m| m.peers.values()))
            .filter(|row| nb.peers().has(&row.id).is_none())
            .map(|n| n.id)
            .collect::<BTreeSet<_>>();
        let all = nb.map().into_iter().flat_map(|m| m.peers.keys().copied());
        assert!(
            installed.is_disjoint(&filtered),
            "{installed:?} {filtered:?}"
        );
        assert_eq!(&installed | &filtered, all.collect());
        installed
    }

    fn id_of(nb: &NodeBackend, node: NodeId) -> PeerId {
        nb.peers().has(&node).expect("installed")
    }

    fn view(nb: &NodeBackend, node: NodeId) -> &Node {
        nb.peers().get(&node).expect("installed").1
    }

    fn set<const N: usize>(ids: [PeerId; N]) -> HashSet<PeerId> {
        ids.into_iter().collect()
    }

    /// Go `TestFlagExpiredPeers` (`ipn/ipnlocal/expiry_test.go:20`), through `install_with`.
    #[test]
    fn go_flag_expired_peers() {
        let now = at(1_673_373_129);
        let (past, future) = (now - TimeDelta::hours(1), now + TimeDelta::hours(1));
        let before_epoch = ts_control::flag_expired_peers_epoch() - TimeDelta::seconds(1);
        let n = |id, expiry| with_expiry(row(id, 0), expiry);
        let cases = [
            (
                "no_expiry",
                now,
                vec![n(1, Some(future)), n(2, Some(future))],
                false,
            ),
            (
                "expiry",
                now,
                vec![n(1, Some(future)), n(2, Some(past))],
                true,
            ),
            (
                "bad_ControlTime",
                before_epoch,
                vec![
                    n(1, Some(future)),
                    n(2, Some(before_epoch - TimeDelta::hours(1))),
                ],
                false,
            ),
            (
                "tagged_node",
                now,
                vec![n(1, Some(future)), n(2, None)],
                false,
            ),
        ];
        for (name, control_time, rows, expires) in cases {
            let mut clock = ExpiryManager::new();
            clock.on_control_time(control_time, now);
            let mut nb = NodeBackend::default();
            nb.install_with(map(rows.clone()), &ctx(&clock, None, now), &mut plain_hook)
                .unwrap();
            assert_eq!(installed(&nb), BTreeSet::from([1, 2]), "{name}");
            assert_eq!(view(&nb, 1), &rows[0], "{name}");
            let mut want = rows[1].clone();
            if expires {
                want.expired = true;
                want.node_key =
                    "nodekey:6da774d5d7740000000000000000000000000000000000000000000000000000"
                        .parse()
                        .unwrap();
            }
            assert_eq!(view(&nb, 2), &want, "{name}");
        }

        // Not in Go's table: a row control already flagged keeps control's key, as Go's loop skips
        // it (`expiry.go:107-108`), so the lock still verifies it.
        let mut flagged = with_expiry(row(3, 3), Some(past));
        flagged.expired = true;
        let mut nb = NodeBackend::default();
        let clock = ExpiryManager::new();
        nb.install_with(
            map(vec![flagged.clone()]),
            &ctx(&clock, None, now),
            &mut plain_hook,
        )
        .unwrap();
        assert_eq!(view(&nb, 3), &flagged);
    }

    /// Go `TestNextPeerExpiry` (`ipn/ipnlocal/expiry_test.go:128`), from `install_with`'s result.
    #[test]
    fn go_next_peer_expiry() {
        let now = at(1_675_725_516);
        let (none, past) = (None, Some(now - TimeDelta::hours(1)));
        let (future, later) = (
            Some(now + TimeDelta::hours(1)),
            Some(now + TimeDelta::hours(2)),
        );
        let n = |id, expiry| with_expiry(row(id, id as u8), expiry);
        let cases = [
            ("no_expiry", vec![n(1, none), n(2, none)], none, none),
            (
                "future_expiry_from_peer",
                vec![n(1, none), n(2, future)],
                none,
                future,
            ),
            (
                "future_expiry_from_self",
                vec![n(1, none), n(2, none)],
                future,
                future,
            ),
            (
                "future_expiry_from_multiple_peers",
                vec![n(1, future), n(2, later)],
                none,
                future,
            ),
            (
                "future_expiry_from_peer_and_self",
                vec![n(1, later)],
                future,
                future,
            ),
            ("only_self", vec![], future, future),
            ("peer_already_expired", vec![n(1, past)], future, future),
            ("self_already_expired", vec![n(1, future)], past, future),
            ("all_nodes_already_expired", vec![n(1, past)], past, none),
        ];
        let clock = ExpiryManager::new();
        for (name, rows, self_expiry, want) in cases {
            let mut nb = NodeBackend::default();
            let map = map_with(Some(n(99, self_expiry)), rows);
            let got = nb
                .install_with(map, &ctx(&clock, None, now), &mut plain_hook)
                .unwrap();
            assert_eq!(got.next_expiry, want, "{name}");
        }

        // ClockSkew: the local clock runs two hours fast, so a peer that expired an hour ago on
        // it expires in an hour on control's; the answer is floored at 30 seconds from now.
        let mut clock = ExpiryManager::new();
        clock.on_control_time(now - TimeDelta::hours(2), now);
        let mut nb = NodeBackend::default();
        let got = nb.install_with(
            map(vec![n(1, past)]),
            &ctx(&clock, None, now),
            &mut plain_hook,
        );
        assert_eq!(got.unwrap().next_expiry, Some(now + TimeDelta::seconds(30)));
    }

    /// Go `TestTKAFilterNetmap` (`ipn/ipnlocal/tailnet-lock_test.go:587`), through `install_with`. Its
    /// rows 60 and 61 (two nodes signed through one wrapped auth key) need a credential signer
    /// `ts_tka` does not have; `rotation_tracker_credential_root_clones_both_kept` covers the rule.
    #[test]
    fn go_tka_filter_netmap() {
        let nl = SigningKey::from_bytes(&[0x21; 32]);
        let authority = Arc::new(Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 2,
                    public: nl.verifying_key().to_bytes().to_vec(),
                }],
            },
        ));
        let signed = |id: NodeId, key: [u8; 32], sig: &[u8]| {
            let mut node = peer_node(&format!("n{id}"), key, sig.to_vec());
            node.id = id;
            node
        };
        let (nk1, nk2, nk3, nk4, nk5) = ([1; 32], [2; 32], [3; 32], [4; 32], [5; 32]);
        let nk1_sig = NodeKeySignature::sign_direct(&nk1, &nl).serialize();
        let mut nk4_sig = NodeKeySignature::sign_direct(&nk4, &nl);
        nk4_sig.signature[3] = 42;
        nk4_sig.signature[4] = 42;
        let nk4_sig = nk4_sig.serialize();
        let nk5_nl = SigningKey::from_bytes(&[0x25; 32]);
        let nk5_initial = sign_with_rotation_pubkey(&nk5, &nl, &nk5_nl);
        let mut next_key = 0x50u8;
        let mut resign = |sig: &[u8]| {
            next_key += 1;
            let key = [next_key; 32];
            (key, resign_nks(&nk5_nl, &key, sig).unwrap())
        };
        let (nk5_rotated, nk5_rotated_sig) = resign(&nk5_initial);
        let base = [
            signed(1, nk1, &nk1_sig),
            signed(2, nk2, &[]),
            signed(3, nk3, &nk1_sig),
            signed(4, nk4, &nk4_sig),
            signed(50, nk5, &nk5_initial),
            signed(51, nk5_rotated, &nk5_rotated_sig),
        ];
        let clock = ExpiryManager::new();
        let ctx = ctx(&clock, Some(&authority), at(1_700_000_000));

        let mut nb = NodeBackend::default();
        nb.install_with(map(base.to_vec()), &ctx, &mut plain_hook)
            .unwrap();
        assert_eq!(installed(&nb), BTreeSet::from([1, 51]));

        // Two more nodes re-signed from one chain: both are filtered, and so is the one they extend.
        let (n7, n7_sig) = resign(&nk5_rotated_sig);
        let (n8, n8_sig) = resign(&nk5_rotated_sig);
        let mut rows = base.to_vec();
        rows.extend([signed(7, n7, &n7_sig), signed(8, n8, &n8_sig)]);
        nb.install_with(map(rows), &ctx, &mut plain_hook).unwrap();
        assert_eq!(installed(&nb), BTreeSet::from([1]));

        // A chain re-signed a hundred times still obsoletes the key it rotated away.
        let (mut key, mut sig) = (nk5_rotated, nk5_rotated_sig);
        for _ in 0..100 {
            (key, sig) = resign(&sig);
        }
        let (n51, n51_sig) = resign(&sig);
        let rows = vec![
            signed(1, nk1, &nk1_sig),
            signed(5, key, &sig),
            signed(51, n51, &n51_sig),
        ];
        nb.install_with(map(rows), &ctx, &mut plain_hook).unwrap();
        assert_eq!(installed(&nb), BTreeSet::from([1, 51]));
    }

    /// Identity is `PeerDb`'s. A row kept with its control ID and key keeps its `PeerId` and
    /// is an upsert only when its view changed; a new key retires the old id; an absent row is a
    /// deletion. Expiry and its extension keep the id, judged from control's row with no memo.
    #[test]
    fn install_keeps_identity_through_the_peer_db() {
        let now = at(1_700_000_000);
        let clock = ExpiryManager::new();
        let mut nb = NodeBackend::default();
        let first = nb.install_with(
            map(vec![row(1, 1), row(2, 2)]),
            &ctx(&clock, None, now),
            &mut plain_hook,
        );
        let (a, b) = (id_of(&nb, 1), id_of(&nb, 2));
        assert_eq!(first.unwrap().upserts, set([a, b]));

        let mut b_online = row(2, 2);
        b_online.online = Some(true);
        let same = nb.install_with(
            map(vec![row(1, 1), b_online.clone()]),
            &ctx(&clock, None, now),
            &mut plain_hook,
        );
        let same = same.unwrap();
        assert_eq!((same.upserts, same.deletions), (set([b]), set([])));
        assert_eq!((id_of(&nb, 1), id_of(&nb, 2)), (a, b));

        let rotated = nb.install_with(
            map(vec![row(1, 1), row(2, 3)]),
            &ctx(&clock, None, now),
            &mut plain_hook,
        );
        let b2 = id_of(&nb, 2);
        let rotated = rotated.unwrap();
        assert_ne!(b2, b);
        assert_eq!((rotated.upserts, rotated.deletions), (set([b2]), set([b])));

        let hour = TimeDelta::hours(1);
        let expiring = with_expiry(row(2, 3), Some(now + hour));
        let gone = nb.install_with(
            map(vec![expiring.clone()]),
            &ctx(&clock, None, now),
            &mut plain_hook,
        );
        assert_eq!(gone.unwrap().deletions, set([a]));
        let expired = nb.install_with(
            map(vec![expiring.clone()]),
            &ctx(&clock, None, now + hour * 2),
            &mut plain_hook,
        );
        assert_eq!(expired.unwrap().upserts, set([b2]));
        assert!(view(&nb, 2).expired);
        let extended = with_expiry(row(2, 3), Some(now + hour * 3));
        let back = nb.install_with(
            map(vec![extended.clone()]),
            &ctx(&clock, None, now + hour * 2),
            &mut plain_hook,
        );
        assert_eq!(back.unwrap().upserts, set([b2]));
        assert_eq!(view(&nb, 2), &extended);
        assert_eq!(installed(&nb), BTreeSet::from([2]));
    }

    /// A map without a self node is refused and changes nothing.
    #[test]
    fn a_map_without_self_changes_nothing() {
        let trusted = SigningKey::from_bytes(&[42; 32]);
        let authority = Arc::new(authority_trusting(&trusted));
        let signed = |id: NodeId| {
            let key = [id as u8; 32];
            let sig = NodeKeySignature::sign_direct(&key, &trusted).serialize();
            let mut node = peer_node(&format!("n{id}"), key, sig);
            node.id = id;
            node
        };
        let clock = ExpiryManager::new();
        let ctx = ctx(&clock, Some(&authority), at(1_700_000_000));
        let kept = map(vec![signed(1)]);
        // `twin` sees the same maps but not the refused one.
        let (mut nb, mut twin) = (NodeBackend::default(), NodeBackend::default());
        nb.install_with(kept.clone(), &ctx, &mut plain_hook)
            .unwrap();
        twin.install_with(kept.clone(), &ctx, &mut plain_hook)
            .unwrap();
        let (a, changes) = (id_of(&nb, 1), nb.peers().changes());

        let refused = nb.install_with(
            map_with(None, vec![signed(1), signed(2)]),
            &ctx,
            &mut plain_hook,
        );
        assert_eq!(refused.unwrap_err(), MissingSelf);
        assert!(Arc::ptr_eq(nb.map().unwrap(), &kept));
        assert_eq!((installed(&nb), id_of(&nb, 1)), (BTreeSet::from([1]), a));
        assert_eq!(nb.peers().changes(), changes);
        assert!(nb.verdicts.verdicts.contains_key(&[1; 32]));

        // The allocator and the verdict memo are as they were: the next map gives row 2 the same
        // fresh id, and verifies the same signatures, as it does in the twin.
        let next = map(vec![signed(1), signed(2)]);
        nb.install_with(next.clone(), &ctx, &mut plain_hook)
            .unwrap();
        twin.install_with(next, &ctx, &mut plain_hook).unwrap();
        assert_eq!(id_of(&nb, 2), id_of(&twin, 2));
        assert_eq!(nb.verdicts.computed, twin.verdicts.computed);
    }

    /// Without a lock, the timer flags an installed row in place under its `PeerId`; a clock
    /// that steps back leaves it flagged, as Go's pass skips a flagged row; the next map judges
    /// control's row again.
    #[test]
    fn refilter_flags_in_place_and_never_restores() {
        let now = at(1_700_000_000);
        let hour = TimeDelta::hours(1);
        let clock = ExpiryManager::new();
        let mut nb = NodeBackend::default();
        assert_eq!(
            nb.refilter_expiry_with(&ctx(&clock, None, now), &mut plain_hook)
                .upserts,
            set([])
        );

        let x = with_expiry(row(1, 1), Some(now + hour));
        let first = nb.install_with(
            map(vec![x.clone(), row(2, 2)]),
            &ctx(&clock, None, now),
            &mut plain_hook,
        );
        assert_eq!(first.unwrap().next_expiry, Some(now + hour));
        let id = id_of(&nb, 1);

        let tick = nb.refilter_expiry_with(&ctx(&clock, None, now + hour), &mut plain_hook);
        assert_eq!((tick.upserts, tick.deletions), (set([id]), set([])));
        assert_eq!(tick.next_expiry, None);
        assert!(view(&nb, 1).expired && id_of(&nb, 1) == id);
        let flagged = view(&nb, 1).clone();
        let twice = nb.refilter_expiry_with(&ctx(&clock, None, now + hour * 3), &mut plain_hook);
        assert_eq!((twice.upserts, view(&nb, 1)), (set([]), &flagged));

        let back = nb.refilter_expiry_with(&ctx(&clock, None, now), &mut plain_hook);
        assert_eq!((back.upserts, back.deletions), (set([]), set([])));
        assert!(view(&nb, 1).expired);

        let again = nb.install_with(
            map(vec![x.clone(), row(2, 2)]),
            &ctx(&clock, None, now),
            &mut plain_hook,
        );
        assert_eq!(again.unwrap().upserts, set([id]));
        assert_eq!((view(&nb, 1), id_of(&nb, 1)), (&x, id));
    }

    #[test]
    fn expiry_logging_survives_filtering_and_stops_at_renewal_or_removal() {
        let authority = Arc::new(authority_trusting(&SigningKey::from_bytes(&[42; 32])));
        let clock = ExpiryManager::new();
        let now = at(1_700_000_000);
        let ctx = ctx(&clock, Some(&authority), now);
        let expired = with_expiry(row(1, 1), Some(now));
        let mut nb = NodeBackend::default();
        for _ in 0..2 {
            nb.install_with(map(vec![expired.clone()]), &ctx, &mut plain_hook)
                .unwrap();
            assert!(installed(&nb).is_empty());
            assert_eq!(nb.logged_expiry.get(&1), Some(&expired.stable_id));
        }
        nb.install_with(map(vec![row(1, 1)]), &ctx, &mut plain_hook)
            .unwrap();
        assert!(nb.logged_expiry.is_empty());
        nb.install_with(map(vec![expired]), &ctx, &mut plain_hook)
            .unwrap();
        nb.install_with(map(vec![]), &ctx, &mut plain_hook).unwrap();
        assert!(nb.logged_expiry.is_empty());
    }

    #[test]
    fn expiry_before_authority_notification_replaces_peers_in_one_pass() {
        let old = SigningKey::from_bytes(&[42; 32]);
        let new = SigningKey::from_bytes(&[43; 32]);
        let a = Arc::new(authority_trusting(&old));
        let b = Arc::new(authority_trusting(&new));
        let clock = ExpiryManager::new();
        let now = at(1_700_000_000);
        let mut first = row(1, 1);
        first.key_signature = NodeKeySignature::sign_direct(&[1; 32], &old).serialize();
        let mut second = row(2, 2);
        second.key_signature = NodeKeySignature::sign_direct(&[2; 32], &new).serialize();
        let mut nb = NodeBackend::default();
        let before = ctx(&clock, Some(&a), now);
        nb.install_with(map(vec![first, second]), &before, &mut plain_hook)
            .unwrap();
        assert_eq!(installed(&nb), BTreeSet::from([1]));
        let retired = id_of(&nb, 1);
        // Even after a readmission invalidates the delta record, the authority is known.
        nb.readmit_with(&before, &mut plain_hook);
        let after = ctx(&clock, Some(&b), now);
        let tick = nb.refilter_expiry_with(&after, &mut plain_hook);
        assert_eq!(installed(&nb), BTreeSet::from([2]));
        assert_eq!(tick.deletions, set([retired]));
        assert_eq!(tick.upserts, set([id_of(&nb, 2)]));
        let notification = nb.readmit_with(&after, &mut plain_hook);
        assert!(notification.deletions.is_empty() && notification.upserts.is_empty());
    }

    /// Under a lock, B rotates A away. B's expiry on the timer removes B (its broken key
    /// fails the lock) and leaves A filtered, as Go's timer judges installed peers only; a
    /// readmission judges the whole map and admits A. B renewed is admitted again under a fresh
    /// `PeerId` and obsoletes A once more.
    #[test]
    fn refilter_never_readmits_and_readmit_does() {
        let trusted = SigningKey::from_bytes(&[42; 32]);
        let authority = Arc::new(authority_trusting(&trusted));
        let lock = Some(&authority);
        let now = at(1_700_000_000);
        let (a, b) = rotation_with_expiring_successor(&trusted, now);
        let clock = ExpiryManager::new();
        let later = now + TimeDelta::hours(2);

        let mut nb = NodeBackend::default();
        let first = nb.install_with(
            map(vec![a.clone(), b.clone()]),
            &ctx(&clock, lock, now),
            &mut plain_hook,
        );
        let b_id = id_of(&nb, b.id);
        assert_eq!(first.unwrap().upserts, set([b_id]));
        assert_eq!(installed(&nb), BTreeSet::from([b.id]));

        let tick = nb.refilter_expiry_with(&ctx(&clock, lock, later), &mut plain_hook);
        assert_eq!((tick.upserts, tick.deletions), (set([]), set([b_id])));
        assert_eq!(installed(&nb), BTreeSet::new());

        let readmitted = nb.readmit_with(&ctx(&clock, lock, later), &mut plain_hook);
        let a_id = id_of(&nb, a.id);
        assert_eq!(
            (readmitted.upserts, readmitted.deletions),
            (set([a_id]), set([]))
        );
        assert_eq!(installed(&nb), BTreeSet::from([a.id]));

        let renewed = with_expiry(b.clone(), Some(later + TimeDelta::hours(1)));
        let back = nb.install_with(
            map(vec![a.clone(), renewed]),
            &ctx(&clock, lock, later),
            &mut plain_hook,
        );
        let b_again = id_of(&nb, b.id);
        assert_ne!(b_again, b_id);
        let back = back.unwrap();
        assert_eq!(
            (back.upserts, back.deletions),
            (set([b_again]), set([a_id]))
        );
    }

    /// A changed authority judges the whole map again: a row the new one signs comes in, one
    /// it does not sign leaves, and with no lock every row is in. A filtered row's expiry
    /// counts.
    #[test]
    fn readmit_judges_the_whole_map_under_the_new_authority() {
        let (key_a, key_b) = (
            SigningKey::from_bytes(&[42; 32]),
            SigningKey::from_bytes(&[43; 32]),
        );
        let (lock_a, lock_b) = (
            Arc::new(authority_trusting(&key_a)),
            Arc::new(authority_trusting(&key_b)),
        );
        let signed = |id: NodeId, key: [u8; 32], by: &SigningKey| {
            let mut node = peer_node(
                &format!("n{id}"),
                key,
                NodeKeySignature::sign_direct(&key, by).serialize(),
            );
            node.id = id;
            node
        };
        let now = at(1_700_000_000);
        let clock = ExpiryManager::new();
        let mut nb = NodeBackend::default();
        assert_eq!(
            nb.readmit_with(&ctx(&clock, None, now), &mut plain_hook)
                .upserts,
            set([])
        );

        // Go reads expiries before its lock filter, so the filtered row's expiry still counts.
        let soon = Some(now + TimeDelta::hours(1));
        let rows = vec![
            signed(1, [1; 32], &key_a),
            with_expiry(signed(2, [2; 32], &key_b), soon),
        ];
        let first = nb.install_with(map(rows), &ctx(&clock, Some(&lock_a), now), &mut plain_hook);
        assert_eq!(first.unwrap().next_expiry, soon);
        let x = id_of(&nb, 1);
        assert_eq!(installed(&nb), BTreeSet::from([1]));

        let swapped = nb.readmit_with(&ctx(&clock, Some(&lock_b), now), &mut plain_hook);
        let y = id_of(&nb, 2);
        assert_eq!((swapped.upserts, swapped.deletions), (set([y]), set([x])));
        assert_eq!(installed(&nb), BTreeSet::from([2]));

        let unlocked = nb.readmit_with(&ctx(&clock, None, now), &mut plain_hook);
        assert_eq!(installed(&nb), BTreeSet::from([1, 2]));
        assert_eq!(unlocked.upserts, set([id_of(&nb, 1)]));
    }

    /// A reset deletes every row and drops the map; nothing is judged until the next map,
    /// whose rows get `PeerId`s never used before.
    #[test]
    fn reset_deletes_everything_and_never_reuses_an_id() {
        let now = at(1_700_000_000);
        let clock = ExpiryManager::new();
        let mut nb = NodeBackend::default();
        nb.install_with(
            map(vec![row(1, 1), row(2, 2)]),
            &ctx(&clock, None, now),
            &mut plain_hook,
        )
        .unwrap();
        let old = set([id_of(&nb, 1), id_of(&nb, 2)]);

        let reset = nb.reset();
        assert_eq!((reset.upserts, reset.deletions), (set([]), old.clone()));
        assert!(nb.map().is_none() && nb.peers().peers().is_empty());
        assert_eq!(installed(&nb), BTreeSet::new());
        assert!(
            nb.readmit_with(&ctx(&clock, None, now), &mut plain_hook)
                .upserts
                .is_empty()
        );

        let again = nb.install_with(
            map(vec![row(1, 1), row(2, 2)]),
            &ctx(&clock, None, now),
            &mut plain_hook,
        );
        let new = set([id_of(&nb, 1), id_of(&nb, 2)]);
        assert_eq!(again.unwrap().upserts, new);
        assert!(new.is_disjoint(&old));
    }
}

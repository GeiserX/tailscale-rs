//! The installed side of Go's `nodeBackend` (`ipn/ipnlocal/node_backend.go`), with the passes Go's
//! `LocalBackend` runs on a netmap before it hands it over: `flagExpiredPeers`, then
//! `tkaFilterNetmapLocked`, then `setNetMapLocked` (design §2d.1).
//!
//! A plain synchronous struct: no channels, no clock, no actor. Nothing in the running node uses it
//! yet; the backend hosts it from S2b (docs/F2BC-SCOPE.md). It owns no logic of its own for what it
//! decides: row identity is [`PeerDb`]'s, expiry is [`ExpiryManager`]'s and the lock verdicts are
//! the tracker's, the same code the tracker's whole admission runs.
//!
//! **Invariant.** After every operation the installed rows are exactly `admit(R)`, and the retained
//! map's other rows are the ones the lock filtered: `admit` projects each row of `R` for expiry at
//! the context's time, then runs the lock filter (per-row verdict, then the rotation filter) over
//! the projected set, and `R` is the map's rows as control sent them for [`NodeBackend::install`]
//! and [`NodeBackend::readmit`], and the installed views for [`NodeBackend::refilter_expiry`].

use std::{collections::HashSet, sync::Arc};

use chrono::{DateTime, Utc};
use ts_control::{ExpiryManager, FoldedMap, Node};
use ts_transport::PeerId;

use super::{ControlRow, PeerDb, PeerTracker, TkaVerdictMemo};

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

/// [`NodeBackend::install`] refused a map without a self node (design §2d.1); nothing changed.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct MissingSelf;

/// Go's `nodeBackend`: the installed peers, and the map they were admitted from.
#[derive(Default)]
pub(super) struct NodeBackend {
    /// The last map installed, unfiltered: every row control sent, as it sent it.
    map: Option<Arc<FoldedMap>>,
    /// The admitted rows, as installed (expiry-projected), and their identity.
    peers: PeerDb,
    /// The lock verdicts of the last pass, reused while a row's key and signature stay the same.
    verdicts: TkaVerdictMemo,
}

impl NodeBackend {
    /// Install a whole map: expiry, then the lock filter, over every row (Go's netmap branch of
    /// `setControlClientStatusLocked`, `local.go:1966-1983,2131-2134`, then `nb.SetNetMap`).
    pub(super) fn install(
        &mut self,
        map: Arc<FoldedMap>,
        ctx: &AdmitCtx<'_>,
    ) -> Result<Admission, MissingSelf> {
        if map.self_node.is_none() {
            return Err(MissingSelf);
        }
        self.map = Some(map);
        Ok(self.readmit(ctx))
    }

    /// The timer's and a clock change's pass, over the installed rows only, as Go's
    /// `handleNetmapExpiry` reruns with `netMapWithPeers` (`local.go:2255-2270`): a row whose key
    /// expired is flagged, and under a lock leaves with its broken key. It never adds a row, and a
    /// flagged row stays flagged until a map or [`readmit`](Self::readmit) judges control's row.
    pub(super) fn refilter_expiry(&mut self, ctx: &AdmitCtx<'_>) -> Admission {
        let Some(map) = self.map.clone() else {
            return Admission::default();
        };
        let rows = map
            .peers
            .keys()
            .filter_map(|&id| Some(self.peers.control_row(id)?.1))
            .collect();
        self.admit(rows, &map, ctx)
    }

    /// The lock's authority changed: the whole map is judged again under it, as Go filters the
    /// netmap whose sync produced the authority (`local.go:2106-2131`), so a row the old verdicts
    /// kept out comes back once the new ones admit it.
    pub(super) fn readmit(&mut self, ctx: &AdmitCtx<'_>) -> Admission {
        let Some(map) = self.map.clone() else {
            return Admission::default();
        };
        let rows = map
            .peers
            .values()
            .map(|row| ControlRow::wire(row))
            .collect();
        self.admit(rows, &map, ctx)
    }

    /// Drop the map and every installed row (Go's `nb.SetNetMap(nil)`). The `PeerId`s are never
    /// handed out again.
    pub(super) fn reset(&mut self) -> Admission {
        self.map = None;
        let (_, gone) = self.peers.reconcile_full(Vec::new(), install_row);
        Admission {
            deletions: gone.into_iter().collect(),
            ..Admission::default()
        }
    }

    /// The installed rows.
    pub(super) fn peers(&self) -> &PeerDb {
        &self.peers
    }

    /// The last map installed, unfiltered.
    pub(super) fn map(&self) -> Option<&Arc<FoldedMap>> {
        self.map.as_ref()
    }

    /// The rows of the map the lock filter keeps out: every row not installed.
    pub(super) fn tka_filtered(&self) -> impl Iterator<Item = &Arc<Node>> {
        let rows = self.map.iter().flat_map(|map| map.peers.values());
        rows.filter(|row| self.peers.has(&row.id).is_none())
    }

    /// `admit(rows)` (module docs), installed through [`PeerDb::reconcile_full`].
    fn admit(
        &mut self,
        rows: Vec<ControlRow<'_>>,
        map: &FoldedMap,
        ctx: &AdmitCtx<'_>,
    ) -> Admission {
        let projected = rows
            .into_iter()
            .map(
                |row| match ctx.clock.expired_view(row.view(), ctx.local_now) {
                    Some(view) => row.with_view(view),
                    None => row,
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

        let (installed, absent) = self.peers.reconcile_full(admitted, install_row);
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

/// Install one admitted row: identity is the row's control ID and the key control sent.
fn install_row(db: &mut PeerDb, row: ControlRow<'_>) -> super::Upsert {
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
        let filtered = nb.tka_filtered().map(|n| n.id).collect::<BTreeSet<_>>();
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

    /// Go `TestFlagExpiredPeers` (`ipn/ipnlocal/expiry_test.go:20`), through `install`.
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
            // Go's zero `KeyExpiry` as a control server that does not omit it encodes it.
            (
                "tagged_node_explicit_zero",
                now,
                vec![
                    n(1, Some(future)),
                    n(2, Some("0001-01-01T00:00:00Z".parse().unwrap())),
                ],
                false,
            ),
        ];
        for (name, control_time, rows, expires) in cases {
            let mut clock = ExpiryManager::new();
            clock.on_control_time(control_time, now);
            let mut nb = NodeBackend::default();
            nb.install(map(rows.clone()), &ctx(&clock, None, now))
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
        nb.install(map(vec![flagged.clone()]), &ctx(&clock, None, now))
            .unwrap();
        assert_eq!(view(&nb, 3), &flagged);
    }

    /// Go `TestNextPeerExpiry` (`ipn/ipnlocal/expiry_test.go:128`), from `install`'s result.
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
            let got = nb.install(map, &ctx(&clock, None, now)).unwrap();
            assert_eq!(got.next_expiry, want, "{name}");
        }

        // ClockSkew: the local clock runs two hours fast, so a peer that expired an hour ago on
        // it expires in an hour on control's; the answer is floored at 30 seconds from now.
        let mut clock = ExpiryManager::new();
        clock.on_control_time(now - TimeDelta::hours(2), now);
        let mut nb = NodeBackend::default();
        let got = nb.install(map(vec![n(1, past)]), &ctx(&clock, None, now));
        assert_eq!(got.unwrap().next_expiry, Some(now + TimeDelta::seconds(30)));
    }

    /// Go `TestTKAFilterNetmap` (`ipn/ipnlocal/tailnet-lock_test.go:587`), through `install`. Its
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
        let (n1, n2, n3, n4, n5) = ([1; 32], [2; 32], [3; 32], [4; 32], [5; 32]);
        let n1_sig = NodeKeySignature::sign_direct(&n1, &nl).serialize();
        let mut n4_sig = NodeKeySignature::sign_direct(&n4, &nl);
        n4_sig.signature[3] = 42;
        n4_sig.signature[4] = 42;
        let n4_sig = n4_sig.serialize();
        let n5_nl = SigningKey::from_bytes(&[0x25; 32]);
        let n5_initial = sign_with_rotation_pubkey(&n5, &nl, &n5_nl);
        let mut next_key = 0x50u8;
        let mut resign = |sig: &[u8]| {
            next_key += 1;
            let key = [next_key; 32];
            (key, resign_nks(&n5_nl, &key, sig).unwrap())
        };
        let (n5_rotated, n5_rotated_sig) = resign(&n5_initial);
        let base = [
            signed(1, n1, &n1_sig),
            signed(2, n2, &[]),
            signed(3, n3, &n1_sig),
            signed(4, n4, &n4_sig),
            signed(50, n5, &n5_initial),
            signed(51, n5_rotated, &n5_rotated_sig),
        ];
        let clock = ExpiryManager::new();
        let ctx = ctx(&clock, Some(&authority), at(1_700_000_000));

        let mut nb = NodeBackend::default();
        nb.install(map(base.to_vec()), &ctx).unwrap();
        assert_eq!(installed(&nb), BTreeSet::from([1, 51]));

        // Two more nodes re-signed from one chain: both are filtered, and so is the one they extend.
        let (n7, n7_sig) = resign(&n5_rotated_sig);
        let (n8, n8_sig) = resign(&n5_rotated_sig);
        let mut rows = base.to_vec();
        rows.extend([signed(7, n7, &n7_sig), signed(8, n8, &n8_sig)]);
        nb.install(map(rows), &ctx).unwrap();
        assert_eq!(installed(&nb), BTreeSet::from([1]));

        // A chain re-signed a hundred times still obsoletes the key it rotated away.
        let (mut key, mut sig) = (n5_rotated, n5_rotated_sig);
        for _ in 0..100 {
            (key, sig) = resign(&sig);
        }
        let (n51, n51_sig) = resign(&sig);
        let rows = vec![
            signed(1, n1, &n1_sig),
            signed(5, key, &sig),
            signed(51, n51, &n51_sig),
        ];
        nb.install(map(rows), &ctx).unwrap();
        assert_eq!(installed(&nb), BTreeSet::from([1, 51]));
    }

    /// N1: identity is `PeerDb`'s. A row kept with its control ID and key keeps its `PeerId` and
    /// is an upsert only when its view changed; a new key retires the old id; an absent row is a
    /// deletion. Expiry and its extension keep the id, judged from control's row with no memo.
    #[test]
    fn install_keeps_identity_through_the_peer_db() {
        let now = at(1_700_000_000);
        let clock = ExpiryManager::new();
        let mut nb = NodeBackend::default();
        let first = nb.install(map(vec![row(1, 1), row(2, 2)]), &ctx(&clock, None, now));
        let (a, b) = (id_of(&nb, 1), id_of(&nb, 2));
        assert_eq!(first.unwrap().upserts, set([a, b]));

        let mut b_online = row(2, 2);
        b_online.online = Some(true);
        let same = nb.install(
            map(vec![row(1, 1), b_online.clone()]),
            &ctx(&clock, None, now),
        );
        let same = same.unwrap();
        assert_eq!((same.upserts, same.deletions), (set([b]), set([])));
        assert_eq!((id_of(&nb, 1), id_of(&nb, 2)), (a, b));

        let rotated = nb.install(map(vec![row(1, 1), row(2, 3)]), &ctx(&clock, None, now));
        let b2 = id_of(&nb, 2);
        let rotated = rotated.unwrap();
        assert_ne!(b2, b);
        assert_eq!((rotated.upserts, rotated.deletions), (set([b2]), set([b])));

        let hour = TimeDelta::hours(1);
        let expiring = with_expiry(row(2, 3), Some(now + hour));
        let gone = nb.install(map(vec![expiring.clone()]), &ctx(&clock, None, now));
        assert_eq!(gone.unwrap().deletions, set([a]));
        let expired = nb.install(
            map(vec![expiring.clone()]),
            &ctx(&clock, None, now + hour * 2),
        );
        assert_eq!(expired.unwrap().upserts, set([b2]));
        assert!(view(&nb, 2).expired);
        let extended = with_expiry(row(2, 3), Some(now + hour * 3));
        let back = nb.install(
            map(vec![extended.clone()]),
            &ctx(&clock, None, now + hour * 2),
        );
        assert_eq!(back.unwrap().upserts, set([b2]));
        assert_eq!(view(&nb, 2), &extended);
        assert_eq!(installed(&nb), BTreeSet::from([2]));
    }

    /// N2: a map without a self node is refused and changes nothing.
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
        nb.install(kept.clone(), &ctx).unwrap();
        twin.install(kept.clone(), &ctx).unwrap();
        let (a, changes) = (id_of(&nb, 1), nb.peers().changes());

        let refused = nb.install(map_with(None, vec![signed(1), signed(2)]), &ctx);
        assert_eq!(refused.unwrap_err(), MissingSelf);
        assert!(Arc::ptr_eq(nb.map().unwrap(), &kept));
        assert_eq!((installed(&nb), id_of(&nb, 1)), (BTreeSet::from([1]), a));
        assert_eq!(nb.peers().changes(), changes);
        assert!(nb.verdicts.verdicts.contains_key(&[1; 32]));

        // The allocator and the verdict memo are as they were: the next map gives row 2 the same
        // fresh id, and verifies the same signatures, as it does in the twin.
        let next = map(vec![signed(1), signed(2)]);
        nb.install(next.clone(), &ctx).unwrap();
        twin.install(next, &ctx).unwrap();
        assert_eq!(id_of(&nb, 2), id_of(&twin, 2));
        assert_eq!(nb.verdicts.computed, twin.verdicts.computed);
    }

    /// N3 without a lock: the timer flags an installed row in place under its `PeerId`; a clock
    /// that steps back leaves it flagged, as Go's pass skips a flagged row; the next map judges
    /// control's row again.
    #[test]
    fn refilter_flags_in_place_and_never_restores() {
        let now = at(1_700_000_000);
        let hour = TimeDelta::hours(1);
        let clock = ExpiryManager::new();
        let mut nb = NodeBackend::default();
        assert_eq!(nb.refilter_expiry(&ctx(&clock, None, now)).upserts, set([]));

        let x = with_expiry(row(1, 1), Some(now + hour));
        let first = nb.install(map(vec![x.clone(), row(2, 2)]), &ctx(&clock, None, now));
        assert_eq!(first.unwrap().next_expiry, Some(now + hour));
        let id = id_of(&nb, 1);

        let tick = nb.refilter_expiry(&ctx(&clock, None, now + hour));
        assert_eq!((tick.upserts, tick.deletions), (set([id]), set([])));
        assert_eq!(tick.next_expiry, None);
        assert!(view(&nb, 1).expired && id_of(&nb, 1) == id);
        let flagged = view(&nb, 1).clone();
        let twice = nb.refilter_expiry(&ctx(&clock, None, now + hour * 3));
        assert_eq!((twice.upserts, view(&nb, 1)), (set([]), &flagged));

        let back = nb.refilter_expiry(&ctx(&clock, None, now));
        assert_eq!((back.upserts, back.deletions), (set([]), set([])));
        assert!(view(&nb, 1).expired);

        let again = nb.install(map(vec![x.clone(), row(2, 2)]), &ctx(&clock, None, now));
        assert_eq!(again.unwrap().upserts, set([id]));
        assert_eq!((view(&nb, 1), id_of(&nb, 1)), (&x, id));
    }

    /// N3 and N4 under a lock: B rotates A away. B's expiry on the timer removes B (its broken key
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
        let first = nb.install(map(vec![a.clone(), b.clone()]), &ctx(&clock, lock, now));
        let b_id = id_of(&nb, b.id);
        assert_eq!(first.unwrap().upserts, set([b_id]));
        assert_eq!(installed(&nb), BTreeSet::from([b.id]));

        let tick = nb.refilter_expiry(&ctx(&clock, lock, later));
        assert_eq!((tick.upserts, tick.deletions), (set([]), set([b_id])));
        assert_eq!(installed(&nb), BTreeSet::new());

        let readmitted = nb.readmit(&ctx(&clock, lock, later));
        let a_id = id_of(&nb, a.id);
        assert_eq!(
            (readmitted.upserts, readmitted.deletions),
            (set([a_id]), set([]))
        );
        assert_eq!(installed(&nb), BTreeSet::from([a.id]));

        let renewed = with_expiry(b.clone(), Some(later + TimeDelta::hours(1)));
        let back = nb.install(map(vec![a.clone(), renewed]), &ctx(&clock, lock, later));
        let b_again = id_of(&nb, b.id);
        assert_ne!(b_again, b_id);
        let back = back.unwrap();
        assert_eq!(
            (back.upserts, back.deletions),
            (set([b_again]), set([a_id]))
        );
    }

    /// N4: a changed authority judges the whole map again: a row the new one signs comes in, one
    /// it does not sign leaves, and with no lock every row is in. N6: a filtered row's expiry
    /// counts.
    #[test]
    fn readmit_judges_the_whole_map_under_the_new_authority() {
        let (h, h2) = (
            SigningKey::from_bytes(&[42; 32]),
            SigningKey::from_bytes(&[43; 32]),
        );
        let (lock_h, lock_h2) = (
            Arc::new(authority_trusting(&h)),
            Arc::new(authority_trusting(&h2)),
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
        assert_eq!(nb.readmit(&ctx(&clock, None, now)).upserts, set([]));

        // Go reads expiries before its lock filter, so the filtered row's expiry still counts.
        let soon = Some(now + TimeDelta::hours(1));
        let rows = vec![
            signed(1, [1; 32], &h),
            with_expiry(signed(2, [2; 32], &h2), soon),
        ];
        let first = nb.install(map(rows), &ctx(&clock, Some(&lock_h), now));
        assert_eq!(first.unwrap().next_expiry, soon);
        let x = id_of(&nb, 1);
        assert_eq!(installed(&nb), BTreeSet::from([1]));

        let swapped = nb.readmit(&ctx(&clock, Some(&lock_h2), now));
        let y = id_of(&nb, 2);
        assert_eq!((swapped.upserts, swapped.deletions), (set([y]), set([x])));
        assert_eq!(installed(&nb), BTreeSet::from([2]));

        let unlocked = nb.readmit(&ctx(&clock, None, now));
        assert_eq!(installed(&nb), BTreeSet::from([1, 2]));
        assert_eq!(unlocked.upserts, set([id_of(&nb, 1)]));
    }

    /// N5: a reset deletes every row and drops the map; nothing is judged until the next map,
    /// whose rows get `PeerId`s never used before.
    #[test]
    fn reset_deletes_everything_and_never_reuses_an_id() {
        let now = at(1_700_000_000);
        let clock = ExpiryManager::new();
        let mut nb = NodeBackend::default();
        nb.install(map(vec![row(1, 1), row(2, 2)]), &ctx(&clock, None, now))
            .unwrap();
        let old = set([id_of(&nb, 1), id_of(&nb, 2)]);

        let reset = nb.reset();
        assert_eq!((reset.upserts, reset.deletions), (set([]), old.clone()));
        assert!(nb.map().is_none() && nb.peers().peers().is_empty());
        assert_eq!(installed(&nb), BTreeSet::new());
        assert!(nb.readmit(&ctx(&clock, None, now)).upserts.is_empty());

        let again = nb.install(map(vec![row(1, 1), row(2, 2)]), &ctx(&clock, None, now));
        let new = set([id_of(&nb, 1), id_of(&nb, 2)]);
        assert_eq!(again.unwrap().upserts, new);
        assert!(new.is_disjoint(&old));
    }
}

//! Tailnet Lock (TKA) AUM-store compaction, mirroring Go's `tka.Compact` and `Authority.Compact`
//! (`tka/tailchonk.go:745-1048`, `tka/tka.go:736-748`, `tka/limits.go:30-34`).
//!
//! Without compaction, a node's local AUM store grows without bound and its `oldest` anchor stays
//! at genesis forever. Once a chain exceeds [`MAX_SYNC_ITER`](crate::MAX_SYNC_ITER) (2000 AUMs),
//! forward walks from `oldest` hit the iteration cap and sync stops permanently. Compaction trims
//! old AUMs back to a checkpoint that is at least `min_chain` hops behind `head` and older than
//! `min_age`, while keeping every young AUM, its descendants, and the ancestor path connecting it
//! back to a common checkpoint.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use std::time::{Duration, SystemTime};

use crate::{AumHash, AumKind, AumStore, Authority, TkaError};

/// Tuneables for [`compact`] (Go `tka.CompactionOptions`, `tka/tailchonk.go:745-752`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionOptions {
    /// Minimum number of ancestor AUMs to remember from `head`. The actual length of the retained
    /// chain may be longer to reach a [`AumKind::Checkpoint`] AUM. Must be greater than 0.
    pub min_chain: usize,
    /// Minimum duration to retain an AUM before it is a candidate for deletion. Must be greater
    /// than 0.
    pub min_age: Duration,
}

impl CompactionOptions {
    /// Go `tka.CompactionDefaults` (`tka/limits.go:30-34`): keep at least 24 AUMs since head and
    /// 14 days of history.
    pub const DEFAULTS: CompactionOptions = CompactionOptions {
        min_chain: 24,
        min_age: Duration::from_secs(14 * 24 * 60 * 60),
    };
}

impl Default for CompactionOptions {
    fn default() -> Self {
        Self::DEFAULTS
    }
}

/// Extension of [`AumStore`] supporting compaction (Go `tka.CompactableChonk`,
/// `tka/tailchonk.go:68-82`).
pub trait CompactableAumStore: AumStore {
    /// Every AUM hash currently held in storage (Go `CompactableChonk.AllAUMs`).
    fn all_aums(&self) -> Vec<AumHash>;

    /// When `hash` was committed to storage, or `None` if absent (Go
    /// `CompactableChonk.CommitTime`).
    fn commit_time(&self, hash: &AumHash) -> Option<SystemTime>;

    /// Record the oldest active ancestor hash after compaction (Go
    /// `Chonk.SetLastActiveAncestor`).
    fn set_last_active_ancestor(&mut self, hash: AumHash);

    /// Permanently remove the specified AUMs from storage (Go `CompactableChonk.PurgeAUMs`).
    fn purge_aums(&mut self, hashes: &[AumHash]);
}

// Retain-state bit flags, mirroring Go `retainState` (`tka/tailchonk.go:756-769`).
const RETAIN_ACTIVE: u8 = 1 << 0;
const RETAIN_YOUNG: u8 = 1 << 1;
const RETAIN_LEAF: u8 = 1 << 2;
const RETAIN_ANCESTOR: u8 = 1 << 3;
const RETAIN_CANDIDATE: u8 = 1 << 4;
const RETAIN_MASK: u8 = RETAIN_ACTIVE | RETAIN_YOUNG | RETAIN_LEAF | RETAIN_ANCESTOR;

/// Mark every AUM committed after `now - min_age` with `RETAIN_YOUNG` (Go `markYoungAUMs`,
/// `tka/tailchonk.go:846-859`).
fn mark_young_aums(
    storage: &impl CompactableAumStore,
    verdict: &mut BTreeMap<AumHash, u8>,
    min_age: Duration,
    now: SystemTime,
) -> Result<(), TkaError> {
    let min_time = now.checked_sub(min_age).unwrap_or(SystemTime::UNIX_EPOCH);
    for (h, v) in verdict.iter_mut() {
        let commit_time = storage.commit_time(h).ok_or(TkaError::BadChain)?;
        if commit_time > min_time {
            *v |= RETAIN_YOUNG;
        }
    }
    Ok(())
}

/// Mark AUMs on the active chain from `head` backwards (Go `markActiveChain`,
/// `tka/tailchonk.go:777-842`).
///
/// Marks the first `min_chain` hops as `RETAIN_ACTIVE`, continues walking backwards until reaching
/// a non-young checkpoint (or the oldest stored AUM / genesis), and marks any remaining older
/// ancestors on the active chain as `RETAIN_CANDIDATE`.
fn mark_active_chain(
    storage: &impl AumStore,
    verdict: &mut BTreeMap<AumHash, u8>,
    min_chain: usize,
    head: AumHash,
) -> Result<AumHash, TkaError> {
    let mut next = storage.aum(&head).ok_or(TkaError::BadChain)?;

    for _ in 0..min_chain {
        let h = next.hash();
        *verdict.entry(h).or_insert(0) |= RETAIN_ACTIVE;

        let Some(parent) = next.prev_aum_hash else {
            // Genesis AUM: chain is not long enough to truncate.
            return Ok(h);
        };
        match storage.aum(&parent) {
            Some(p) => next = p,
            None => {
                // Reached the oldest AUM we hold.
                return Ok(h);
            }
        }
    }

    // Walk backwards past `min_chain` until we find an old-enough checkpoint or run out of stored
    // ancestors.
    let mut last_active_ancestor: Option<AumHash> = None;
    let mut visited = BTreeSet::new();
    loop {
        let h = next.hash();
        if !visited.insert(h) {
            return Err(TkaError::BadChain);
        }
        let flags = verdict.entry(h).or_insert(0);
        *flags |= RETAIN_ACTIVE;
        let is_young = (*flags & RETAIN_YOUNG) != 0;

        let parent = next.prev_aum_hash;
        if next.message_kind == AumKind::Checkpoint {
            last_active_ancestor = Some(h);
            if !is_young || parent.is_none() {
                break;
            }
        }

        let Some(parent_hash) = parent else {
            // Reached a non-checkpoint genesis without finding an old-enough checkpoint. A young
            // checkpoint above it cannot be the anchor: the genesis would be retained without a
            // parent and the ancestor scan would refuse it. Keep the genesis as the anchor; Go
            // fails the compaction here (`tka/tailchonk.go:819-821`) and keeps every AUM too.
            return Ok(h);
        };
        match storage.aum(&parent_hash) {
            Some(p) => next = p,
            None => {
                // Reached the oldest stored AUM (for example a previously-compacted or
                // later-checkpoint-bootstrapped root whose parent is not in storage).
                return Ok(last_active_ancestor.unwrap_or(h));
            }
        }
    }

    let last_active_ancestor = last_active_ancestor.ok_or(TkaError::BadChain)?;

    // Mark remaining known ancestors on the active chain as `RETAIN_CANDIDATE`.
    let mut candidate_visited = BTreeSet::new();
    while let Some(parent) = next.prev_aum_hash {
        if !candidate_visited.insert(parent) {
            return Err(TkaError::BadChain);
        }
        *verdict.entry(parent).or_insert(0) |= RETAIN_CANDIDATE;
        match storage.aum(&parent) {
            Some(p) => next = p,
            None => break,
        }
    }

    Ok(last_active_ancestor)
}

/// Mark every descendant of a retained AUM as `RETAIN_LEAF` (Go `markDescendantAUMs`,
/// `tka/tailchonk.go:974-1004`).
fn mark_descendant_aums(
    storage: &impl AumStore,
    verdict: &mut BTreeMap<AumHash, u8>,
) -> Result<(), TkaError> {
    let mut to_scan: Vec<AumHash> = verdict
        .iter()
        .filter_map(|(&h, &v)| ((v & RETAIN_MASK) != 0).then_some(h))
        .collect();

    while !to_scan.is_empty() {
        let mut next_scan = Vec::new();
        for h in to_scan {
            let flags = verdict.entry(h).or_insert(0);
            if (*flags & RETAIN_LEAF) != 0 {
                continue;
            }
            *flags |= RETAIN_LEAF;

            for child in storage.child_aums(&h) {
                next_scan.push(child.hash());
            }
        }
        to_scan = next_scan;
    }

    Ok(())
}

/// Walk backwards from every retained AUM so that it connects to `candidate_ancestor`, pulling
/// `candidate_ancestor` back to an earlier checkpoint if a retained fork branches before it (Go
/// `markAncestorIntersectionAUMs`, `tka/tailchonk.go:871-971`).
fn mark_ancestor_intersection_aums(
    storage: &impl AumStore,
    verdict: &mut BTreeMap<AumHash, u8>,
    mut candidate_ancestor: AumHash,
) -> Result<AumHash, TkaError> {
    let mut to_scan: Vec<AumHash> = verdict
        .iter()
        .filter_map(|(&h, &v)| ((v & RETAIN_MASK) != 0 && h != candidate_ancestor).then_some(h))
        .collect();

    let mut did_adjust_candidate_ancestor = false;
    while !to_scan.is_empty() {
        let mut next_scan = Vec::new();
        for h in to_scan {
            let flags = verdict.entry(h).or_insert(0);
            if (*flags & RETAIN_ANCESTOR) != 0 {
                continue;
            }
            *flags |= RETAIN_ANCESTOR;

            let aum = storage.aum(&h).ok_or(TkaError::BadChain)?;
            let Some(parent) = aum.prev_aum_hash else {
                return Err(TkaError::BadChain);
            };

            let parent_v = verdict.get(&parent).copied().unwrap_or(0);
            if (parent_v & RETAIN_MASK) != 0 {
                // Includes `candidate_ancestor` (which carries `RETAIN_ACTIVE`).
                continue;
            }

            if (parent_v & RETAIN_CANDIDATE) != 0 {
                // We intersected the active chain earlier than `candidate_ancestor`; pull it back
                // and retain every active-chain AUM between the new and old candidate.
                candidate_ancestor = parent;
                did_adjust_candidate_ancestor = true;
                *verdict.entry(parent).or_insert(0) |= RETAIN_ANCESTOR;

                let mut cur = parent;
                let mut forward_visited = BTreeSet::new();
                'child_loop: loop {
                    if !forward_visited.insert(cur) {
                        return Err(TkaError::BadChain);
                    }
                    for child in storage.child_aums(&cur) {
                        let ch = child.hash();
                        let cv = verdict.get(&ch).copied().unwrap_or(0);
                        if (cv & RETAIN_CANDIDATE) != 0 && (cv & RETAIN_ACTIVE) == 0 {
                            *verdict.entry(ch).or_insert(0) |= RETAIN_ANCESTOR;
                            cur = ch;
                            continue 'child_loop;
                        }
                    }
                    break;
                }
            }

            next_scan.push(parent);
        }
        to_scan = next_scan;
    }

    if did_adjust_candidate_ancestor {
        let mut next = storage.aum(&candidate_ancestor).ok_or(TkaError::BadChain)?;
        let mut back_visited = BTreeSet::new();
        loop {
            let h = next.hash();
            if !back_visited.insert(h) {
                return Err(TkaError::BadChain);
            }
            *verdict.entry(h).or_insert(0) |= RETAIN_ACTIVE;
            if next.message_kind == AumKind::Checkpoint {
                candidate_ancestor = h;
                break;
            }
            let Some(parent) = next.prev_aum_hash else {
                return Err(TkaError::BadChain);
            };
            next = storage.aum(&parent).ok_or(TkaError::BadChain)?;
        }
    }

    Ok(candidate_ancestor)
}

/// Compact old AUMs from `storage` using the current wall-clock time (Go `tka.Compact`,
/// `tka/tailchonk.go:1007-1048`).
///
/// Returns the new oldest active ancestor hash (a checkpoint, or the existing oldest AUM when the
/// chain is too short or too young to trim).
pub fn compact(
    storage: &mut impl CompactableAumStore,
    head: AumHash,
    opts: CompactionOptions,
) -> Result<AumHash, TkaError> {
    compact_at(storage, head, opts, SystemTime::now())
}

/// Deterministic variant of [`compact`] taking an explicit `now` timestamp for offline tests.
pub fn compact_at(
    storage: &mut impl CompactableAumStore,
    head: AumHash,
    opts: CompactionOptions,
    now: SystemTime,
) -> Result<AumHash, TkaError> {
    if opts.min_chain == 0 || opts.min_age.is_zero() {
        return Err(TkaError::BadChain);
    }

    let all = storage.all_aums();
    let mut verdict: BTreeMap<AumHash, u8> = all.into_iter().map(|h| (h, 0u8)).collect();

    mark_young_aums(storage, &mut verdict, opts.min_age, now)?;
    let last_active_ancestor = mark_active_chain(storage, &mut verdict, opts.min_chain, head)?;
    mark_descendant_aums(storage, &mut verdict)?;
    let last_active_ancestor =
        mark_ancestor_intersection_aums(storage, &mut verdict, last_active_ancestor)?;

    // The stored chain is reloaded through `VerifiedAumChain::verify`, which checks the first
    // AUM's signatures against its own snapshot. A checkpoint signed by a key its snapshot drops
    // verified against its parent's state when it arrived, but cannot be that first AUM. Refuse
    // such an anchor before anything is purged, so the stored chain still replays. Go trusts its
    // storage on reload and never re-verifies the anchor (`tka/tka.go:482-498`).
    let anchor = storage
        .aum(&last_active_ancestor)
        .ok_or(TkaError::BadChain)?;
    crate::VerifiedAumChain::verify(core::slice::from_ref(&anchor))?;

    let to_delete: Vec<AumHash> = verdict
        .into_iter()
        .filter_map(|(h, v)| ((v & RETAIN_MASK) == 0).then_some(h))
        .collect();

    storage.set_last_active_ancestor(last_active_ancestor);
    storage.purge_aums(&to_delete);
    Ok(last_active_ancestor)
}

impl Authority {
    /// Compact historical AUMs in `storage` according to `opts` (Go `Authority.Compact`,
    /// `tka/tka.go:737-748`).
    ///
    /// Returns the new oldest active ancestor hash that callers should pass as `oldest` to
    /// subsequent [`sync_offer`](Self::sync_offer) and [`missing_aums`](Self::missing_aums) calls.
    pub fn compact(
        &self,
        storage: &mut impl CompactableAumStore,
        opts: CompactionOptions,
    ) -> Result<AumHash, TkaError> {
        self.compact_at(storage, opts, SystemTime::now())
    }

    /// Deterministic variant of [`compact`](Self::compact) taking an explicit `now` timestamp.
    pub fn compact_at(
        &self,
        storage: &mut impl CompactableAumStore,
        opts: CompactionOptions,
        now: SystemTime,
    ) -> Result<AumHash, TkaError> {
        let new_ancestor = compact_at(storage, self.head, opts, now)?;
        if storage.aum(&new_ancestor).is_none() {
            return Err(TkaError::BadChain);
        }
        Ok(new_ancestor)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeSet, vec, vec::Vec};
    use std::time::{Duration, SystemTime};

    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::{Aum, AumKey, AumState, KeyKind, MemAumStore, VerifiedAumChain};

    fn test_key(seed: u8, votes: u32) -> AumKey {
        AumKey {
            kind: KeyKind::Ed25519,
            votes,
            public: SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes()
                .to_vec(),
            meta: Vec::new(),
        }
    }

    fn checkpoint_aum(prev: Option<AumHash>, signer: &SigningKey, keys: Vec<AumKey>) -> Aum {
        let mut aum = Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: prev,
            key: None,
            key_id: Vec::new(),
            state: Some(AumState {
                last_aum_hash: None,
                disablement_values: Some(vec![vec![0x11; 32]]),
                keys: Some(keys),
                state_id1: 0,
                state_id2: 0,
            }),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        aum.sign(signer);
        aum
    }

    fn noop_aum(prev: AumHash, signer: &SigningKey, salt: u8) -> Aum {
        // A non-zero `salt` sets `key_id` so sibling forks of one parent get distinct hashes (Go
        // `hashSeed`). Use it only in graph-shape tests that never replay the chain.
        let mut aum = Aum {
            message_kind: AumKind::NoOp,
            prev_aum_hash: Some(prev),
            key: None,
            key_id: if salt == 0 { Vec::new() } else { vec![salt] },
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        aum.sign(signer);
        aum
    }

    fn add_remove_pair(prev: AumHash, signer: &SigningKey, key: &AumKey) -> (Aum, Aum) {
        let mut add = Aum {
            message_kind: AumKind::AddKey,
            prev_aum_hash: Some(prev),
            key: Some(key.clone()),
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        add.sign(signer);
        let mut rem = Aum {
            message_kind: AumKind::RemoveKey,
            prev_aum_hash: Some(add.hash()),
            key: None,
            key_id: key.public.clone(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        rem.sign(signer);
        (add, rem)
    }

    /// Exact port of Go `TestCompact` (`tka/tailchonk_test.go:638-694`):
    ///
    /// ```text
    /// A -> B -> C -> C2 -> D -> E -> F -> G -> H
    ///                |  -> F1 -> F2       | -> G2
    ///                |  -> OLD
    /// ```
    ///
    /// `{A, B, C, D}` are checkpoints; `F1` is young; `MinChain = 2`, `MinAge = 1h`.
    /// Expected: `last_active_ancestor == C`, deleted set == `{A, B, OLD}`.
    #[test]
    fn compact_matches_go_test_compact() {
        let signer = SigningKey::from_bytes(&[1u8; 32]);
        let keys = vec![test_key(1, 2)];

        let a = checkpoint_aum(None, &signer, keys.clone());
        let b = checkpoint_aum(Some(a.hash()), &signer, keys.clone());
        let c = checkpoint_aum(Some(b.hash()), &signer, keys.clone());
        let c2 = noop_aum(c.hash(), &signer, 0);
        let d = checkpoint_aum(Some(c2.hash()), &signer, keys.clone());
        let e = noop_aum(d.hash(), &signer, 0);
        let f = noop_aum(e.hash(), &signer, 0);
        let g = noop_aum(f.hash(), &signer, 0);
        let h = noop_aum(g.hash(), &signer, 0);

        let f1 = noop_aum(c2.hash(), &signer, 1);
        let f2 = noop_aum(f1.hash(), &signer, 0);
        let old = noop_aum(c2.hash(), &signer, 2);
        let g2 = noop_aum(g.hash(), &signer, 3);

        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(100_000);
        let old_time = SystemTime::UNIX_EPOCH;

        let mut store = MemAumStore::new();
        for aum in [&a, &b, &c, &c2, &d, &e, &f, &g, &h, &f1, &f2, &old, &g2] {
            store.insert_at(aum.clone(), old_time);
        }
        // Only F1 is young (matching Go `aumAge: map[AUMHash]time.Time{F1: time.Now()}`).
        store.set_commit_time(&f1.hash(), now);

        let last_active = compact_at(
            &mut store,
            h.hash(),
            CompactionOptions {
                min_chain: 2,
                min_age: Duration::from_secs(3600),
            },
            now,
        )
        .expect("compact succeeds");

        assert_eq!(
            last_active,
            c.hash(),
            "last_active_ancestor must pull back to checkpoint C"
        );
        assert_eq!(store.last_active_ancestor(), Some(c.hash()));

        let remaining: BTreeSet<AumHash> = store.all_aums().into_iter().collect();
        let want_deleted = [a.hash(), b.hash(), old.hash()];
        for deleted in want_deleted {
            assert!(
                !remaining.contains(&deleted),
                "expected {deleted:?} to be purged"
            );
        }
        let want_kept = [
            c.hash(),
            c2.hash(),
            d.hash(),
            e.hash(),
            f.hash(),
            g.hash(),
            h.hash(),
            f1.hash(),
            f2.hash(),
            g2.hash(),
        ];
        for kept in want_kept {
            assert!(remaining.contains(&kept), "expected {kept:?} to be kept");
        }
    }

    /// Exact port of Go `TestCompactLongButYoung` (`tka/tailchonk_test.go:696-722`):
    /// a long chain with checkpoints whose AUMs are all younger than `min_age` retains genesis.
    #[test]
    fn compact_long_but_young_retains_genesis() {
        let signer = SigningKey::from_bytes(&[1u8; 32]);
        let k1 = test_key(1, 2);
        let k2 = test_key(2, 1);
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(100_000);

        let genesis = checkpoint_aum(None, &signer, vec![k1.clone()]);
        let mut store = MemAumStore::new();
        store.insert_at(genesis.clone(), now);
        let mut prev = genesis.hash();
        for i in 0..100 {
            if i % 25 == 24 {
                let cp = checkpoint_aum(Some(prev), &signer, vec![k1.clone()]);
                prev = cp.hash();
                store.insert_at(cp, now);
            } else {
                let (add, rem) = add_remove_pair(prev, &signer, &k2);
                store.insert_at(add, now);
                prev = rem.hash();
                store.insert_at(rem, now);
            }
        }
        let before_len = store.len();

        let last_active = compact_at(
            &mut store,
            prev,
            CompactionOptions {
                min_chain: 5,
                min_age: Duration::from_secs(3600),
            },
            now,
        )
        .expect("compact succeeds");

        assert_eq!(last_active, genesis.hash());
        assert_eq!(store.len(), before_len, "no young AUM should be deleted");
    }

    /// Exact port of Go `TestAuthorityCompact` (`tka/tka_test.go:537-580`):
    /// `G -> A -> B -> C -> D -> E` with checkpoint at `C` compacts to `C -> D -> E`, and
    /// re-verifying from `C` yields the exact same authority head and trusted keys.
    #[test]
    fn authority_compact_advances_oldest_and_keeps_chain_verifiable() {
        let signer = SigningKey::from_bytes(&[1u8; 32]);
        let k1 = test_key(1, 2);
        let old_time = SystemTime::UNIX_EPOCH;
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);

        let g = checkpoint_aum(None, &signer, vec![k1.clone()]);
        let a = noop_aum(g.hash(), &signer, 0);
        let b = noop_aum(a.hash(), &signer, 0);
        let c = checkpoint_aum(Some(b.hash()), &signer, vec![k1.clone()]);
        let d = noop_aum(c.hash(), &signer, 0);
        let e = noop_aum(d.hash(), &signer, 0);

        let mut store = MemAumStore::new();
        for aum in [&g, &a, &b, &c, &d, &e] {
            store.insert_at(aum.clone(), old_time);
        }

        let chain = store.linear_chain_from(g.hash()).expect("walk");
        let auth =
            Authority::from_verified_chain(VerifiedAumChain::verify(&chain).expect("verify"));

        let new_oldest = auth
            .compact_at(
                &mut store,
                CompactionOptions {
                    min_chain: 2,
                    min_age: Duration::from_nanos(1),
                },
                now,
            )
            .expect("compact");

        assert_eq!(new_oldest, c.hash());
        assert_eq!(store.last_active_ancestor(), Some(c.hash()));
        assert_eq!(store.len(), 3, "only C -> D -> E remain");

        let compacted_chain = store.linear_chain_from(new_oldest).expect("walk from C");
        assert_eq!(compacted_chain.len(), 3);
        let reopened = Authority::from_verified_chain(
            VerifiedAumChain::verify(&compacted_chain).expect("verify from C"),
        );
        assert_eq!(reopened.head(), auth.head());
        assert_eq!(reopened.state().keys, auth.state().keys);
    }

    /// Compacting a young chain whose oldest stored AUM is a parented checkpoint (e.g. after a
    /// previous compaction or later-checkpoint bootstrap) must succeed as a no-op rather than
    /// failing with a missing-parent error.
    #[test]
    fn compact_on_previously_compacted_young_chain_is_noop() {
        let signer = SigningKey::from_bytes(&[1u8; 32]);
        let k1 = test_key(1, 2);
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(100_000);

        let root_cp = checkpoint_aum(Some(AumHash([0xAA; 32])), &signer, vec![k1]);
        let mut store = MemAumStore::new();
        store.insert_at(root_cp.clone(), now);
        let mut prev = root_cp.hash();
        for _ in 0..30 {
            let n = noop_aum(prev, &signer, 0);
            prev = n.hash();
            store.insert_at(n, now);
        }

        let last_active = compact_at(&mut store, prev, CompactionOptions::DEFAULTS, now)
            .expect("young chain rooted at parented checkpoint compacts cleanly");
        assert_eq!(last_active, root_cp.hash());
        assert_eq!(store.len(), 31);
    }

    /// A young checkpoint above an `AddKey` genesis is not an anchor: the walk reaches the
    /// parentless genesis, which stays the anchor, and nothing is purged.
    #[test]
    fn compact_keeps_a_non_checkpoint_genesis_when_every_checkpoint_is_young() {
        let signer = SigningKey::from_bytes(&[1u8; 32]);
        let k1 = test_key(1, 1);
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(100_000);

        let mut genesis = Aum {
            message_kind: AumKind::AddKey,
            prev_aum_hash: None,
            key: Some(k1.clone()),
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        genesis.sign(&signer);
        let cp = checkpoint_aum(Some(genesis.hash()), &signer, vec![k1]);
        let child = noop_aum(cp.hash(), &signer, 0);
        let mut store = MemAumStore::new();
        for aum in [&genesis, &cp, &child] {
            store.insert_at(aum.clone(), now);
        }
        VerifiedAumChain::verify(&store.linear_chain_from(genesis.hash()).unwrap())
            .expect("the chain verifies");

        let last_active = compact_at(
            &mut store,
            child.hash(),
            CompactionOptions {
                min_chain: 1,
                min_age: Duration::from_secs(3600),
            },
            now,
        )
        .expect("compaction succeeds");
        assert_eq!(last_active, genesis.hash());
        assert_eq!(store.len(), 3);
    }

    /// A checkpoint signed by a key its own snapshot drops is accepted against its parent's
    /// state, but a stored chain rooted at it would not verify on reload. Compaction refuses that
    /// anchor and purges nothing.
    #[test]
    fn compact_refuses_an_anchor_that_does_not_verify_on_its_own() {
        let signer_a = SigningKey::from_bytes(&[1u8; 32]);
        let signer_b = SigningKey::from_bytes(&[2u8; 32]);
        let (ka, kb) = (test_key(1, 1), test_key(2, 1));
        let old = SystemTime::UNIX_EPOCH;
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);

        let genesis = checkpoint_aum(None, &signer_a, vec![ka.clone()]);
        let mut add_b = Aum {
            message_kind: AumKind::AddKey,
            prev_aum_hash: Some(genesis.hash()),
            key: Some(kb.clone()),
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        add_b.sign(&signer_a);
        // Signed by A, whose snapshot trusts only B.
        let cp = checkpoint_aum(Some(add_b.hash()), &signer_a, vec![kb]);
        let n1 = noop_aum(cp.hash(), &signer_b, 0);
        let n2 = noop_aum(n1.hash(), &signer_b, 0);
        let n3 = noop_aum(n2.hash(), &signer_b, 0);
        let mut store = MemAumStore::new();
        for aum in [&genesis, &add_b, &cp, &n1, &n2, &n3] {
            store.insert_at(aum.clone(), old);
        }
        VerifiedAumChain::verify(&store.linear_chain_from(genesis.hash()).unwrap())
            .expect("the whole chain verifies from genesis");
        assert!(
            VerifiedAumChain::verify(&store.linear_chain_from(cp.hash()).unwrap()).is_err(),
            "the chain does not verify from the checkpoint"
        );

        let result = compact_at(
            &mut store,
            n3.hash(),
            CompactionOptions {
                min_chain: 2,
                min_age: Duration::from_nanos(1),
            },
            now,
        );
        assert!(result.is_err(), "{result:?}");
        assert_eq!(store.len(), 6, "nothing is purged");
        VerifiedAumChain::verify(&store.linear_chain_from(genesis.hash()).unwrap())
            .expect("the stored chain still verifies");
    }

    /// Go `Compact` rejects zero `MinChain` or zero `MinAge` (`tka/tailchonk.go:1008-1013`).
    #[test]
    fn compact_rejects_zero_options() {
        let signer = SigningKey::from_bytes(&[1u8; 32]);
        let g = checkpoint_aum(None, &signer, vec![test_key(1, 2)]);
        let mut store = MemAumStore::from_aums([g.clone()]);
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(100);

        assert!(matches!(
            compact_at(
                &mut store,
                g.hash(),
                CompactionOptions {
                    min_chain: 0,
                    min_age: Duration::from_secs(1),
                },
                now,
            ),
            Err(TkaError::BadChain)
        ));
        assert!(matches!(
            compact_at(
                &mut store,
                g.hash(),
                CompactionOptions {
                    min_chain: 1,
                    min_age: Duration::ZERO,
                },
                now,
            ),
            Err(TkaError::BadChain)
        ));
    }

    /// Port of Go `TestSyncFromFarBehind` (`tka/sync_test.go:436-515`):
    /// a compacted client node is ~500 AUMs behind a persistent control plane; both sides still
    /// find an intersection and control computes the missing AUMs for the client.
    #[test]
    fn sync_from_far_behind_after_compaction() {
        let signer = SigningKey::from_bytes(&[1u8; 32]);
        let k1 = test_key(1, 2);
        let k2 = test_key(2, 1);

        let old_time = SystemTime::UNIX_EPOCH;
        let now = SystemTime::UNIX_EPOCH
            + CompactionOptions::DEFAULTS.min_age
            + Duration::from_secs(86400);

        let genesis = checkpoint_aum(None, &signer, vec![k1.clone()]);
        let mut persistent = MemAumStore::new();
        let mut compacting = MemAumStore::new();
        persistent.insert_at(genesis.clone(), old_time);
        compacting.insert_at(genesis.clone(), old_time);

        // 1. Seed 120 shared AUMs with checkpoints every 50 AUMs.
        let mut prev = genesis.hash();
        for i in 1..=60 {
            if i % 25 == 0 {
                let cp = checkpoint_aum(Some(prev), &signer, vec![k1.clone()]);
                prev = cp.hash();
                persistent.insert_at(cp.clone(), old_time);
                compacting.insert_at(cp, old_time);
            } else {
                let (add, rem) = add_remove_pair(prev, &signer, &k2);
                persistent.insert_at(add.clone(), old_time);
                compacting.insert_at(add, old_time);
                prev = rem.hash();
                persistent.insert_at(rem.clone(), old_time);
                compacting.insert_at(rem, old_time);
            }
        }

        let compacting_chain = compacting.linear_chain_from(genesis.hash()).expect("walk");
        let compacting_auth = Authority::from_verified_chain(
            VerifiedAumChain::verify(&compacting_chain).expect("verify"),
        );

        // 2. Compact the client store.
        let before = compacting.len();
        let compacting_oldest = compacting_auth
            .compact_at(&mut compacting, CompactionOptions::DEFAULTS, now)
            .expect("compact");
        assert!(compacting.len() < before, "compaction must trim old AUMs");
        assert_ne!(compacting_oldest, genesis.hash());

        // 3. Advance control 500 AUMs ahead (with checkpoints every 50 AUMs).
        for i in 1..=250 {
            if i % 25 == 0 {
                let cp = checkpoint_aum(Some(prev), &signer, vec![k1.clone()]);
                prev = cp.hash();
                persistent.insert_at(cp, now);
            } else {
                let (add, rem) = add_remove_pair(prev, &signer, &k2);
                persistent.insert_at(add, now);
                prev = rem.hash();
                persistent.insert_at(rem, now);
            }
        }

        let persistent_chain = persistent.linear_chain_from(genesis.hash()).expect("walk");
        let persistent_auth = Authority::from_verified_chain(
            VerifiedAumChain::verify(&persistent_chain).expect("verify"),
        );

        // 4. Both sides exchange SyncOffers and find the intersection.
        let persistent_offer = persistent_auth
            .sync_offer(&persistent, genesis.hash())
            .expect("persistent offer");
        let compacting_offer = compacting_auth
            .sync_offer(&compacting, compacting_oldest)
            .expect("compacting offer");

        // Because control is ahead, the client does not recognize control's head and finds a tail
        // intersection at the latest shared checkpoint (Go `tka/sync_test.go:502-504`).
        let client_to_control = compacting_auth
            .missing_aums(&compacting, &persistent_offer, compacting_oldest)
            .expect("client finds intersection with far-ahead control");
        assert!(
            client_to_control
                .iter()
                .all(|a| persistent.aum(&a.hash()).is_some()),
            "every AUM the client offers is already on the shared history"
        );

        let control_to_client = persistent_auth
            .missing_aums(&persistent, &compacting_offer, genesis.hash())
            .expect("control finds intersection with compacted client");
        assert!(
            !control_to_client.is_empty(),
            "control must send missing AUMs to catch up compacted client"
        );
        assert_eq!(
            control_to_client.last().unwrap().hash(),
            persistent_auth.head()
        );
    }
}

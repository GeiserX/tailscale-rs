//! Builder for Tailnet Lock authority update messages (Go `tka/builder.go`).
//!
//! [`Authority::new_updater`] returns an [`UpdateBuilder`] that queues [`AumKind::AddKey`],
//! [`AumKind::RemoveKey`], and [`AumKind::UpdateKey`] updates chained onto the authority's current
//! head. Calling [`UpdateBuilder::finalize`] appends a periodic [`AumKind::Checkpoint`] every
//! `CHECKPOINT_EVERY` (50) AUMs, mirroring Go `UpdateBuilder.Finalize` (`tka/builder.go:126-169`).

use alloc::{string::String, vec::Vec};

use crate::{Aum, AumHash, AumKey, AumKind, AumStore, Authority, MAX_KEYS, ReplayState, TkaError};

/// How often a checkpoint AUM is appended by [`UpdateBuilder::finalize`] (Go
/// `tka/builder.go:123`, `const checkpointEvery = 50`).
pub(crate) const CHECKPOINT_EVERY: usize = 50;

/// Reject duplicate metadata keys so CTAP2-canonical CBOR encoding never panics or emits
/// duplicate map entries (Go `tka/builder.go:100-104`, `tka/tka.go:22-25`).
pub(crate) fn validate_unique_meta(meta: &[(String, String)]) -> Result<(), TkaError> {
    for (i, (k, _)) in meta.iter().enumerate() {
        if meta[i + 1..].iter().any(|(other, _)| other == k) {
            return Err(TkaError::BadKeyState);
        }
    }
    Ok(())
}

impl AumKey {
    /// Validate a locally supplied key before signing an `AddKey` or genesis `Checkpoint` AUM.
    ///
    /// Historical chain replay uses [`static_validate`](Self::static_validate), which mirrors Go
    /// `Key.StaticValidate` (`tka/key.go`) and does not reject non-32-byte public keys. Local
    /// write paths (Go `cmd/tailscale/cli/tailnet-lock.go:433-442`, `types/key/tl.go:128-130`)
    /// only accept fixed-size 32-byte Ed25519 keys with unique metadata names so an unusable key
    /// can never be added as the sole trusted signer or produce duplicate CBOR map keys.
    pub fn validate_for_write(&self) -> Result<(), TkaError> {
        self.static_validate()?;
        if self.kind != crate::KeyKind::Ed25519 {
            return Err(TkaError::BadKeyState);
        }
        let pub_bytes: [u8; 32] = self
            .public
            .as_slice()
            .try_into()
            .map_err(|_| TkaError::BadKeyState)?;
        ed25519_dalek::VerifyingKey::from_bytes(&pub_bytes).map_err(|_| TkaError::BadKeyState)?;
        validate_unique_meta(&self.meta)?;
        Ok(())
    }
}

/// Builder for changes to a Tailnet Lock [`Authority`] (Go `tka.UpdateBuilder`,
/// `tka/builder.go:26-187`).
///
/// Each mutation method validates the change against the evolving state, chains the new [`Aum`]
/// onto the previous hash, signs it if a `signer` was supplied, and statically validates it.
/// Call [`finalize`](Self::finalize) to obtain the complete AUM slice (including a periodic
/// checkpoint if the chain since the last checkpoint has reached `CHECKPOINT_EVERY`).
pub struct UpdateBuilder<'a> {
    authority: &'a Authority,
    signer: Option<&'a ed25519_dalek::SigningKey>,
    state: ReplayState,
    parent: AumHash,
    out: Vec<Aum>,
}

impl Authority {
    /// Return an [`UpdateBuilder`] for making changes to this authority (Go
    /// `Authority.NewUpdater`, `tka/builder.go:180-187`).
    ///
    /// If `signer` is `Some`, each generated AUM is signed with that key via [`Aum::sign`].
    ///
    /// # Errors
    /// Returns [`TkaError::BadChain`] if this authority was constructed via the verify-only
    /// `from_state` helper and therefore lacks full replay state (votes, metadata, disablement
    /// values, StateIDs).
    pub fn new_updater<'a>(
        &'a self,
        signer: Option<&'a ed25519_dalek::SigningKey>,
    ) -> Result<UpdateBuilder<'a>, TkaError> {
        let state = self.replay_state.clone().ok_or(TkaError::BadChain)?;
        Ok(UpdateBuilder {
            authority: self,
            signer,
            parent: self.head,
            state,
            out: Vec::new(),
        })
    }
}

impl UpdateBuilder<'_> {
    /// Chain, sign (if configured), validate, and fold `update` into the builder's evolving state
    /// (Go `UpdateBuilder.mkUpdate`, `tka/builder.go:36-60`).
    fn mk_update(&mut self, mut update: Aum) -> Result<(), TkaError> {
        update.prev_aum_hash = Some(self.parent);
        if let Some(signer) = self.signer {
            // Go `tka/tka.go:436-445,618-632`: every AUM must be signed by a key trusted in its
            // parent state. If an earlier update in this batch removed `signer` (e.g. self-removal
            // followed by another update or the 50th-update periodic checkpoint), refuse before
            // producing an unverifiable batch.
            let signer_id = signer.verifying_key().to_bytes();
            if self.state.get_key(&signer_id).is_none() {
                return Err(TkaError::UntrustedKey);
            }
            update.sign(signer);
        }
        update.static_validate()?;
        let mut next_state = self.state.clone();
        next_state.apply_verified_aum(&update)?;
        self.state = next_state;
        self.parent = update.hash();
        self.out.push(update);
        Ok(())
    }

    /// Add a new trusted key to the authority (Go `UpdateBuilder.AddKey`, `tka/builder.go:63-78`).
    ///
    /// # Errors
    /// Returns [`TkaError::BadKeyState`] if the key is invalid (including non-32-byte public key
    /// or duplicate metadata names), already exists in the evolving state, or adding it would
    /// exceed `MAX_KEYS` (512).
    pub fn add_key(&mut self, key: AumKey) -> Result<(), TkaError> {
        key.validate_for_write()?;
        if self.state.get_key(key.id()).is_some() {
            return Err(TkaError::BadKeyState);
        }
        if self.state.keys.len() >= MAX_KEYS {
            return Err(TkaError::BadKeyState);
        }
        self.mk_update(Aum {
            message_kind: AumKind::AddKey,
            prev_aum_hash: None,
            key: Some(key),
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        })
    }

    /// Remove an existing trusted key by its key ID (Go `UpdateBuilder.RemoveKey`,
    /// `tka/builder.go:81-86`).
    ///
    /// # Errors
    /// Returns [`TkaError::BadKeyState`] if `key_id` is not present or is the last remaining key.
    pub fn remove_key(&mut self, key_id: &[u8]) -> Result<(), TkaError> {
        if self.state.get_key(key_id).is_none() {
            return Err(TkaError::BadKeyState);
        }
        self.mk_update(Aum {
            message_kind: AumKind::RemoveKey,
            prev_aum_hash: None,
            key: None,
            key_id: key_id.to_vec(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        })
    }

    /// Update the vote count of an existing key (Go `UpdateBuilder.SetKeyVote`,
    /// `tka/builder.go:89-94`).
    pub fn set_key_vote(&mut self, key_id: &[u8], votes: u32) -> Result<(), TkaError> {
        if self.state.get_key(key_id).is_none() {
            return Err(TkaError::BadKeyState);
        }
        self.mk_update(Aum {
            message_kind: AumKind::UpdateKey,
            prev_aum_hash: None,
            key: None,
            key_id: key_id.to_vec(),
            state: None,
            votes: Some(votes),
            meta: Vec::new(),
            signatures: Vec::new(),
        })
    }

    /// Update the key-value metadata stored against an existing key (Go
    /// `UpdateBuilder.SetKeyMeta`, `tka/builder.go:100-105`).
    ///
    /// `meta` must not be empty: an update without votes and without metadata is not valid, so
    /// metadata can be replaced but not removed.
    pub fn set_key_meta(
        &mut self,
        key_id: &[u8],
        meta: Vec<(String, String)>,
    ) -> Result<(), TkaError> {
        if self.state.get_key(key_id).is_none() {
            return Err(TkaError::BadKeyState);
        }
        validate_unique_meta(&meta)?;
        self.mk_update(Aum {
            message_kind: AumKind::UpdateKey,
            prev_aum_hash: None,
            key: None,
            key_id: key_id.to_vec(),
            state: None,
            votes: None,
            meta,
            signatures: Vec::new(),
        })
    }

    /// Append a `Checkpoint` AUM capturing the evolving state (Go
    /// `UpdateBuilder.generateCheckpoint`, `tka/builder.go:107-120`).
    fn generate_checkpoint(&mut self) -> Result<(), TkaError> {
        let aum_state = self.state.to_aum_state();
        self.mk_update(Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: None,
            key: None,
            key_id: Vec::new(),
            state: Some(aum_state),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        })
    }

    /// Return the sequence of AUMs that actuate the queued updates, appending a `Checkpoint` AUM
    /// if the chain has gone `CHECKPOINT_EVERY` (50) updates without one (Go
    /// `UpdateBuilder.Finalize`, `tka/builder.go:126-169`).
    pub fn finalize(mut self, storage: &dyn AumStore) -> Result<Vec<Aum>, TkaError> {
        let mut need_checkpoint = true;
        let mut cursor = self.authority.head;

        for _ in self.out.len()..CHECKPOINT_EVERY {
            let Some(aum) = storage.aum(&cursor) else {
                // Available chain is shorter than the checkpoint interval.
                need_checkpoint = false;
                break;
            };
            if aum.message_kind == AumKind::Checkpoint {
                need_checkpoint = false;
                break;
            }
            let Some(parent) = aum.prev_aum_hash else {
                // Reached genesis without hitting the interval.
                need_checkpoint = false;
                break;
            };
            cursor = parent;
        }

        if need_checkpoint {
            self.generate_checkpoint()?;
        }

        if let Some(first) = self.out.first()
            && first.prev_aum_hash != Some(self.authority.head)
        {
            return Err(TkaError::BadParent);
        }

        Ok(self.out)
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::{
        KeyKind, MemAumStore, NodeKeySignature, VerifiedAumChain, disablement_value, resign_nks,
    };

    fn test_key(seed: u8, votes: u32) -> (SigningKey, AumKey) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let key = AumKey {
            kind: KeyKind::Ed25519,
            votes,
            public: sk.verifying_key().to_bytes().to_vec(),
            meta: Vec::new(),
        };
        (sk, key)
    }

    fn make_authority(keys: Vec<AumKey>, signer: &SigningKey) -> (Authority, MemAumStore, AumHash) {
        let mut genesis =
            Aum::new_genesis_checkpoint(keys, vec![disablement_value(b"secret").to_vec()])
                .expect("genesis");
        genesis.state.as_mut().unwrap().state_id1 = 101;
        genesis.state.as_mut().unwrap().state_id2 = 202;
        genesis.sign(signer);
        let oldest = genesis.hash();
        let auth =
            Authority::from_verified_chain(VerifiedAumChain::verify(&[genesis.clone()]).unwrap());
        let store = MemAumStore::from_aums([genesis]);
        (auth, store, oldest)
    }

    /// Ports Go `TestAuthorityBuilderAddKey` (`tka/builder_test.go:27-58`).
    #[test]
    fn builder_add_key_and_inform() {
        let (sk1, k1) = test_key(1, 2);
        let (_sk2, k2) = test_key(2, 1);
        let (auth, mut store, oldest) = make_authority(vec![k1], &sk1);

        let mut b = auth.new_updater(Some(&sk1)).expect("updater");
        b.add_key(k2.clone()).expect("add_key");
        let updates = b.finalize(&store).expect("finalize");
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].message_kind, AumKind::AddKey);

        let next = auth.inform(&mut store, oldest, &updates).expect("inform");
        assert!(next.key_trusted(k2.id()));
    }

    /// Ports Go `TestAuthorityBuilderRemoveKey` (`tka/builder_test.go:102-146`).
    #[test]
    fn builder_remove_key_and_last_key_rejected() {
        let (sk1, k1) = test_key(1, 2);
        let (_sk2, k2) = test_key(2, 1);
        let (auth, mut store, oldest) = make_authority(vec![k1.clone(), k2.clone()], &sk1);

        let mut b = auth.new_updater(Some(&sk1)).expect("updater");
        b.remove_key(k2.id()).expect("remove k2");
        let updates = b.finalize(&store).expect("finalize");
        let next = auth.inform(&mut store, oldest, &updates).expect("inform");
        assert!(!next.key_trusted(k2.id()));
        assert!(next.key_trusted(k1.id()));

        // Removing the last remaining trusted key is rejected.
        let mut b2 = next.new_updater(Some(&sk1)).expect("updater");
        assert_eq!(b2.remove_key(k1.id()), Err(TkaError::BadKeyState));
    }

    /// Ports Go `TestAuthorityBuilderSetKeyVote` & `TestAuthorityBuilderSetKeyMeta`
    /// (`tka/builder_test.go:148-214`).
    #[test]
    fn builder_set_key_vote_and_meta() {
        let (sk1, k1) = test_key(1, 2);
        let (auth, mut store, oldest) = make_authority(vec![k1.clone()], &sk1);

        let mut b = auth.new_updater(Some(&sk1)).expect("updater");
        b.set_key_vote(k1.id(), 5).expect("set vote");
        b.set_key_meta(k1.id(), vec![("b".into(), "c".into())])
            .expect("set meta");
        let updates = b.finalize(&store).expect("finalize");
        assert_eq!(updates.len(), 2);

        let next = auth.inform(&mut store, oldest, &updates).expect("inform");
        let keys = next.aum_keys();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].votes, 5);
        assert_eq!(keys[0].meta, vec![("b".into(), "c".into())]);
    }

    /// Ports Go `TestAuthorityBuilderMultiple` (`tka/builder_test.go:216-255`).
    #[test]
    fn builder_multiple_updates_chain() {
        let (sk1, k1) = test_key(1, 2);
        let (_sk2, k2) = test_key(2, 1);
        let (auth, mut store, oldest) = make_authority(vec![k1.clone()], &sk1);

        let mut b = auth.new_updater(Some(&sk1)).expect("updater");
        b.add_key(k2.clone()).expect("add k2");
        b.set_key_vote(k2.id(), 42).expect("vote 42");
        b.remove_key(k1.id()).expect("remove k1");
        let updates = b.finalize(&store).expect("finalize");
        assert_eq!(updates.len(), 3);

        let next = auth.inform(&mut store, oldest, &updates).expect("inform");
        assert!(!next.key_trusted(k1.id()));
        assert!(next.key_trusted(k2.id()));
        assert_eq!(next.aum_keys()[0].votes, 42);
    }

    /// Ports Go `UpdateBuilder.Finalize` periodic checkpoint every 50 AUMs (`tka/builder.go:123-160`).
    #[test]
    fn builder_appends_checkpoint_at_checkpoint_every() {
        let (sk1, k1) = test_key(1, 2);
        let (mut auth, mut store, oldest) = make_authority(vec![k1], &sk1);

        // Apply 49 AddKey updates (so genesis + 49 = 50 AUMs; no checkpoint yet).
        for i in 2u8..=50 {
            let (_, ki) = test_key(i, 1);
            let mut b = auth.new_updater(Some(&sk1)).expect("updater");
            b.add_key(ki).expect("add");
            let updates = b.finalize(&store).expect("finalize");
            assert_eq!(updates.len(), 1, "no checkpoint before step 50 (step {i})");
            auth = auth.inform(&mut store, oldest, &updates).expect("inform");
        }

        // The 50th non-checkpoint update triggers an appended Checkpoint AUM.
        let (_, k51) = test_key(51, 1);
        let mut b = auth.new_updater(Some(&sk1)).expect("updater");
        b.add_key(k51).expect("add 51");
        let updates = b.finalize(&store).expect("finalize");
        assert_eq!(updates.len(), 2);
        assert_eq!(updates[0].message_kind, AumKind::AddKey);
        assert_eq!(updates[1].message_kind, AumKind::Checkpoint);
        let cp_state = updates[1].state.as_ref().expect("checkpoint state");
        assert_eq!(cp_state.last_aum_hash, None);
        assert_eq!((cp_state.state_id1, cp_state.state_id2), (101, 202));

        let next = auth.inform(&mut store, oldest, &updates).expect("inform");
        assert_eq!(next.aum_keys().len(), 51);
    }

    /// Ports Go `TestMakeRetroactiveRevocation` (`tka/tka_test.go:650-702`).
    #[test]
    fn make_retroactive_revocation_finds_parent_and_forks() {
        let (sk1, k1) = test_key(1, 1);
        let (sk2, k2) = test_key(2, 1);
        let (sk3, k3) = test_key(3, 1);
        let (_sk4, k4) = test_key(4, 1);

        // Chain: G(k1) -> B(AddKey k3) -> C(AddKey k2) -> D(AddKey k4, signed by k2).
        let (auth0, mut store, oldest) = make_authority(vec![k1.clone()], &sk1);

        let mut b = auth0.new_updater(Some(&sk1)).unwrap();
        b.add_key(k3.clone()).unwrap();
        let u_b = b.finalize(&store).unwrap();
        let b_hash = u_b[0].hash();
        let auth1 = auth0.inform(&mut store, oldest, &u_b).unwrap();

        let mut b = auth1.new_updater(Some(&sk1)).unwrap();
        b.add_key(k2.clone()).unwrap();
        let u_c = b.finalize(&store).unwrap();
        let auth2 = auth1.inform(&mut store, oldest, &u_c).unwrap();

        // Compromised k2 adds k4.
        let mut b = auth2.new_updater(Some(&sk2)).unwrap();
        b.add_key(k4.clone()).unwrap();
        let u_d = b.finalize(&store).unwrap();
        let auth3 = auth2.inform(&mut store, oldest, &u_d).unwrap();
        assert!(auth3.key_trusted(k2.id()));
        assert!(auth3.key_trusted(k4.id()));

        // Retroactive revocation of k2 finds B as parent (before k2 was trusted, where k1 is trusted).
        let mut rev = auth3
            .make_retroactive_revocation(&store, oldest, &[k2.id().to_vec()], k1.id(), None)
            .expect("revocation");
        assert_eq!(rev.message_kind, AumKind::Checkpoint);
        assert_eq!(rev.prev_aum_hash, Some(b_hash));
        let rev_state = rev.state.as_ref().expect("state");
        let rev_keys = rev_state.keys.as_ref().expect("keys");
        assert!(rev_keys.iter().any(|k| k.id() == k1.id()));
        assert!(rev_keys.iter().any(|k| k.id() == k3.id()));
        assert!(!rev_keys.iter().any(|k| k.id() == k2.id()));

        // Sign with k1 + k3 (weight 2 > k2's branch weight 1) and inform.
        rev.sign(&sk1);
        rev.sign(&sk3);
        let recovered = auth3
            .inform(&mut store, oldest, &[rev])
            .expect("inform fork");
        assert!(recovered.key_trusted(k1.id()));
        assert!(recovered.key_trusted(k3.id()));
        assert!(!recovered.key_trusted(k2.id()));

        // Revoking all trusted keys fails.
        assert_eq!(
            auth3.make_retroactive_revocation(
                &store,
                oldest,
                &[
                    k1.id().to_vec(),
                    k2.id().to_vec(),
                    k3.id().to_vec(),
                    k4.id().to_vec(),
                ],
                k1.id(),
                None,
            ),
            Err(TkaError::BadKeyState)
        );
    }

    /// Verify `sign_direct_with_rotation`, `unverified_authorizing_key_id`,
    /// `unverified_wrapping_public`, `node_public_key`, and `resign_nks` interoperability.
    #[test]
    fn sign_direct_with_rotation_and_resign() {
        let (sk_tka, k_tka) = test_key(1, 1);
        let (auth, _, _) = make_authority(vec![k_tka], &sk_tka);
        let rot_sk = SigningKey::from_bytes(&[9u8; 32]);
        let rot_pub = rot_sk.verifying_key().to_bytes();
        let node1 = [0x11u8; 32];
        let node2 = [0x22u8; 32];

        let nks = NodeKeySignature::sign_direct_with_rotation(&node1, &rot_pub, &sk_tka);
        assert_eq!(
            nks.unverified_authorizing_key_id().unwrap(),
            sk_tka.verifying_key().to_bytes().as_slice()
        );
        assert_eq!(nks.unverified_wrapping_public(), Some(rot_pub.as_slice()));
        assert_eq!(nks.node_public_key().unwrap(), node1);

        let raw = nks.serialize();
        auth.node_key_authorized(&node1, &raw)
            .expect("direct sig with rotation verifies");

        // The node can self-rotate to node2 using rot_sk.
        let rotated = resign_nks(&rot_sk, &node2, &raw).expect("resign_nks");
        auth.node_key_authorized(&node2, &rotated)
            .expect("rotated sig verifies");
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Byte-for-byte cross-validation against Go tailscale v1.106.0 (`tka.Create`,
    /// `UpdateBuilder.AddKey`, `UpdateBuilder.RemoveKey`, `Authority.MakeRetroactiveRevocation`,
    /// and `NodeKeySignature` Direct with `WrappingPubkey`).
    ///
    /// Fixture `ts_tka/tests/data/tka_write_golden.json` is generated directly from
    /// `tailscale.com v1.106.0` by `tests/vectors/gen/tka_write/gen.sh`.
    #[test]
    fn go_v1_106_write_vectors_match_byte_for_byte() {
        let golden: serde_json::Value =
            serde_json::from_str(include_str!("../tests/data/tka_write_golden.json"))
                .expect("valid golden JSON");
        let hex_field = |name: &str| {
            decode_hex(
                golden
                    .get(name)
                    .and_then(|v| v.as_str())
                    .expect("missing golden field"),
            )
        };

        let (sk1, k1) = test_key(1, 2);
        let (_sk2, k2) = test_key(2, 1);
        let (sk3, k3) = test_key(3, 1);

        let (auth0, mut store, oldest) = make_authority(vec![k1.clone(), k3.clone()], &sk1);
        let genesis = store.aum(&oldest).unwrap();
        assert_eq!(
            genesis.serialize(),
            hex_field("genesis_cbor"),
            "genesis checkpoint CBOR must match Go v1.106.0 byte-for-byte"
        );

        let mut b = auth0.new_updater(Some(&sk1)).unwrap();
        b.add_key(k2.clone()).unwrap();
        let add_aums = b.finalize(&store).unwrap();
        assert_eq!(
            add_aums[0].serialize(),
            hex_field("add_key_cbor"),
            "UpdateBuilder.AddKey CBOR must match Go v1.106.0 byte-for-byte"
        );
        let auth1 = auth0.inform(&mut store, oldest, &add_aums).unwrap();

        let mut rev = auth1
            .make_retroactive_revocation(&store, oldest, &[k2.id().to_vec()], k1.id(), None)
            .unwrap();
        rev.sign(&sk1);
        rev.sign(&sk3);
        assert_eq!(
            rev.serialize(),
            hex_field("revocation_cbor"),
            "MakeRetroactiveRevocation CBOR must match Go v1.106.0 byte-for-byte"
        );

        let mut b2 = auth1.new_updater(Some(&sk1)).unwrap();
        b2.remove_key(k2.id()).unwrap();
        let rem_aums = b2.finalize(&store).unwrap();
        assert_eq!(
            rem_aums[0].serialize(),
            hex_field("remove_key_cbor"),
            "UpdateBuilder.RemoveKey CBOR must match Go v1.106.0 byte-for-byte"
        );

        let rot_sk = SigningKey::from_bytes(&[9u8; 32]);
        let nks = NodeKeySignature::sign_direct_with_rotation(
            &[0x11u8; 32],
            &rot_sk.verifying_key().to_bytes(),
            &sk1,
        );
        assert_eq!(
            nks.serialize(),
            hex_field("nks_rot_cbor"),
            "Direct NKS with RotationPubkey CBOR must match Go v1.106.0 byte-for-byte"
        );
    }

    /// Regression test (Major 2): local writes must reject non-32-byte public keys so an unusable
    /// key can never be added and left as the sole trusted signer.
    #[test]
    fn builder_rejects_invalid_public_key_lengths() {
        let (sk1, k1) = test_key(1, 2);
        let (auth, _, _) = make_authority(vec![k1], &sk1);

        for bad_len in [0usize, 31, 33] {
            let bad_key = AumKey {
                kind: KeyKind::Ed25519,
                votes: 1,
                public: vec![0xaa; bad_len],
                meta: Vec::new(),
            };
            let mut b = auth.new_updater(Some(&sk1)).expect("updater");
            assert_eq!(
                b.add_key(bad_key),
                Err(TkaError::BadKeyState),
                "public key of length {bad_len} must be rejected"
            );
        }
    }

    /// Regression test (Major 3): removing the local signer in a batch must fail before signing
    /// any subsequent update or the 50th-update periodic checkpoint with the just-removed key.
    #[test]
    fn builder_rejects_self_removal_followed_by_update_or_checkpoint_50() {
        let (sk1, k1) = test_key(1, 2);
        let (_sk2, k2) = test_key(2, 1);
        let (_sk3, k3) = test_key(3, 1);

        // Case A: removing self then trying to remove another key in the same batch fails.
        let (auth, _store, _oldest) =
            make_authority(vec![k1.clone(), k2.clone(), k3.clone()], &sk1);
        let mut b = auth.new_updater(Some(&sk1)).unwrap();
        b.remove_key(k1.id()).expect("self-removal as first update");
        assert_eq!(
            b.remove_key(k2.id()),
            Err(TkaError::UntrustedKey),
            "subsequent update after self-removal cannot be signed by removed key"
        );

        // Case B: 49 updates since genesis -> removing self as update 50 triggers a periodic
        // checkpoint that would be signed by the removed key; finalize must reject it locally.
        let (mut auth50, mut store50, oldest50) =
            make_authority(vec![k1.clone(), k2.clone()], &sk1);
        for i in 10u8..59 {
            let (_, ki) = test_key(i, 1);
            let mut u = auth50.new_updater(Some(&sk1)).unwrap();
            u.add_key(ki).unwrap();
            let aums = u.finalize(&store50).unwrap();
            assert_eq!(aums.len(), 1);
            auth50 = auth50.inform(&mut store50, oldest50, &aums).unwrap();
        }
        let mut b50 = auth50.new_updater(Some(&sk1)).unwrap();
        b50.remove_key(k1.id()).expect("50th update removes self");
        assert_eq!(
            b50.finalize(&store50),
            Err(TkaError::UntrustedKey),
            "50th-update checkpoint after self-removal must fail locally"
        );
    }

    /// Regression test (Minor 1): duplicate metadata keys must be rejected before CBOR encoding.
    #[test]
    fn builder_rejects_duplicate_metadata_keys() {
        let (sk1, k1) = test_key(1, 2);
        let (_sk2, mut k2) = test_key(2, 1);
        k2.meta = vec![("dup".into(), "a".into()), ("dup".into(), "b".into())];
        let (auth, _, _) = make_authority(vec![k1.clone()], &sk1);

        let mut b = auth.new_updater(Some(&sk1)).unwrap();
        assert_eq!(b.add_key(k2), Err(TkaError::BadKeyState));
        assert_eq!(
            b.set_key_meta(
                k1.id(),
                vec![("k".into(), "1".into()), ("k".into(), "2".into())],
            ),
            Err(TkaError::BadKeyState)
        );
    }
}

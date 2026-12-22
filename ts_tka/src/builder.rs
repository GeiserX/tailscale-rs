//! Builder for Tailnet Lock authority update messages (Go `tka/builder.go`).
//!
//! [`Authority::new_updater`] returns an [`UpdateBuilder`] that queues [`AumKind::AddKey`],
//! [`AumKind::RemoveKey`], and [`AumKind::UpdateKey`] updates chained onto the authority's current
//! head. Calling [`UpdateBuilder::finalize`] appends a periodic [`AumKind::Checkpoint`] every
//! [`CHECKPOINT_EVERY`] (50) AUMs, mirroring Go `UpdateBuilder.Finalize` (`tka/builder.go:126-169`).

use alloc::{string::String, vec::Vec};

use crate::{Aum, AumHash, AumKey, AumKind, AumStore, Authority, MAX_KEYS, ReplayState, TkaError};

/// How often a checkpoint AUM is appended by [`UpdateBuilder::finalize`] (Go
/// `tka/builder.go:123`, `const checkpointEvery = 50`).
pub(crate) const CHECKPOINT_EVERY: usize = 50;

/// Builder for changes to a Tailnet Lock [`Authority`] (Go `tka.UpdateBuilder`,
/// `tka/builder.go:26-187`).
///
/// Each mutation method validates the change against the evolving state, chains the new [`Aum`]
/// onto the previous hash, signs it if a `signer` was supplied, and statically validates it.
/// Call [`finalize`](Self::finalize) to obtain the complete AUM slice (including a periodic
/// checkpoint if the chain since the last checkpoint has reached [`CHECKPOINT_EVERY`]).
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
    /// Returns [`TkaError::BadKeyState`] if the key is invalid, already exists in the evolving
    /// state, or adding it would exceed `MAX_KEYS` (512).
    pub fn add_key(&mut self, key: AumKey) -> Result<(), TkaError> {
        key.static_validate()?;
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
    pub fn set_key_meta(
        &mut self,
        key_id: &[u8],
        meta: Vec<(String, String)>,
    ) -> Result<(), TkaError> {
        if self.state.get_key(key_id).is_none() {
            return Err(TkaError::BadKeyState);
        }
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
    /// if the chain has gone [`CHECKPOINT_EVERY`] (50) updates without one (Go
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
    #[test]
    fn go_v1_106_write_vectors_match_byte_for_byte() {
        const GO_GENESIS_CBOR: &str = "a4010502f605a501f602815820961ed3234d32cb189bb92d5df8b5729792dc8f8ae3d60e7cddcf43943477ea870382a3010102020358208a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5ca301010201035820ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d10418650518ca1781a20158208a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c025840788aa51649f4af56e7d02c9be14b9a7477c046973dafc074a0703414db02e02db5be24a122966b688bdf0cdee15b3fefc951542e123cd3c1a1e95473b607d907";
        const GO_ADD_KEY_CBOR: &str = "a401010258204a5050ffafa2d1d6e5b1a5f616bc54e45dc775098c5a8191677fec18d8f5893203a3010102010358208139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b3941781a20158208a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c0258409e1c9f0a7fcf9c4d8ffe2f9af553388693aecc9664acd6c278ecc0831c047d051e21f47bd17eed57a5140cd49eb220ad9d04d58b113b3686ece5984f9810700c";
        const GO_REVOCATION_CBOR: &str = "a401050258204a5050ffafa2d1d6e5b1a5f616bc54e45dc775098c5a8191677fec18d8f5893205a501f602815820961ed3234d32cb189bb92d5df8b5729792dc8f8ae3d60e7cddcf43943477ea870382a3010102020358208a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5ca301010201035820ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d10418650518ca1782a20158208a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c025840e0e383ca10e8ca6ab6cebb7448a9ac527e5d293124633f065f2e47ea9aa299d575afee1f7f1ce84a4ebf4bd0641592264c6a4276a84dda308a86daa642abde01a2015820ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d102584029466b74fa88790930c86468047e02423316ce3650e7939aa20fb1860902a850f42c2d825aa95848cea570b1872ede6330476f3a4d6c812d9ab9750c57228003";
        const GO_REMOVE_KEY_CBOR: &str = "a40102025820f9cabd0975528f8aafff3dacc8ae130ddc314bf58bda4c5ab2e5168540a04ff20458208139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b3941781a20158208a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c0258405a63d3411117d3e5f2c838a88db672380c6f4911e2bc2ce1b03dd3641fc743b4418006be1981139489e8aa956bebfa144527a173c7d900b40f8d2de9418e0d00";
        const GO_NKS_ROT_CBOR: &str = "a501010258226e7011111111111111111111111111111111111111111111111111111111111111110358208a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c04584054562fb7e837e73377ee4504d8ff4a0a3d58b8b95b750e6483ee7869de99f78343690260cfbcf4eb3a73fc9285ef5c167a12b48bc4ab59c528d3be9e20c1f00e065820fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618";

        let (sk1, k1) = test_key(1, 2);
        let (_sk2, k2) = test_key(2, 1);
        let (sk3, k3) = test_key(3, 1);

        let (auth0, mut store, oldest) = make_authority(vec![k1.clone(), k3.clone()], &sk1);
        let genesis = store.aum(&oldest).unwrap();
        assert_eq!(
            genesis.serialize(),
            decode_hex(GO_GENESIS_CBOR),
            "genesis checkpoint CBOR must match Go v1.106.0 byte-for-byte"
        );

        let mut b = auth0.new_updater(Some(&sk1)).unwrap();
        b.add_key(k2.clone()).unwrap();
        let add_aums = b.finalize(&store).unwrap();
        assert_eq!(
            add_aums[0].serialize(),
            decode_hex(GO_ADD_KEY_CBOR),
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
            decode_hex(GO_REVOCATION_CBOR),
            "MakeRetroactiveRevocation CBOR must match Go v1.106.0 byte-for-byte"
        );

        let mut b2 = auth1.new_updater(Some(&sk1)).unwrap();
        b2.remove_key(k2.id()).unwrap();
        let rem_aums = b2.finalize(&store).unwrap();
        assert_eq!(
            rem_aums[0].serialize(),
            decode_hex(GO_REMOVE_KEY_CBOR),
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
            decode_hex(GO_NKS_ROT_CBOR),
            "Direct NKS with RotationPubkey CBOR must match Go v1.106.0 byte-for-byte"
        );
    }
}

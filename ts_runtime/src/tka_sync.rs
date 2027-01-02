//! Tailnet-Lock (TKA) chain-sync orchestration: the runtime-layer driver that ties the transport
//! RPCs (`ts_control::{tka_bootstrap, tka_sync_offer, tka_sync_send}`) to the chain logic
//! (`ts_tka::{Aum, Authority, MemAumStore, VerifiedAumChain}`), mirroring Go's `tkaSyncIfNeeded`
//! (`ipn/ipnlocal/tailnet-lock.go`, v1.100.0).
//!
//! This lives in `ts_runtime` because the runtime owns the chain. It is the layer that uses both
//! the wire crate (`ts_control`, which uses `ts_tka` only to re-sign its own node-key signature at
//! register) and the chain crate (`ts_tka`). It converts between the wire forms (base32 head
//! strings, base64'd raw-CBOR AUM bytes) and the domain types, and drives the two-phase flow:
//!
//! 1. **Bootstrap** (only when we hold no chain yet): `tka_bootstrap` fetches the genesis AUM; we
//!    `Aum::from_cbor` it, build the initial [`Authority`] via the **un-bypassable trust boundary**
//!    `VerifiedAumChain::verify` → `Authority::from_verified_chain`, and seed a [`MemAumStore`].
//! 2. **Sync** (offer → send): compute our [`SyncOffer`], send it, decode the AUMs control says we're
//!    missing, `Inform`-equivalent (verify + fold into a fresh Authority over the grown store), then
//!    tell control the AUMs *it* is missing. The order matches Go exactly — we compute what to *send*
//!    from the pre-Inform store, then advance.
//!
//! **Posture (this module fails open; the published `Authority` is then ENFORCED).** This is two
//! distinct claims, kept distinct:
//!
//! - *Sync failure is fail-open here*: every failure path in **this** module (a transport error, a
//!   malformed AUM, a verify failure) returns `Ok(None)` or an `Err` that the caller treats as "no
//!   new Authority obtained this round" — a failed *sync* never blocks the netmap and leaves the
//!   prior enforcement state untouched (see `control_runner`'s apply step). It does NOT mean TKA is
//!   observe-only. The one exception is a first sync whose bootstrap verified: a later failure
//!   returns the genesis chain, which is then enforced, as Go's `b.tka` keeps it
//!   ([`sync_tka_with`]).
//! - *A successfully synced `Authority` is actively enforced*: once this module returns an
//!   `Authority`, the control runner publishes it to the peer tracker's enforcement cell and the
//!   peer-trust chokepoint fails **closed** — a peer presenting a missing or unauthorized
//!   `key_signature` is **dropped** at the peer-db upsert path (`peer_tracker::tka_snapshot_admits`,
//!   matching Go's `tkaFilterNetmapLocked`). The sync is asynchronous, so when no chain is in
//!   force the map that announces the lock starts the first sync and waits in the runner's
//!   `MapHold`; the runner adopts the sync's result before it releases that map, as Go filters
//!   the netmap in the pass that synced it. Installing a later `Authority` judges whatever map is
//!   already installed again (`peer_tracker::TkaAuthorityChanged`). With no lock synced, every peer
//!   is admitted (Go's `b.tka == nil` early return). Control reporting the lock off does not by
//!   itself clear a verified chain: as in Go, [`check_disablement`] fetches control's disablement
//!   secret, and only a secret the chain verifies (Go `ValidDisablement`) removes the chain and
//!   clears enforcement. A bare lock-off report, a failed fetch or a refused secret leaves
//!   enforcement as it was (`tka_chain`).
//!
//! The chain always passes through the **un-bypassable trust boundary** `VerifiedAumChain::verify`
//! before it can reach enforcement, so a malicious control plane cannot forge a trusted key to admit
//! an unauthorized peer, nor turn a verified lock off without a disablement secret the chain
//! verifies. The authoritative description of the enforcement posture, threat model, and the
//! remaining deferred gaps (rotation-obsolete/clone-replay dropping) lives in `SECURITY.md`; keep
//! this doc consistent with it.
//!
//! **Do not "simplify" by removing enforcement to match an outdated "observe-only" reading** — that
//! would silently downgrade a working, fail-closed security control to verify-only.

use std::{panic::AssertUnwindSafe, sync::Arc, time::SystemTime};

use futures::FutureExt as _;
use ts_control::{
    TkaBootstrapResponse, TkaSyncError, TkaSyncOfferRequest, TkaSyncOfferResponse,
    TkaSyncSendRequest, TkaSyncSendResponse, tka_bootstrap, tka_sync_offer, tka_sync_send,
};
use ts_tka::{
    Aum, AumHash, Authority, CompactionOptions, MemAumStore, SyncOffer, VerifiedAumChain,
};

/// The synced TKA state a successful [`sync_tka`] produces: the verified [`Authority`] (for the
/// verify-and-log consumer) plus the [`MemAumStore`] of AUMs gathered so far (so the next sync can
/// compute offers/missing-sets without re-bootstrapping).
#[derive(Clone)]
pub(crate) struct SyncedTka {
    pub authority: Arc<Authority>,
    pub store: MemAumStore,
    /// The genesis/oldest AUM hash, needed as the `oldest` argument to subsequent `sync_offer`s.
    pub oldest: AumHash,
}

/// One entry of the Tailnet-Lock update-chain log, mirroring Go `ipnstate.NetworkLockUpdate` (the
/// rows `tailscale lock log` prints). Produced by [`Device::tka_log`](crate::Runtime::tka_log) from
/// the locally-synced AUM chain — a pure local read, no control round-trip.
///
/// `aum_hash` + `change` + `raw` are the exact Go `NetworkLockUpdate` fields (`Hash`, `Change`,
/// `Raw`). `signer_key_ids` is an extra convenience this engine extracts from the decoded AUM —
/// Go's struct has no `Signatures` field and recovers the signer only by decoding `Raw`; we surface
/// the signer key ids directly so a daemon need not re-decode, while still carrying `raw` for a
/// faithful full decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TkaLogEntry {
    /// The AUM's chain-link hash (Go `NetworkLockUpdate.Hash`): `BLAKE2s-256` of its serialization.
    pub aum_hash: [u8; 32],
    /// The human-readable change kind (Go `NetworkLockUpdate.Change`), e.g. `"add-key"` /
    /// `"remove-key"` / `"checkpoint"` — [`AumKind::as_str`](ts_tka::AumKind::as_str).
    pub change: String,
    /// The id of each trusted key that signed this AUM (each
    /// [`AumSignature::key_id`](ts_tka::AumSignature::key_id), the signer's 32-byte ed25519 public
    /// key for an Ed25519 key). Convenience extraction; absent from Go's struct.
    pub signer_key_ids: Vec<Vec<u8>>,
    /// The AUM's canonical CBOR serialization (Go `NetworkLockUpdate.Raw` = `AUM.Serialize()`), so a
    /// consumer can decode the full AUM (incl. signatures) faithfully.
    pub raw: Vec<u8>,
}

/// Read up to `limit` entries of the TKA update-chain log from a synced AUM `store`, **head-first**
/// (newest → oldest), mirroring Go `NetworkLockLog` which walks `Head` back toward genesis.
///
/// The store holds the chain genesis→head; [`MemAumStore::linear_chain_from`] yields that
/// genesis→head order, which we **reverse** to match Go's head→genesis walk before truncating to
/// `limit`. A pure function over the synced state (no crypto, no mutation, no RPC) so it is unit
/// testable without standing up an actor. An unwalkable store (genesis missing / cycle) yields an
/// empty log rather than erroring — the caller's "no readable chain" is an empty history, matching
/// the no-lock-synced case.
pub(crate) fn tka_log_entries(
    store: &MemAumStore,
    oldest: AumHash,
    limit: usize,
) -> Vec<TkaLogEntry> {
    // genesis→head; an unwalkable store (missing genesis / cycle) → empty log.
    let chain = store.linear_chain_from(oldest).unwrap_or_default();
    chain
        .iter()
        .rev() // Go walks head→genesis; the store walk is genesis→head.
        .take(limit)
        .map(|aum| TkaLogEntry {
            aum_hash: aum.hash().0,
            change: aum.message_kind.as_str().into_owned(),
            signer_key_ids: aum.signatures.iter().map(|s| s.key_id.clone()).collect(),
            raw: aum.serialize(),
        })
        .collect()
}

/// Magic first line of the persisted chain blob ([`encode_chain`]), so a decoder can tell this
/// format from anything else that ever lands at that path — including an older or newer version of
/// this format. An unrecognised first line is a decode error, i.e. no authority, i.e. the cached
/// peers stay withheld.
const TKA_CHAIN_BLOB_MAGIC: &str = "ts-tka-chain-v1";

/// Encode a synced AUM chain for the cold-start store: [`TKA_CHAIN_BLOB_MAGIC`], then one
/// standard-base64 raw-CBOR AUM per line, **genesis first**.
///
/// Go persists its authority as a directory of AUM files (`tka.ChonkDir`, `tka/chonk.go`, opened by
/// `initTKALocked` in `ipn/ipnlocal/tailnet-lock.go`) and re-opens it at start-up, which is what lets
/// its cold start filter a cached netmap. This is the same idea in one file: the chain in the linear
/// genesis→head order [`VerifiedAumChain::verify`] wants, in the same base64-of-CBOR form the
/// `/machine/tka/sync` RPC already moves AUMs in — so nothing new has to be understood to read it.
///
/// `None` when the store cannot be walked from `oldest` (a missing genesis or a broken link), which
/// is the same "we hold no chain we can vouch with" outcome as never having written one.
pub(crate) fn encode_chain(store: &MemAumStore, oldest: AumHash) -> Option<Vec<u8>> {
    use base64::Engine as _;

    let chain = store.linear_chain_from(oldest).ok()?;
    let mut out = String::from(TKA_CHAIN_BLOB_MAGIC);
    for aum in &chain {
        out.push('\n');
        out.push_str(&base64::engine::general_purpose::STANDARD.encode(aum.serialize()));
    }
    Some(out.into_bytes())
}

/// The [`Authority`] of a blob [`encode_chain`] wrote ([`synced_from_encoded_chain`]'s).
#[cfg(test)]
pub(crate) fn authority_from_encoded_chain(blob: &[u8]) -> Result<Authority, ts_tka::TkaError> {
    synced_from_encoded_chain(blob).map(|synced| (*synced.authority).clone())
}

/// The synced state a blob [`encode_chain`] wrote stands for, rebuilt **through the trust
/// boundary**, so start-up enforces it and a sync can continue from it.
///
/// The serialized chain is verified from genesis as it stands ([`VerifiedAumChain::verify`] →
/// [`Authority::from_verified_chain`]) before a store is built from it, rather than trusting the
/// file's contents: a blob whose AUMs do not form one signed linear chain, extra or out-of-order
/// AUMs included, yields nothing. What the file's integrity is still load bearing for is *which*
/// signed chain this is: an attacker who can write it can offer a chain of their own making, whose
/// genesis introduces their own keys. That is the same trust the cached netmap itself carries, and
/// it is why the chain is written into, and read back out of, a directory this user owns with no
/// group/other bits (`ts_control`'s `NetmapCache` vets both ends). Go's on-disk chonk rests on
/// exactly the same assumption.
///
/// # Errors
/// [`ts_tka::TkaError::Decode`] for a blob that is not this format, and every error
/// [`VerifiedAumChain::verify`] raises for a chain that does not verify.
pub(crate) fn synced_from_encoded_chain(blob: &[u8]) -> Result<SyncedTka, ts_tka::TkaError> {
    let chain = decode_chain(blob)?;
    let authority = Authority::from_verified_chain(VerifiedAumChain::verify(&chain)?);
    let oldest = chain
        .first()
        .ok_or(ts_tka::TkaError::Decode("empty chain blob"))?
        .hash();
    let mut store = MemAumStore::new();
    for aum in chain {
        store.insert(aum);
    }
    Ok(SyncedTka {
        authority: Arc::new(authority),
        store,
        oldest,
    })
}

/// The AUMs of a blob [`encode_chain`] wrote, genesis first, not yet verified.
fn decode_chain(blob: &[u8]) -> Result<Vec<Aum>, ts_tka::TkaError> {
    use base64::Engine as _;

    let text =
        core::str::from_utf8(blob).map_err(|_| ts_tka::TkaError::Decode("chain not utf-8"))?;
    let mut lines = text.lines();
    if lines.next() != Some(TKA_CHAIN_BLOB_MAGIC) {
        return Err(ts_tka::TkaError::Decode("not a tailnet-lock chain blob"));
    }

    let mut chain = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(line)
            .map_err(|_| ts_tka::TkaError::Decode("bad base64 AUM in chain blob"))?;
        chain.push(Aum::from_cbor(&raw)?);
    }

    // `verify` rejects an empty chain (`BadChain`), which is the right answer for an empty blob.
    Ok(chain)
}

/// Errors internal to the sync driver. All map to "no Authority obtained" at the caller — the netmap
/// is never errored and peers are never dropped on any of these.
#[derive(Debug, thiserror::Error)]
pub(crate) enum TkaSyncDriverError {
    /// A transport RPC failed (network / unsupported / HTTP). `Unsupported` means control has no TKA
    /// endpoint — treat as "inert", not a hard error.
    #[error("TKA sync RPC failed: {0}")]
    Rpc(#[from] TkaSyncError),
    /// An AUM from control failed to decode or verify. Fail-closed: we do NOT advance the Authority.
    #[error("TKA chain verification failed: {0}")]
    Chain(#[from] ts_tka::TkaError),
    /// The verified chain could not be stored, so it is not adopted (Go advances its authority
    /// through its storage, `tailnet-lock.go:487-533`).
    #[error("TKA chain not stored: {0}")]
    Store(#[from] crate::tka_chain::ChainStoreError),
    /// Control reported the lock off, but its disablement secret is not one the held chain
    /// verifies, so the lock stays on (Go "Disablement failed, leaving TKA enabled").
    #[error("control's disablement secret does not verify against the tailnet-lock chain")]
    DisablementRefused,
    /// Control offered a genesis whose StateID was locally force-disabled on this node (Go
    /// `tkaBootstrapFromGenesisLocked`, `ipn/ipnlocal/tailnet-lock.go:546-557`).
    #[error("TKA with stateID of {0:?} is disallowed on this node")]
    DisallowedStateId(String),
    /// The sync panicked. It counts as a failed sync, so the maps that wait for it go out.
    #[error("the TKA sync panicked")]
    Panicked,
}

/// Decode a base64-of-CBOR AUM batch (the wire form of `MissingAUMs`) into domain [`Aum`]s.
/// Fail-closed: a single undecodable AUM rejects the whole batch (we never partially trust).
fn decode_aums(marshaled: &[Vec<u8>]) -> Result<Vec<Aum>, ts_tka::TkaError> {
    marshaled.iter().map(|b| Aum::from_cbor(b)).collect()
}

/// Re-verify a chain (existing store contents + newly-received AUMs) into a fresh [`Authority`],
/// the `Inform` analog. We replay the full known AUM set through the trust boundary rather than
/// mutating in place, so the resulting Authority is always one `VerifiedAumChain::verify` proved.
///
/// The store's AUMs in linear genesis→head order are what `verify` expects; we reconstruct that order
/// by walking from the genesis (`oldest`) forward via the store's child links.
fn rebuild_authority(store: &MemAumStore, oldest: AumHash) -> Result<Authority, ts_tka::TkaError> {
    let chain = store.linear_chain_from(oldest)?;
    let verified = VerifiedAumChain::verify(&chain)?;
    Ok(Authority::from_verified_chain(verified))
}

/// Control's three Tailnet-Lock sync endpoints, as [`sync_tka`] calls them. A test answers them in
/// control's place.
pub(crate) trait TkaControl: Sync {
    /// `/machine/tka/bootstrap` with this node's head (empty when it holds no chain).
    fn bootstrap(
        &self,
        head: String,
    ) -> impl Future<Output = Result<TkaBootstrapResponse, TkaSyncError>> + Send;
    /// `/machine/tka/sync/offer`.
    fn offer(
        &self,
        offer: TkaSyncOfferRequest,
    ) -> impl Future<Output = Result<TkaSyncOfferResponse, TkaSyncError>> + Send;
    /// `/machine/tka/sync/send`.
    fn send(
        &self,
        send: TkaSyncSendRequest,
    ) -> impl Future<Output = Result<TkaSyncSendResponse, TkaSyncError>> + Send;
}

/// The control server `config` names, reached with `keys`.
struct Control<'a> {
    config: &'a ts_control::Config,
    keys: &'a ts_keys::NodeState,
}

impl TkaControl for Control<'_> {
    fn bootstrap(
        &self,
        head: String,
    ) -> impl Future<Output = Result<TkaBootstrapResponse, TkaSyncError>> + Send {
        tka_bootstrap(
            &self.config.server_url,
            self.keys,
            head,
            self.config.allow_http_key_fetch,
        )
    }

    fn offer(
        &self,
        offer: TkaSyncOfferRequest,
    ) -> impl Future<Output = Result<TkaSyncOfferResponse, TkaSyncError>> + Send {
        tka_sync_offer(
            &self.config.server_url,
            self.keys,
            offer,
            self.config.allow_http_key_fetch,
        )
    }

    fn send(
        &self,
        send: TkaSyncSendRequest,
    ) -> impl Future<Output = Result<TkaSyncSendResponse, TkaSyncError>> + Send {
        tka_sync_send(
            &self.config.server_url,
            self.keys,
            send,
            self.config.allow_http_key_fetch,
        )
    }
}

/// Run a TKA bootstrap+sync cycle against control.
///
/// `current` is our existing synced state (`None` on first run → bootstrap first). Returns
/// `Ok(Some(SyncedTka))` with the advanced Authority on success, `Ok(None)` when control has no lock
/// for us (inert), or `Err` on a transport/verify failure (caller stays inert). A first run whose
/// bootstrap verifies and whose later step fails returns the genesis chain ([`sync_tka_with`]).
pub(crate) async fn sync_tka(
    config: &ts_control::Config,
    keys: &ts_keys::NodeState,
    current: Option<SyncedTka>,
) -> Result<Option<SyncedTka>, TkaSyncDriverError> {
    sync_tka_with(
        &Control { config, keys },
        keys.node_keys.public,
        &keys.disallowed_tka_state_ids,
        current,
    )
    .await
}

/// [`sync_tka`] against `control`, for this node's `node_key`.
///
/// Go's first sync bootstraps the genesis chain and sets `b.tka` to it
/// (`tkaBootstrapFromGenesisLocked`, `ipn/ipnlocal/tailnet-lock.go:578`) before it runs
/// `tkaSyncLocked` (`:423-426`). When that later step fails (the offer round trip, or AUMs that do
/// not verify), the error is logged and `b.tka` keeps the genesis chain, which then filters the
/// same netmap (`ipn/ipnlocal/local.go:2107-2131`). So here a first run whose bootstrap verifies
/// returns the genesis chain when the rest of the sync fails: the store commits it and it is
/// enforced. A later map whose head differs from it starts the sync again, as in Go (`:423`).
pub(crate) async fn sync_tka_with(
    control: &impl TkaControl,
    node_key: ts_keys::NodePublicKey,
    disallowed_state_ids: &[String],
    current: Option<SyncedTka>,
) -> Result<Option<SyncedTka>, TkaSyncDriverError> {
    sync_tka_with_at(
        control,
        node_key,
        disallowed_state_ids,
        current,
        SystemTime::now(),
    )
    .await
}

/// Deterministic variant of [`sync_tka_with`] taking an explicit `now` timestamp so offline tests
/// can advance wall-clock time across compaction windows without sleeping.
#[cfg(test)]
pub(crate) async fn sync_tka_at(
    control: &impl TkaControl,
    node_key: ts_keys::NodePublicKey,
    current: Option<SyncedTka>,
    now: SystemTime,
) -> Result<Option<SyncedTka>, TkaSyncDriverError> {
    sync_tka_with_at(control, node_key, &[], current, now).await
}

async fn sync_tka_with_at(
    control: &impl TkaControl,
    node_key: ts_keys::NodePublicKey,
    disallowed_state_ids: &[String],
    current: Option<SyncedTka>,
    now: SystemTime,
) -> Result<Option<SyncedTka>, TkaSyncDriverError> {
    if let Some(current) = current {
        return advance_at(control, node_key, current, now).await.map(Some);
    }
    let Some(genesis) = bootstrap_at(control, disallowed_state_ids, now).await? else {
        return Ok(None);
    };
    // A panic is one more way to fail here: the verified genesis chain still filters the map.
    let advanced = AssertUnwindSafe(advance_at(control, node_key, genesis.clone(), now))
        .catch_unwind()
        .await
        .unwrap_or(Err(TkaSyncDriverError::Panicked));
    match advanced {
        Ok(synced) => Ok(Some(synced)),
        Err(e) => {
            tracing::warn!(
                error = %e,
                head = %genesis.authority.head().to_base32(),
                "TKA sync failed after its bootstrap; enforcing the genesis chain"
            );
            Ok(Some(genesis))
        }
    }
}

/// Phase 1, with no chain held: fetch the genesis AUM and verify it into the initial chain.
/// `Ok(None)` when control returns no genesis: the lock is not enabled for us (inert, not an error).
#[cfg(test)]
async fn bootstrap(
    control: &impl TkaControl,
    disallowed_state_ids: &[String],
) -> Result<Option<SyncedTka>, TkaSyncDriverError> {
    bootstrap_at(control, disallowed_state_ids, SystemTime::now()).await
}

async fn bootstrap_at(
    control: &impl TkaControl,
    disallowed_state_ids: &[String],
    now: SystemTime,
) -> Result<Option<SyncedTka>, TkaSyncDriverError> {
    let resp = control.bootstrap(String::new()).await?; // no local head yet
    if resp.genesis_aum.is_empty() {
        return Ok(None);
    }
    let genesis = Aum::from_cbor(&resp.genesis_aum)?;
    // Go `Bootstrap` (`tka/tka.go:545-550`) starts a chain only from a checkpoint that carries its
    // state: "bootstrap AUMs must be checkpoint messages". A self-signed `AddKey` or `NoOp` would
    // otherwise start a lock that no Go node holds, with no disablement value to turn it off.
    let Some(state) = genesis.state.as_ref() else {
        return Err(ts_tka::TkaError::BadChain.into());
    };
    if genesis.message_kind != ts_tka::AumKind::Checkpoint {
        return Err(ts_tka::TkaError::BadChain.into());
    }
    // Go `tkaBootstrapFromGenesisLocked` (`ipn/ipnlocal/tailnet-lock.go:546-557`): refuse to
    // bootstrap onto a state ID that was forcibly disabled locally.
    if !disallowed_state_ids.is_empty() {
        let bootstrap_state_id = format!("{}:{}", state.state_id1, state.state_id2);
        if disallowed_state_ids
            .iter()
            .any(|id| id == &bootstrap_state_id)
        {
            return Err(TkaSyncDriverError::DisallowedStateId(bootstrap_state_id));
        }
    }
    let oldest = genesis.hash();
    let mut store = MemAumStore::new();
    store.insert_at(genesis, now);
    let authority = rebuild_authority(&store, oldest)?;
    Ok(Some(SyncedTka {
        authority: Arc::new(authority),
        store,
        oldest,
    }))
}

/// Compact `store` after a sync using Go's `CompactionDefaults` (`ipn/ipnlocal/tailnet-lock.go:427-433`,
/// `tka/limits.go:30-34`). On error, logs a warning and preserves `oldest` so an already-verified
/// authority is never discarded.
fn compact_after_sync(
    authority: &Authority,
    store: &mut MemAumStore,
    oldest: AumHash,
    now: SystemTime,
) -> AumHash {
    match authority.compact_at(store, CompactionOptions::DEFAULTS, now) {
        Ok(new_oldest) => new_oldest,
        Err(e) => {
            tracing::warn!(error = %e, "TKA compaction failed; keeping uncompacted store");
            oldest
        }
    }
}

/// Phases 2 and 3: advance `current` to control's head, then compact old AUMs.
async fn advance_at(
    control: &impl TkaControl,
    node_key: ts_keys::NodePublicKey,
    current: SyncedTka,
    now: SystemTime,
) -> Result<SyncedTka, TkaSyncDriverError> {
    let SyncedTka {
        authority,
        mut store,
        oldest,
    } = current;
    // Phase 2: offer → (decode + inform) → send. Mirror Go's order exactly.
    let local_offer = authority.sync_offer(&store, oldest)?;
    let offer_req = TkaSyncOfferRequest {
        version: Default::default(), // overwritten by the RPC with CURRENT
        node_key,
        head: local_offer.head.to_base32(),
        ancestors: local_offer
            .ancestors
            .iter()
            .map(|a| a.to_base32())
            .collect(),
    };
    let offer_resp = control.offer(offer_req).await?;

    // Reconstruct control's offer from the response so we can compute what *control* is missing.
    let control_offer = parse_offer(&offer_resp.head, &offer_resp.ancestors)?;
    if control_offer.head == local_offer.head {
        // Up to date: Go returns from `tkaSyncLocked` with no Inform and no send
        // (`tailnet-lock.go:461-464`), then still runs compaction (`:431`).
        let oldest = compact_after_sync(&authority, &mut store, oldest, now);
        return Ok(SyncedTka {
            authority,
            store,
            oldest,
        });
    }

    // What control is missing, computed BEFORE control's AUMs enter the store, as Go does "so we
    // still submit AUMs to control even if they are not part of the active chain"
    // (`tailnet-lock.go:466-472`). After they are in, the walk forward from the intersection
    // resolves forks over control's AUMs too: where control's branch wins, it follows that branch
    // instead of ours, and our own AUMs are never offered back.
    let to_send = authority.missing_aums(&store, &control_offer, oldest)?;

    // Verify every AUM control sent against its parent's state before committing any of them into
    // `store`, refusing the whole batch on any failure (Go `tkaSyncLocked` -> `Authority.Inform`,
    // `ipn/ipnlocal/tailnet-lock.go:479-490`, `tka/tka.go:584-665`). When control sent no missing
    // AUMs (we are ahead of control), keep `authority` as-is and proceed to `send`.
    let informed = !offer_resp.missing_aums.is_empty();
    let authority = if informed {
        let updates = decode_aums(&offer_resp.missing_aums)?;
        Arc::new(authority.inform_at(&mut store, oldest, &updates, now)?)
    } else {
        authority
    };

    // Compact old AUMs so the stored chain stays bounded below `MAX_SYNC_ITER` (Go
    // `ipn/ipnlocal/tailnet-lock.go:427-433`). Go compacts after the send; compacting first changes
    // nothing control receives (`to_send` is already built) and lets the next check see the chain
    // that will be stored.
    let oldest = compact_after_sync(&authority, &mut store, oldest, now);
    // Go commits each AUM to its storage as it informs (`tka/tka.go:641`); this store is written as
    // one walk from `oldest`, which stops at `MAX_SYNC_ITER`. Refuse the batch before the send if
    // that walk cannot reach the new head, so control is never told a head this node cannot keep.
    if informed {
        store.linear_chain_from(oldest)?;
    }

    // Phase 3: send control the AUMs it lacks (best-effort; a failure here doesn't undo our advance).
    let send_req = TkaSyncSendRequest {
        version: Default::default(),
        node_key,
        head: authority.head().to_base32(),
        missing_aums: to_send.iter().map(Aum::serialize).collect(),
        interactive: false,
    };
    match control.send(send_req).await {
        Ok(send_resp) => {
            // Go `tkaSyncLocked` (`ipn/ipnlocal/tailnet-lock.go:502-508`): log a desync if
            // control's reported head after send differs from ours.
            if !send_resp.head.is_empty()
                && let Some(remote_head) = AumHash::from_base32(&send_resp.head)
                && !authority.head_matches(&remote_head)
            {
                tracing::warn!(
                    local_head = %authority.head().to_base32(),
                    remote_head = %remote_head.to_base32(),
                    "TKA desync: expected consensus after sync but local and control heads differ"
                );
            }
        }
        Err(e) => {
            // We already advanced locally; control not accepting our AUMs is logged, not fatal.
            tracing::warn!(error = ?e, "TKA sync/send failed (local Authority already advanced)");
        }
    }

    Ok(SyncedTka {
        authority,
        store,
        oldest,
    })
}

/// Go `tkaSyncIfNeeded`'s disable branch (`tailnet-lock.go:384-414`): with control reporting the
/// lock off while `current` is held, fetch the bootstrap and check its disablement secret against
/// the chain (Go `tkaApplyDisablementLocked`, `Authority.ValidDisablement`). `Ok` only for a secret
/// the chain verifies; the caller then removes the chain.
pub(crate) async fn check_disablement(
    config: &ts_control::Config,
    keys: &ts_keys::NodeState,
    current: &SyncedTka,
) -> Result<(), TkaSyncDriverError> {
    let resp = tka_bootstrap(
        &config.server_url,
        keys,
        current.authority.head().to_base32(),
        config.allow_http_key_fetch,
    )
    .await?;
    verify_disablement(current, &resp.disablement_secret)
}

/// Go `tkaApplyDisablementLocked`'s check (`tailnet-lock.go:517-525`): `Ok` only for a `secret`
/// whose disablement value the held chain recorded (`ValidDisablement`). Like Go, an empty secret is
/// checked as any other (`tka/state.go:133-141` has no length check), so it is refused unless the
/// lock was created with the value of an empty secret.
fn verify_disablement(current: &SyncedTka, secret: &[u8]) -> Result<(), TkaSyncDriverError> {
    if current.authority.valid_disablement(secret) {
        Ok(())
    } else {
        Err(TkaSyncDriverError::DisablementRefused)
    }
}

/// Parse a wire offer (base32 head + ancestors) into a domain [`SyncOffer`]. A malformed base32 hash
/// is a decode error (fail-closed).
fn parse_offer(head: &str, ancestors: &[String]) -> Result<SyncOffer, ts_tka::TkaError> {
    let head = AumHash::from_base32(head).ok_or(ts_tka::TkaError::Decode("bad base32 head"))?;
    let ancestors = ancestors
        .iter()
        .map(|a| AumHash::from_base32(a).ok_or(ts_tka::TkaError::Decode("bad base32 ancestor")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SyncOffer { head, ancestors })
}

// ===========================================================================================
// Tailnet Lock write operations (Go `ipn/ipnlocal/tailnet-lock.go`, `cmd/tailscale/cli/tailnet-lock.go`)
// ===========================================================================================

/// Errors returned by Tailnet Lock write operations on [`Device`](crate::Runtime).
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TkaWriteError {
    /// Tailnet Lock is not currently active/synced on this node (Go `errTailnetLockNotActive`).
    #[error("tailnet lock is not active")]
    NotActive,
    /// This node's network-lock key is not trusted by the current authority (Go
    /// `TailnetLockNotTrustedMsg`).
    #[error("this node does not have a trusted tailnet lock key")]
    NotTrusted,
    /// This node has already signed the provided recovery AUM (Go
    /// `ipn/ipnlocal/tailnet-lock.go:1182`).
    #[error("this node has already signed this recovery AUM")]
    AlreadySigned,
    /// Control reported a different TKA head after accepting submitted AUMs (Go
    /// `ipn/ipnlocal/tailnet-lock.go:971`).
    #[error("central tka head differs from submitted AUM, try again")]
    HeadMismatch,
    /// The supplied pre-auth key already carries a `--TL` Tailnet Lock suffix (Go
    /// `cmd/tailscale/cli/tailnet-lock.go:752`).
    #[error("provided key was already wrapped")]
    AlreadyWrapped,
    /// Invalid caller input or control-returned signature mismatch.
    #[error("{0}")]
    InvalidInput(String),
    /// A TKA validation, decoding, builder, or cryptographic verification error.
    #[error("TKA error: {0}")]
    Tka(#[from] ts_tka::TkaError),
    /// A control-plane RPC error.
    #[error("TKA control RPC failed: {0}")]
    Rpc(#[from] TkaSyncError),
    /// The control-runner actor is unavailable (runtime shut down).
    #[error("control runner actor unavailable")]
    ActorUnavailable,
}

/// Build and sign a genesis `Checkpoint` AUM with the supplied `trusted_keys` and
/// `disablement_values`, assigning fresh random 128-bit `(state_id1, state_id2)` (Go
/// `TailnetLockInit`, `ipn/ipnlocal/tailnet-lock.go:720-737`).
pub(crate) fn build_genesis_aum_with(
    keys: &ts_keys::NodeState,
    trusted_keys: Vec<ts_tka::AumKey>,
    disablement_values: Vec<Vec<u8>>,
) -> Result<Aum, TkaWriteError> {
    for k in &trusted_keys {
        k.validate_for_write()?;
    }
    let self_nl_pub = keys.network_lock_keys.public.to_bytes();
    if !trusted_keys
        .iter()
        .any(|k| k.id() == self_nl_pub.as_slice())
    {
        return Err(TkaWriteError::InvalidInput(
            "the tailnet lock key of the current node must be one of the trusted keys during initialization"
                .into(),
        ));
    }
    let mut genesis = Aum::new_genesis_checkpoint(trusted_keys, disablement_values)?;
    let entropy: [u8; 16] = rand::random();
    if let Some(state) = genesis.state.as_mut() {
        state.state_id1 = u64::from_le_bytes(entropy[..8].try_into().unwrap_or([0; 8]));
        state.state_id2 = u64::from_le_bytes(entropy[8..].try_into().unwrap_or([0; 8]));
    }
    genesis.sign(&keys.network_lock_keys.private.signing_key());
    // Self-check through the verification boundary before submitting to control (Go `tka.Create`).
    VerifiedAumChain::verify(std::slice::from_ref(&genesis))?;
    Ok(genesis)
}

/// Sign every node listed in `TkaInitBeginResponse::need_signatures` with `signing_key`, preserving
/// each node's `rotation_pubkey` (Go `TailnetLockInit` + `signNodeKey`,
/// `ipn/ipnlocal/tailnet-lock.go:755-763,1282-1299`).
pub(crate) fn sign_init_need_signatures(
    need: &[ts_control::TkaSignInfo],
    nl_priv: &ts_keys::NetworkLockPrivateKey,
) -> std::collections::BTreeMap<String, Vec<u8>> {
    let signing_key = nl_priv.signing_key();
    let mut sigs = std::collections::BTreeMap::new();
    for node_info in need {
        let nks = ts_tka::NodeKeySignature::sign_direct_with_rotation(
            &node_info.node_public.to_bytes(),
            &node_info.rotation_pubkey,
            &signing_key,
        );
        sigs.insert(node_info.node_id.to_string(), nks.serialize());
    }
    sigs
}

/// Build the `TkaInitFinishRequest` for `/machine/tka/init/finish`.
///
/// `support_disablement` must be empty unless the caller explicitly opted in to sharing a separate
/// support disablement secret (Go `cmd/tailscale/cli/tailnet-lock.go:169-190`, `tailcfg/tka.go:72-75`).
pub(crate) fn build_init_finish_request(
    keys: &ts_keys::NodeState,
    need: &[ts_control::TkaSignInfo],
    support_disablement: Vec<u8>,
) -> ts_control::TkaInitFinishRequest {
    let signatures = sign_init_need_signatures(need, &keys.network_lock_keys.private);
    ts_control::TkaInitFinishRequest {
        version: Default::default(),
        node_key: keys.node_keys.public,
        signatures,
        support_disablement,
    }
}

/// Full two-phase Tailnet Lock initialization supporting multiple initial trusted keys, multiple
/// disablement values, optional support disablement, and multi-node re-signing (Go
/// `LocalBackend.TailnetLockInit`, `ipn/ipnlocal/tailnet-lock.go:705-768`).
pub(crate) async fn tka_init_with_keys_run(
    config: &ts_control::Config,
    keys: &ts_keys::NodeState,
    trusted_keys: Vec<ts_tka::AumKey>,
    disablement_values: Vec<Vec<u8>>,
    support_disablement: Vec<u8>,
) -> Result<(), TkaWriteError> {
    tka_init_with_keys_via(
        keys,
        trusted_keys,
        disablement_values,
        support_disablement,
        |begin_req| {
            ts_control::tka_init_begin(
                &config.server_url,
                keys,
                begin_req,
                config.allow_http_key_fetch,
            )
        },
        |finish_req| {
            ts_control::tka_init_finish(
                &config.server_url,
                keys,
                finish_req,
                config.allow_http_key_fetch,
            )
        },
    )
    .await
}

/// Default single-key init (`Device::tka_init`) over injected RPC closures.
///
/// Only the Argon2i digest of `disablement_secret` is placed in the genesis checkpoint;
/// `SupportDisablement` is always left empty so the operator's disablement secret never leaves
/// the node (Go `cmd/tailscale/cli/tailnet-lock.go:169-190`, `tailcfg/tka.go:72-75`).
pub(crate) async fn tka_init_default_via<FB, FF, FutB, FutF>(
    keys: &ts_keys::NodeState,
    disablement_secret: &[u8],
    init_begin: FB,
    init_finish: FF,
) -> Result<(), TkaSyncError>
where
    FB: FnOnce(ts_control::TkaInitBeginRequest) -> FutB,
    FutB: Future<Output = Result<ts_control::TkaInitBeginResponse, TkaSyncError>>,
    FF: FnOnce(ts_control::TkaInitFinishRequest) -> FutF,
    FutF: Future<Output = Result<ts_control::TkaInitFinishResponse, TkaSyncError>>,
{
    let self_key = ts_tka::AumKey {
        kind: ts_tka::KeyKind::Ed25519,
        votes: 1,
        public: keys.network_lock_keys.public.to_bytes().to_vec(),
        meta: Vec::new(),
    };
    let dvalue = ts_tka::disablement_value(disablement_secret).to_vec();
    tka_init_with_keys_via(
        keys,
        vec![self_key],
        vec![dvalue],
        Vec::new(),
        init_begin,
        init_finish,
    )
    .await
    .map_err(|e| match e {
        TkaWriteError::Rpc(rpc) => rpc,
        _ => TkaSyncError::Internal(ts_control::TkaSyncInternalErrorKind::SerDe),
    })
}

/// Drive two-phase `init/begin` → `init/finish` over injected RPC closures (unit-testable).
pub(crate) async fn tka_init_with_keys_via<FB, FF, FutB, FutF>(
    keys: &ts_keys::NodeState,
    trusted_keys: Vec<ts_tka::AumKey>,
    disablement_values: Vec<Vec<u8>>,
    support_disablement: Vec<u8>,
    init_begin: FB,
    init_finish: FF,
) -> Result<(), TkaWriteError>
where
    FB: FnOnce(ts_control::TkaInitBeginRequest) -> FutB,
    FutB: Future<Output = Result<ts_control::TkaInitBeginResponse, TkaSyncError>>,
    FF: FnOnce(ts_control::TkaInitFinishRequest) -> FutF,
    FutF: Future<Output = Result<ts_control::TkaInitFinishResponse, TkaSyncError>>,
{
    let genesis = build_genesis_aum_with(keys, trusted_keys, disablement_values)?;

    let begin_req = ts_control::TkaInitBeginRequest {
        version: Default::default(),
        node_key: keys.node_keys.public,
        genesis_aum: genesis.serialize(),
    };
    let begin_resp = init_begin(begin_req).await?;

    let finish_req =
        build_init_finish_request(keys, &begin_resp.need_signatures, support_disablement);
    init_finish(finish_req).await?;
    Ok(())
}

/// Build and sign the AUM batch to add/remove trusted keys (Go `LocalBackend.TailnetLockModify`,
/// `ipn/ipnlocal/tailnet-lock.go:926-950`).
pub(crate) fn build_modify_aums(
    synced: &SyncedTka,
    nl_priv: &ts_keys::NetworkLockPrivateKey,
    add_keys: Vec<ts_tka::AumKey>,
    remove_key_ids: Vec<Vec<u8>>,
) -> Result<Vec<Aum>, TkaWriteError> {
    let signing_key = nl_priv.signing_key();
    let self_key_id = nl_priv.public_key().to_bytes();
    if !synced.authority.key_trusted(&self_key_id) {
        return Err(TkaWriteError::NotTrusted);
    }
    let mut updater = synced.authority.new_updater(Some(&signing_key))?;
    for key in add_keys {
        updater.add_key(key)?;
    }
    for key_id in remove_key_ids {
        updater.remove_key(&key_id)?;
    }
    Ok(updater.finalize(&synced.store)?)
}

/// Add and/or remove trusted keys in Tailnet Lock and submit the resulting AUMs to control with
/// `interactive: true` (Go `LocalBackend.TailnetLockModify`,
/// `ipn/ipnlocal/tailnet-lock.go:898-975`).
pub(crate) async fn tka_modify_run(
    config: &ts_control::Config,
    keys: &ts_keys::NodeState,
    synced: &SyncedTka,
    add_keys: Vec<ts_tka::AumKey>,
    remove_key_ids: Vec<Vec<u8>>,
) -> Result<(), TkaWriteError> {
    let aums = build_modify_aums(
        synced,
        &keys.network_lock_keys.private,
        add_keys,
        remove_key_ids,
    )?;
    let Some(last_aum) = aums.last() else {
        return Ok(());
    };
    let last_head = last_aum.hash();

    let send_req = TkaSyncSendRequest {
        version: Default::default(),
        node_key: keys.node_keys.public,
        head: synced.authority.head().to_base32(),
        missing_aums: aums.iter().map(Aum::serialize).collect(),
        interactive: true,
    };
    let resp = tka_sync_send(
        &config.server_url,
        keys,
        send_req,
        config.allow_http_key_fetch,
    )
    .await?;

    let control_head = AumHash::from_base32(&resp.head).ok_or(TkaWriteError::Tka(
        ts_tka::TkaError::Decode("bad base32 head"),
    ))?;
    if control_head != last_head {
        return Err(TkaWriteError::HeadMismatch);
    }
    Ok(())
}

/// Verify every signature returned by `/machine/tka/affected-sigs` against `authority` and
/// `key_id` (Go `LocalBackend.TailnetLockAffectedSigs`, `ipn/ipnlocal/tailnet-lock.go:1093-1114`).
pub(crate) fn verify_affected_sigs(
    authority: &Authority,
    key_id: &[u8],
    raw_sigs: &[Vec<u8>],
) -> Result<(), TkaWriteError> {
    for (i, sig_bytes) in raw_sigs.iter().enumerate() {
        let sig = ts_tka::decode_node_key_signature(sig_bytes)?;
        let sig_key_id = sig.unverified_authorizing_key_id()?;
        if sig_key_id != key_id {
            return Err(TkaWriteError::InvalidInput(format!(
                "signature {i} has authorizing key id that does not match requested key"
            )));
        }
        let node_key = sig.node_public_key()?;
        authority.node_key_authorized(&node_key, sig_bytes)?;
    }
    Ok(())
}

/// Result type for [`tka_affected_sigs_run`] (keeps the actor handler signature below clippy's
/// type-complexity limit).
pub(crate) type TkaAffectedSigsResult = Result<Vec<Vec<u8>>, TkaWriteError>;

/// Query control for all signatures affected by removing `key_id`, then re-acquire the latest
/// verified authority from `authority_rx` and verify every returned signature against it (Go
/// `LocalBackend.TailnetLockAffectedSigs`, `ipn/ipnlocal/tailnet-lock.go:1063-1117`).
pub(crate) async fn tka_affected_sigs_run(
    config: &ts_control::Config,
    keys: &ts_keys::NodeState,
    authority_rx: tokio::sync::watch::Receiver<Option<Arc<Authority>>>,
    key_id: Vec<u8>,
) -> TkaAffectedSigsResult {
    let req = ts_control::TkaSignaturesUsingKeyRequest {
        version: Default::default(),
        node_key: keys.node_keys.public,
        key_id: key_id.clone(),
    };
    tka_affected_sigs_via(authority_rx, &key_id, || {
        ts_control::tka_affected_sigs(&config.server_url, keys, req, config.allow_http_key_fetch)
    })
    .await
}

/// Drive `affected-sigs` over an injected RPC closure, re-reading `authority_rx` after the await
/// so revocation or disablement occurring during the RPC is never bypassed (Go
/// `ipn/ipnlocal/tailnet-lock.go:1080-1114`).
pub(crate) async fn tka_affected_sigs_via<F, Fut>(
    authority_rx: tokio::sync::watch::Receiver<Option<Arc<Authority>>>,
    key_id: &[u8],
    fetch: F,
) -> TkaAffectedSigsResult
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<ts_control::TkaSignaturesUsingKeyResponse, TkaSyncError>>,
{
    if authority_rx.borrow().is_none() {
        return Err(TkaWriteError::NotActive);
    }
    let resp = fetch().await?;
    let latest = authority_rx
        .borrow()
        .clone()
        .ok_or(TkaWriteError::NotActive)?;
    verify_affected_sigs(&latest, key_id, &resp.signatures)?;
    Ok(resp.signatures)
}

/// Sign `node_key` with optional `rotation_pubkey` and submit to `/machine/tka/sign` (Go
/// `LocalBackend.TailnetLockSign`, `ipn/ipnlocal/tailnet-lock.go:844-890`).
pub(crate) async fn tka_sign_with_rotation_run(
    config: &ts_control::Config,
    keys: &ts_keys::NodeState,
    authority: &Authority,
    node_key: [u8; 32],
    rotation_pubkey: Vec<u8>,
) -> Result<(), TkaWriteError> {
    if !matches!(rotation_pubkey.len(), 0 | 32) {
        return Err(TkaWriteError::InvalidInput(
            "the rotation key must be a 32-byte Ed25519 public key".into(),
        ));
    }
    let nl_priv = keys.network_lock_keys.private.signing_key();
    if !authority.key_trusted(&nl_priv.verifying_key().to_bytes()) {
        return Err(TkaWriteError::NotTrusted);
    }
    let nks =
        ts_tka::NodeKeySignature::sign_direct_with_rotation(&node_key, &rotation_pubkey, &nl_priv);
    let req = ts_control::TkaSubmitSignatureRequest {
        version: Default::default(),
        node_key: keys.node_keys.public,
        signature: nks.serialize(),
    };
    ts_control::tka_submit_signature(&config.server_url, keys, req, config.allow_http_key_fetch)
        .await?;
    Ok(())
}

/// Wrap `preauth_key` with a fresh ephemeral Ed25519 credential key authorized by `tka_key` (Go
/// `LocalBackend.TailnetLockWrapPreauthKey`, `ipn/ipnlocal/tailnet-lock.go:1234-1258`).
pub(crate) fn tka_wrap_preauth_key_local(
    preauth_key: &str,
    tka_key: &ts_keys::NetworkLockPrivateKey,
) -> String {
    let credential_key = ts_keys::NetworkLockPrivateKey::random();
    ts_tka::encode_wrapped_authkey(
        preauth_key,
        &tka_key.signing_key(),
        &credential_key.signing_key(),
    )
}

/// Build the `AumKey` entry and Go metadata for a wrapped pre-auth key (Go
/// `cmd/tailscale/cli/tailnet-lock.go:767-786`).
pub(crate) fn build_auth_key_tka_key(
    preauth_key: &str,
    public_bytes: [u8; 32],
    wrapper_stable_id: Option<&str>,
    now_unix: i64,
) -> ts_tka::AumKey {
    let mut meta = vec![
        ("purpose".to_string(), "pre-auth key".to_string()),
        (
            "wrapper_stableid".to_string(),
            wrapper_stable_id.unwrap_or_default().to_string(),
        ),
        ("wrapper_createtime".to_string(), now_unix.to_string()),
    ];
    if let Some(rest) = preauth_key.strip_prefix("tskey-auth-")
        && let Some((stable_id, _)) = rest.split_once('-')
        && !stable_id.is_empty()
    {
        meta.push(("authkey_stableid".to_string(), stable_id.to_string()));
    }
    ts_tka::AumKey {
        kind: ts_tka::KeyKind::Ed25519,
        votes: 1,
        public: public_bytes.to_vec(),
        meta,
    }
}

/// Wrap `preauth_key` with a fresh ephemeral TKA key and add that key to the authority (Go
/// `cmd/tailscale/cli/tailnet-lock.go:747-798`, `tailscale lock sign <auth-key>`).
pub(crate) async fn tka_sign_auth_key_run(
    config: &ts_control::Config,
    keys: &ts_keys::NodeState,
    synced: &SyncedTka,
    preauth_key: String,
    wrapper_stable_id: Option<String>,
) -> Result<String, TkaWriteError> {
    if preauth_key.contains("--TL") {
        return Err(TkaWriteError::AlreadyWrapped);
    }
    let ephemeral_tka_key = ts_keys::NetworkLockPrivateKey::random();

    let now_unix = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let aum_key = build_auth_key_tka_key(
        &preauth_key,
        ephemeral_tka_key.public_key().to_bytes(),
        wrapper_stable_id.as_deref(),
        now_unix,
    );

    let wrapped = tka_wrap_preauth_key_local(&preauth_key, &ephemeral_tka_key);
    tka_modify_run(config, keys, synced, vec![aum_key], Vec::new()).await?;
    Ok(wrapped)
}

/// Generate and sign a retroactive-revocation recovery AUM (Go
/// `LocalBackend.TailnetLockGenerateRecoveryAUM`, `ipn/ipnlocal/tailnet-lock.go:1129-1155`).
pub(crate) fn generate_recovery_aum_local(
    synced: &SyncedTka,
    nl_priv: &ts_keys::NetworkLockPrivateKey,
    remove_key_ids: &[Vec<u8>],
    fork_from: Option<AumHash>,
) -> Result<Vec<u8>, TkaWriteError> {
    let our_key = nl_priv.public_key().to_bytes();
    let mut aum = synced.authority.make_retroactive_revocation(
        &synced.store,
        synced.oldest,
        remove_key_ids,
        &our_key,
        fork_from,
    )?;
    aum.sign(&nl_priv.signing_key());
    Ok(aum.serialize())
}

/// Co-sign an existing recovery AUM with this node's network-lock key (Go
/// `LocalBackend.TailnetLockCosignRecoveryAUM`, `ipn/ipnlocal/tailnet-lock.go:1167-1194`).
pub(crate) fn cosign_recovery_aum_local(
    nl_priv: &ts_keys::NetworkLockPrivateKey,
    recovery_aum: &[u8],
) -> Result<Vec<u8>, TkaWriteError> {
    let mut aum = Aum::from_cbor(recovery_aum)?;
    let our_key = nl_priv.public_key().to_bytes();
    if aum
        .signatures
        .iter()
        .any(|sig| sig.key_id.as_slice() == our_key.as_slice())
    {
        return Err(TkaWriteError::AlreadySigned);
    }
    aum.sign(&nl_priv.signing_key());
    Ok(aum.serialize())
}

/// Submit a co-signed recovery AUM to control via `/machine/tka/sync/send` with
/// `interactive: false` (Go `LocalBackend.TailnetLockSubmitRecoveryAUM`,
/// `ipn/ipnlocal/tailnet-lock.go:1201-1219`).
pub(crate) async fn submit_recovery_aum_run(
    config: &ts_control::Config,
    keys: &ts_keys::NodeState,
    recovery_aum: &[u8],
) -> Result<(), TkaWriteError> {
    let aum = Aum::from_cbor(recovery_aum)?;
    let send_req = TkaSyncSendRequest {
        version: Default::default(),
        node_key: keys.node_keys.public,
        head: aum.hash().to_base32(),
        missing_aums: vec![aum.serialize()],
        interactive: false,
    };
    tka_sync_send(
        &config.server_url,
        keys,
        send_req,
        config.allow_http_key_fetch,
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_offer_roundtrips_base32() {
        // A head + two ancestors as base32 (no-pad) of 32-byte hashes parse back to those hashes.
        let h0 = AumHash([0x11; 32]);
        let h1 = AumHash([0x22; 32]);
        let h2 = AumHash([0x33; 32]);
        let offer = parse_offer(&h0.to_base32(), &[h1.to_base32(), h2.to_base32()]).expect("parse");
        assert_eq!(offer.head, h0);
        assert_eq!(offer.ancestors, vec![h1, h2]);
    }

    #[test]
    fn parse_offer_rejects_bad_base32() {
        // A non-base32 / wrong-length head fails closed (not a panic).
        assert!(parse_offer("not valid base32!", &[]).is_err());
        // A good head but a bad ancestor also fails.
        let good = AumHash([1u8; 32]).to_base32();
        assert!(parse_offer(&good, &["@@@@".to_string()]).is_err());
    }

    #[test]
    fn decode_aums_roundtrips_and_rejects_garbage() {
        // A valid AUM serializes → decode_aums reconstructs it; a garbage blob in the batch rejects
        // the whole batch (fail-closed, never partial trust).
        let aum = Aum {
            message_kind: ts_tka::AumKind::NoOp,
            prev_aum_hash: None,
            key: None,
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        let good = aum.serialize();
        let decoded = decode_aums(std::slice::from_ref(&good)).expect("decode");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].hash(), aum.hash());
        // One garbage blob alongside a good one → the whole batch errors.
        assert!(decode_aums(&[good, vec![0xff, 0x00, 0x13]]).is_err());
    }

    /// The disablement check (Go `tkaApplyDisablementLocked`): only a secret whose disablement
    /// value the chain recorded turns the lock off. A wrong secret, an empty one, and the value in
    /// place of the secret are refused, so control cannot turn a verified lock off without it.
    #[test]
    fn only_a_secret_the_chain_recorded_disables_it() {
        let secret = b"the disablement secret";
        let mut genesis = Aum::new_genesis_checkpoint(
            vec![test_aum_key(7, 1)],
            vec![ts_tka::disablement_value(secret).to_vec()],
        )
        .expect("a genesis checkpoint");
        genesis.sign(&ed25519_dalek::SigningKey::from_bytes(&[7; 32]));
        let oldest = genesis.hash();
        let blob = encode_chain(&MemAumStore::from_aums([genesis]), oldest).expect("encode");
        let chain = synced_from_encoded_chain(&blob).expect("the chain verifies");

        assert!(
            verify_disablement(&chain, secret).is_ok(),
            "the secret disables"
        );
        for refused in [
            &b"another secret"[..],
            &b""[..],
            &ts_tka::disablement_value(secret)[..],
        ] {
            assert!(
                matches!(
                    verify_disablement(&chain, refused),
                    Err(TkaSyncDriverError::DisablementRefused)
                ),
                "{refused:?} is refused"
            );
        }
    }

    // ---- tka_log_entries (PR-A) ----------------------------------------------------------------

    /// A test [`AumKey`](ts_tka::AumKey) from a seed byte (deterministic public key + given votes).
    fn test_aum_key(seed: u8, votes: u32) -> ts_tka::AumKey {
        use ed25519_dalek::SigningKey;
        ts_tka::AumKey {
            kind: ts_tka::KeyKind::Ed25519,
            votes,
            public: SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes()
                .to_vec(),
            meta: Vec::new(),
        }
    }

    /// A genesis `Checkpoint` AUM trusting `key` (no parent). Mirrors the on-wire genesis a node
    /// syncs; built directly (not via `new_genesis_checkpoint`) so the test stays a pure
    /// ordering/mapping check independent of disablement-value construction.
    fn genesis_checkpoint(key: ts_tka::AumKey) -> Aum {
        Aum {
            message_kind: ts_tka::AumKind::Checkpoint,
            prev_aum_hash: None,
            key: None,
            key_id: Vec::new(),
            state: Some(ts_tka::AumState {
                last_aum_hash: None,
                disablement_values: Some(vec![vec![0x11; 32]]),
                keys: Some(vec![key]),
                state_id1: 0,
                state_id2: 0,
            }),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        }
    }

    /// An `AddKey` child of `parent` adding `key`.
    fn add_key_child(parent: &Aum, key: ts_tka::AumKey) -> Aum {
        Aum {
            message_kind: ts_tka::AumKind::AddKey,
            prev_aum_hash: Some(parent.hash()),
            key: Some(key),
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        }
    }

    /// `tka_log_entries` returns the chain **head-first** (Go `NetworkLockLog` walks head→genesis,
    /// the opposite of the store's genesis→head order), with the correct `change` strings, an
    /// `aum_hash` matching `Aum::hash`, and a `raw` that round-trips through the AUM decoder.
    #[test]
    fn tka_log_entries_head_first_with_fields() {
        let g = genesis_checkpoint(test_aum_key(1, 1));
        let a1 = add_key_child(&g, test_aum_key(2, 1));
        let a2 = add_key_child(&a1, test_aum_key(3, 1));
        // Insert in a scrambled order to prove ordering is by chain links, not insert order.
        let mut store = MemAumStore::new();
        store.insert(a1.clone());
        store.insert(a2.clone());
        store.insert(g.clone());

        let log = tka_log_entries(&store, g.hash(), 100);

        // (a) head-first: newest (a2) → genesis (g).
        let got_hashes: Vec<[u8; 32]> = log.iter().map(|e| e.aum_hash).collect();
        assert_eq!(
            got_hashes,
            vec![a2.hash().0, a1.hash().0, g.hash().0],
            "log must be head-first (a2, a1, genesis)"
        );
        // (b) change strings.
        let changes: Vec<&str> = log.iter().map(|e| e.change.as_str()).collect();
        assert_eq!(changes, vec!["add-key", "add-key", "checkpoint"]);
        // (c) aum_hash == Aum::hash().0 (re-checked against the genesis explicitly).
        assert_eq!(log[2].aum_hash, g.hash().0);
        // (d) raw round-trips through the AUM decoder back to the same AUM.
        for (entry, aum) in log.iter().zip([&a2, &a1, &g]) {
            let decoded = Aum::from_cbor(&entry.raw).expect("raw is canonical AUM CBOR");
            assert_eq!(&decoded, aum, "raw must decode back to the source AUM");
        }
    }

    /// `limit` truncates from the head (the most recent `limit` entries).
    #[test]
    fn tka_log_entries_limit_truncates_from_head() {
        let g = genesis_checkpoint(test_aum_key(1, 1));
        let a1 = add_key_child(&g, test_aum_key(2, 1));
        let a2 = add_key_child(&a1, test_aum_key(3, 1));
        let store = MemAumStore::from_aums([g.clone(), a1.clone(), a2.clone()]);

        let log = tka_log_entries(&store, g.hash(), 2);
        assert_eq!(log.len(), 2, "limit caps the row count");
        assert_eq!(
            log.iter().map(|e| e.aum_hash).collect::<Vec<_>>(),
            vec![a2.hash().0, a1.hash().0],
            "limit keeps the newest entries (head-first)"
        );
        // limit 0 → empty.
        assert!(tka_log_entries(&store, g.hash(), 0).is_empty());
    }

    /// `signer_key_ids` is the `key_id` of each [`AumSignature`](ts_tka::AumSignature) on the AUM,
    /// in order — what a daemon renders without re-decoding `raw`.
    #[test]
    fn tka_log_entries_extracts_signer_key_ids() {
        use ed25519_dalek::SigningKey;
        let mut g = genesis_checkpoint(test_aum_key(1, 1));
        // Sign the genesis with the key it seeds (exactly what `Aum::sign` records: key_id = the
        // signer's verifying-key bytes).
        let sk = SigningKey::from_bytes(&[1u8; 32]);
        g.sign(&sk);
        let signer_id = sk.verifying_key().to_bytes().to_vec();
        let store = MemAumStore::from_aums([g.clone()]);

        let log = tka_log_entries(&store, g.hash(), 100);
        assert_eq!(log.len(), 1);
        assert_eq!(
            log[0].signer_key_ids,
            vec![signer_id],
            "signer_key_ids carries each signature's key_id"
        );
        // An unsigned AUM yields no signer ids.
        let unsigned = genesis_checkpoint(test_aum_key(2, 1));
        let store2 = MemAumStore::from_aums([unsigned.clone()]);
        assert!(
            tka_log_entries(&store2, unsigned.hash(), 100)[0]
                .signer_key_ids
                .is_empty()
        );
    }

    /// An empty / unwalkable store yields an empty log (mirrors the no-lock-synced case the actor
    /// short-circuits before ever calling this): a missing genesis is an empty history, never an
    /// error.
    #[test]
    fn tka_log_entries_unwalkable_store_is_empty() {
        // Empty store: any `oldest` is absent → BadChain inside, mapped to an empty Vec.
        let empty = MemAumStore::new();
        assert!(tka_log_entries(&empty, AumHash([0u8; 32]), 100).is_empty());
        // Non-empty store but `oldest` not present → still empty (not a panic / error).
        let g = genesis_checkpoint(test_aum_key(1, 1));
        let store = MemAumStore::from_aums([g]);
        assert!(tka_log_entries(&store, AumHash([0xEE; 32]), 100).is_empty());
    }
}

#[cfg(test)]
mod chain_blob_tests {
    //! The cold-start persistence of the synced chain: what `encode_chain` writes beside the cached
    //! netmap is what `authority_from_encoded_chain` hands the replay, and nothing else gets through.

    use ed25519_dalek::SigningKey;

    use super::*;

    /// A one-AUM chain: a genesis checkpoint trusting `signer`, signed by it — the shape a node holds
    /// after bootstrapping from control.
    fn signed_genesis(signer: &SigningKey) -> Aum {
        let key = ts_tka::AumKey {
            kind: ts_tka::KeyKind::Ed25519,
            votes: 1,
            public: signer.verifying_key().to_bytes().to_vec(),
            meta: Vec::new(),
        };
        let mut genesis = Aum::new_genesis_checkpoint(vec![key], vec![vec![0x11; 32]])
            .expect("a well-formed genesis checkpoint");
        genesis.sign(signer);
        genesis
    }

    /// The round trip: a synced store encodes, and decodes back to an Authority at the same head as
    /// the one the sync produced — which is what makes the cold-start replay able to vouch for the
    /// peers cached under that head.
    #[test]
    fn a_synced_chain_round_trips_to_the_same_authority() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let genesis = signed_genesis(&signer);
        let oldest = genesis.hash();
        let store = MemAumStore::from_aums([genesis]);
        let synced = rebuild_authority(&store, oldest).expect("the sync's own authority");

        let blob = encode_chain(&store, oldest).expect("a walkable chain encodes");
        let loaded = authority_from_encoded_chain(&blob).expect("the blob decodes and verifies");

        assert!(
            loaded.head_matches(&synced.head()),
            "the persisted chain must reload at the head the sync reached"
        );
        assert_eq!(
            loaded.state().keys,
            synced.state().keys,
            "and with the same trusted keys, or it would authorize different peers"
        );
    }

    /// Every way the blob can fail to be a chain this node may enforce with is an error — never a
    /// half-trusted authority. The replay turns each of these into "withhold the cached peers".
    #[test]
    fn a_blob_that_is_not_a_verified_chain_is_refused() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let genesis = signed_genesis(&signer);
        let oldest = genesis.hash();
        let store = MemAumStore::from_aums([genesis.clone()]);
        let blob = encode_chain(&store, oldest).expect("encode");

        // Not this format at all (an empty file, or something else that landed at the path).
        assert!(authority_from_encoded_chain(b"").is_err());
        assert!(authority_from_encoded_chain(b"netmap json, not a chain").is_err());
        // The right magic, no AUMs: an empty chain verifies nothing.
        assert!(authority_from_encoded_chain(b"ts-tka-chain-v1").is_err());
        // The right magic, a line that is not base64.
        assert!(authority_from_encoded_chain(b"ts-tka-chain-v1\n!!!not base64!!!").is_err());
        // A different version of this format is not this format.
        let bumped = String::from_utf8(blob.clone())
            .expect("utf-8")
            .replace("ts-tka-chain-v1", "ts-tka-chain-v2");
        assert!(authority_from_encoded_chain(bumped.as_bytes()).is_err());

        // An unsigned genesis — the chain a local attacker would offer to introduce their own trusted
        // key — does not verify, so it yields no authority at all.
        let mut forged = genesis;
        forged.signatures.clear();
        let forged_store = MemAumStore::from_aums([forged.clone()]);
        let forged_blob = encode_chain(&forged_store, forged.hash()).expect("encode");
        assert!(
            authority_from_encoded_chain(&forged_blob).is_err(),
            "the chain is re-verified from genesis on load; an unsigned one must not become an \
             authority"
        );
    }
}

/// A control stub for the sync's three endpoints ([`TkaControl`]).
#[cfg(test)]
pub(crate) mod test_control {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    type Answer<T> = Box<dyn Fn() -> Result<T, TkaSyncError> + Send + Sync>;

    /// Answers the bootstrap and the offer as its fields say, and every send with an empty `200`.
    pub(crate) struct StubControl {
        pub(crate) bootstrap: Answer<TkaBootstrapResponse>,
        pub(crate) offer: Answer<TkaSyncOfferResponse>,
        /// How many offers were asked for.
        pub(crate) offers: AtomicUsize,
        /// Every send request, in order.
        pub(crate) sent: std::sync::Mutex<Vec<TkaSyncSendRequest>>,
    }

    impl StubControl {
        /// Bootstraps `genesis`, then fails the offer round trip.
        pub(crate) fn offer_fails_after(genesis: &Aum) -> Self {
            Self::offer_answers_after(genesis, || Err(TkaSyncError::NetworkError))
        }

        /// Bootstraps `genesis`, then answers the offer with `offer`.
        pub(crate) fn offer_answers_after(
            genesis: &Aum,
            offer: impl Fn() -> Result<TkaSyncOfferResponse, TkaSyncError> + Send + Sync + 'static,
        ) -> Self {
            let genesis_aum = genesis.serialize();
            Self {
                bootstrap: Box::new(move || {
                    Ok(TkaBootstrapResponse {
                        genesis_aum: genesis_aum.clone(),
                        ..Default::default()
                    })
                }),
                offer: Box::new(offer),
                offers: AtomicUsize::new(0),
                sent: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl TkaControl for StubControl {
        fn bootstrap(
            &self,
            _head: String,
        ) -> impl Future<Output = Result<TkaBootstrapResponse, TkaSyncError>> + Send {
            std::future::ready((self.bootstrap)())
        }

        fn offer(
            &self,
            _offer: TkaSyncOfferRequest,
        ) -> impl Future<Output = Result<TkaSyncOfferResponse, TkaSyncError>> + Send {
            self.offers.fetch_add(1, Ordering::SeqCst);
            std::future::ready((self.offer)())
        }

        fn send(
            &self,
            send: TkaSyncSendRequest,
        ) -> impl Future<Output = Result<TkaSyncSendResponse, TkaSyncError>> + Send {
            self.sent.lock().expect("sent lock").push(send);
            std::future::ready(Ok(TkaSyncSendResponse::default()))
        }
    }
}

#[cfg(test)]
mod first_sync_tests {
    //! GeiserX #781: a first sync whose bootstrap verifies keeps the genesis chain when a later
    //! step fails, as Go's `b.tka` does (`ipn/ipnlocal/tailnet-lock.go:578`, then `:423-426`).

    use std::sync::atomic::Ordering;

    use ed25519_dalek::SigningKey;

    use super::{test_control::StubControl, *};

    /// A genesis checkpoint trusting `signer`, signed by it.
    fn signed_genesis(signer: &SigningKey) -> Aum {
        let key = ts_tka::AumKey {
            kind: ts_tka::KeyKind::Ed25519,
            votes: 1,
            public: signer.verifying_key().to_bytes().to_vec(),
            meta: Vec::new(),
        };
        let mut genesis = Aum::new_genesis_checkpoint(vec![key], vec![vec![0x11; 32]])
            .expect("a genesis checkpoint");
        genesis.sign(signer);
        genesis
    }

    fn node_key() -> ts_keys::NodePublicKey {
        ts_keys::NodePrivateKey::random().public_key()
    }

    /// The genesis chain a sync returned: its head is the genesis, it walks from it, and it
    /// authorizes the node key its key signed and no other.
    fn assert_genesis_chain(synced: &SyncedTka, genesis: &Aum, signer: &SigningKey) {
        assert_eq!(synced.oldest, genesis.hash());
        assert!(
            synced.authority.head_matches(&genesis.hash()),
            "the chain is at the genesis"
        );
        assert!(
            encode_chain(&synced.store, synced.oldest).is_some(),
            "the store holds a chain to commit"
        );
        let signed = [9u8; 32];
        let signature = ts_tka::NodeKeySignature::sign_direct(&signed, signer).serialize();
        assert!(
            synced
                .authority
                .node_key_authorized(&signed, &signature)
                .is_ok()
        );
        let other = SigningKey::from_bytes(&[8u8; 32]);
        let forged = ts_tka::NodeKeySignature::sign_direct(&signed, &other).serialize();
        assert!(
            synced
                .authority
                .node_key_authorized(&signed, &forged)
                .is_err()
        );
    }

    /// A panic after the bootstrap leaves the same chain in force as an offer that fails, so a peer
    /// without a valid signature gets no more access.
    #[tokio::test]
    async fn a_panic_after_the_bootstrap_keeps_the_genesis_chain() {
        let signer = SigningKey::from_bytes(&[1; 32]);
        let genesis = signed_genesis(&signer);
        let control = StubControl::offer_answers_after(&genesis, || {
            panic!("a panic in the sync, on purpose")
        });
        let synced = sync_tka_with(&control, node_key(), &[], None).await;
        let synced = synced.unwrap().expect("the genesis chain");
        assert_genesis_chain(&synced, &genesis, &signer);
    }

    /// The bootstrap verifies and the offer round trip fails: the genesis chain is returned, so the
    /// store commits it and it filters the held maps. Before, the sync returned the offer's error
    /// and no chain was in force.
    #[tokio::test]
    async fn a_failed_offer_after_the_bootstrap_keeps_the_genesis_chain() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let genesis = signed_genesis(&signer);
        let control = StubControl::offer_fails_after(&genesis);

        let synced = sync_tka_with(&control, node_key(), &[], None)
            .await
            .expect("the bootstrap verified")
            .expect("control returned a genesis");

        assert_eq!(control.offers.load(Ordering::SeqCst), 1, "the offer ran");
        assert_genesis_chain(&synced, &genesis, &signer);
    }

    /// The bootstrap verifies and control's AUMs do not: one that does not decode, and an `AddKey`
    /// no trusted key signed. The genesis chain is returned without them, as Go's `Inform` failure
    /// leaves `b.tka` at the genesis.
    #[tokio::test]
    async fn aums_that_do_not_verify_after_the_bootstrap_keep_the_genesis_chain() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let genesis = signed_genesis(&signer);
        let unsigned = Aum {
            message_kind: ts_tka::AumKind::AddKey,
            prev_aum_hash: Some(genesis.hash()),
            key: Some(ts_tka::AumKey {
                kind: ts_tka::KeyKind::Ed25519,
                votes: 1,
                public: SigningKey::from_bytes(&[8u8; 32])
                    .verifying_key()
                    .to_bytes()
                    .to_vec(),
                meta: Vec::new(),
            }),
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        for missing in [unsigned.serialize(), vec![0xff, 0x00, 0x13]] {
            let head = unsigned.hash().to_base32();
            let ancestors = vec![genesis.hash().to_base32()];
            let control = StubControl::offer_answers_after(&genesis, move || {
                Ok(TkaSyncOfferResponse {
                    head: head.clone(),
                    ancestors: ancestors.clone(),
                    missing_aums: vec![missing.clone()],
                })
            });

            let synced = sync_tka_with(&control, node_key(), &[], None)
                .await
                .expect("the bootstrap verified")
                .expect("control returned a genesis");

            assert_genesis_chain(&synced, &genesis, &signer);
            assert!(
                synced
                    .store
                    .linear_chain_from(synced.oldest)
                    .is_ok_and(|chain| chain.len() == 1),
                "control's AUMs are not in the chain"
            );
        }
    }

    /// With a chain held, a failed sync is still an error: the held chain stays, as Go returns
    /// `tkaSyncLocked`'s error with `b.tka` unchanged. A bootstrap that fails or returns no genesis
    /// commits nothing, as Go's `b.tka` stays nil (`tailnet-lock.go:391-401`).
    #[tokio::test]
    async fn a_held_chain_or_a_failed_bootstrap_commits_nothing() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let genesis = signed_genesis(&signer);
        let control = StubControl::offer_fails_after(&genesis);
        let held = sync_tka_with(&control, node_key(), &[], None)
            .await
            .expect("the bootstrap verified")
            .expect("control returned a genesis");
        assert!(matches!(
            sync_tka_with(&control, node_key(), &[], Some(held)).await,
            Err(TkaSyncDriverError::Rpc(TkaSyncError::NetworkError))
        ));

        let mut unreachable = StubControl::offer_fails_after(&genesis);
        unreachable.bootstrap = Box::new(|| Err(TkaSyncError::NetworkError));
        assert!(matches!(
            sync_tka_with(&unreachable, node_key(), &[], None).await,
            Err(TkaSyncDriverError::Rpc(TkaSyncError::NetworkError))
        ));
        assert_eq!(unreachable.offers.load(Ordering::SeqCst), 0);

        let mut no_lock = StubControl::offer_fails_after(&genesis);
        no_lock.bootstrap = Box::new(|| Ok(TkaBootstrapResponse::default()));
        assert!(matches!(
            sync_tka_with(&no_lock, node_key(), &[], None).await,
            Ok(None)
        ));
        assert_eq!(no_lock.offers.load(Ordering::SeqCst), 0);
    }

    /// An `AddKey` child of `parent`, signed by `signer`.
    fn signed_child(parent: &Aum, signer: &SigningKey, key: ts_tka::AumKey) -> Aum {
        let mut aum = Aum {
            message_kind: ts_tka::AumKind::AddKey,
            prev_aum_hash: Some(parent.hash()),
            key: Some(key),
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        aum.sign(signer);
        aum
    }

    fn aum_key(seed: u8) -> ts_tka::AumKey {
        ts_tka::AumKey {
            kind: ts_tka::KeyKind::Ed25519,
            votes: 1,
            public: SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes()
                .to_vec(),
            meta: Vec::new(),
        }
    }

    /// Go `Bootstrap` takes only a checkpoint that carries its state ("bootstrap AUMs must be
    /// checkpoint messages", `tka/tka.go:545-550`; `TestBootstrapWithInvalidAUMs`,
    /// `tka/tka_test.go:386-418`). A self-signed `AddKey` genesis used to start a lock here that no
    /// Go node holds and that no disablement secret can turn off.
    #[tokio::test]
    async fn only_a_checkpoint_bootstraps_a_lock() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let mut add_key = Aum {
            message_kind: ts_tka::AumKind::AddKey,
            prev_aum_hash: None,
            key: Some(aum_key(7)),
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        add_key.sign(&signer);
        let mut no_op = add_key.clone();
        no_op.message_kind = ts_tka::AumKind::NoOp;
        no_op.key = None;
        let mut no_state = no_op.clone();
        no_state.message_kind = ts_tka::AumKind::Checkpoint;
        let mut empty_state = no_state.clone();
        empty_state.state = Some(ts_tka::AumState::default());

        for (name, genesis) in [
            ("self-signed add-key", add_key),
            ("invalid-message-kind", no_op),
            ("missing-state", no_state),
            ("no-disablement-secret", empty_state),
        ] {
            let control = StubControl::offer_fails_after(&genesis);
            assert!(
                matches!(
                    sync_tka_with(&control, node_key(), &[], None).await,
                    Err(TkaSyncDriverError::Chain(_))
                ),
                "{name}: not a bootstrap"
            );
            assert_eq!(control.offers.load(Ordering::SeqCst), 0, "{name}");
        }
    }

    /// Go `Bootstrap` also takes "a later checkpoint AUM" (`tka/tka.go:530-533`), one that names
    /// a parent: it carries the whole state, so the chain starts there.
    #[tokio::test]
    async fn a_later_checkpoint_bootstraps_a_lock() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let mut later = signed_genesis(&signer);
        later.prev_aum_hash = Some(AumHash([0x42; 32]));
        later.signatures.clear();
        later.sign(&signer);
        let control = StubControl::offer_fails_after(&later);

        let synced = sync_tka_with(&control, node_key(), &[], None)
            .await
            .expect("a later checkpoint is a bootstrap")
            .expect("control returned one");
        assert_genesis_chain(&synced, &later, &signer);
    }

    /// With control at our head, Go stops after the offer: no `Inform`, no send
    /// (`ipn/ipnlocal/tailnet-lock.go:461-464`).
    #[tokio::test]
    async fn an_up_to_date_sync_sends_nothing() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let genesis = signed_genesis(&signer);
        let head = genesis.hash().to_base32();
        let control = StubControl::offer_answers_after(&genesis, move || {
            Ok(TkaSyncOfferResponse {
                head: head.clone(),
                ancestors: vec![head.clone()],
                missing_aums: Vec::new(),
            })
        });

        let synced = sync_tka_with(&control, node_key(), &[], None)
            .await
            .expect("sync")
            .expect("a lock");
        assert!(synced.authority.head_matches(&genesis.hash()));
        assert_eq!(control.offers.load(Ordering::SeqCst), 1);
        assert!(
            control.sent.lock().expect("sent lock").is_empty(),
            "nothing to send"
        );
    }

    /// Go stops when MissingAUMs finds no common ancestor (tka/sync.go:211-223,
    /// ipn/ipnlocal/tailnet-lock.go:469-472).
    #[tokio::test]
    async fn disjoint_offers_stop_before_send() {
        let genesis = signed_genesis(&SigningKey::from_bytes(&[7; 32]));
        let other = signed_genesis(&SigningKey::from_bytes(&[8; 32]));
        let control = StubControl::offer_answers_after(&genesis, move || {
            Ok(TkaSyncOfferResponse {
                head: other.hash().to_base32(),
                ancestors: vec![other.hash().to_base32()],
                missing_aums: Vec::new(),
            })
        });
        let held = bootstrap(&control, &[])
            .await
            .expect("bootstrap")
            .expect("lock");
        assert!(matches!(
            sync_tka_with(&control, node_key(), &[], Some(held)).await,
            Err(TkaSyncDriverError::Chain(ts_tka::TkaError::BadChain))
        ));
        assert!(control.sent.lock().expect("sent lock").is_empty());
    }

    /// Go works out what control is missing before control's AUMs enter storage, "so we still
    /// submit AUMs to control even if they are not part of the active chain"
    /// (`ipn/ipnlocal/tailnet-lock.go:466-472`). Here our chain and control's fork at the genesis
    /// and control's branch wins: our AUM must still be sent.
    #[tokio::test]
    async fn our_aums_reach_control_even_when_its_branch_wins() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let genesis = signed_genesis(&signer);
        let a = signed_child(&genesis, &signer, aum_key(8));
        let b = signed_child(&genesis, &signer, aum_key(9));
        // Equal weight, neither a RemoveKey: the lower hash wins (Go `pickNextAUM` rule 3).
        let (theirs, ours) = if a.hash().0 < b.hash().0 {
            (a, b)
        } else {
            (b, a)
        };

        let held = synced_from_encoded_chain(
            &encode_chain(
                &MemAumStore::from_aums([genesis.clone(), ours.clone()]),
                genesis.hash(),
            )
            .expect("encode"),
        )
        .expect("our chain verifies");
        assert!(held.authority.head_matches(&ours.hash()));

        let head = theirs.hash().to_base32();
        let ancestors = vec![genesis.hash().to_base32()];
        let missing = theirs.serialize();
        let control = StubControl::offer_answers_after(&genesis, move || {
            Ok(TkaSyncOfferResponse {
                head: head.clone(),
                ancestors: ancestors.clone(),
                missing_aums: vec![missing.clone()],
            })
        });

        let synced = sync_tka_with(&control, node_key(), &[], Some(held))
            .await
            .expect("sync")
            .expect("a lock");
        assert!(
            synced.authority.head_matches(&theirs.hash()),
            "the winning branch is adopted"
        );
        let sent = control.sent.lock().expect("sent lock");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].head, theirs.hash().to_base32());
        assert_eq!(
            sent[0].missing_aums,
            vec![ours.serialize()],
            "our AUM is offered to control"
        );
    }

    /// Build a valid signed chain of `total` AUMs (including genesis) with a checkpoint every
    /// `checkpoint_every` AUMs (Go `tka/builder.go` uses `checkpointEvery = 50`).
    fn build_long_signed_chain(
        signer: &SigningKey,
        total: usize,
        checkpoint_every: usize,
    ) -> Vec<Aum> {
        let key = aum_key(7);
        let genesis = signed_genesis(signer);
        let mut chain = Vec::with_capacity(total);
        chain.push(genesis);
        for i in 1..total {
            let prev = chain.last().expect("non-empty").hash();
            let mut aum = if i % checkpoint_every == 0 {
                Aum {
                    message_kind: ts_tka::AumKind::Checkpoint,
                    prev_aum_hash: Some(prev),
                    key: None,
                    key_id: Vec::new(),
                    state: Some(ts_tka::AumState {
                        last_aum_hash: None,
                        disablement_values: Some(vec![vec![0x11; 32]]),
                        keys: Some(vec![key.clone()]),
                        state_id1: 0,
                        state_id2: 0,
                    }),
                    votes: None,
                    meta: Vec::new(),
                    signatures: Vec::new(),
                }
            } else {
                Aum {
                    message_kind: ts_tka::AumKind::NoOp,
                    prev_aum_hash: Some(prev),
                    key: None,
                    key_id: Vec::new(),
                    state: None,
                    votes: None,
                    meta: Vec::new(),
                    signatures: Vec::new(),
                }
            };
            aum.sign(signer);
            chain.push(aum);
        }
        chain
    }

    /// Regression: a Tailnet Lock chain longer than 2000 AUMs (`MAX_SYNC_ITER`) must keep syncing
    /// across batches as old AUMs compact away (Go `ipn/ipnlocal/tailnet-lock.go:427-433`,
    /// `tka/limits.go:30-34`). Without compaction, `oldest` stays at genesis and `linear_chain_from`
    /// fails permanently once the chain exceeds 2000 AUMs.
    #[tokio::test]
    async fn long_chain_over_2000_aums_keeps_syncing() {
        use std::time::Duration;

        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let chain = build_long_signed_chain(&signer, 2100, 50);
        let genesis = &chain[0];
        let mut now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let step = Duration::from_secs(15 * 24 * 60 * 60); // > 14-day CompactionDefaults.min_age

        // Bootstrap at genesis.
        let boot_control = StubControl::offer_fails_after(genesis);
        let mut synced = sync_tka_at(&boot_control, node_key(), None, now)
            .await
            .expect("bootstrap verifies")
            .expect("lock enabled");

        // Sync in batches of 250 AUMs up to 2100 total AUMs, advancing time past `min_age`
        // between batches so compaction trims older checkpoints as in Go.
        let mut cursor = 1usize;
        while cursor < chain.len() {
            now += step;
            let end = (cursor + 250).min(chain.len());
            let batch: Vec<Vec<u8>> = chain[cursor..end].iter().map(Aum::serialize).collect();
            let head = chain[end - 1].hash().to_base32();
            // Control offers all checkpoints up to `end - 1` plus genesis (matching Go `SyncOffer`).
            let mut ancestors: Vec<String> = chain[1..end]
                .iter()
                .rev()
                .filter(|a| a.message_kind == ts_tka::AumKind::Checkpoint)
                .map(|a| a.hash().to_base32())
                .collect();
            ancestors.push(genesis.hash().to_base32());
            let control = StubControl::offer_answers_after(genesis, move || {
                Ok(TkaSyncOfferResponse {
                    head: head.clone(),
                    ancestors: ancestors.clone(),
                    missing_aums: batch.clone(),
                })
            });
            synced = sync_tka_at(&control, node_key(), Some(synced), now)
                .await
                .unwrap_or_else(|e| panic!("sync failed at chain len {end}: {e}"))
                .expect("lock stays enabled");
            assert!(synced.authority.head_matches(&chain[end - 1].hash()));
            cursor = end;
        }

        assert_ne!(
            synced.oldest,
            genesis.hash(),
            "compaction must advance oldest past genesis"
        );
        assert!(
            synced.store.len() < 400,
            "compacted store must stay bounded, got {}",
            synced.store.len()
        );
        // Persisted chain blob and log entries still work from the compacted checkpoint root.
        let blob = encode_chain(&synced.store, synced.oldest).expect("compacted chain encodes");
        let reloaded =
            synced_from_encoded_chain(&blob).expect("compacted chain verifies on reload");
        assert!(reloaded.authority.head_matches(&chain[2099].hash()));
        assert_eq!(reloaded.oldest, synced.oldest);
        let log = tka_log_entries(&synced.store, synced.oldest, 10);
        assert_eq!(log.len(), 10);
        assert_eq!(log[0].aum_hash, chain[2099].hash().0);
    }

    /// CodeRabbit on #911: when every AUM is too young to compact and the batch would take the
    /// stored chain past `MAX_SYNC_ITER`, the store cannot be written from `oldest`. The sync is
    /// refused before the send, so control is never told a head this node cannot keep.
    #[tokio::test]
    async fn an_unstorable_batch_is_refused_before_the_send() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let chain = build_long_signed_chain(&signer, 2100, 50);
        let genesis = &chain[0];
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        let offer_for = |end: usize| {
            let batch: Vec<Vec<u8>> = chain[1..end].iter().map(Aum::serialize).collect();
            let head = chain[end - 1].hash().to_base32();
            let ancestors = vec![genesis.hash().to_base32()];
            StubControl::offer_answers_after(genesis, move || {
                Ok(TkaSyncOfferResponse {
                    head: head.clone(),
                    ancestors: ancestors.clone(),
                    missing_aums: batch.clone(),
                })
            })
        };
        let boot = StubControl::offer_fails_after(genesis);
        let held = sync_tka_at(&boot, node_key(), None, now)
            .await
            .expect("bootstrap verifies")
            .expect("lock enabled");

        // Inside the walk limit, the batch is stored and sent.
        let control = offer_for(1900);
        let synced = sync_tka_at(&control, node_key(), Some(held.clone()), now)
            .await
            .expect("a storable batch syncs")
            .expect("lock stays enabled");
        assert!(encode_chain(&synced.store, synced.oldest).is_some());
        assert_eq!(control.sent.lock().unwrap().len(), 1);

        // Past it, nothing is sent and the sync fails, so the held chain stays.
        let control = offer_for(2100);
        let refused = sync_tka_at(&control, node_key(), Some(held), now).await;
        assert!(
            matches!(refused, Err(TkaSyncDriverError::Chain(_))),
            "an unstorable batch is refused"
        );
        assert!(
            control.sent.lock().unwrap().is_empty(),
            "control is not told the new head"
        );
    }

    /// Port of Go `TestTKASyncTriggersCompact` (`ipn/ipnlocal/tailnet-lock_test.go:454`):
    /// after syncing new AUMs past checkpoints that are older than 14 days, `sync_tka_at`
    /// compacts the store and advances `oldest` to a later checkpoint.
    #[tokio::test]
    async fn tka_sync_triggers_compaction() {
        use std::time::Duration;

        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let chain = build_long_signed_chain(&signer, 160, 50);
        let genesis = &chain[0];
        let old_now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let later_now = old_now + Duration::from_secs(30 * 24 * 60 * 60);

        // First sync at `old_now` brings in AUMs 0..120 (including checkpoints at 50 and 100).
        let batch1: Vec<Vec<u8>> = chain[1..120].iter().map(Aum::serialize).collect();
        let head1 = chain[119].hash().to_base32();
        let anc1 = vec![
            chain[100].hash().to_base32(),
            chain[50].hash().to_base32(),
            genesis.hash().to_base32(),
        ];
        let control1 = StubControl::offer_answers_after(genesis, move || {
            Ok(TkaSyncOfferResponse {
                head: head1.clone(),
                ancestors: anc1.clone(),
                missing_aums: batch1.clone(),
            })
        });
        let synced = sync_tka_at(&control1, node_key(), None, old_now)
            .await
            .expect("first sync")
            .expect("lock enabled");
        assert_eq!(synced.store.len(), 120, "all AUMs are young at old_now");
        assert_eq!(synced.oldest, genesis.hash());

        // 30 days later, a sync brings in AUMs 120..160 (checkpoint at 150 is young; checkpoint at
        // 100 is 30 days old and >24 hops before head 159 -> compacts to checkpoint 100).
        let batch2: Vec<Vec<u8>> = chain[120..160].iter().map(Aum::serialize).collect();
        let head2 = chain[159].hash().to_base32();
        let anc2 = vec![
            chain[150].hash().to_base32(),
            chain[100].hash().to_base32(),
            chain[50].hash().to_base32(),
            genesis.hash().to_base32(),
        ];
        let control2 = StubControl::offer_answers_after(genesis, move || {
            Ok(TkaSyncOfferResponse {
                head: head2.clone(),
                ancestors: anc2.clone(),
                missing_aums: batch2.clone(),
            })
        });
        let compacted = sync_tka_at(&control2, node_key(), Some(synced), later_now)
            .await
            .expect("second sync")
            .expect("lock enabled");
        assert!(compacted.authority.head_matches(&chain[159].hash()));
        assert_eq!(
            compacted.oldest,
            chain[100].hash(),
            "compaction must advance oldest to checkpoint 100"
        );
        assert_eq!(
            compacted.store.len(),
            60,
            "only AUMs 100..160 should remain after compaction"
        );
    }

    /// Regression (Go `Authority.InformIdempotent`, `tka/tka.go:605-635`): an orphan AUM whose
    /// parent is not in storage or earlier in the batch must be rejected before anything is
    /// stored. Storing it first would leave an orphan in the store and make every later
    /// compaction fail with `BadChain`.
    #[tokio::test]
    async fn sync_rejects_orphan_aum_in_batch() {
        use std::time::Duration;

        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let genesis = signed_genesis(&signer);
        let a1 = signed_child(&genesis, &signer, aum_key(8));
        let mut orphan = Aum {
            message_kind: ts_tka::AumKind::NoOp,
            prev_aum_hash: Some(AumHash([0xAB; 32])),
            key: None,
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        orphan.sign(&signer);

        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let boot_control = StubControl::offer_fails_after(&genesis);
        let held = sync_tka_at(&boot_control, node_key(), None, now)
            .await
            .expect("bootstrap")
            .expect("lock");

        let head = a1.hash().to_base32();
        let ancestors = vec![genesis.hash().to_base32()];
        let batch = vec![a1.serialize(), orphan.serialize()];
        let control = StubControl::offer_answers_after(&genesis, move || {
            Ok(TkaSyncOfferResponse {
                head: head.clone(),
                ancestors: ancestors.clone(),
                missing_aums: batch.clone(),
            })
        });

        let err = sync_tka_at(&control, node_key(), Some(held), now)
            .await
            .err()
            .expect("batch containing an orphan AUM must fail");
        assert!(
            matches!(err, TkaSyncDriverError::Chain(ts_tka::TkaError::BadParent)),
            "expected BadParent for orphan AUM, got {err:?}"
        );
        assert!(
            control.sent.lock().expect("sent lock").is_empty(),
            "failed Inform must not advance to sync/send"
        );
    }

    /// Regression (Go `Authority.InformIdempotent`, `tka/tka.go:605-635`): an unsigned or badly
    /// signed fork AUM alongside a valid active-chain update must reject the whole Inform.
    /// Storing it first would keep a young unsigned fork off an old ancestor, pinning compaction's
    /// oldest anchor back.
    #[tokio::test]
    async fn sync_rejects_badly_signed_fork_aum_in_batch() {
        use std::time::Duration;

        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let wrong_signer = SigningKey::from_bytes(&[99u8; 32]);
        let genesis = signed_genesis(&signer);
        let a1 = signed_child(&genesis, &signer, aum_key(8));
        let a2 = signed_child(&a1, &signer, aum_key(9));

        // 1. Unsigned fork off genesis.
        let unsigned_fork = Aum {
            message_kind: ts_tka::AumKind::NoOp,
            prev_aum_hash: Some(genesis.hash()),
            key: None,
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        // 2. Fork off genesis signed by an untrusted key.
        let mut bad_sig_fork = unsigned_fork.clone();
        bad_sig_fork.sign(&wrong_signer);

        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let boot_control = StubControl::offer_fails_after(&genesis);
        let held = sync_tka_at(&boot_control, node_key(), None, now)
            .await
            .expect("bootstrap")
            .expect("lock");
        // Advance to a1 first.
        let head1 = a1.hash().to_base32();
        let anc1 = vec![genesis.hash().to_base32()];
        let batch1 = vec![a1.serialize()];
        let c1 = StubControl::offer_answers_after(&genesis, move || {
            Ok(TkaSyncOfferResponse {
                head: head1.clone(),
                ancestors: anc1.clone(),
                missing_aums: batch1.clone(),
            })
        });
        let held = sync_tka_at(&c1, node_key(), Some(held), now)
            .await
            .expect("advance to a1")
            .expect("lock");

        for (label, bad_fork, expected) in [
            (
                "unsigned fork",
                unsigned_fork,
                ts_tka::TkaError::UnsignedAum,
            ),
            (
                "untrusted-key fork",
                bad_sig_fork,
                ts_tka::TkaError::UntrustedKey,
            ),
        ] {
            let head = a2.hash().to_base32();
            let anc = vec![genesis.hash().to_base32()];
            let batch = vec![a2.serialize(), bad_fork.serialize()];
            let control = StubControl::offer_answers_after(&genesis, move || {
                Ok(TkaSyncOfferResponse {
                    head: head.clone(),
                    ancestors: anc.clone(),
                    missing_aums: batch.clone(),
                })
            });
            let err = sync_tka_at(&control, node_key(), Some(held.clone()), now)
                .await
                .err()
                .unwrap_or_else(|| panic!("{label} must be rejected"));
            assert!(
                matches!(err, TkaSyncDriverError::Chain(ref e) if *e == expected),
                "{label}: expected {expected:?}, got {err:?}"
            );
        }
    }

    /// Regression (Go `Authority.InformIdempotent`, `tka/tka.go:618-632`): a fork off an earlier
    /// ancestor must be verified against the state AT THAT PARENT, not at HEAD. A key added later
    /// (`k2` in `a1`) is not trusted at `genesis`, and removing the sole key at `genesis` violates
    /// the last-key guard.
    #[tokio::test]
    async fn sync_rejects_fork_violating_parent_state_rules() {
        use std::time::Duration;

        let signer1 = SigningKey::from_bytes(&[7u8; 32]);
        let signer2 = SigningKey::from_bytes(&[8u8; 32]);
        let genesis = signed_genesis(&signer1);
        let a1 = signed_child(&genesis, &signer1, aum_key(8));
        let a2 = signed_child(&a1, &signer1, aum_key(9));

        // Fork off genesis signed by signer2 (only added in a1, NOT trusted at genesis).
        let mut wrong_time_key_fork = Aum {
            message_kind: ts_tka::AumKind::NoOp,
            prev_aum_hash: Some(genesis.hash()),
            key: None,
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        wrong_time_key_fork.sign(&signer2);

        // Fork off genesis trying to remove the sole trusted key (last-key violation at genesis).
        let mut remove_last_key_fork = Aum {
            message_kind: ts_tka::AumKind::RemoveKey,
            prev_aum_hash: Some(genesis.hash()),
            key: None,
            key_id: aum_key(7).id().to_vec(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        remove_last_key_fork.sign(&signer1);

        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let boot_control = StubControl::offer_fails_after(&genesis);
        let held = sync_tka_at(&boot_control, node_key(), None, now)
            .await
            .expect("bootstrap")
            .expect("lock");
        let head1 = a1.hash().to_base32();
        let anc1 = vec![genesis.hash().to_base32()];
        let batch1 = vec![a1.serialize()];
        let c1 = StubControl::offer_answers_after(&genesis, move || {
            Ok(TkaSyncOfferResponse {
                head: head1.clone(),
                ancestors: anc1.clone(),
                missing_aums: batch1.clone(),
            })
        });
        let held = sync_tka_at(&c1, node_key(), Some(held), now)
            .await
            .expect("advance to a1")
            .expect("lock");

        for (label, bad_fork, expected) in [
            (
                "fork signed by key not yet trusted at parent",
                wrong_time_key_fork,
                ts_tka::TkaError::UntrustedKey,
            ),
            (
                "fork removing last trusted key at parent",
                remove_last_key_fork,
                ts_tka::TkaError::BadKeyState,
            ),
        ] {
            let head = a2.hash().to_base32();
            let anc = vec![genesis.hash().to_base32()];
            let batch = vec![a2.serialize(), bad_fork.serialize()];
            let control = StubControl::offer_answers_after(&genesis, move || {
                Ok(TkaSyncOfferResponse {
                    head: head.clone(),
                    ancestors: anc.clone(),
                    missing_aums: batch.clone(),
                })
            });
            let err = sync_tka_at(&control, node_key(), Some(held.clone()), now)
                .await
                .err()
                .unwrap_or_else(|| panic!("{label} must be rejected"));
            assert!(
                matches!(err, TkaSyncDriverError::Chain(ref e) if *e == expected),
                "{label}: expected {expected:?}, got {err:?}"
            );
        }
    }

    /// Go `tkaBootstrapFromGenesisLocked` (`ipn/ipnlocal/tailnet-lock.go:546-557`): a genesis
    /// whose `"{state_id1}:{state_id2}"` is in `disallowed_tka_state_ids` is refused before any
    /// offer RPC runs, while a genesis with a different StateID bootstraps normally.
    #[tokio::test]
    async fn disallowed_state_id_refuses_bootstrap_but_allows_other_lock() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let mut blocked = signed_genesis(&signer);
        blocked.state.as_mut().unwrap().state_id1 = 11;
        blocked.state.as_mut().unwrap().state_id2 = 22;
        blocked.signatures.clear();
        blocked.sign(&signer);

        let disallowed = vec!["11:22".to_string()];
        let control = StubControl::offer_fails_after(&blocked);
        let err = sync_tka_with(&control, node_key(), &disallowed, None)
            .await
            .err()
            .expect("disallowed state ID must be refused");
        assert!(
            matches!(err, TkaSyncDriverError::DisallowedStateId(ref id) if id == "11:22"),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            control.offers.load(Ordering::SeqCst),
            0,
            "must stop before sync/offer"
        );

        let mut allowed = signed_genesis(&signer);
        allowed.state.as_mut().unwrap().state_id1 = 11;
        allowed.state.as_mut().unwrap().state_id2 = 23;
        allowed.signatures.clear();
        allowed.sign(&signer);
        let control_allowed = StubControl::offer_fails_after(&allowed);
        let synced = sync_tka_with(&control_allowed, node_key(), &disallowed, None)
            .await
            .expect("different state ID is allowed")
            .expect("control returned a genesis");
        assert_eq!(synced.authority.state_ids(), (11, 23));
    }

    /// Multi-node `tka_init_with_keys` / `tka_init`: genesis carries multiple trusted keys and
    /// disablement values, and `sign_init_need_signatures` signs every node in `NeedSignatures`
    /// (both direct and with a `RotationPubkey`).
    #[test]
    fn multi_node_init_signs_all_need_signatures_with_rotation() {
        let keys = ts_keys::NodeState::generate();
        let self_nl_pub = keys.network_lock_keys.public.to_bytes();
        let other_sk = SigningKey::from_bytes(&[9u8; 32]);
        let trusted = vec![
            ts_tka::AumKey {
                kind: ts_tka::KeyKind::Ed25519,
                votes: 2,
                public: self_nl_pub.to_vec(),
                meta: Vec::new(),
            },
            ts_tka::AumKey {
                kind: ts_tka::KeyKind::Ed25519,
                votes: 1,
                public: other_sk.verifying_key().to_bytes().to_vec(),
                meta: Vec::new(),
            },
        ];
        let dvals = vec![
            ts_tka::disablement_value(b"secret-1").to_vec(),
            ts_tka::disablement_value(b"secret-2").to_vec(),
        ];

        // Omitting self's NL key is rejected.
        assert!(matches!(
            build_genesis_aum_with(&keys, vec![trusted[1].clone()], dvals.clone()),
            Err(TkaWriteError::InvalidInput(_))
        ));

        let genesis = build_genesis_aum_with(&keys, trusted, dvals).expect("genesis");
        let auth = Authority::from_verified_chain(
            VerifiedAumChain::verify(std::slice::from_ref(&genesis)).unwrap(),
        );
        assert!(auth.valid_disablement(b"secret-1"));
        assert!(auth.valid_disablement(b"secret-2"));

        let rot_sk = SigningKey::from_bytes(&[42u8; 32]);
        let rot_pub = rot_sk.verifying_key().to_bytes().to_vec();
        let n1 = ts_keys::NodePublicKey::from([0x11u8; 32]);
        let n2 = ts_keys::NodePublicKey::from([0x22u8; 32]);
        let need = vec![
            ts_control::TkaSignInfo {
                node_id: 10,
                node_public: n1,
                rotation_pubkey: Vec::new(),
            },
            ts_control::TkaSignInfo {
                node_id: 20,
                node_public: n2,
                rotation_pubkey: rot_pub.clone(),
            },
        ];

        let sigs = sign_init_need_signatures(&need, &keys.network_lock_keys.private);
        assert_eq!(sigs.len(), 2);
        auth.node_key_authorized(&n1.to_bytes(), &sigs["10"])
            .expect("node 10 direct sig verifies");
        auth.node_key_authorized(&n2.to_bytes(), &sigs["20"])
            .expect("node 20 sig with rotation verifies");

        // Node 20 can rotate its key using its rotation key.
        let n2_next = [0x33u8; 32];
        let rotated = ts_tka::resign_nks(&rot_sk, &n2_next, &sigs["20"]).expect("resign");
        auth.node_key_authorized(&n2_next, &rotated)
            .expect("rotated node 20 sig verifies");
    }

    /// A rotation key of another length would make a signature that verifies now and fails when the
    /// node rotates its key. It is refused before anything is signed or sent.
    #[tokio::test]
    async fn a_rotation_key_of_the_wrong_length_is_refused() {
        let genesis = signed_genesis(&SigningKey::from_bytes(&[1u8; 32]));
        let auth = Authority::from_verified_chain(VerifiedAumChain::verify(&[genesis]).unwrap());
        let config = ts_control::Config::default();
        let keys = ts_keys::NodeState::generate();
        for (len, refused) in [(0, false), (31, true), (32, false), (33, true)] {
            let result =
                tka_sign_with_rotation_run(&config, &keys, &auth, [7; 32], vec![1; len]).await;
            // These keys are not trusted, so a good length stops at that check.
            match result {
                Err(TkaWriteError::InvalidInput(_)) => assert!(refused, "{len} bytes"),
                Err(TkaWriteError::NotTrusted) => assert!(!refused, "{len} bytes"),
                other => panic!("{len} bytes: {other:?}"),
            }
        }
    }

    /// `build_modify_aums` enforces local key trust and produces valid AddKey/RemoveKey AUMs.
    #[test]
    fn modify_aums_add_and_remove_verify_via_inform() {
        let sk1 = SigningKey::from_bytes(&[1u8; 32]);
        let nl1 = ts_keys::NetworkLockPrivateKey::from([1u8; 32]);
        let nl_untrusted = ts_keys::NetworkLockPrivateKey::from([99u8; 32]);
        let genesis = signed_genesis(&sk1);
        let oldest = genesis.hash();
        let store = MemAumStore::from_aums([genesis.clone()]);
        let auth = Authority::from_verified_chain(VerifiedAumChain::verify(&[genesis]).unwrap());
        let synced = SyncedTka {
            authority: Arc::new(auth),
            store,
            oldest,
        };

        let k2 = aum_key(2);
        assert_eq!(
            build_modify_aums(&synced, &nl_untrusted, vec![k2.clone()], Vec::new()),
            Err(TkaWriteError::NotTrusted)
        );

        let aums = build_modify_aums(&synced, &nl1, vec![k2.clone()], Vec::new()).expect("add");
        let mut next_store = synced.store.clone();
        let next_auth = synced
            .authority
            .inform(&mut next_store, oldest, &aums)
            .expect("inform add");
        assert!(next_auth.key_trusted(k2.id()));

        let synced2 = SyncedTka {
            authority: Arc::new(next_auth),
            store: next_store,
            oldest,
        };
        let rem =
            build_modify_aums(&synced2, &nl1, Vec::new(), vec![k2.id().to_vec()]).expect("remove");
        let mut final_store = synced2.store.clone();
        let final_auth = synced2
            .authority
            .inform(&mut final_store, oldest, &rem)
            .expect("inform remove");
        assert!(!final_auth.key_trusted(k2.id()));
    }

    /// `verify_affected_sigs` mirrors Go `TailnetLockAffectedSigs` (`tailnet-lock.go:1093-1114`).
    #[test]
    fn affected_sigs_verification_accepts_valid_and_rejects_mismatched_or_forged() {
        let sk1 = SigningKey::from_bytes(&[1u8; 32]);
        let sk2 = SigningKey::from_bytes(&[2u8; 32]);
        let mut genesis = Aum::new_genesis_checkpoint(
            vec![aum_key(1), aum_key(2)],
            vec![ts_tka::disablement_value(b"sec").to_vec()],
        )
        .unwrap();
        genesis.sign(&sk1);
        let auth = Authority::from_verified_chain(VerifiedAumChain::verify(&[genesis]).unwrap());

        let node = [0x44u8; 32];
        let sig1 = ts_tka::NodeKeySignature::sign_direct(&node, &sk1).serialize();
        let sig2 = ts_tka::NodeKeySignature::sign_direct(&node, &sk2).serialize();
        let k1_id = sk1.verifying_key().to_bytes();

        verify_affected_sigs(&auth, &k1_id, std::slice::from_ref(&sig1))
            .expect("valid sig by k1 passes");
        // Signature authorized by k2 when querying k1 must fail.
        assert!(matches!(
            verify_affected_sigs(&auth, &k1_id, &[sig2]),
            Err(TkaWriteError::InvalidInput(_))
        ));
        // Corrupted signature bytes must fail.
        let mut bad = sig1.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(verify_affected_sigs(&auth, &k1_id, &[bad]).is_err());
    }

    /// Wrapped auth-key creation + Go metadata (`cmd/tailscale/cli/tailnet-lock.go:767-798`).
    #[test]
    fn auth_key_wrap_and_metadata_match_go() {
        let sk_ephemeral = SigningKey::from_bytes(&[77u8; 32]);
        let nl_ephemeral = ts_keys::NetworkLockPrivateKey::from([77u8; 32]);
        let preauth = "tskey-auth-k7UagY1CNTRL-ZZZZZ";
        let aum_key = build_auth_key_tka_key(
            preauth,
            sk_ephemeral.verifying_key().to_bytes(),
            Some("nSelfStable1"),
            1_700_000_000,
        );
        assert!(
            aum_key
                .meta
                .contains(&("purpose".into(), "pre-auth key".into()))
        );
        assert!(
            aum_key
                .meta
                .contains(&("wrapper_stableid".into(), "nSelfStable1".into()))
        );
        assert!(
            aum_key
                .meta
                .contains(&("wrapper_createtime".into(), "1700000000".into()))
        );
        assert!(
            aum_key
                .meta
                .contains(&("authkey_stableid".into(), "k7UagY1CNTRL".into()))
        );

        let wrapped = tka_wrap_preauth_key_local(preauth, &nl_ephemeral);
        let decoded = ts_tka::decode_wrapped_authkey(&wrapped)
            .expect("decode")
            .expect("wrapped");
        assert_eq!(decoded.auth_key, preauth);

        // An authority trusting `aum_key` accepts a node key signed via `sign_by_credential`.
        let mut genesis = Aum::new_genesis_checkpoint(
            vec![aum_key],
            vec![ts_tka::disablement_value(b"sec").to_vec()],
        )
        .unwrap();
        genesis.sign(&sk_ephemeral);
        let auth = Authority::from_verified_chain(VerifiedAumChain::verify(&[genesis]).unwrap());
        let joining_node = [0x55u8; 32];
        let nks = ts_tka::sign_by_credential(&decoded.signing_key, &decoded.sig, &joining_node)
            .expect("sign_by_credential");
        auth.node_key_authorized(&joining_node, &nks)
            .expect("wrapped auth key authorizes joining node");
    }

    /// Recovery AUM generation + co-signing + duplicate-signer rejection (Go
    /// `TailnetLockGenerateRecoveryAUM` / `TailnetLockCosignRecoveryAUM`).
    #[test]
    fn recovery_aum_generate_and_cosign_workflow() {
        let sk1 = SigningKey::from_bytes(&[1u8; 32]);
        let sk2 = SigningKey::from_bytes(&[2u8; 32]);
        let nl1 = ts_keys::NetworkLockPrivateKey::from([1u8; 32]);
        let nl3 = ts_keys::NetworkLockPrivateKey::from([3u8; 32]);
        let mut genesis = Aum::new_genesis_checkpoint(
            vec![aum_key(1), aum_key(3)],
            vec![ts_tka::disablement_value(b"sec").to_vec()],
        )
        .unwrap();
        genesis.sign(&sk1);
        let oldest = genesis.hash();
        let mut store = MemAumStore::from_aums([genesis.clone()]);
        let auth0 = Authority::from_verified_chain(VerifiedAumChain::verify(&[genesis]).unwrap());

        let mut b = auth0.new_updater(Some(&sk1)).unwrap();
        b.add_key(aum_key(2)).unwrap();
        let add_k2 = b.finalize(&store).unwrap();
        let auth1 = auth0.inform(&mut store, oldest, &add_k2).unwrap();
        let synced = SyncedTka {
            authority: Arc::new(auth1),
            store: store.clone(),
            oldest,
        };

        let k2_id = sk2.verifying_key().to_bytes().to_vec();
        let rev1 = generate_recovery_aum_local(&synced, &nl1, &[k2_id], None).expect("gen");
        // Same node cannot co-sign twice.
        assert_eq!(
            cosign_recovery_aum_local(&nl1, &rev1),
            Err(TkaWriteError::AlreadySigned)
        );
        // Second trusted node co-signs.
        let rev2 = cosign_recovery_aum_local(&nl3, &rev1).expect("cosign");
        let decoded = Aum::from_cbor(&rev2).expect("cbor");
        assert_eq!(decoded.signatures.len(), 2);

        let recovered = synced
            .authority
            .inform(&mut store, oldest, &[decoded])
            .expect("apply recovery");
        assert!(!recovered.key_trusted(&sk2.verifying_key().to_bytes()));
    }

    /// Q5 (Go `ipn/ipnlocal/tailnet-lock.go:483,488`): a bad or untrusted AUM in control's
    /// `MissingAUMs` aborts the sync before `send` and never advances the authority.
    #[tokio::test]
    async fn q5_bad_missing_aum_aborts_before_send() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let genesis = signed_genesis(&signer);
        let other_head = AumHash([0x99; 32]).to_base32();
        let g_head = genesis.hash().to_base32();
        let control = StubControl::offer_answers_after(&genesis, move || {
            Ok(TkaSyncOfferResponse {
                head: other_head.clone(),
                ancestors: vec![g_head.clone()],
                missing_aums: vec![vec![0xff, 0x00, 0x13]], // corrupted CBOR AUM
            })
        });
        let held = bootstrap(&control, &[]).await.unwrap().unwrap();
        let err = sync_tka_with(&control, node_key(), &[], Some(held))
            .await
            .err()
            .expect("corrupted MissingAUM must abort sync");
        assert!(matches!(err, TkaSyncDriverError::Chain(_)));
        assert!(
            control.sent.lock().expect("sent").is_empty(),
            "must abort before sync/send"
        );
    }

    /// Regression test (Critical): default `tka_init` must NEVER transmit the operator's
    /// disablement secret in `SupportDisablement` (for both empty and non-empty `NeedSignatures`),
    /// while explicit `tka_init_with_keys` keeps `SupportDisablement` opt-in.
    #[tokio::test]
    async fn default_init_omits_support_disablement_for_empty_and_multi_node() {
        let keys = ts_keys::NodeState::generate();
        let operator_secret = b"operator-disablement-secret-must-never-leave";

        // 1. Default init with EMPTY NeedSignatures: SupportDisablement omitted from JSON.
        let finish_json_empty = std::sync::Mutex::new(String::new());
        tka_init_default_via(
            &keys,
            operator_secret,
            async |_begin| {
                Ok(ts_control::TkaInitBeginResponse {
                    need_signatures: Vec::new(),
                })
            },
            |finish| {
                *finish_json_empty.lock().unwrap() = serde_json::to_string(&finish).unwrap();
                async { Ok(ts_control::TkaInitFinishResponse {}) }
            },
        )
        .await
        .expect("empty default init succeeds");
        let empty_json = finish_json_empty.into_inner().unwrap();
        assert!(
            !empty_json.contains("SupportDisablement"),
            "default init (empty NeedSignatures) must omit SupportDisablement: {empty_json}"
        );

        // 2. Default init with NON-EMPTY NeedSignatures (multi-node): SupportDisablement omitted,
        // and all nodes are signed.
        let finish_json_multi = std::sync::Mutex::new(String::new());
        let n1 = ts_keys::NodePublicKey::from([0x11u8; 32]);
        let n2 = ts_keys::NodePublicKey::from([0x22u8; 32]);
        let rot_pub = SigningKey::from_bytes(&[42u8; 32])
            .verifying_key()
            .to_bytes()
            .to_vec();
        tka_init_default_via(
            &keys,
            operator_secret,
            async move |_begin| {
                Ok(ts_control::TkaInitBeginResponse {
                    need_signatures: vec![
                        ts_control::TkaSignInfo {
                            node_id: 1,
                            node_public: n1,
                            rotation_pubkey: Vec::new(),
                        },
                        ts_control::TkaSignInfo {
                            node_id: 2,
                            node_public: n2,
                            rotation_pubkey: rot_pub,
                        },
                    ],
                })
            },
            |finish| {
                *finish_json_multi.lock().unwrap() = serde_json::to_string(&finish).unwrap();
                async { Ok(ts_control::TkaInitFinishResponse {}) }
            },
        )
        .await
        .expect("multi-node default init succeeds");
        let multi_json = finish_json_multi.into_inner().unwrap();
        assert!(
            !multi_json.contains("SupportDisablement"),
            "default init (multi-node) must omit SupportDisablement: {multi_json}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&multi_json).unwrap();
        assert_eq!(parsed["Signatures"].as_object().unwrap().len(), 2);

        // 3. Explicit `tka_init_with_keys_via`: empty support_disablement omits it; non-empty
        // explicitly includes it.
        let self_key = ts_tka::AumKey {
            kind: ts_tka::KeyKind::Ed25519,
            votes: 1,
            public: keys.network_lock_keys.public.to_bytes().to_vec(),
            meta: Vec::new(),
        };
        let dvals = vec![ts_tka::disablement_value(operator_secret).to_vec()];
        let opt_in_json = std::sync::Mutex::new(String::new());
        tka_init_with_keys_via(
            &keys,
            vec![self_key],
            dvals,
            b"separate-support-secret".to_vec(),
            async |_begin| Ok(ts_control::TkaInitBeginResponse::default()),
            |finish| {
                *opt_in_json.lock().unwrap() = serde_json::to_string(&finish).unwrap();
                async { Ok(ts_control::TkaInitFinishResponse {}) }
            },
        )
        .await
        .expect("explicit support opt-in succeeds");
        let opt_in_json = opt_in_json.into_inner().unwrap();
        assert!(
            opt_in_json.contains("SupportDisablement"),
            "explicit opt-in must serialize SupportDisablement: {opt_in_json}"
        );
    }

    /// Regression test (Major 1): `tka_affected_sigs_via` must re-acquire the latest authority
    /// AFTER the RPC completes, rejecting signatures if the queried key was revoked or the lock
    /// was disabled while the RPC was in flight (Go `ipn/ipnlocal/tailnet-lock.go:1080-1114`).
    #[tokio::test]
    async fn affected_sigs_rechecks_live_authority_after_rpc_for_revocation_and_disablement() {
        let sk1 = SigningKey::from_bytes(&[1u8; 32]);
        let sk2 = SigningKey::from_bytes(&[2u8; 32]);
        let k1 = aum_key(1);
        let k2 = aum_key(2);
        let mut genesis = Aum::new_genesis_checkpoint(
            vec![k1.clone(), k2.clone()],
            vec![ts_tka::disablement_value(b"sec").to_vec()],
        )
        .unwrap();
        genesis.sign(&sk1);
        let oldest = genesis.hash();
        let mut store = MemAumStore::from_aums([genesis.clone()]);
        let auth_before = Arc::new(Authority::from_verified_chain(
            VerifiedAumChain::verify(&[genesis]).unwrap(),
        ));

        // Build a post-revocation authority where k1 has been removed.
        let mut u = auth_before.new_updater(Some(&sk2)).unwrap();
        u.remove_key(k1.id()).unwrap();
        let rem = u.finalize(&store).unwrap();
        let auth_revoked = Arc::new(auth_before.inform(&mut store, oldest, &rem).unwrap());

        let node = [0x44u8; 32];
        let sig_by_k1 = ts_tka::NodeKeySignature::sign_direct(&node, &sk1).serialize();

        // Case A: k1 is revoked while the RPC is in flight -> must fail with UntrustedKey.
        let (tx, rx) = tokio::sync::watch::channel(Some(Arc::clone(&auth_before)));
        let err = tka_affected_sigs_via(rx, k1.id(), async || {
            tx.send_replace(Some(Arc::clone(&auth_revoked)));
            Ok(ts_control::TkaSignaturesUsingKeyResponse {
                signatures: vec![sig_by_k1.clone()],
            })
        })
        .await
        .expect_err("must reject sig when key was revoked during RPC");
        assert_eq!(err, TkaWriteError::Tka(ts_tka::TkaError::UntrustedKey));

        // Case B: Tailnet Lock is disabled while the RPC is in flight -> must fail with NotActive.
        let (tx2, rx2) = tokio::sync::watch::channel(Some(Arc::clone(&auth_before)));
        let err2 = tka_affected_sigs_via(rx2, k1.id(), async || {
            tx2.send_replace(None);
            Ok(ts_control::TkaSignaturesUsingKeyResponse {
                signatures: vec![sig_by_k1],
            })
        })
        .await
        .expect_err("must reject when lock was disabled during RPC");
        assert_eq!(err2, TkaWriteError::NotActive);
    }

    /// Regression test (Major 2 + Minor 1): `build_genesis_aum_with` rejects non-32-byte public
    /// keys and duplicate metadata names before signing.
    #[test]
    fn genesis_init_rejects_invalid_pubkey_and_duplicate_meta() {
        let keys = ts_keys::NodeState::generate();
        let self_key = ts_tka::AumKey {
            kind: ts_tka::KeyKind::Ed25519,
            votes: 1,
            public: keys.network_lock_keys.public.to_bytes().to_vec(),
            meta: Vec::new(),
        };
        let dvals = vec![ts_tka::disablement_value(b"sec").to_vec()];

        let short_key = ts_tka::AumKey {
            kind: ts_tka::KeyKind::Ed25519,
            votes: 1,
            public: vec![0xaa; 31],
            meta: Vec::new(),
        };
        assert_eq!(
            build_genesis_aum_with(&keys, vec![self_key.clone(), short_key], dvals.clone()),
            Err(TkaWriteError::Tka(ts_tka::TkaError::BadKeyState))
        );

        let mut dup_meta_self = self_key;
        dup_meta_self.meta = vec![("k".into(), "1".into()), ("k".into(), "2".into())];
        assert_eq!(
            build_genesis_aum_with(&keys, vec![dup_meta_self], dvals),
            Err(TkaWriteError::Tka(ts_tka::TkaError::BadKeyState))
        );
    }
}

#![doc = include_str!("../README.md")]

//! # Overview
//!
//! This crate implements the **client-side verification** path of Tailscale's Tailnet Lock (TKA),
//! mirroring Go's `tka` package. The pieces:
//!
//! - [`cbor`]: a CTAP2-canonical CBOR encoder, so a value's signing digest is byte-identical to
//!   Go's `fxamacker/cbor` (CTAP2 mode) output.
//! - [`AumHash`]: a BLAKE2s-256 hash with RFC4648 base32 (no padding) text encoding — the type
//!   `TkaInfo.head` carries on the wire.
//! - [`AumHash`] / [`AumKind`] / [`Key`] / [`NodeKeySignature`]: the wire types, with canonical
//!   serialization + signing-digest helpers.
//! - [`Authority`]: holds the current trusted-key [`State`] and exposes
//!   [`Authority::node_key_authorized`], the check that a peer's node key is signed by a key trusted
//!   under the current tailnet-lock state.
//!
//! ## Fail-closed + validation status
//!
//! Verification is fail-closed: any decode/shape/signature problem denies authorization. The
//! CTAP2-CBOR byte-exactness is **cross-validated against Go-produced output**: the
//! [`NodeKeySignature`] path against real `tka.NodeKeySignature.Serialize`/`SigHash` golden vectors
//! (`tka_cbor_matches_go_golden`), and the [`Aum`] path against the literal `[]byte` vectors in Go's
//! `tka/aum_test.go` `TestSerialization` (`aum_serialize_matches_go_test_serialization_vectors`).
//! The *acquisition* side is here too: [`VerifiedAumChain::verify`] +
//! [`Authority::from_verified_chain`] are the un-bypassable trust boundary that folds a
//! control-supplied [`Aum`] chain into a trusted-key [`State`], and [`MemAumStore`] /
//! [`Authority::sync_offer`] / [`Authority::missing_aums`] are the chain-diff half of the
//! `/machine/tka/sync` flow. The transport RPCs live in `ts_control` and the driver that ties the
//! two together in `ts_runtime` (this crate stays network-free).

extern crate alloc;

use alloc::{string::String, vec::Vec};

use blake2::{Blake2s256, Digest};

mod builder;
pub mod cbor;
mod compact;
mod wrapped_authkey;

pub use builder::UpdateBuilder;
pub use compact::{CompactableAumStore, CompactionOptions, compact, compact_at};
pub use wrapped_authkey::{
    WrappedAuthkey, WrappedAuthkeyError, decode_wrapped_authkey, encode_wrapped_authkey,
    sign_by_credential,
};

use cbor::Value;

/// Length in bytes of an [`AumHash`] (BLAKE2s-256 output).
pub const AUM_HASH_LEN: usize = 32;

/// Maximum nesting depth allowed when decoding/verifying a [`NodeKeySignature`] and its CBOR.
///
/// A peer-supplied signature CBOR is attacker-controlled and cheap to nest arbitrarily deep (a few
/// bytes per level). Without a bound, the recursive decoder/verifier overflows the stack and aborts
/// the process (DoS). Go bounds this. Real TKA rotation chains are short (a handful of links), so a
/// cap of 16 sits comfortably above any legitimate chain while staying far below stack-overflow.
/// Enforced at DECODE time (before any crypto), and also bounds generic CBOR container nesting.
const MAX_SIG_NESTING_DEPTH: usize = 16;

/// Most elements a CBOR array may claim (Go `cborDecOpts.MaxArrayElements`, `tka/tka.go:30`). Go's
/// decoder rejects a longer array before it decodes anything, so an AUM with more signatures than
/// this is not an AUM to a Go node, and must not be one here either.
const MAX_ARRAY_ELEMENTS: u64 = 4096;

/// Most key/value pairs a CBOR map may claim (Go `cborDecOpts.MaxMapPairs`, `tka/tka.go:31`).
const MAX_MAP_PAIRS: u64 = 1024;

// ---------------------------------------------------------------------------------------------
// Static-validation limits — mirror Go `tka/limits.go` (v1.100.0) byte-for-byte. These bound the
// accept/reject boundary so a Rust node and a Go node agree on which AUMs/keys/checkpoints are
// well-formed; a mismatch here is a tailnet-lock CONSENSUS SPLIT (the two derive different trusted
// states), not merely a robustness nicety. Do not change without changing Go.
// ---------------------------------------------------------------------------------------------

/// Max trusted keys in a checkpoint state (Go `maxKeys`).
const MAX_KEYS: usize = 512;
/// Max disablement values in a checkpoint state (Go `maxDisablementValues`).
const MAX_DISABLEMENT_VALUES: usize = 32;
/// Required byte length of each disablement value (Go `disablementLength`).
///
/// A disablement value is an **Argon2i** digest of a disablement secret, NOT a BLAKE2s hash —
/// Go `tka.DisablementKDF(secret) = argon2.Key(secret, "tailscale network-lock disablement salt",
/// t=4, m=16*1024 KiB, p=4, len=32)` (`tka/state.go`; `x/crypto` `argon2.Key` is Argon2**i**, not
/// Argon2id). BLAKE2s-256 is the digest for AUM `Hash`/`SigHash` (the [`AumHash`] type), a separate
/// concern — both happen to be 32 bytes. This crate currently only length-validates the stored
/// values as opaque 32-byte blobs (Go validates the same way). [`disablement_value`] derives one
/// with Argon2i (RustCrypto's `argon2` defaults to Argon2id — the `Algorithm::Argon2i` override is
/// mandatory, or a lock created with the wrong digest can never be disabled).
const DISABLEMENT_LENGTH: usize = 32;
/// Max total bytes of a key's metadata map, summed over keys+values (Go `maxMetaBytes`).
const MAX_META_BYTES: usize = 512;
/// Max key voting weight (Go `Key.StaticValidate`: `Votes > 4096` is "excessive key weight").
const MAX_KEY_VOTES: u32 = 4096;

/// The exact domain-separation salt Go `tka.DisablementKDF` feeds Argon2 (`tka/state.go`,
/// `disablementSalt`). 40 ASCII bytes; passed as the Argon2 *salt* argument (NOT prepended to the
/// secret). Byte-for-byte load-bearing — a different salt yields a different digest.
const DISABLEMENT_SALT: &[u8] = b"tailscale network-lock disablement salt";

/// Derive the public **disablement value** stored in a TKA genesis from a disablement `secret`, the
/// exact analog of Go `tka.DisablementKDF` (`tka/state.go`, v1.100.0):
///
/// ```text
/// DisablementKDF(secret) = argon2.Key(secret, "tailscale network-lock disablement salt",
///                                     time=4, memory=16*1024 KiB, threads=4, keyLen=32)
/// ```
///
/// Go's `x/crypto` `argon2.Key` is **Argon2i** (its `IDKey` is Argon2id) — the two variants produce
/// different digests, so byte-parity REQUIRES Argon2i. The value is irreversible: it goes into a
/// checkpoint's `DisablementValues`, and presenting the matching `secret` to
/// `Authority::ValidDisablement` (Go `State.checkDisablement` does a constant-time compare of
/// `DisablementKDF(secret)` against each stored value) disables the lock.
///
/// Pinned byte-for-byte against Go via `disablement_value_matches_go_golden` (the
/// `tka_disablement_golden.json` vectors emitted by `tests/vectors/gen/tka` from the real
/// `tailscale.com/tka.DisablementKDF`).
///
/// # Panics
/// Does not panic for any input: the cost parameters are compile-time-valid and Argon2i accepts a
/// secret of any length (Go feeds 32-byte secrets; the KDF itself imposes no length bound).
pub fn disablement_value(secret: &[u8]) -> [u8; DISABLEMENT_LENGTH] {
    use argon2::{Algorithm, Argon2, Params, Version};
    // Go argon2.Key(..., 4, 16*1024, 4, 32): time=4, memory=16384 KiB, parallelism=4, out=32.
    // RustCrypto Params::new is (m_cost_kib, t_cost, p_cost, output_len).
    let params = Params::new(16 * 1024, 4, 4, Some(DISABLEMENT_LENGTH))
        .expect("static Argon2 params are valid");
    // Argon2i (NOT the RustCrypto Argon2id default), version 0x13 (Argon2 v1.3, matching x/crypto).
    let argon2 = Argon2::new(Algorithm::Argon2i, Version::V0x13, params);
    let mut out = [0u8; DISABLEMENT_LENGTH];
    argon2
        .hash_password_into(secret, DISABLEMENT_SALT, &mut out)
        .expect("Argon2i derivation into a 32-byte buffer cannot fail with static valid params");
    out
}

/// A BLAKE2s-256 hash of an AUM's canonical serialization. Identifies an AUM and links the chain
/// (`PrevAUMHash`). Text form is RFC4648 standard base32, no padding (Go `AUMHash.MarshalText`).
///
/// `Ord`/`PartialOrd` order by the raw 32 bytes — used to key the sync store (a `BTreeMap`, since the
/// crate is `no_std`) and already relied on by `pick_next_aum`'s lowest-hash fork tiebreak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AumHash(pub [u8; AUM_HASH_LEN]);

impl AumHash {
    /// Decode an `AumHash` from its base32 (no-pad, RFC4648 standard alphabet) text form, as found
    /// in `TkaInfo.head`. Returns `None` if the text is not exactly 32 decoded bytes.
    pub fn from_base32(text: &str) -> Option<AumHash> {
        let decoded = base32_decode_nopad(text)?;
        if decoded.len() != AUM_HASH_LEN {
            return None;
        }
        let mut h = [0u8; AUM_HASH_LEN];
        h.copy_from_slice(&decoded);
        Some(AumHash(h))
    }

    /// Encode this hash as base32 (no-pad, standard alphabet) — the wire/text form.
    pub fn to_base32(&self) -> String {
        base32_encode_nopad(&self.0)
    }
}

/// The kind of an AUM (Authority Update Message) (Go `AUMKind`, a `uint8`; integer values are
/// wire-stable, do not reorder).
///
/// Go decodes any `uint8` kind, and its contract for new kinds is that old clients ignore them
/// (`tka/aum.go:117-124`; `AUM.StaticValidate` and `State.applyVerifiedAUM` both treat an unknown
/// kind as a no-op, `tka/aum.go:216-223`, `tka/state.go:243-253`). [`AumKind::Unknown`] carries such
/// a kind, so it round-trips through [`Aum::hash`] byte for byte and the chain keeps going past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AumKind {
    /// Invalid / unset (0).
    Invalid,
    /// Add a trusted key (1).
    AddKey,
    /// Remove a trusted key (2).
    RemoveKey,
    /// No-op (3).
    NoOp,
    /// Update an existing key's votes/metadata (4).
    UpdateKey,
    /// Checkpoint: a full state snapshot (5).
    Checkpoint,
    /// A kind this version does not know (6 to 255), from a newer Tailscale. Signed and chained like
    /// any AUM, and otherwise a no-op, as in Go.
    Unknown(u8),
}

impl From<u8> for AumKind {
    fn from(n: u8) -> Self {
        Self::from_u8(n).unwrap_or(Self::Unknown(n))
    }
}

impl AumKind {
    /// Look up a known kind, returning `None` for future kinds. Use `AumKind::from(n)`
    /// to preserve every wire value, including [`AumKind::Unknown`].
    pub fn from_u8(n: u8) -> Option<AumKind> {
        Some(match n {
            0 => AumKind::Invalid,
            1 => AumKind::AddKey,
            2 => AumKind::RemoveKey,
            3 => AumKind::NoOp,
            4 => AumKind::UpdateKey,
            5 => AumKind::Checkpoint,
            _ => return None,
        })
    }

    /// The wire integer of this kind, the inverse of `AumKind::from(n)`.
    pub const fn to_u8(self) -> u8 {
        match self {
            AumKind::Invalid => 0,
            AumKind::AddKey => 1,
            AumKind::RemoveKey => 2,
            AumKind::NoOp => 3,
            AumKind::UpdateKey => 4,
            AumKind::Checkpoint => 5,
            AumKind::Unknown(n) => n,
        }
    }

    /// The human-readable change string, byte-for-byte Go `AUMKind.String()` (`tka/aum.go:96-113`):
    /// the `Change` field of an `ipnstate.NetworkLockUpdate` row (`tailscale lock log`). An unknown
    /// kind is `AUM?<n>`, Go's `default` arm.
    pub fn as_str(&self) -> alloc::borrow::Cow<'static, str> {
        alloc::borrow::Cow::Borrowed(match self {
            AumKind::AddKey => "add-key",
            AumKind::RemoveKey => "remove-key",
            AumKind::UpdateKey => "update-key",
            AumKind::Checkpoint => "checkpoint",
            AumKind::NoOp => "no-op",
            AumKind::Invalid => "invalid",
            AumKind::Unknown(n) => return alloc::borrow::Cow::Owned(alloc::format!("AUM?<{n}>")),
        })
    }
}

/// The kind of a TKA [`Key`] (Go `KeyKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// Ed25519 trusted key (Go `Key25519` = 1).
    Ed25519,
}

/// A trusted TKA key (Go `tka.Key`). Its [`Key::id`] (the 32-byte public key for Ed25519) is what an
/// [`AumHash`] / [`NodeKeySignature`] references via `KeyID`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// Key algorithm.
    pub kind: KeyKind,
    /// Voting weight (Go `Votes`, valid range 1..=4096).
    pub votes: u32,
    /// The raw public key bytes (32 for Ed25519).
    pub public: Vec<u8>,
}

impl Key {
    /// The key id: for Ed25519 this is the public key verbatim (Go `Key.ID`).
    pub fn id(&self) -> &[u8] {
        &self.public
    }
}

/// The kind of a [`NodeKeySignature`] (Go `SigKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SigKind {
    /// Invalid (0).
    Invalid = 0,
    /// Directly signs a node key with a trusted key (1).
    Direct = 1,
    /// Signs a rotated node key, nesting the prior signature (2).
    Rotation = 2,
    /// A credential signature; cannot authorize a node on its own (3).
    Credential = 3,
}

impl SigKind {
    fn from_u8(n: u8) -> Option<SigKind> {
        Some(match n {
            0 => SigKind::Invalid,
            1 => SigKind::Direct,
            2 => SigKind::Rotation,
            3 => SigKind::Credential,
            _ => return None,
        })
    }
}

/// A node-key signature (Go `tka.NodeKeySignature`): proof that a node's key is authorized under the
/// tailnet-lock authority. Decoded from the CBOR blob a peer presents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeKeySignature {
    /// Signature kind.
    pub sig_kind: SigKind,
    /// The node public key this signature authorizes (Go `Pubkey`).
    pub pubkey: Vec<u8>,
    /// The id of the trusted [`Key`] that signed this (Go `KeyID`).
    pub key_id: Vec<u8>,
    /// The Ed25519 signature bytes.
    pub signature: Vec<u8>,
    /// For [`SigKind::Rotation`], the nested (prior) signature.
    pub nested: Option<alloc::boxed::Box<NodeKeySignature>>,
    /// For rotation, the wrapping public key the nested signature authorized.
    pub wrapping_pubkey: Vec<u8>,
}

/// Details extracted from a successfully-verified [`SigKind::Rotation`] signature chain, mirroring
/// Go `tka.RotationDetails`. Returned by
/// [`Authority::node_key_authorized_with_details`](Authority::node_key_authorized_with_details) and
/// consumed by a netmap-wide rotation filter (Go's `rotationTracker`) to drop peers still presenting
/// a node key that a newer rotation has superseded — the clone/replay defense.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationDetails {
    /// The prior node keys this rotation chain has rotated away from, in outer→inner order (Go
    /// `RotationDetails.PrevNodeKeys`). Any peer still presenting one of these is obsolete.
    pub prev_node_keys: Vec<Vec<u8>>,
    /// The [`SigKind`] of the innermost (initial) signature in the chain (Go
    /// `RotationDetails.InitialSig.SigKind`). Only `Direct`-rooted chains enforce clone-uniqueness;
    /// `Credential`-rooted chains may legitimately share a wrapping key (e.g. several nodes joining
    /// via one reusable auth key), so the rotation filter exempts them from the uniqueness rule.
    pub initial_sig_kind: SigKind,
    /// The wrapping public key carried *directly* on the innermost signature (Go reads
    /// `RotationDetails.InitialSig.WrappingPubkey` as a plain field — NOT the recursive
    /// `wrapping_public` resolver). Empty if the initial
    /// signature carries none. Used as the grouping key for the clone-uniqueness rule.
    pub initial_wrapping_pubkey: Vec<u8>,
}

impl NodeKeySignature {
    /// Extract [`RotationDetails`] from this signature, mirroring Go `NodeKeySignature.rotationDetails`.
    ///
    /// Returns `Ok(None)` for any non-[`SigKind::Rotation`] signature. For a rotation, walks the
    /// nested chain collecting each nested signature's `pubkey` into `prev_node_keys` (appended
    /// *before* the per-level kind check, matching Go) until the innermost non-rotation signature,
    /// whose `sig_kind` and (plain) `wrapping_pubkey` field become `initial_sig_kind` /
    /// `initial_wrapping_pubkey`.
    ///
    /// Fallible to match Go `rotationDetails`, which `UnmarshalBinary`s each nested pubkey into a
    /// `key.NodePublic` and returns an error on a malformed one (which then drops the peer). A
    /// signature names a node key in its binary form, `np` and the 32 key bytes (Go
    /// `NodePublic.MarshalBinary`), so a nested `pubkey` in any other non-empty form is rejected here
    /// as [`TkaError::Decode`] — fail-closed, so a crafted nested layer with a malformed pubkey (e.g.
    /// an unconstrained nested-credential `pubkey` the verify path does not bind) cannot be silently
    /// admitted. As Go's `[]key.NodePublic`, `prev_node_keys` holds the 32 key bytes, without the
    /// prefix. Verification has already succeeded by the time this runs; on a normally-signed chain
    /// every nested pubkey is a verified node key, so this never fires.
    fn rotation_details(&self) -> Result<Option<RotationDetails>, TkaError> {
        if self.sig_kind != SigKind::Rotation {
            return Ok(None);
        }
        let mut prev_node_keys = Vec::new();
        // `initial` tracks the innermost signature seen so far (the loop-exit value of `nested` in
        // Go); for a verified rotation the nested chain is always present.
        let mut initial: Option<&NodeKeySignature> = None;
        let mut nested = self.nested.as_deref();
        while let Some(n) = nested {
            initial = Some(n);
            if !n.pubkey.is_empty() {
                // Go's `nestedPub.UnmarshalBinary`: `np` and exactly 32 key bytes, else an error.
                let key = node_key_from_binary(&n.pubkey)
                    .ok_or(TkaError::Decode("nested rotation pubkey is not a node key"))?;
                prev_node_keys.push(key.to_vec());
            }
            if n.sig_kind != SigKind::Rotation {
                break;
            }
            nested = n.nested.as_deref();
        }
        let Some(initial) = initial else {
            return Ok(None);
        };
        Ok(Some(RotationDetails {
            prev_node_keys,
            initial_sig_kind: initial.sig_kind,
            initial_wrapping_pubkey: initial.wrapping_pubkey.clone(),
        }))
    }
}

/// The binary form in which a signature names a node key: `np`, then the 32 key bytes (Go
/// `key.NodePublic.MarshalBinary`, `types/key/node.go`; `nodePublicBinaryPrefix`). Every public
/// entry point that takes a node key takes its 32 raw bytes, as Go takes a `key.NodePublic`, and
/// builds this form here, so a caller cannot hand a signature check or a signer the wrong form.
fn node_key_binary(node_key: &[u8; 32]) -> [u8; NODE_KEY_BINARY_LEN] {
    let mut out = [0u8; NODE_KEY_BINARY_LEN];
    out[..2].copy_from_slice(NODE_KEY_BINARY_PREFIX);
    out[2..].copy_from_slice(node_key);
    out
}

/// The 32 key bytes of a node key in its binary form (Go `key.NodePublic.UnmarshalBinary`): the
/// prefix `np` and exactly 32 bytes, else `None`.
fn node_key_from_binary(binary: &[u8]) -> Option<&[u8; 32]> {
    binary.strip_prefix(NODE_KEY_BINARY_PREFIX)?.try_into().ok()
}

/// Go `nodePublicBinaryPrefix`.
const NODE_KEY_BINARY_PREFIX: &[u8; 2] = b"np";
/// Length of a node key's binary form: the prefix and the 32 key bytes.
const NODE_KEY_BINARY_LEN: usize = 34;

/// Errors from TKA verification.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum TkaError {
    /// The CBOR blob could not be decoded into the expected shape.
    #[error("TKA decode error: {0}")]
    Decode(&'static str),
    /// A signature failed to verify cryptographically.
    #[error("TKA signature verification failed")]
    BadSignature,
    /// The authorizing key is not trusted in the current authority state.
    #[error("TKA authorizing key is not trusted")]
    UntrustedKey,
    /// A credential signature was presented where a node-authorizing signature was required.
    #[error("a credential signature cannot authorize a node")]
    CredentialCannotAuthorize,
    /// The presented signature does not cover the given node key.
    #[error("signature does not cover this node key")]
    NodeKeyMismatch,
    /// An AUM's `PrevAUMHash` does not match the hash of the state it was applied to (Go
    /// "parent AUMHash mismatch") — the chain link is broken.
    #[error("AUM parent hash does not match the current chain head")]
    BadParent,
    /// An `AUMAddKey` named a key id that is already trusted, or an `AUMRemoveKey`/`AUMUpdateKey`
    /// named a key id that is not (Go "key already exists" / `ErrNoSuchKey`).
    #[error("AUM key-state update is invalid (key already exists, or no such key)")]
    BadKeyState,
    /// An AUM chain was empty, did not begin at a genesis (`AUMCheckpoint`/`AUMAddKey` with no
    /// parent), or otherwise could not be replayed into a state.
    #[error("AUM chain is empty or has no valid genesis")]
    BadChain,
    /// An AUM carried no signatures (Go `aumVerify` "unsigned AUM"). Every AUM — including the
    /// genesis — must be signed by at least one trusted key before it can advance the chain.
    #[error("AUM is unsigned")]
    UnsignedAum,
}

impl NodeKeySignature {
    /// The canonical CBOR serialization of this signature with the `Signature` field nil'd, used as
    /// the signing-digest preimage (Go `NodeKeySignature.SigHash` zeroes `Signature` then
    /// serializes).
    fn sig_hash(&self) -> [u8; AUM_HASH_LEN] {
        let v = self.to_cbor(/* include_signature = */ false);
        blake2s_256(&v.to_vec())
    }

    /// Build the CBOR value for this signature. When `include_signature` is false, the signature
    /// field (key 4) is omitted (the SigHash preimage).
    fn to_cbor(&self, include_signature: bool) -> Value {
        cbor::int_map([
            (1, Some(Value::Uint(self.sig_kind as u8 as u64))),
            (2, nonempty_bytes(&self.pubkey)),
            (3, nonempty_bytes(&self.key_id)),
            (
                4,
                if include_signature {
                    nonempty_bytes(&self.signature)
                } else {
                    None
                },
            ),
            (5, self.nested.as_ref().map(|n| n.to_cbor(true))),
            (6, nonempty_bytes(&self.wrapping_pubkey)),
        ])
    }

    /// The canonical CBOR serialization of this signature **including** its signature field (Go
    /// `NodeKeySignature.Serialize` / `tkatype.MarshaledSignature`). This is the raw byte form a node
    /// submits to control (base64'd on the wire by the `/machine/tka/sign` RPC) and the form
    /// [`Authority::node_key_authorized`] decodes. The inverse of the crate's NKS decoder.
    pub fn serialize(&self) -> Vec<u8> {
        self.to_cbor(/* include_signature = */ true).to_vec()
    }

    /// Build a **`Direct`** [`NodeKeySignature`] that authorizes `node_key`, signed by the trusted
    /// network-lock key `signing_key` (Go `tka.signNodeKey` for the direct case / `NLPrivate.SignNKS`
    /// over a `NodeKeySignature{SigKind: SigKindDirect}`).
    ///
    /// The signature is over the signature hash `sig_hash` (the CBOR with the `Signature` field
    /// nil'd), and `key_id` is recorded as the signer's 32-byte ed25519 public key verbatim (Go's
    /// `Key25519`/`NLKey` id *is* its public key). The signature is plain RFC 8032 ed25519
    /// (`ed25519.Sign`); a `Direct` leaf is verified cofactored under ZIP-215 (`ed25519consensus` /
    /// our `verify_ed25519_zip215`), which accepts a standard dalek signature — the same valid
    /// sign-dalek / verify-zip215 relationship [`Authority::node_key_authorized`]'s tests rely on.
    /// Takes a raw [`ed25519_dalek::SigningKey`] so this crate stays free of a key-wrapper dependency;
    /// the caller holds the `NetworkLockPrivateKey` and passes its inner signing key.
    ///
    /// The resulting signature authorizes exactly `node_key`: [`Authority::node_key_authorized`]
    /// accepts it for that node key (when the signer is trusted) and rejects it for any other
    /// ([`TkaError::NodeKeyMismatch`]). `nested`/`wrapping_pubkey` are empty — those are for
    /// [`SigKind::Rotation`], not a direct signature.
    ///
    /// `node_key` is the 32 key bytes (Go `key.NodePublic`); the signature names it in Go's binary
    /// form, `np` and the key (Go's `signNodeKey` puts `NodePublic.MarshalBinary` in `Pubkey`), which
    /// is what Go's verifier compares.
    pub fn sign_direct(
        node_key: &[u8; 32],
        signing_key: &ed25519_dalek::SigningKey,
    ) -> NodeKeySignature {
        Self::sign_direct_with_rotation(node_key, &[], signing_key)
    }

    /// Build a **`Direct`** [`NodeKeySignature`] authorizing `node_key` with an optional Ed25519
    /// `rotation_pubkey` (Go `ipn/ipnlocal/tailnet-lock.go:868-877`, `signNodeKey` `:1282-1299`).
    ///
    /// When `rotation_pubkey` is empty this is identical to [`sign_direct`](Self::sign_direct).
    /// When non-empty it is embedded in CBOR key 6 (`WrappingPubkey`) before computing `sig_hash`,
    /// allowing the node to self-rotate its node key later using [`resign_nks`].
    pub fn sign_direct_with_rotation(
        node_key: &[u8; 32],
        rotation_pubkey: &[u8],
        signing_key: &ed25519_dalek::SigningKey,
    ) -> NodeKeySignature {
        use ed25519_dalek::Signer;
        let mut sig = NodeKeySignature {
            sig_kind: SigKind::Direct,
            pubkey: node_key_binary(node_key).to_vec(),
            key_id: signing_key.verifying_key().to_bytes().to_vec(),
            signature: Vec::new(),
            nested: None,
            wrapping_pubkey: rotation_pubkey.to_vec(),
        };
        let sig_hash = sig.sig_hash();
        sig.signature = signing_key.sign(&sig_hash).to_bytes().to_vec();
        sig
    }

    /// Build a single-level **`Rotation`** chain authorizing `node_key`, rooted in a trusted key:
    /// the chain Go's `tka.ResignNKS` makes from a `Direct` signature whose `WrappingPubkey` is the
    /// rotation key (Go's `ipnlocal.signNodeKey` makes that `Direct`; `ResignNKS` adds the outer
    /// `Rotation`). Constructs the inner `Direct` itself — the trusted `inner_signer` signs over the
    /// rotation **pivot** (`pivot_key`'s public key, named as the node key being rotated away), with
    /// the pivot recorded as the inner's `wrapping_pubkey` (set *before* signing, as Go's
    /// rotation-pivot inner does) — then the pivot key signs the outer rotation wrap over `node_key`.
    /// The outer wrap verifies as **standard** ed25519 (not ZIP-215); the inner Direct as ZIP-215.
    /// The resulting chain's `prev_node_keys` names the pivot pubkey. Both node keys are named in Go's
    /// binary form (see [`sign_direct`](NodeKeySignature::sign_direct)); the wrapping key is the raw
    /// Ed25519 key.
    ///
    /// Symmetric companion to [`sign_direct`](NodeKeySignature::sign_direct) for the rotation case,
    /// so a caller (and the crate's tests) can construct a genuinely-verifiable rotation chain
    /// without hand-encoding CBOR. It always builds a new `Direct` root, so it makes a one-level
    /// chain; re-signing an existing chain is [`resign_nks`].
    pub fn sign_rotation(
        node_key: &[u8; 32],
        inner_signer: &ed25519_dalek::SigningKey,
        pivot_key: &ed25519_dalek::SigningKey,
    ) -> NodeKeySignature {
        use ed25519_dalek::Signer;
        let pivot_pub = pivot_key.verifying_key().to_bytes().to_vec();

        // Inner Direct: the trusted signer authorizes the pivot pubkey, with `wrapping_pubkey` set to
        // the pivot so the outer wrap's verify (`nested.wrapping_public()`) resolves it. Built and
        // signed here so the field is part of its signed preimage (mutating it post-sign would break
        // the inner signature — `wrapping_pubkey` is CBOR key 6, part of the sig_hash).
        let pivot_node_key: [u8; 32] = pivot_key.verifying_key().to_bytes();
        let mut inner = NodeKeySignature {
            sig_kind: SigKind::Direct,
            pubkey: node_key_binary(&pivot_node_key).to_vec(),
            key_id: inner_signer.verifying_key().to_bytes().to_vec(),
            signature: Vec::new(),
            nested: None,
            wrapping_pubkey: pivot_pub,
        };
        let inner_hash = inner.sig_hash();
        inner.signature = inner_signer.sign(&inner_hash).to_bytes().to_vec();

        // Outer Rotation: the pivot key signs the wrap authorizing `node_key`.
        let mut sig = NodeKeySignature {
            sig_kind: SigKind::Rotation,
            pubkey: node_key_binary(node_key).to_vec(),
            key_id: Vec::new(),
            signature: Vec::new(),
            nested: Some(alloc::boxed::Box::new(inner)),
            wrapping_pubkey: Vec::new(),
        };
        let sig_hash = sig.sig_hash();
        sig.signature = pivot_key.sign(&sig_hash).to_bytes().to_vec();
        sig
    }

    /// Return the KeyID of the trusted key that authorizes this signature (Go
    /// `NodeKeySignature.UnverifiedAuthorizingKeyID`, `tka/sig.go:177-179`).
    ///
    /// **Safety:** The caller MUST verify the signature using [`Authority::node_key_authorized`]
    /// before treating the returned key ID as authentic.
    pub fn unverified_authorizing_key_id(&self) -> Result<&[u8], TkaError> {
        let id = self.authorizing_key_id()?;
        if id.is_empty() {
            return Err(TkaError::Decode("invalid signature: no keyID present"));
        }
        Ok(id)
    }

    /// Return the Ed25519 public key that wraps this signature for key rotation, if any (Go
    /// `NodeKeySignature.UnverifiedWrappingPublic`, `tka/sig.go:149-151`).
    ///
    /// **Safety:** The caller MUST verify the signature using [`Authority::node_key_authorized`]
    /// before treating the returned public key as authentic.
    pub fn unverified_wrapping_public(&self) -> Option<&[u8]> {
        self.wrapping_public()
    }

    /// Extract the 32-byte `NodePublic` key from `self.pubkey` (Go `nodeKey.UnmarshalBinary(sig.Pubkey)`).
    ///
    /// # Errors
    /// Returns [`TkaError::Decode`] if `pubkey` does not carry the `np` prefix plus 32 key bytes.
    pub fn node_public_key(&self) -> Result<[u8; 32], TkaError> {
        node_key_from_binary(&self.pubkey)
            .copied()
            .ok_or(TkaError::Decode("invalid binary node public key"))
    }

    /// The key id that ultimately roots this signature in a trusted key (Go `authorizingKeyID`):
    /// for a rotation, recurse into the nested signature; otherwise this signature's `key_id`.
    fn authorizing_key_id(&self) -> Result<&[u8], TkaError> {
        match self.sig_kind {
            SigKind::Rotation => self
                .nested
                .as_ref()
                .ok_or(TkaError::Decode("rotation signature missing nested"))?
                .authorizing_key_id(),
            SigKind::Direct | SigKind::Credential => Ok(&self.key_id),
            SigKind::Invalid => Err(TkaError::Decode("invalid signature kind")),
        }
    }

    /// The rotation pubkey this signature wraps (Go `NodeKeySignature.wrappingPublic`). If this
    /// signature carries a `wrapping_pubkey`, that is it; otherwise — for a rotation — recurse into
    /// the nested signature (intermediate rotation layers may omit their own wrapping pubkey, in
    /// which case the inner one applies). `None` for a non-rotation with no wrapping pubkey.
    fn wrapping_public(&self) -> Option<&[u8]> {
        if !self.wrapping_pubkey.is_empty() {
            return Some(&self.wrapping_pubkey);
        }
        match self.sig_kind {
            SigKind::Rotation => self.nested.as_ref()?.wrapping_public(),
            _ => None,
        }
    }

    /// Verify this signature authorizes `node_key`, rooted in the trusted `verification_key` (Go
    /// `NodeKeySignature.verifySignature`). `node_key` is the node key in its binary form
    /// ([`node_key_binary`]), as Go's `nodeKey.MarshalBinary()` makes it, or empty for a nested
    /// credential, whose `pubkey` is not checked.
    fn verify_signature(&self, node_key: &[u8], verification_key: &Key) -> Result<(), TkaError> {
        // For non-credential signatures the signed pubkey must equal the node key being authorized.
        if self.sig_kind != SigKind::Credential && self.pubkey != node_key {
            return Err(TkaError::NodeKeyMismatch);
        }

        let sig_hash = self.sig_hash();

        match self.sig_kind {
            SigKind::Rotation => {
                let nested = self
                    .nested
                    .as_ref()
                    .ok_or(TkaError::Decode("rotation signature missing nested"))?;
                // The outer rotation signature is verified with STANDARD ed25519 against the rotation
                // pubkey. Go resolves this via `s.Nested.wrappingPublic()`, which RECURSES: an
                // intermediate rotation layer may omit its own `WrappingPubkey`, in which case the
                // next-inner one applies. (Reading `nested.wrapping_pubkey` directly broke multi-level
                // rotation chains — the deny-direction consensus split this fixes.)
                let verify_pub = nested
                    .wrapping_public()
                    .ok_or(TkaError::Decode("missing rotation key"))?;
                if verify_pub.len() != 32 {
                    return Err(TkaError::Decode("wrapping pubkey wrong length"));
                }
                verify_ed25519_std(verify_pub, &sig_hash, &self.signature)?;
                // Recurse to verify the nested signature, rooting in the trusted key. The nested node
                // key Go passes is the nested signature's own `Pubkey` — EXCEPT for a nested
                // Credential, which "certifies an indirection key rather than a node key, so there's
                // no need to check the node key" (Go passes an empty node key, and the nested
                // `verify_signature` skips its `pubkey != node_key` check for `Credential`). We must
                // NOT add an extra `nested.pubkey == verify_pub` bind here — Go has none, and a
                // SigCredential leaves `Pubkey` unused, so that bind wrongly rejected legitimate
                // credential-provisioned peers.
                //
                // Go parses that key (`nestedPub.UnmarshalBinary`) before recursing, so a nested
                // non-Credential key that is not a node key's binary form, an empty one included,
                // fails here rather than matching itself.
                let nested_node_key: &[u8] = if nested.sig_kind == SigKind::Credential {
                    &[]
                } else if node_key_from_binary(&nested.pubkey).is_some() {
                    &nested.pubkey
                } else {
                    return Err(TkaError::Decode("nested pubkey is not a node key"));
                };
                nested.verify_signature(nested_node_key, verification_key)
            }
            SigKind::Direct | SigKind::Credential => {
                if self.nested.is_some() {
                    return Err(TkaError::Decode("direct/credential signature has nested"));
                }
                if verification_key.kind != KeyKind::Ed25519 || verification_key.public.len() != 32
                {
                    return Err(TkaError::Decode("verification key not ed25519"));
                }
                // Direct/credential signatures verify with ZIP-215 (cofactored) ed25519, matching
                // Go's `ed25519consensus.Verify`.
                verify_ed25519_zip215(&verification_key.public, &sig_hash, &self.signature)
            }
            SigKind::Invalid => Err(TkaError::Decode("invalid signature kind")),
        }
    }
}

/// The most node keys a rotation chain may name before [`resign_nks`] trims it (Go `maxPrevKeys` in
/// `maybeTrimRotationSignatureChain`). It counts keys, not maps: a chain over a direct signature in
/// which every rotation names a key is 15 maps deep at 15 keys, so one more wrap reaches the 16 nested
/// maps Go's signature decoder allows (`MaxNestedLevels`). A signature that names no key (a
/// credential, or a rotation with an empty pubkey) adds a map but no key, so a chain with one is
/// already 16 maps deep at 15 keys and its wrap is 17 (see the Limits section of [`resign_nks`]).
const MAX_PREV_KEYS: usize = 15;

/// Re-sign a node-key signature for a new node key (Go `tka.ResignNKS`, `tka/sig.go`).
///
/// On a locked tailnet a rotated node key invalidates the node's signature. This wraps the old
/// signature `old_nks` in a [`SigKind::Rotation`] signature that certifies `node_key`, signed by the
/// node's own tailnet-lock key `signing_key` (the old chain's wrapping key). If `old_nks` already
/// names `node_key` as its `pubkey`, `old_nks` is returned unchanged. A chain that already names more
/// than 15 node keys is first trimmed to its newest 14 rotations over its original signature.
///
/// `node_key` is the 32 key bytes (Go `key.NodePublic`). As Go does, it is converted once to its
/// binary form (`np` and the key, `NodePublic.MarshalBinary`), which is compared byte for byte with
/// the old signature's `pubkey` and recorded in the new rotation.
///
/// `Ok` means only that `old_nks` decoded and was re-signed or passed through. Nothing here checks
/// that `old_nks` is authentic: the same-key pass-through compares pubkeys, not signatures. Whether
/// the result certifies the node is for authority verification
/// ([`Authority::node_key_authorized`]) to decide.
///
/// # Limits
///
/// Like Go, the trim counts only the node keys a chain names. A signature that names none, a
/// [`SigKind::Credential`] or a rotation with an empty pubkey, adds a nested map but is not counted.
/// So 15 rotations over a credential, or 15 rotations over a direct signature with one empty pubkey,
/// name 15 keys and are not trimmed, and the re-signed chain is 17 maps deep: past the 16 nested
/// levels that both Go's signature decoder and this crate's accept. For such an input this returns
/// `Ok` with bytes no decoder accepts, as Go's `ResignNKS` does, and Go's register path sends them
/// unchanged.
///
/// # Errors
///
/// [`TkaError::Decode`] if `old_nks` is not a node-key signature.
pub fn resign_nks(
    signing_key: &ed25519_dalek::SigningKey,
    node_key: &[u8; 32],
    old_nks: &[u8],
) -> Result<Vec<u8>, TkaError> {
    let node_key = node_key_binary(node_key);
    let old_sig = decode_node_key_signature(old_nks)?;
    if node_key[..] == old_sig.pubkey[..] {
        // The old signature names the node key we are using as its pubkey, so use it verbatim (Go:
        // "valid for"; only the pubkeys are compared).
        return Ok(old_nks.to_vec());
    }
    let nested = maybe_trim_rotation_signature_chain(old_sig, signing_key);
    Ok(sign_rotation_wrap(&node_key, Some(nested), signing_key).serialize())
}

/// Truncate a rotation chain so it names at most [`MAX_PREV_KEYS`] node keys (Go
/// `maybeTrimRotationSignatureChain`): the original signature keeps its place at the bottom, wrapped
/// again in the newest 14 rotations, each re-signed by `signing_key`. A non-rotation signature, or a
/// chain within the limit, is returned as it is. Go's version can only fail in signing, which cannot
/// fail here.
fn maybe_trim_rotation_signature_chain(
    sig: NodeKeySignature,
    signing_key: &ed25519_dalek::SigningKey,
) -> NodeKeySignature {
    if sig.sig_kind != SigKind::Rotation {
        return sig;
    }

    // Collect all the previous node keys, ordered from newest to oldest.
    let mut prev_pubkeys: Vec<&[u8]> = alloc::vec![&sig.pubkey];
    let mut nested = sig.nested.as_deref();
    while let Some(n) = nested {
        if !n.pubkey.is_empty() {
            prev_pubkeys.push(&n.pubkey);
        }
        if n.sig_kind != SigKind::Rotation {
            break;
        }
        nested = n.nested.as_deref();
    }

    if prev_pubkeys.len() <= MAX_PREV_KEYS {
        return sig;
    }

    // Rebuild the chain on the original signature, direct or credential (`nested`, as Go's loop leaves
    // it), wrapping it in `prev_pubkeys[13]` first and `prev_pubkeys[0]` last.
    let innermost = MAX_PREV_KEYS - 2;
    let mut result = sign_rotation_wrap(prev_pubkeys[innermost], nested.cloned(), signing_key);
    for pubkey in prev_pubkeys[..innermost].iter().rev() {
        result = sign_rotation_wrap(pubkey, Some(result), signing_key);
    }
    result
}

/// A [`SigKind::Rotation`] signature over `pubkey` nesting `nested`, signed by `signing_key` (Go's
/// `NodeKeySignature{SigKind: SigRotation, Pubkey, Nested}` followed by `TLPrivate.SignNKS`).
fn sign_rotation_wrap(
    pubkey: &[u8],
    nested: Option<NodeKeySignature>,
    signing_key: &ed25519_dalek::SigningKey,
) -> NodeKeySignature {
    use ed25519_dalek::Signer;
    let mut sig = NodeKeySignature {
        sig_kind: SigKind::Rotation,
        pubkey: pubkey.to_vec(),
        key_id: Vec::new(),
        signature: Vec::new(),
        nested: nested.map(alloc::boxed::Box::new),
        wrapping_pubkey: Vec::new(),
    };
    let sig_hash = sig.sig_hash();
    sig.signature = signing_key.sign(&sig_hash).to_bytes().to_vec();
    sig
}

/// The current authority state (Go `tka.State`): the set of trusted keys at a given chain head.
/// This is the minimal slice a client needs for [`Authority::node_key_authorized`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    /// The trusted keys.
    pub keys: Vec<Key>,
}

impl State {
    /// Find a trusted key by its id (Go `State.GetKey`).
    pub fn get_key(&self, key_id: &[u8]) -> Option<&Key> {
        self.keys.iter().find(|k| k.id() == key_id)
    }
}

/// A tailnet-lock authority as a client tracks it: the current trusted-key [`State`] and the chain
/// `head`. Built by replaying the AUM chain (or from a control-provided checkpoint); the client
/// then uses [`Authority::node_key_authorized`] to decide whether a peer is trusted.
#[derive(Debug, Clone)]
pub struct Authority {
    head: AumHash,
    state: State,
    /// The disablement values of the last checkpoint (Go `State.DisablementValues`), which
    /// [`valid_disablement`](Self::valid_disablement) checks a secret against.
    disablement_values: Vec<Vec<u8>>,
    /// Full replay state at `head` (keys with votes/meta, disablement values, StateIDs), used to
    /// prefill `state_at[head]` in [`inform_at`](Self::inform_at) as Go's `a.state` does
    /// (`tka/tka.go:592-594`). `None` only for authorities constructed via [`from_state`](Self::from_state).
    replay_state: Option<ReplayState>,
    /// The authority's StateID pair (Go `State.StateID1`, `State.StateID2`), fixed for the
    /// lifetime of the authority (`tka/tka.go:732-734`).
    state_id: (u64, u64),
}

impl Authority {
    /// Construct an authority directly from a known `head` and trusted-key `state`.
    ///
    /// # This is NOT a trust boundary
    /// `from_state` performs **no** signature or chain verification — it stores whatever `State`
    /// (trusted-key set) it is handed. It is safe only for state whose authenticity is already
    /// established by other means: test fixtures, or a checkpoint the caller has itself verified.
    /// For any state derived from an untrusted source (the control plane / `/machine/tka/*` sync
    /// RPC) use [`VerifiedAumChain::verify`] + [`Authority::from_verified_chain`], which the type
    /// system makes impossible to bypass. (A caller that fed attacker-controlled `State` here could
    /// trust forged keys and silently defeat tailnet lock — the exact threat TKA exists to stop.)
    #[doc(hidden)]
    pub fn from_state(head: AumHash, state: State) -> Authority {
        Authority {
            head,
            state,
            disablement_values: Vec::new(),
            replay_state: None,
            state_id: (0, 0),
        }
    }

    fn from_replay_state(head: AumHash, state: ReplayState) -> Authority {
        Authority {
            head,
            state: state.to_state(),
            disablement_values: state.disablement_values.clone(),
            state_id: state.state_id,
            replay_state: Some(state),
        }
    }

    /// The authority's `(state_id1, state_id2)` pair (Go `Authority.StateIDs`, `tka/tka.go:732-734`).
    ///
    /// Fixed for the lifetime of the authority and formatted as `"{id1}:{id2}"` when recording a
    /// locally force-disabled authority in `PersistState::disallowed_tka_state_ids` (Go
    /// `ipn/ipnlocal/tailnet-lock.go:550,820-821`).
    pub fn state_ids(&self) -> (u64, u64) {
        self.state_id
    }

    /// Whether `secret` is a disablement secret of this authority (Go `Authority.ValidDisablement`
    /// and `State.checkDisablement`, `tka/state.go:133-141`): its [`disablement_value`] equals one
    /// of the values the last checkpoint recorded, compared in constant time. An authority built by
    /// [`from_state`](Self::from_state) records none, so it accepts no secret.
    pub fn valid_disablement(&self, secret: &[u8]) -> bool {
        let derived = disablement_value(secret);
        self.disablement_values.iter().any(|candidate| {
            candidate.len() == derived.len()
                && candidate
                    .iter()
                    .zip(derived.iter())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0
        })
    }

    /// The current chain head hash (Go `Authority.Head`).
    pub fn head(&self) -> AumHash {
        self.head
    }

    /// The trusted-key state.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Whether `head` (e.g. decoded from `TkaInfo.head`) matches this authority's head. A client
    /// that finds a mismatch must resync before trusting verifications.
    pub fn head_matches(&self, head: &AumHash) -> bool {
        &self.head == head
    }

    /// Whether a key with the given `key_id` is currently trusted by this authority (Go
    /// `Authority.KeyTrusted` / a `State.GetKey(keyID) != nil` check).
    ///
    /// `key_id` is the 32-byte ed25519 public key (Go `Key25519`/`NLKey` id *is* the pubkey). This is
    /// the gate a mutation caller uses before attempting to sign: a node whose network-lock key is not
    /// trusted cannot produce a signature the authority would accept (see
    /// [`NodeKeySignature::sign_direct`] / [`Aum::sign`]), so the builder checks this first rather than
    /// submitting a doomed signature. Verify-and-log posture is unchanged — this only *reads* the
    /// trusted-key set.
    pub fn key_trusted(&self, key_id: &[u8]) -> bool {
        self.state.get_key(key_id).is_some()
    }

    /// The full trusted-key list with votes and metadata (Go `Authority.Keys`, `tka/tka.go:721-727`).
    ///
    /// Returns an empty `Vec` if this authority was built via the verify-only `from_state` helper.
    pub fn aum_keys(&self) -> Vec<AumKey> {
        self.replay_state
            .as_ref()
            .map(|s| s.keys.clone())
            .unwrap_or_default()
    }

    /// Generate a forking `Checkpoint` AUM that retroactively revokes `remove_keys` so any
    /// malicious updates signed by those keys are erased (Go `Authority.MakeRetroactiveRevocation`,
    /// `tka/tka.go:752-860`).
    ///
    /// If `fork_from` is `None`, walks backwards from the current head to find the latest ancestor
    /// (stopping at `oldest` or genesis) where none of `remove_keys` are trusted and `our_key` is
    /// trusted (`tka/tka.go:752-796`). The returned AUM is unsigned; the caller signs it with
    /// [`Aum::sign`] (and co-signs on additional nodes until its weight exceeds the compromised
    /// branch).
    ///
    /// # Errors
    /// Returns [`TkaError::BadChain`] if this authority lacks full replay state,
    /// [`TkaError::BadKeyState`] if `fork_from` is `None` and none of `remove_keys` is currently
    /// trusted or if revoking `remove_keys` would leave zero trusted keys, or
    /// [`TkaError::BadParent`] if walking the chain fails.
    pub fn make_retroactive_revocation(
        &self,
        storage: &dyn AumStore,
        oldest: AumHash,
        remove_keys: &[Vec<u8>],
        our_key: &[u8],
        fork_from: Option<AumHash>,
    ) -> Result<Aum, TkaError> {
        let mut state = self.replay_state.clone().ok_or(TkaError::BadChain)?;
        let parent = match fork_from {
            Some(h) => h,
            None => {
                // Go `tka/tka.go:810-819`: at least one key to revoke must currently be trusted.
                if !remove_keys.iter().any(|k| state.get_key(k).is_some()) {
                    return Err(TkaError::BadKeyState);
                }
                self.find_parent_for_rewrite(storage, oldest, remove_keys, our_key)?
            }
        };

        // Go `tka/tka.go:831-851`: remove every specified key from the current state.
        for key_to_revoke in remove_keys {
            if let Some(idx) = state.find_key_index(key_to_revoke) {
                state.keys.remove(idx);
            }
        }
        if state.keys.is_empty() {
            return Err(TkaError::BadKeyState);
        }

        let forking_aum = Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: Some(parent),
            key: None,
            key_id: Vec::new(),
            state: Some(state.to_aum_state()),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        forking_aum.static_validate()?;
        Ok(forking_aum)
    }

    /// Walk back from `self.head` to find the parent AUM for a retroactive revocation (Go
    /// `Authority.findParentForRewrite`, `tka/tka.go:752-796`).
    fn find_parent_for_rewrite(
        &self,
        storage: &dyn AumStore,
        oldest: AumHash,
        remove_keys: &[Vec<u8>],
        our_key: &[u8],
    ) -> Result<AumHash, TkaError> {
        let mut cursor = self.head;
        loop {
            if cursor == oldest {
                break;
            }
            let aum = storage.aum(&cursor).ok_or(TkaError::BadParent)?;
            let state =
                compute_state_at(storage, MAX_SYNC_ITER, cursor)?.ok_or(TkaError::BadParent)?;
            let key_trusted = remove_keys.iter().any(|k| state.get_key(k).is_some());
            if !key_trusted && state.get_key(our_key).is_some() {
                break;
            }
            let Some(parent) = aum.prev_aum_hash else {
                break;
            };
            cursor = parent;
        }
        Ok(cursor)
    }

    /// Verify that `node_key` is authorized under the current authority state by the given
    /// node-key-signature CBOR blob (Go `Authority.NodeKeyAuthorized`).
    ///
    /// `node_key` is the 32 key bytes, as Go takes a `key.NodePublic`. The signature names a node key
    /// in its binary form, `np` and the key (Go `NodePublic.MarshalBinary`), and is checked against
    /// that form of `node_key`, built here as Go's `verifySignature` builds it.
    ///
    /// Fail-closed: a credential-only signature, an untrusted authorizing key, a malformed blob, or
    /// a bad signature all return `Err`.
    ///
    /// # Errors
    ///
    /// Returns [`TkaError::Decode`] if `signature_cbor` is malformed,
    /// [`TkaError::CredentialCannotAuthorize`] for a credential-only signature,
    /// [`TkaError::UntrustedKey`] if the authorizing key is not in the current state,
    /// [`TkaError::NodeKeyMismatch`] if the signature does not cover `node_key`, or
    /// [`TkaError::BadSignature`] if cryptographic verification fails.
    pub fn node_key_authorized(
        &self,
        node_key: &[u8; 32],
        signature_cbor: &[u8],
    ) -> Result<(), TkaError> {
        // Go `Authority.NodeKeyAuthorized` is `NodeKeyAuthorizedWithDetails` with the details
        // discarded; keep a single verify path so the two can never diverge.
        self.node_key_authorized_with_details(node_key, signature_cbor)
            .map(|_details| ())
    }

    /// As [`node_key_authorized`](Authority::node_key_authorized), but on success also returns the
    /// [`RotationDetails`] of the signature — `Some` iff it is a [`SigKind::Rotation`] chain, `None`
    /// otherwise. Mirrors Go `Authority.NodeKeyAuthorizedWithDetails`.
    ///
    /// The verification performed is byte-identical to [`node_key_authorized`](Authority::node_key_authorized)
    /// (same decode → credential-reject → trusted-key lookup → signature check); the details are a
    /// pure post-success walk of the already-decoded nested chain, never an extra cryptographic
    /// operation. A netmap-wide rotation filter feeds these details to drop peers presenting a
    /// rotated-away node key.
    ///
    /// # Errors
    ///
    /// Same as [`node_key_authorized`](Authority::node_key_authorized): [`TkaError::Decode`],
    /// [`TkaError::CredentialCannotAuthorize`], [`TkaError::UntrustedKey`],
    /// [`TkaError::NodeKeyMismatch`], or [`TkaError::BadSignature`].
    pub fn node_key_authorized_with_details(
        &self,
        node_key: &[u8; 32],
        signature_cbor: &[u8],
    ) -> Result<Option<RotationDetails>, TkaError> {
        let sig = decode_node_key_signature(signature_cbor)?;
        // A credential signature can never authorize a node on its own.
        if sig.sig_kind == SigKind::Credential {
            return Err(TkaError::CredentialCannotAuthorize);
        }
        let key_id = sig.authorizing_key_id()?;
        let key = self.state.get_key(key_id).ok_or(TkaError::UntrustedKey)?;
        sig.verify_signature(&node_key_binary(node_key), key)?;
        sig.rotation_details()
    }
}

/// Compute the [`AumHash`] of an AUM given its canonical CBOR serialization. Exposed so a chain
/// replayer can link AUMs (`PrevAUMHash`) without re-deriving the hash function.
pub fn aum_hash(canonical_cbor: &[u8]) -> AumHash {
    AumHash(blake2s_256(canonical_cbor))
}

/// A trusted-key payload as carried *inside* an [`Aum`] (`AUMAddKey`/`AUMUpdateKey`) or a
/// checkpoint [`AumState`] — Go `tka.Key`, full wire shape (the verify-path [`Key`] is a leaner
/// slice that omits `meta`, which the node-key-signature path never needs).
///
/// CBOR keymap (Go `cbor:"…,keyasint"`): `kind`=1, `votes`=2, `public`=3, `meta`=**12** (omitempty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AumKey {
    /// Key algorithm (`Key25519` = 1).
    pub kind: KeyKind,
    /// Voting weight.
    pub votes: u32,
    /// Raw public key bytes (32 for Ed25519); the key id for `Key25519`.
    pub public: Vec<u8>,
    /// Optional metadata (Go `map[string]string`); omitted from CBOR when empty.
    pub meta: Vec<(alloc::string::String, alloc::string::String)>,
}

impl AumKey {
    /// The key id (for `Key25519`, the public key verbatim — Go `Key.ID`).
    pub fn id(&self) -> &[u8] {
        &self.public
    }

    /// Validate this key's well-formedness, mirroring Go `Key.StaticValidate` (`tka/key.go`,
    /// v1.100.0). A trusted key folded into the state with an out-of-range `votes` would contribute
    /// the wrong weight to `pick_next_aum` fork resolution, so a node that accepts it diverges from
    /// one that rejects it — a consensus split. Checked at decode/fold time.
    ///
    /// Rules (exact Go parity): `votes` must be `1..=4096` (`0` → "key votes must be non-zero",
    /// `>4096` → "excessive key weight"); the metadata byte total (Σ key+value lengths) must be
    /// `≤ MAX_META_BYTES`; the kind must be a recognized key kind (`Key25519`).
    pub fn static_validate(&self) -> Result<(), TkaError> {
        if self.votes > MAX_KEY_VOTES {
            return Err(TkaError::BadKeyState);
        }
        if self.votes == 0 {
            return Err(TkaError::BadKeyState);
        }
        let meta_bytes: usize = self.meta.iter().map(|(k, v)| k.len() + v.len()).sum();
        if meta_bytes > MAX_META_BYTES {
            return Err(TkaError::BadKeyState);
        }
        // `kind` is the `KeyKind` enum (only `Ed25519`), so an unrecognized kind is unrepresentable
        // here — Go's `default → "unrecognized key kind"` arm can't be hit by a decoded `AumKey`.
        match self.kind {
            KeyKind::Ed25519 => {}
        }
        Ok(())
    }

    /// The leaner verify-path [`Key`] view of this key (drops `meta`, which the node-key-signature
    /// verification path never reads). Used by the replayer to populate the trusted-key [`State`].
    pub fn to_key(&self) -> Key {
        Key {
            kind: self.kind,
            votes: self.votes,
            public: self.public.clone(),
        }
    }

    fn kind_u8(&self) -> u8 {
        match self.kind {
            KeyKind::Ed25519 => 1,
        }
    }

    fn to_cbor(&self) -> Value {
        cbor::int_map([
            (1, Some(Value::Uint(self.kind_u8() as u64))),
            (2, Some(Value::Uint(self.votes as u64))),
            (3, Some(Value::Bytes(self.public.clone()))),
            (12, meta_to_cbor(&self.meta)),
        ])
    }
}

/// A full authority-state snapshot as carried in an `AUMCheckpoint` (Go `tka.State`).
///
/// CBOR keymap: `last_aum_hash`=1, `disablement_values`=2, `keys`=3, `state_id1`=4 (omitempty),
/// `state_id2`=5 (omitempty). Keys 1/2/3 are **non-`omitempty`**, and Go's `fxamacker/cbor`
/// distinguishes a **nil** slice/pointer from an **empty-but-present** one: a nil field encodes as
/// CBOR **null** (`0xf6`), an empty-non-nil slice as an empty **array** (`0x80`). `last_aum_hash`,
/// `disablement_values`, and `keys` are therefore `Option`: `None` ⇒ Go nil ⇒ `0xf6`; `Some(vec)`
/// (incl. `Some(empty)`) ⇒ array. Getting this wrong changes the checkpoint's `Hash` — and thus the
/// chain head — versus Go, so it is consensus-relevant (this was a recorded interop bug; fixed here).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AumState {
    /// The hash of the AUM this state was produced by (Go `LastAUMHash`); `None` (Go nil) ⇒ null.
    pub last_aum_hash: Option<AumHash>,
    /// Disablement secret hashes (Go `DisablementValues`). `None` (Go nil) ⇒ CBOR null `0xf6`;
    /// `Some(vec)` ⇒ array (empty array `0x80` when `Some(vec![])`).
    pub disablement_values: Option<Vec<Vec<u8>>>,
    /// The trusted keys at this state (Go `Keys`). `None` (Go nil) ⇒ CBOR null `0xf6`; `Some(vec)` ⇒
    /// array.
    pub keys: Option<Vec<AumKey>>,
    /// Optional state identifier, high half (Go `StateID1`); omitted from CBOR when 0.
    pub state_id1: u64,
    /// Optional state identifier, low half (Go `StateID2`); omitted from CBOR when 0.
    pub state_id2: u64,
}

impl AumState {
    fn to_cbor(&self) -> Value {
        cbor::int_map([
            (
                1,
                Some(match &self.last_aum_hash {
                    Some(h) => Value::Bytes(h.0.to_vec()),
                    None => Value::Null,
                }),
            ),
            (
                2,
                Some(match &self.disablement_values {
                    // Go nil ⇒ CBOR null; Some(vec) ⇒ array (empty array for Some(vec![])).
                    None => Value::Null,
                    Some(vals) => {
                        Value::Array(vals.iter().map(|d| Value::Bytes(d.clone())).collect())
                    }
                }),
            ),
            (
                3,
                Some(match &self.keys {
                    None => Value::Null,
                    Some(keys) => Value::Array(keys.iter().map(AumKey::to_cbor).collect()),
                }),
            ),
            (
                4,
                (self.state_id1 != 0).then_some(Value::Uint(self.state_id1)),
            ),
            (
                5,
                (self.state_id2 != 0).then_some(Value::Uint(self.state_id2)),
            ),
        ])
    }

    /// Validate this state for inclusion in a `Checkpoint` AUM, mirroring Go
    /// `State.staticValidateCheckpoint` (`tka/state.go`, v1.100.0). A checkpoint replaces the entire
    /// trusted-key set, so a malformed one a Rust node accepts but a Go node rejects (or vice versa)
    /// is a consensus split; a zero-key checkpoint would silently disable the authority.
    ///
    /// Rules (exact Go parity):
    /// - `last_aum_hash` must be `None` ("cannot specify a parent AUM" — a checkpoint roots a state).
    /// - disablement values: **≥1**, **≤ MAX_DISABLEMENT_VALUES**, each exactly `DISABLEMENT_LENGTH`
    ///   bytes, **no duplicates**.
    /// - keys: **≥1**, **≤ MAX_KEYS**, each [`AumKey::static_validate`]s, **no duplicate key ids**.
    ///
    /// Treats `None` (Go nil) the same as an empty slice for the count checks (a nil `keys`/
    /// `disablement_values` fails the "≥1" requirement, exactly as Go's `len(nil) == 0`).
    pub fn static_validate_checkpoint(&self) -> Result<(), TkaError> {
        if self.last_aum_hash.is_some() {
            return Err(TkaError::BadKeyState);
        }

        let disablements = self.disablement_values.as_deref().unwrap_or(&[]);
        if disablements.is_empty() || disablements.len() > MAX_DISABLEMENT_VALUES {
            return Err(TkaError::BadKeyState);
        }
        for (i, ds) in disablements.iter().enumerate() {
            if ds.len() != DISABLEMENT_LENGTH {
                return Err(TkaError::BadKeyState);
            }
            // O(n²) dedup — bounded by MAX_DISABLEMENT_VALUES (32), so trivially small. Mirrors Go's
            // nested-loop `bytes.Equal` check.
            if disablements[..i].iter().any(|other| other == ds) {
                return Err(TkaError::BadKeyState);
            }
        }

        let keys = self.keys.as_deref().unwrap_or(&[]);
        if keys.is_empty() || keys.len() > MAX_KEYS {
            return Err(TkaError::BadKeyState);
        }
        for (i, k) in keys.iter().enumerate() {
            k.static_validate()?;
            // Duplicate key-id check (Go compares `Key.ID()` pairwise). Bounded by MAX_KEYS (512).
            if keys[..i].iter().any(|other| other.id() == k.id()) {
                return Err(TkaError::BadKeyState);
            }
        }
        Ok(())
    }
}

/// A signature attached to an [`Aum`] (Go `tkatype.Signature`): which trusted key signed, and the
/// signature bytes. CBOR keymap: `key_id`=1, `signature`=2 (both non-`omitempty`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AumSignature {
    /// The id of the trusted key that produced `signature`.
    pub key_id: Vec<u8>,
    /// The raw signature bytes.
    pub signature: Vec<u8>,
}

impl AumSignature {
    fn to_cbor(&self) -> Value {
        // Both fields are non-`omitempty` in Go, so an empty/nil `[]byte` encodes as CBOR null
        // (`0xf6`), not as an empty byte string (`0x40`) and not omitted — same rule as the AUM's
        // genesis `prev_aum_hash`. (Go's `TestSerialization` Signature vector ends `02 f6`.)
        cbor::int_map([
            (1, Some(bytes_or_null(&self.key_id))),
            (2, Some(bytes_or_null(&self.signature))),
        ])
    }
}

/// An Authority Update Message (Go `tka.AUM`): one link in the tailnet-lock chain. This is the
/// acquisition-side type a client replays to derive the trusted-key [`State`] (the verify-only path
/// in [`Authority`] doesn't need it). Serialization is byte-exact with Go's `fxamacker/cbor`
/// (CTAP2) so [`Aum::hash`]/[`Aum::sig_hash`] match Go's `AUM.Hash`/`AUM.SigHash`.
///
/// CBOR keymap (Go `cbor:"…,keyasint"`): `message_kind`=1, `prev_aum_hash`=2 (both
/// **non-`omitempty`**; a nil `prev` encodes as CBOR null, *not* omitted), `key`=3, `key_id`=4,
/// `state`=5, `votes`=6, `meta`=7, `signatures`=**23** (all `omitempty`). Key 23 is the last key
/// encodable in a single CBOR head byte, which is why Go put `Signatures` there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aum {
    /// The kind of update.
    pub message_kind: AumKind,
    /// The hash of the previous AUM in the chain (`None`/empty = genesis, encodes as CBOR null).
    pub prev_aum_hash: Option<AumHash>,
    /// `AUMAddKey`/`AUMUpdateKey`: the key being added.
    pub key: Option<AumKey>,
    /// `AUMRemoveKey`/`AUMUpdateKey`: the id of the key being removed/updated.
    pub key_id: Vec<u8>,
    /// `AUMCheckpoint`: the full state snapshot.
    pub state: Option<AumState>,
    /// `AUMUpdateKey`: the new vote weight (Go `*uint`; `None` = unchanged/omitted).
    pub votes: Option<u32>,
    /// `AUMUpdateKey`: new metadata.
    pub meta: Vec<(alloc::string::String, alloc::string::String)>,
    /// The signatures over this AUM's [`Aum::sig_hash`].
    pub signatures: Vec<AumSignature>,
}

impl Aum {
    fn message_kind_u8(&self) -> u8 {
        self.message_kind.to_u8()
    }

    /// Build the canonical CBOR value. When `include_signatures` is false, key 23 is omitted (the
    /// [`Aum::sig_hash`] preimage — Go nils `Signatures`, which `omitempty`-drops it).
    fn to_cbor(&self, include_signatures: bool) -> Value {
        let signatures = if include_signatures && !self.signatures.is_empty() {
            Some(Value::Array(
                self.signatures.iter().map(AumSignature::to_cbor).collect(),
            ))
        } else {
            None
        };
        cbor::int_map([
            // key 1, NON-omitempty.
            (1, Some(Value::Uint(self.message_kind_u8() as u64))),
            // key 2, NON-omitempty: a nil prev hash is CBOR null, never omitted.
            (
                2,
                Some(match &self.prev_aum_hash {
                    Some(h) => Value::Bytes(h.0.to_vec()),
                    None => Value::Null,
                }),
            ),
            (3, self.key.as_ref().map(AumKey::to_cbor)),
            (4, nonempty_bytes(&self.key_id)),
            (5, self.state.as_ref().map(AumState::to_cbor)),
            (6, self.votes.map(|v| Value::Uint(v as u64))),
            (7, meta_to_cbor(&self.meta)),
            (23, signatures),
        ])
    }

    /// The canonical CBOR serialization including signatures (Go `AUM.Serialize`).
    pub fn serialize(&self) -> Vec<u8> {
        self.to_cbor(/* include_signatures = */ true).to_vec()
    }

    /// The chain-link hash: `BLAKE2s-256` of the full serialization (Go `AUM.Hash`).
    pub fn hash(&self) -> AumHash {
        AumHash(blake2s_256(&self.serialize()))
    }

    /// The signing digest: `BLAKE2s-256` of the serialization with `signatures` omitted (Go
    /// `AUM.SigHash`).
    pub fn sig_hash(&self) -> [u8; AUM_HASH_LEN] {
        blake2s_256(&self.to_cbor(/* include_signatures = */ false).to_vec())
    }

    /// Build a **genesis `Checkpoint` AUM** establishing a new tailnet lock with the given trusted
    /// `keys` and `disablement_values` — the AUM a node signs and submits as the `GenesisAUM` of
    /// `/machine/tka/init/begin` (Go `tka.UpdateBuilder`'s checkpoint that `NetworkLockInit` seeds).
    ///
    /// The result is a `Checkpoint` with **no parent** (`prev_aum_hash: None`, the genesis), an
    /// [`AumState`] carrying the keys + disablement values and a **nil** `last_aum_hash` (a checkpoint
    /// roots a state; Go requires `State.LastAUMHash == nil` for a genesis checkpoint), and the
    /// per-kind-forbidden fields (`key`/`key_id`/`votes`/`meta`) left empty. `state_id` is left 0 (Go
    /// seeds random StateIDs for a *fresh* authority, but they are not consensus-load-bearing for the
    /// genesis a node proposes — control assigns the authoritative chain; a 0 StateID encodes as the
    /// omitted CBOR field, the same as any unset checkpoint StateID).
    ///
    /// `disablement_values` must each be a [`disablement_value`] output (a 32-byte Argon2i digest);
    /// the caller derives them from the operator's disablement secret(s). The returned AUM is **not**
    /// signed — the caller signs it with [`Aum::sign`] using the network-lock key (which must be one
    /// of `keys` for the genesis to self-certify under [`VerifiedAumChain::verify`]).
    ///
    /// # Errors
    /// [`Aum::static_validate`]'s checkpoint rules: ≥1 trusted key (each valid: `Key25519`, votes
    /// 1..=4096), ≥1 disablement value each exactly 32 bytes (no dups, ≤ max), and the checkpoint
    /// field allow-list. Returns the structural error rather than producing an AUM control would
    /// reject.
    pub fn new_genesis_checkpoint(
        keys: Vec<AumKey>,
        disablement_values: Vec<Vec<u8>>,
    ) -> Result<Aum, TkaError> {
        let aum = Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: None,
            key: None,
            key_id: Vec::new(),
            state: Some(AumState {
                last_aum_hash: None,
                disablement_values: Some(disablement_values),
                keys: Some(keys),
                state_id1: 0,
                state_id2: 0,
            }),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        // Validate the genesis structure up front (Go's builder StaticValidates before signing) so a
        // caller can't sign + submit a checkpoint control would reject.
        aum.static_validate()?;
        Ok(aum)
    }

    /// Sign this AUM with a network-lock private key, appending the signature to [`Aum::signatures`]
    /// (Go `NLPrivate.SignAUM` / `tka.UpdateBuilder` `mkUpdate`).
    ///
    /// The signature is over [`Aum::sig_hash`] (the serialization with `signatures` nil'd), and the
    /// `key_id` recorded is the signer's 32-byte ed25519 public key verbatim — Go's `Key25519`/`NLKey`
    /// id *is* its public key (`tka/key.go`, `types/key/nl.go` `KeyID`). The signature is plain RFC
    /// 8032 ed25519 (`ed25519.Sign`); an AUM leaf is verified under ZIP-215 (`ed25519consensus`),
    /// which is a superset that accepts a standard dalek signature — the same valid sign-dalek /
    /// verify-zip215 relationship the verify path's tests rely on. Takes a raw [`ed25519_dalek::SigningKey`]
    /// so this crate stays free of a key-wrapper dependency; the caller (e.g. `ts_runtime`) holds the
    /// `NetworkLockPrivateKey` and passes its inner signing key.
    ///
    /// Note: this does NOT call [`Aum::static_validate`] — the caller (the AUM builder) is responsible
    /// for validating structure before signing, mirroring Go's builder which `StaticValidate`s the
    /// update before `mkUpdate` signs it.
    pub fn sign(&mut self, signing_key: &ed25519_dalek::SigningKey) {
        use ed25519_dalek::Signer;
        let sig_hash = self.sig_hash();
        let key_id = signing_key.verifying_key().to_bytes().to_vec();
        let signature = signing_key.sign(&sig_hash).to_bytes().to_vec();
        self.signatures.push(AumSignature { key_id, signature });
    }

    /// Validate this AUM's structural well-formedness, mirroring Go `AUM.StaticValidate`
    /// (`tka/aum.go`, v1.100.0). Run **before** folding (and at decode time). Because the chain-link
    /// [`Aum::hash`] covers *every present field*, an AUM carrying fields foreign to its kind hashes
    /// differently than the canonical/stripped form — so if one node folds it (no static-validate)
    /// while another rejects it, they derive different heads = a consensus split. This is the gate
    /// that keeps both sides byte-identical on what counts as a well-formed AUM.
    ///
    /// Rules (exact Go parity):
    /// - if `key` is present, it must [`AumKey::static_validate`];
    /// - every signature must have `key_id` of length 32 **and** `signature` of length 64;
    /// - if `state` is present, it must [`AumState::static_validate_checkpoint`];
    /// - per-kind field allow-lists:
    ///   - `AddKey`: must have `key`; must NOT set `key_id`/`state`/`votes`/`meta`;
    ///   - `RemoveKey`: must have `key_id`; must NOT set `key`/`state`/`votes`/`meta`;
    ///   - `UpdateKey`: must have `key_id` **and** (`votes` or `meta`); must NOT set `key`/`state`;
    ///   - `Checkpoint`: must have `state`; must NOT set `key_id`/`key`/`votes`/`meta`;
    ///   - `NoOp`/`Invalid`/unknown: no field constraints (Go's forward-compat `default`).
    ///
    /// # `key_id`/`meta` nil-vs-empty (a decoder invariant, not a divergence today)
    /// Go's allow-list tests are asymmetric: the *required*-field checks use `len(KeyID)==0`, but the
    /// *forbidden*-field checks use `KeyID != nil` / `Meta != nil` — so in Go an empty-but-**non-nil**
    /// `[]byte{}`/`map{}` counts as "present". This fork models `key_id` as `Vec<u8>` and `meta` as a
    /// `Vec` (no nil-vs-empty distinction), so "present" == non-empty here. This is **not** an
    /// accept/reject divergence in practice: Go's encoder `omitempty`-drops an empty `key_id`/`meta`,
    /// so a well-formed AUM never carries an empty-non-nil one, and on the wire an absent field
    /// decodes to the nil/empty representation either way. The invariant the future AUM wire decoder
    /// (chunk 2) MUST uphold to stay consensus-identical with Go: decode an **absent OR empty** key 4
    /// / key 7 to the empty `Vec` (i.e. collapse Go's empty-non-nil into "absent"), never surfacing a
    /// distinct empty-but-present state that would flip one of these checks.
    ///
    /// The same invariant covers **`prev_aum_hash` (key 2)**: Go `AUM.StaticValidate` rejects a
    /// present-but-zero-length `PrevAUMHash` ("absent parent must be a nil slice"), but this fork's
    /// `Option<AumHash>` (`AumHash` wraps a fixed `[u8; 32]`) can only be `None` (nil) or a full
    /// 32-byte hash — Go's rejected empty-non-nil state is structurally unrepresentable, so the check
    /// is unnecessary here. The decoder MUST likewise map an absent OR empty key-2 byte string to
    /// `None`, never an empty-present hash, or a future widening of the representation could
    /// reintroduce that divergence.
    pub fn static_validate(&self) -> Result<(), TkaError> {
        if let Some(key) = &self.key {
            key.static_validate()?;
        }
        for sig in &self.signatures {
            if sig.key_id.len() != 32 || sig.signature.len() != 64 {
                return Err(TkaError::Decode(
                    "AUM signature has missing keyID or malformed signature",
                ));
            }
        }
        if let Some(state) = &self.state {
            state.static_validate_checkpoint()?;
        }

        // Field-presence shorthands for the per-kind allow-lists.
        let has_key = self.key.is_some();
        let has_key_id = !self.key_id.is_empty();
        let has_state = self.state.is_some();
        let has_votes = self.votes.is_some();
        let has_meta = !self.meta.is_empty();

        match self.message_kind {
            AumKind::AddKey => {
                if !has_key {
                    return Err(TkaError::Decode("AddKey AUMs must contain a key"));
                }
                if has_key_id || has_state || has_votes || has_meta {
                    return Err(TkaError::Decode("AddKey AUMs may only specify a Key"));
                }
            }
            AumKind::RemoveKey => {
                if !has_key_id {
                    return Err(TkaError::Decode("RemoveKey AUMs must specify a key ID"));
                }
                if has_key || has_state || has_votes || has_meta {
                    return Err(TkaError::Decode("RemoveKey AUMs may only specify a KeyID"));
                }
            }
            AumKind::UpdateKey => {
                if !has_key_id {
                    return Err(TkaError::Decode("UpdateKey AUMs must specify a key ID"));
                }
                if !has_votes && !has_meta {
                    return Err(TkaError::Decode(
                        "UpdateKey AUMs must contain an update to votes or key metadata",
                    ));
                }
                if has_key || has_state {
                    return Err(TkaError::Decode(
                        "UpdateKey AUMs may only specify KeyID, Votes, and Meta",
                    ));
                }
            }
            AumKind::Checkpoint => {
                if !has_state {
                    return Err(TkaError::Decode("Checkpoint AUMs must specify the state"));
                }
                if has_key_id || has_key || has_votes || has_meta {
                    return Err(TkaError::Decode("Checkpoint AUMs may only specify State"));
                }
            }
            // Only Rust callers can construct a second spelling for an existing wire kind.
            AumKind::Unknown(n) if AumKind::from_u8(n).is_some() => {
                return Err(TkaError::Decode("known AUM kind represented as unknown"));
            }
            // NoOp, Invalid and any unknown (future) kind: no field constraints, matching Go's
            // `AUMNoOp` empty case and tolerant `default` (`tka/aum.go:216-223`).
            AumKind::NoOp | AumKind::Invalid | AumKind::Unknown(_) => {}
        }
        Ok(())
    }
}

/// `Some(TextMap)` for a non-empty `map[string]string`, else `None` (the `omitempty` rule). Keys are
/// UTF-8 text; CTAP2 canonical ordering is applied at encode time by [`cbor::Value::TextMap`].
fn meta_to_cbor(meta: &[(alloc::string::String, alloc::string::String)]) -> Option<Value> {
    if meta.is_empty() {
        return None;
    }
    Some(Value::TextMap(
        meta.iter()
            .map(|(k, v)| (k.as_bytes().to_vec(), Value::Text(v.as_bytes().to_vec())))
            .collect(),
    ))
}

fn blake2s_256(data: &[u8]) -> [u8; AUM_HASH_LEN] {
    let mut hasher = Blake2s256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut h = [0u8; AUM_HASH_LEN];
    h.copy_from_slice(&out);
    h
}

/// `Some(Bytes)` when `b` is non-empty, else `None` — the `omitempty` rule for byte fields.
fn nonempty_bytes(b: &[u8]) -> Option<Value> {
    if b.is_empty() {
        None
    } else {
        Some(Value::Bytes(b.to_vec()))
    }
}

/// A byte string, or CBOR null when empty — the encoding Go's `fxamacker/cbor` produces for a
/// **non-`omitempty`** `[]byte` field that is nil/empty (e.g. `tkatype.Signature.{KeyID,Signature}`,
/// or an AUM's genesis `PrevAUMHash`). Distinct from [`nonempty_bytes`], which *omits* the field.
fn bytes_or_null(b: &[u8]) -> Value {
    if b.is_empty() {
        Value::Null
    } else {
        Value::Bytes(b.to_vec())
    }
}

// ===========================================================================================
// AUM-chain replay (issue #7, chunk 1B) — the acquisition-side derivation of a trusted-key
// `State`/`Authority` from a chain of `Aum`s, mirroring Go `tka/state.go` + `tka/tka.go`.
// ===========================================================================================

/// The mutable trusted-key state a replay folds AUMs into. Carries the keys plus the hash of the
/// last AUM applied (Go `State.LastAUMHash`), which the next AUM's `prev_aum_hash` must match.
/// Distinct from the public [`State`] (which is the verify-only snapshot the [`Authority`] exposes);
/// this one tracks the chain cursor needed during replay.
#[derive(Debug, Clone, Default)]
struct ReplayState {
    keys: Vec<AumKey>,
    /// The disablement values of the last checkpoint applied (Go `State.DisablementValues`).
    disablement_values: Vec<Vec<u8>>,
    last_aum_hash: Option<AumHash>,
    /// Go `State.StateID1`/`StateID2`: taken from the checkpoint the state starts at, and `(0, 0)`
    /// for a state that starts at an `AddKey`/`NoOp` genesis (Go's zero `State`). Every checkpoint
    /// applied later must carry the same pair (`tka/state.go:176-183`, "checkpointed state has an
    /// incorrect stateID").
    state_id: (u64, u64),
}

impl ReplayState {
    fn get_key(&self, key_id: &[u8]) -> Option<&AumKey> {
        self.keys.iter().find(|k| k.id() == key_id)
    }

    fn find_key_index(&self, key_id: &[u8]) -> Option<usize> {
        self.keys.iter().position(|k| k.id() == key_id)
    }

    /// The total signing weight of `aum` under this state (Go `AUM.Weight`): the sum of `votes` over
    /// the **distinct** keys (deduped by key id) that both signed the AUM *and* are trusted here.
    /// An unknown signing key contributes 0; a key that signed twice counts once.
    fn weight(&self, aum: &Aum) -> u64 {
        let mut seen: Vec<&[u8]> = Vec::new();
        let mut weight: u64 = 0;
        for sig in &aum.signatures {
            let id = sig.key_id.as_slice();
            if seen.contains(&id) {
                continue;
            }
            if let Some(key) = self.get_key(id) {
                weight += key.votes as u64;
                seen.push(id);
            }
        }
        weight
    }

    /// Fold one already-signature-verified AUM into the state (Go `State.applyVerifiedAUM`).
    ///
    /// Checks the parent-hash chain link first, then applies the per-kind mutation, and advances
    /// `last_aum_hash` to the applied AUM's own hash so the next link can be verified.
    ///
    /// A state with no `last_aum_hash` yet has no AUM to chain from, so the AUM is where the state
    /// starts ([`start_at`](Self::start_at), Go `computeStateAt`'s starting point).
    fn apply_verified_aum(&mut self, aum: &Aum) -> Result<(), TkaError> {
        let Some(head) = &self.last_aum_hash else {
            return self.start_at(aum);
        };
        // Once the chain is rolling, the AUM must name the current head as its parent.
        if aum.prev_aum_hash.as_ref() != Some(head) {
            return Err(TkaError::BadParent);
        }
        self.apply_kind(aum)?;
        self.last_aum_hash = Some(aum.hash());
        Ok(())
    }

    /// Start this (empty) state at `aum`, as Go `computeStateAt` (`tka/tka.go:265-292`) and
    /// `Bootstrap` (`tka/tka.go:536-560`) do:
    ///
    /// - A **checkpoint** carries the whole state, so the state is its snapshot, StateIDs included
    ///   (Go `curs.State.cloneForUpdate(&curs)`), whatever its parent: a node may bootstrap from a
    ///   later checkpoint, not only the first AUM. No StateID comparison happens here: in Go a
    ///   starting checkpoint never goes through `applyVerifiedAUM`.
    /// - Otherwise the AUM must be a **genesis**: no parent, and a `NoOp` or `AddKey` applied to
    ///   the zero state ("invalid genesis update" for any other kind).
    fn start_at(&mut self, aum: &Aum) -> Result<(), TkaError> {
        if aum.message_kind == AumKind::Checkpoint {
            let snapshot = aum
                .state
                .as_ref()
                .ok_or(TkaError::Decode("checkpoint AUM missing state"))?;
            *self = ReplayState {
                keys: snapshot.keys.clone().unwrap_or_default(),
                disablement_values: snapshot.disablement_values.clone().unwrap_or_default(),
                last_aum_hash: Some(aum.hash()),
                state_id: (snapshot.state_id1, snapshot.state_id2),
            };
            return Ok(());
        }
        if aum.prev_aum_hash.is_some() {
            return Err(TkaError::BadParent);
        }
        if !matches!(aum.message_kind, AumKind::NoOp | AumKind::AddKey) {
            return Err(TkaError::BadChain);
        }
        *self = ReplayState::default();
        self.apply_kind(aum)?;
        self.last_aum_hash = Some(aum.hash());
        Ok(())
    }

    /// The per-kind mutation of [`apply_verified_aum`](Self::apply_verified_aum) (Go
    /// `State.applyVerifiedAUM`'s `switch`, `tka/state.go:167-253`), the parent link already
    /// checked.
    fn apply_kind(&mut self, aum: &Aum) -> Result<(), TkaError> {
        match aum.message_kind {
            AumKind::NoOp | AumKind::Invalid | AumKind::Unknown(_) => {
                // No state change (unknown/forward-compat kinds are tolerated as no-ops, matching
                // Go's `default` arm, `tka/state.go:243-253`). The chain cursor still advances.
            }
            AumKind::Checkpoint => {
                // A checkpoint replaces the whole state with its snapshot, and must carry this
                // state's StateIDs (Go "checkpointed state has an incorrect stateID") — otherwise
                // it belongs to a different authority and replaying it would silently fork the
                // trusted-key set. A state that started at an `AddKey`/`NoOp` genesis has StateIDs
                // `(0, 0)`, as Go's zero `State` does.
                let state = aum
                    .state
                    .as_ref()
                    .ok_or(TkaError::Decode("checkpoint AUM missing state"))?;
                if (state.state_id1, state.state_id2) != self.state_id {
                    return Err(TkaError::BadKeyState);
                }
                // A nil `keys` (Go nil) means "no trusted keys", i.e. the empty set. Its
                // disablement values replace the held ones too (Go copies the checkpoint's whole
                // state).
                self.keys = state.keys.clone().unwrap_or_default();
                self.disablement_values = state.disablement_values.clone().unwrap_or_default();
            }
            AumKind::AddKey => {
                let key = aum
                    .key
                    .as_ref()
                    .ok_or(TkaError::Decode("AddKey AUM missing key"))?;
                if self.get_key(key.id()).is_some() {
                    return Err(TkaError::BadKeyState);
                }
                self.keys.push(key.clone());
            }
            AumKind::UpdateKey => {
                let idx = self
                    .find_key_index(&aum.key_id)
                    .ok_or(TkaError::BadKeyState)?;
                // Mirror Go `applyVerifiedAUM` (AUMUpdateKey): each field is applied only when the
                // update carries it — `if update.Votes != nil` / `if update.Meta != nil`. `votes`
                // maps cleanly to `Option<u32>`. `meta` is a `Vec`, which cannot distinguish Go's
                // nil map (leave unchanged) from an empty-but-present map (clear) — we treat empty
                // as "not carried / leave unchanged", matching the nil case. The empty-but-present
                // "clear meta" case is both unrepresentable here and verify-irrelevant (the
                // verify-path `Key` drops `meta` entirely via `to_key`, so it never reaches a
                // `node_key_authorized` decision); document the limitation rather than assign
                // unconditionally, which would wrongly wipe `meta` on a votes-only update.
                if let Some(votes) = aum.votes {
                    self.keys[idx].votes = votes;
                }
                if !aum.meta.is_empty() {
                    self.keys[idx].meta = aum.meta.clone();
                }
                // Go `applyVerifiedAUM` re-runs `k.StaticValidate()` after the mutation and errors
                // "updated key fails validation" if the *result* is invalid (e.g. votes set to 0 or
                // > 4096). Without this, an out-of-range UpdateKey one node accepts and another
                // rejects flips fork weight → consensus split.
                self.keys[idx].static_validate()?;
            }
            AumKind::RemoveKey => {
                // Last-key guard (Go `aumVerify`): refuse to remove the final trusted key — that
                // would leave the authority with an empty key set and effectively disable tailnet
                // lock. Checked against the key id, before the removal.
                if self.keys.len() == 1 && self.keys[0].id() == aum.key_id.as_slice() {
                    return Err(TkaError::BadKeyState);
                }
                let idx = self
                    .find_key_index(&aum.key_id)
                    .ok_or(TkaError::BadKeyState)?;
                self.keys.remove(idx);
            }
        }
        Ok(())
    }

    /// The verify-path [`State`] snapshot (just the trusted keys).
    fn to_state(&self) -> State {
        State {
            keys: self.keys.iter().map(AumKey::to_key).collect(),
        }
    }

    /// Convert to an [`AumState`] suitable for a `Checkpoint` AUM (`last_aum_hash: None`, Go
    /// `tka/builder.go:118`, `tka/tka.go:851`).
    fn to_aum_state(&self) -> AumState {
        AumState {
            last_aum_hash: None,
            disablement_values: if self.disablement_values.is_empty() {
                None
            } else {
                Some(self.disablement_values.clone())
            },
            keys: Some(self.keys.clone()),
            state_id1: self.state_id.0,
            state_id2: self.state_id.1,
        }
    }

    /// Verify an AUM's signatures against the trusted keys in **this** state — the authenticity
    /// gate Go runs in `aumVerify` (`tka/tka.go`) before `applyVerifiedAUM`. This is MUST-1: a
    /// control-supplied chain must not advance the trusted-key state on an AUM that isn't signed by
    /// keys already trusted at its parent.
    ///
    /// Mirrors Go exactly (verified against `tailscale/tailscale` v1.100.0):
    /// - **`len(signatures) == 0` ⇒ "unsigned AUM"** ([`TkaError::UnsignedAum`]). Every AUM,
    ///   including the genesis, must be signed.
    /// - For **every** signature (not "at least one"): its `key_id` must resolve to a key trusted in
    ///   this state ([`TkaError::UntrustedKey`] otherwise), and the signature must verify
    ///   cryptographically over [`Aum::sig_hash`] with that key — cofactored Ed25519
    ///   (`ed25519consensus.Verify` / ZIP-215), the same primitive the node-key-signature Direct
    ///   path uses. Any failure rejects the whole AUM ([`TkaError::BadSignature`]).
    /// - **No weight/threshold gate here.** Go's `aumVerify` does *not* compare `Weight` against any
    ///   quorum; weight is used only by [`pick_next_aum`] for fork resolution. "Authentic" means
    ///   all signatures valid against trusted keys.
    /// - `is_genesis` only documents intent; unlike Go it changes nothing in *this* function (Go's
    ///   `isGenesisAUM` flag gates `checkParent`, which the replayer performs separately in
    ///   [`ReplayState::apply_verified_aum`]). The signature checks run identically for genesis and
    ///   non-genesis AUMs.
    fn verify_aum_signatures(&self, aum: &Aum, _is_genesis: bool) -> Result<(), TkaError> {
        if aum.signatures.is_empty() {
            return Err(TkaError::UnsignedAum);
        }
        let sig_hash = aum.sig_hash();
        for sig in &aum.signatures {
            let key = self.get_key(&sig.key_id).ok_or(TkaError::UntrustedKey)?;
            if key.kind != KeyKind::Ed25519 || key.public.len() != 32 {
                return Err(TkaError::Decode("AUM signing key is not ed25519"));
            }
            // AUM `tkatype.Signature` verifies cofactored (ZIP-215), matching Go's
            // `signatureVerify` → `ed25519consensus.Verify`.
            verify_ed25519_zip215(&key.public, &sig_hash, &sig.signature)?;
        }
        Ok(())
    }
}

/// A chain of AUMs whose signatures have been verified as it was folded from genesis to head — the
/// only input [`Authority::from_verified_chain`] accepts. This is MUST-1 made un-skippable in the
/// type system: a `VerifiedAumChain` can be obtained **only** via [`VerifiedAumChain::verify`],
/// which runs Go's `aumVerify` on every AUM against the trusted-key state as it stood at that AUM's
/// parent. A control-supplied `&[Aum]` therefore cannot reach a live `Authority`'s trusted-key set
/// without each link being signed by keys already trusted at the point it is applied.
///
/// Mirrors Go `tka.Authority.Inform` (`InformIdempotent` → `aumVerify(update, state, false)` →
/// `CommitVerifiedAUMs`), which verifies as it folds rather than trusting a precomputed chain.
#[derive(Debug, Clone)]
pub struct VerifiedAumChain {
    /// The replayed trusted-key state at the head (already folded + verified).
    state: ReplayState,
    /// The head AUM hash (the chain link the resulting authority advertises).
    head: AumHash,
}

impl VerifiedAumChain {
    /// Verify and replay a **linear** chain of AUMs from genesis to head, checking each AUM's
    /// signatures against the trusted-key state at its parent (MUST-1). On success the returned
    /// value witnesses that every link is authentic and the chain folds cleanly.
    ///
    /// `aums` must be ordered parent→child (the first is the genesis, or a later checkpoint the
    /// chain starts at, as Go `Bootstrap` accepts). The first AUM is verified
    /// against the trusted-key set it establishes: a **`Checkpoint`** self-certifies (its
    /// signatures must verify against the keys it embeds, exactly Go's
    /// `aumVerify(bootstrap, *bootstrap.State, true)`); a genesis `AddKey`/`NoOp` is verified
    /// against the keys present *after* it seeds them, so a bootstrapping `AddKey` must be
    /// self-signed by the key it introduces. Each subsequent AUM is verified against the state at
    /// its parent, then folded.
    ///
    /// # Errors
    /// [`TkaError::UnsignedAum`] for an AUM with no signatures; [`TkaError::UntrustedKey`] if a
    /// signature names a key not trusted at that point; [`TkaError::BadSignature`] on a failed
    /// cryptographic check; plus every structural error of `ReplayState::apply_verified_aum`
    /// ([`TkaError::BadChain`]/[`BadParent`](TkaError::BadParent)/[`BadKeyState`](TkaError::BadKeyState)/[`Decode`](TkaError::Decode)).
    pub fn verify(aums: &[Aum]) -> Result<VerifiedAumChain, TkaError> {
        let last = aums.last().ok_or(TkaError::BadChain)?;
        let head = last.hash();
        let mut state = ReplayState::default();
        for (i, aum) in aums.iter().enumerate() {
            let is_genesis = i == 0;
            // Go `aumVerify` runs `aum.StaticValidate()` FIRST (before parent/signature checks). It
            // is state-independent (per-kind field allow-lists, per-sig 32/64-byte lengths, embedded
            // Key/Checkpoint validity), so it gates every AUM the same way regardless of position.
            aum.static_validate()?;
            // Then the structural fold + signature verify. Apply the fold FIRST for the genesis so a
            // genesis `Checkpoint`/`AddKey` seeds the trusted keys, then verify signatures against
            // the resulting state — this is what lets a genesis self-certify (Go verifies a bootstrap
            // Checkpoint against its own embedded `*State`). For a non-genesis AUM,
            // `apply_verified_aum` only mutates *after* its parent-link check passes; we verify
            // signatures against the state-at-parent by checking BEFORE the fold.
            if is_genesis {
                state.apply_verified_aum(aum)?;
                state.verify_aum_signatures(aum, true)?;
            } else {
                state.verify_aum_signatures(aum, false)?;
                state.apply_verified_aum(aum)?;
            }
        }
        Ok(VerifiedAumChain { state, head })
    }
}

/// Choose the next AUM to apply when more than one child extends the current head (Go
/// `tka.pickNextAUM`). The three rules, in order:
///
/// 1. **Highest signature weight** wins (computed against `state`).
/// 2. If tied, prefer the **`RemoveKey`** AUM (a revocation should not be out-voted by a no-op fork).
/// 3. If still tied, the **lowest `AUM.Hash()`** (bytewise) wins — a deterministic, content-derived
///    tiebreak both peers compute identically.
///
/// `candidates` must be non-empty. The comparison is total and deterministic, so every node
/// replaying the same chain selects the same active branch (the property tailnet-lock relies on).
fn pick_next_aum<'a>(state: &ReplayState, candidates: &'a [Aum]) -> &'a Aum {
    debug_assert!(!candidates.is_empty(), "pick_next_aum needs candidates");
    let mut best = &candidates[0];
    let mut best_weight = state.weight(best);
    let mut best_hash = best.hash();
    for cand in &candidates[1..] {
        let w = state.weight(cand);
        let h = cand.hash();
        // Rule 1: strictly higher weight wins.
        let better = if w != best_weight {
            w > best_weight
        } else if (cand.message_kind == AumKind::RemoveKey)
            != (best.message_kind == AumKind::RemoveKey)
        {
            // Rule 2: exactly one is a RemoveKey → that one wins.
            cand.message_kind == AumKind::RemoveKey
        } else {
            // Rule 3: lowest hash wins.
            h.0 < best_hash.0
        };
        if better {
            best = cand;
            best_weight = w;
            best_hash = h;
        }
    }
    best
}

impl Authority {
    /// Build an [`Authority`] from a [`VerifiedAumChain`] — the **trust-boundary** constructor.
    ///
    /// Because a `VerifiedAumChain` can only be produced by [`VerifiedAumChain::verify`] (which runs
    /// Go's `aumVerify` on every link), this is the constructor a live client must use when the chain
    /// originates from an untrusted source (the control plane / `/machine/tka/*` sync RPC). The type
    /// system makes the signature check un-skippable: there is no way to reach this function with an
    /// unverified chain. Mirrors Go `tka.Open`, which folds only AUMs already verified by `Inform`.
    pub fn from_verified_chain(chain: VerifiedAumChain) -> Authority {
        Authority::from_replay_state(chain.head, chain.state)
    }

    /// Build an [`Authority`] by replaying a **linear** chain of AUMs from genesis to head (Go
    /// `tka.Authority.Head` after `computeActiveChain` on a single confirmed branch), checking only
    /// the chain's **structure** (genesis kind, parent links, key-state transitions, checkpoint
    /// StateID) — **NOT** AUM signatures.
    ///
    /// # This is NOT a trust boundary
    /// `from_chain` does not verify that each AUM is signed by keys trusted at its parent. It is safe
    /// only for chains whose authenticity is already established by other means — the existing unit
    /// tests, and a chain the caller has *itself* fed through [`VerifiedAumChain::verify`]. For any
    /// chain that comes from an untrusted source (the control plane), use
    /// [`VerifiedAumChain::verify`] + [`Authority::from_verified_chain`], which the type system makes
    /// impossible to bypass. (A malicious control plane could otherwise forge an `AddKey`/`RemoveKey`
    /// here and silently defeat tailnet lock — the exact threat TKA exists to stop.)
    ///
    /// `aums` must be ordered parent→child: the first is where the state starts — a `Checkpoint`
    /// (whatever its parent: it carries the whole state, as Go `computeStateAt` and `Bootstrap`
    /// treat it), or a `NoOp`/`AddKey` with **no** parent (Go rejects any other kind as an invalid
    /// genesis) — and each subsequent AUM's `prev_aum_hash` must equal the prior AUM's [`Aum::hash`].
    /// A slice whose first AUM is not a checkpoint and names a parent is a *suffix* of a chain and
    /// is rejected rather than mis-rooted.
    ///
    /// For the **forked** case (competing children of one parent), use [`Authority::from_forked_chain`].
    ///
    /// # Errors
    /// [`TkaError::BadChain`] if `aums` is empty or its genesis is an invalid kind;
    /// [`TkaError::BadParent`] if a link is broken or a non-checkpoint start names a parent;
    /// [`TkaError::BadKeyState`] for an invalid add/remove/update or a mismatched checkpoint StateID;
    /// [`TkaError::Decode`] for a malformed checkpoint/add.
    pub fn from_chain(aums: &[Aum]) -> Result<Authority, TkaError> {
        let last = aums.last().ok_or(TkaError::BadChain)?;
        let head = last.hash();
        let mut state = ReplayState::default();
        for aum in aums {
            state.apply_verified_aum(aum)?;
        }
        Ok(Authority::from_replay_state(head, state))
    }

    /// Resolve a **single fork point**: a shared linear `prefix` (genesis→fork point, parent-ordered)
    /// followed by `branches`, the competing children of the fork point. The active child is chosen by
    /// `pick_next_aum`'s deterministic rules (weight → `RemoveKey` preference → lowest hash),
    /// evaluated against the state at the fork point, and applied. This is the consensus-critical
    /// selection every node must make identically; the linear [`Authority::from_chain`] is the common
    /// (no-fork) case.
    ///
    /// **Each branch must be exactly one AUM.** In this single-AUM-per-branch shape the choice is
    /// provably identical to Go's `pickNextAUM` over the fork point's children. A *multi-step* branch
    /// is **rejected** ([`TkaError::BadChain`]) rather than mis-resolved: Go re-runs `pickNextAUM` at
    /// *every* link (`advanceByPrimary`), re-evaluating weight against the evolving state, so judging a
    /// whole multi-AUM branch by its first AUM alone could pick a different active head than Go and
    /// silently fork the trusted-key set. Implementing the per-step loop (and a general multi-fork DAG
    /// walk) is deferred to when the sync layer can actually surface such a chain; until then this
    /// guard keeps the model honest. (The common re-bootstrap case — competing single-AUM heads — is
    /// fully covered.)
    ///
    /// # Errors
    /// As [`Authority::from_chain`], plus [`TkaError::BadChain`] if `branches` is empty, or any branch
    /// is not exactly one AUM.
    pub fn from_forked_chain(prefix: &[Aum], branches: &[&[Aum]]) -> Result<Authority, TkaError> {
        // Each branch must be exactly one AUM — see the doc: a multi-step branch judged by its first
        // AUM could diverge from Go's per-step resolution. Reject rather than silently mis-resolve.
        if branches.is_empty() || branches.iter().any(|b| b.len() != 1) {
            return Err(TkaError::BadChain);
        }
        let mut state = ReplayState::default();
        for aum in prefix {
            state.apply_verified_aum(aum)?;
        }
        // Choose the winning child, judged against the state at the fork point — exactly Go's
        // `pickNextAUM` over the children.
        let heads: Vec<Aum> = branches.iter().map(|b| b[0].clone()).collect();
        let winner_head = pick_next_aum(&state, &heads).hash();
        let winner = branches
            .iter()
            .find(|b| b[0].hash() == winner_head)
            .ok_or(TkaError::BadChain)?;
        state.apply_verified_aum(&winner[0])?;
        Ok(Authority::from_replay_state(winner[0].hash(), state))
    }
}

// ===========================================================================================
// AUM-chain sync (issue #7, chunk 2 — `tsr-5po`): the acquisition-side machinery a client uses
// to catch its local chain up to the control server's, mirroring Go `tka/sync.go` + the
// `computeStateAt`/`fastForward` chain walkers in `tka/tka.go` (v1.100.0). This is the storage +
// offer/missing layer the `/machine/tka/sync` RPC (a later chunk) drives; it does NOT itself talk
// to the network.
//
// Verification posture: the walkers (`compute_state_at` / `fast_forward`) fold AUMs with
// `ReplayState::apply_verified_aum` (structural-only, matching Go's `applyVerifiedAUM`), assuming
// AUMs in storage were already verified at commit time. [`Authority::inform`] /
// [`Authority::inform_at`] enforce that invariant (mirroring Go `Authority.InformIdempotent`,
// `tka/tka.go:584-665`): every update is verified against the state at its parent before any AUM
// is committed into [`MemAumStore`], and the slow path re-runs [`VerifiedAumChain::verify`] over
// the active chain.
// ===========================================================================================

/// Iteration cap for the backward head-intersection walk + offer ancestor walk (Go
/// `maxSyncHeadIntersectionIter`, `tka/limits.go`). Raised from 400 alongside the switch from an
/// exponentially-spaced ancestor sample to "offer every checkpoint": the walk now visits AUMs one
/// at a time looking for checkpoints, so it needs more headroom to reach the oldest one.
const MAX_SYNC_HEAD_INTERSECTION_ITER: u64 = 1000;
/// Iteration cap for forward fast-forward / `computeStateAt` walks (Go `maxSyncIter` /
/// `maxScanIterations`, `tka/limits.go`).
const MAX_SYNC_ITER: usize = 2000;

/// A read-only store of AUMs keyed by hash, plus the parent→children index the forward walk needs
/// (Go's `tka.Chonk`, reduced to the methods the sync/offer path actually calls). The client builds
/// one of these from the AUMs it has on hand; the sync RPC populates it with what control sends.
///
/// "Not found" is signalled by `None` from [`aum`](AumStore::aum) (Go's `os.ErrNotExist` sentinel),
/// which the walkers treat as a loop terminator, not an error.
pub trait AumStore {
    /// Fetch the AUM with this hash, or `None` if the store does not hold it.
    fn aum(&self, hash: &AumHash) -> Option<Aum>;
    /// The AUMs whose `prev_aum_hash` is `hash` — the forward links out of `hash` (Go
    /// `Chonk.ChildAUMs`). Order is unspecified; the caller resolves forks deterministically.
    fn child_aums(&self, hash: &AumHash) -> Vec<Aum>;
}

/// An in-memory [`AumStore`]: a hash→AUM map plus a parent-hash→child-hashes index, both built as
/// AUMs are inserted. `no_std`-friendly (`BTreeMap`, not `HashMap`). This is the store a client uses
/// to stage the AUMs it knows about while computing a [`SyncOffer`] / the AUMs a peer is missing.
#[derive(Debug, Clone, Default)]
pub struct MemAumStore {
    by_hash: alloc::collections::BTreeMap<AumHash, Aum>,
    /// parent hash → child hashes (the forward index). A genesis AUM (no parent) contributes no
    /// entry here; it is found only via `by_hash`.
    children: alloc::collections::BTreeMap<AumHash, Vec<AumHash>>,
    /// Wall-clock time each AUM was committed (Go `Mem.commitTimes`, `tka/tailchonk.go:197`), used
    /// by [`compact`] to retain AUMs younger than `min_age`.
    commit_times: alloc::collections::BTreeMap<AumHash, std::time::SystemTime>,
    /// Oldest active ancestor recorded by [`compact`] (Go `Mem.lastActiveAncestor`,
    /// `tka/tailchonk.go:1044`).
    last_active_ancestor: Option<AumHash>,
}

impl MemAumStore {
    /// A new, empty store.
    pub fn new() -> MemAumStore {
        MemAumStore::default()
    }

    /// Insert an AUM, indexing it by its own hash and (if it has a parent) under its parent's child
    /// list. Idempotent: re-inserting the same AUM hash replaces it, preserves its first commit
    /// time, and does not duplicate the child edge. Returns the inserted AUM's hash.
    pub fn insert(&mut self, aum: Aum) -> AumHash {
        let hash = aum.hash();
        let committed_at = self
            .commit_times
            .get(&hash)
            .copied()
            .unwrap_or_else(std::time::SystemTime::now);
        self.insert_at(aum, committed_at)
    }

    /// Insert an AUM with an explicit commit timestamp (Go `Mem.CommitVerifiedAUMs` with an
    /// overridden clock, `tka/tailchonk.go:197`), for deterministic compaction tests.
    pub fn insert_at(&mut self, aum: Aum, committed_at: std::time::SystemTime) -> AumHash {
        let hash = aum.hash();
        if let Some(parent) = aum.prev_aum_hash {
            let kids = self.children.entry(parent).or_default();
            if !kids.contains(&hash) {
                kids.push(hash);
            }
        }
        self.by_hash.insert(hash, aum);
        self.commit_times.insert(hash, committed_at);
        hash
    }

    /// Override the recorded commit time of an existing AUM. No-op if `hash` is not stored.
    pub fn set_commit_time(&mut self, hash: &AumHash, committed_at: std::time::SystemTime) {
        if self.by_hash.contains_key(hash) {
            self.commit_times.insert(*hash, committed_at);
        }
    }

    /// The last active ancestor recorded by [`compact`], if any.
    pub fn last_active_ancestor(&self) -> Option<AumHash> {
        self.last_active_ancestor
    }

    /// Build a store from an iterator of AUMs (e.g. a chain or a sync batch).
    pub fn from_aums(aums: impl IntoIterator<Item = Aum>) -> MemAumStore {
        let mut store = MemAumStore::new();
        for aum in aums {
            store.insert(aum);
        }
        store
    }

    /// Number of AUMs held.
    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    /// Whether the store holds no AUMs.
    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }

    /// Walk the chain from `oldest` (the genesis) forward to the head, returning the AUMs in
    /// parent→child order — the linear form [`VerifiedAumChain::verify`] / [`Authority::from_chain`]
    /// expect. At a fork (a parent with more than one child) the deterministic `pick_next_aum` rule
    /// chooses the branch, so the result is the active chain (matching how the chain is replayed).
    ///
    /// Used by the runtime sync driver to turn the AUMs accumulated in the store (genesis +
    /// sync-received) into the ordered chain it re-verifies into an [`Authority`]. Bounded by
    /// `MAX_SYNC_ITER` so a malformed/cyclic store cannot loop forever.
    ///
    /// # Errors
    /// [`TkaError::BadChain`] if `oldest` is not in the store, or the walk exceeds the iteration cap
    /// (a cycle or an over-long chain). Signature/structure are NOT checked here — that is `verify`'s
    /// job; this only orders the AUMs.
    pub fn linear_chain_from(&self, oldest: AumHash) -> Result<Vec<Aum>, TkaError> {
        let mut out = Vec::new();
        let Some(mut curs) = self.aum(&oldest) else {
            return Err(TkaError::BadChain);
        };
        // Fold the chain into a live `ReplayState` as we walk, so a fork is resolved against the
        // REAL trusted-key weights at the fork point — exactly as Go's `advanceByPrimary` folds
        // state before each `pickNextAUM`. Resolving with an empty (zero-key) state would make every
        // candidate's weight 0, collapsing the tiebreak to the lowest-hash rule; a genuinely
        // weight-decided fork (signed competing branches with different vote totals) would then pick
        // a *different* branch than a Go node — an accept-direction consensus split.
        //
        // This store is UNVERIFIED (signatures/structure are `verify`'s job, not ours), so a fold can
        // fail on a malformed AUM. We tolerate that best-effort: stop advancing the weight state but
        // keep ordering the chain, because the authoritative `VerifiedAumChain::verify` runs on the
        // result and will reject a malformed chain anyway. We never abort the walk on a fold error.
        let mut state = ReplayState::default();
        for _ in 0..MAX_SYNC_ITER {
            // Apply the current AUM before resolving its children (so the weight at a fork below
            // includes every AUM up to and including this one). Best-effort: a fold failure on this
            // unverified store leaves `state` as-is rather than aborting the ordering walk.
            let _ = state.apply_verified_aum(&curs);

            out.push(curs.clone());
            let children = self.child_aums(&curs.hash());
            if children.is_empty() {
                return Ok(out);
            }
            // Deterministic branch choice at a fork (weight → RemoveKey → lowest-hash), now against
            // the real replayed state. For a linear chain there is exactly one child and the state is
            // irrelevant; at a fork the weight term is correct.
            let next = pick_next_aum(&state, &children).clone();
            curs = next;
        }
        Err(TkaError::BadChain) // iteration cap: cycle or over-long chain
    }
}

impl AumStore for MemAumStore {
    fn aum(&self, hash: &AumHash) -> Option<Aum> {
        self.by_hash.get(hash).cloned()
    }

    fn child_aums(&self, hash: &AumHash) -> Vec<Aum> {
        self.children
            .get(hash)
            .map(|kids| {
                kids.iter()
                    .filter_map(|h| self.by_hash.get(h).cloned())
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl CompactableAumStore for MemAumStore {
    fn all_aums(&self) -> Vec<AumHash> {
        self.by_hash.keys().copied().collect()
    }

    fn commit_time(&self, hash: &AumHash) -> Option<std::time::SystemTime> {
        self.commit_times.get(hash).copied()
    }

    fn set_last_active_ancestor(&mut self, hash: AumHash) {
        self.last_active_ancestor = Some(hash);
    }

    fn purge_aums(&mut self, hashes: &[AumHash]) {
        // Mirrors Go `Mem.PurgeAUMs` (`tka/tailchonk.go:258-285`): remove each purged AUM from its
        // parent's child list, while leaving `self.children[h]` intact so any retained descendants
        // remain discoverable.
        for h in hashes {
            if let Some(aum) = self.by_hash.remove(h)
                && let Some(parent) = aum.prev_aum_hash
                && let Some(kids) = self.children.get_mut(&parent)
            {
                kids.retain(|other| other != h);
                if kids.is_empty() {
                    self.children.remove(&parent);
                }
            }
            self.commit_times.remove(h);
        }
    }
}

/// A node's view of where its chain is, offered to a peer so the peer can work out what to send (Go
/// `tka.SyncOffer`): the current `head` plus every **checkpoint** AUM the node holds between the
/// head and the oldest AUM it holds. The last entry is always the oldest-known AUM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOffer {
    /// The node's current chain head.
    pub head: AumHash,
    /// A subset of the chain's ancestors, newest-first, ending with the oldest-known AUM. Used by a
    /// peer to find a "tail intersection" when it doesn't recognise the head. Every entry before the
    /// last is a `Checkpoint` AUM (the head itself is included when it is one).
    pub ancestors: Vec<AumHash>,
}

/// The result of comparing two [`SyncOffer`]s (Go `tka.intersection`): where (if anywhere) the two
/// chains meet, which tells [`missing_aums`](sync_missing_aums) where to start gathering.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Intersection {
    /// Both heads are equal — nothing to exchange.
    up_to_date: bool,
    /// The newest common AUM that is the *remote's* head and an ancestor of ours (we have updates
    /// building on it to send).
    head_intersection: Option<AumHash>,
    /// The oldest common AUM, where the chains diverge — a starting point to send from when we don't
    /// recognise the remote's head.
    tail_intersection: Option<AumHash>,
}

/// Compute the state at `want_hash` by walking back to a checkpoint or genesis, then forward along
/// the taken path (Go `computeStateAt`, `tka/tka.go`). Structural fold only (no signature check) —
/// the verify boundary is elsewhere. Returns `None` (not an error) if `want_hash` is not in the
/// store, mirroring the `os.ErrNotExist` sentinel Go callers special-case.
fn compute_state_at(
    storage: &dyn AumStore,
    max_iter: usize,
    want_hash: AumHash,
) -> Result<Option<ReplayState>, TkaError> {
    let Some(top) = storage.aum(&want_hash) else {
        return Ok(None);
    };

    // Walk backwards to a starting point: a checkpoint AUM (which carries full state) or a genesis
    // AUM (no parent — valid only for NoOp/AddKey/Checkpoint). `path` records every hash on the way
    // so the forward pass can follow exactly this branch (which, for a non-primary fork, may differ
    // from standard fork resolution).
    let mut curs = top;
    let mut state = ReplayState::default();
    let mut path: alloc::collections::BTreeSet<AumHash> = alloc::collections::BTreeSet::new();
    let mut started = false;
    for i in 0..=max_iter {
        if i == max_iter {
            return Err(TkaError::BadChain); // iteration limit exceeded
        }
        path.insert(curs.hash());

        match (curs.message_kind, curs.prev_aum_hash) {
            (AumKind::Checkpoint, _) | (_, None) => {
                state.start_at(&curs)?;
                started = true;
                break;
            }
            (_, Some(parent)) => curs = storage.aum(&parent).ok_or(TkaError::BadParent)?,
        }
    }
    debug_assert!(
        started,
        "compute_state_at must find a checkpoint or genesis"
    );

    // Fast-forward from the starting point, following only AUMs on `path` (the custom advancer),
    // until we reach `want_hash`. No gather side-effect here — we only want the final state.
    let (_, end_state) = fast_forward(
        storage,
        max_iter,
        state,
        &mut |_: &Aum, _: &mut ReplayState| Ok(false),
        Some(&path),
        Some(want_hash),
    )?;
    Ok(Some(end_state))
}

/// Fast-forward from `start_state` along the chain (Go `fastForwardWithAdvancer` +
/// `advanceByPrimary`). At each step it takes the children of the current AUM and advances by:
/// - the child on `path` when `path` is `Some` (the `computeStateAt` custom advancer), or
/// - [`pick_next_aum`]'s deterministic fork resolution otherwise (the primary advancer).
///
/// Stops when `stop_at` (when set) is reached — returning that AUM + the state *before* applying it
/// for a gather caller, matching Go's `done(curs, state)` check at the top of the loop — or when
/// there are no more children. `gather` is invoked for each visited AUM (Go's `done` callback side
/// effect) and its boolean return additionally stops the walk when true.
///
/// Returns the final AUM reached and the folded state at it. Structural fold only.
fn fast_forward(
    storage: &dyn AumStore,
    max_iter: usize,
    start_state: ReplayState,
    gather: &mut dyn FnMut(&Aum, &mut ReplayState) -> Result<bool, TkaError>,
    path: Option<&alloc::collections::BTreeSet<AumHash>>,
    stop_at: Option<AumHash>,
) -> Result<(Aum, ReplayState), TkaError> {
    let start_hash = start_state
        .last_aum_hash
        .ok_or(TkaError::Decode("fast_forward from a state with no head"))?;
    let mut curs = storage.aum(&start_hash).ok_or(TkaError::BadParent)?;
    let mut state = start_state;

    for _ in 0..max_iter {
        // Done check runs BEFORE advancing (Go checks `done(curs, state)` at loop top): for a
        // `stop_at` caller this returns the stop AUM with the state *before* applying it.
        if Some(curs.hash()) == stop_at {
            return Ok((curs, state));
        }
        // Side-effect callback (the gather closure for `missing_aums`); a `true` return also stops.
        if gather(&curs, &mut state)? {
            return Ok((curs, state));
        }

        let children = storage.child_aums(&curs.hash());
        let next = match path {
            // `computeStateAt` advancer: follow the unique child that is on the recorded path.
            Some(p) => children.into_iter().find(|c| p.contains(&c.hash())),
            // Primary advancer: deterministic fork resolution.
            None => {
                if children.is_empty() {
                    None
                } else {
                    Some(pick_next_aum(&state, &children).clone())
                }
            }
        };
        match next {
            None => return Ok((curs, state)), // no more children: we are at head
            Some(n) => {
                state.apply_verified_aum(&n)?;
                curs = n;
            }
        }
    }
    Err(TkaError::BadChain) // iteration limit exceeded
}

impl Authority {
    /// Build the [`SyncOffer`] this authority would send a peer (Go `Authority.SyncOffer`): its
    /// `head` plus **every checkpoint** on the chain back to `oldest`, ending with `oldest`.
    /// `oldest` is the oldest AUM the caller holds (Go `a.oldestAncestor.Hash()`); our verify-only
    /// [`Authority`] does not track it, so it is passed in — typically the genesis hash of the chain
    /// the caller staged in `storage`.
    ///
    /// Checkpoints, not a sample: a node compacts its chain (keep the last 24 AUMs, keep two weeks,
    /// then back to the last checkpoint) and can end up holding only a few dozen AUMs. A sparse
    /// sample of *positions* taken from a long chain can then be entirely disjoint from the window a
    /// peer kept, leaving the peer unable to find a common ancestor and stuck re-polling with a
    /// permanently stale view. Compaction is guaranteed to leave at least one checkpoint behind, so
    /// offering the checkpoints is what makes an intersection findable.
    ///
    /// `storage` must contain the chain from `head` back to `oldest`; a gap simply truncates the
    /// ancestor list early (the walk breaks on the first missing parent, exactly like Go).
    pub fn sync_offer(
        &self,
        storage: &dyn AumStore,
        oldest: AumHash,
    ) -> Result<SyncOffer, TkaError> {
        let mut out = SyncOffer {
            head: self.head,
            ancestors: Vec::with_capacity(6),
        };
        let mut curs = self.head;
        for _ in 0..MAX_SYNC_HEAD_INTERSECTION_ITER {
            let Some(parent) = storage.aum(&curs) else {
                break; // os.ErrNotExist: stop, don't error
            };
            // We append `oldest` after the loop, so don't duplicate it.
            if parent.hash() == oldest {
                break;
            }
            // Every checkpoint goes in the offer — including the head itself when it is one.
            if parent.message_kind == AumKind::Checkpoint {
                out.ancestors.push(curs);
            }
            match parent.prev_aum_hash {
                Some(prev) => curs = prev,
                None => break, // reached a genesis that isn't `oldest`; nothing earlier to walk
            }
        }
        out.ancestors.push(oldest);
        Ok(out)
    }

    /// Given a peer's [`SyncOffer`], compute the AUMs **they** are missing — the ones to send them so
    /// their chain catches up to ours (Go `Authority.MissingAUMs`). `storage` must hold our chain.
    /// Returns an empty `Vec` when the peer is already up to date.
    ///
    /// Mirrors Go: compute our own offer, find the intersection of the two chains, then gather every
    /// AUM from the intersection forward to our head (excluding the intersection AUM itself).
    pub fn missing_aums(
        &self,
        storage: &dyn AumStore,
        remote_offer: &SyncOffer,
        oldest: AumHash,
    ) -> Result<Vec<Aum>, TkaError> {
        let local_offer = self.sync_offer(storage, oldest)?;
        let isect = compute_sync_intersection(storage, &local_offer, remote_offer)?;
        if isect.up_to_date {
            return Ok(Vec::new());
        }
        let from = isect
            .head_intersection
            .or(isect.tail_intersection)
            .ok_or(TkaError::BadChain)?; // Go panics "unreachable"; we fail closed instead.

        let Some(state) = compute_state_at(storage, MAX_SYNC_ITER, from)? else {
            return Err(TkaError::BadParent);
        };
        let mut out: Vec<Aum> = Vec::with_capacity(12);
        fast_forward(
            storage,
            MAX_SYNC_ITER,
            state,
            &mut |curs: &Aum, _: &mut ReplayState| -> Result<bool, TkaError> {
                // Gather every AUM from the intersection forward, excluding the intersection itself.
                if curs.hash() != from {
                    out.push(curs.clone());
                }
                Ok(false) // never stop early; walk to head (no more children)
            },
            None,
            None,
        )?;
        Ok(out)
    }

    /// Verify and commit `updates` into `storage`, returning the advanced [`Authority`] (Go
    /// `Authority.InformIdempotent`, `tka/tka.go:584-665`).
    ///
    /// Every AUM in `updates` not already held by `storage` is verified against the state at its
    /// parent (parent known in `storage` or an earlier entry of `updates`, [`Aum::static_validate`],
    /// valid signatures under the keys trusted at that parent, and `apply_verified_aum` rules)
    /// **before** any AUM is committed into `storage`. If any update fails verification, the whole
    /// call fails and `storage` is left untouched. As in Go, an error while recomputing the active
    /// chain after the commit (the slow path) leaves the verified AUMs in `storage`.
    ///
    /// When `updates` linearly extends `self.head` (and `self.head` has no existing children in
    /// `storage`), the head-chain fastpath (`tka/tka.go:645-653`) returns the folded state
    /// directly. Otherwise (forks or already-stored AUMs), the active chain is recomputed from
    /// `oldest` via deterministic fork resolution (`pick_next_aum`) and verified through
    /// [`VerifiedAumChain::verify`].
    ///
    /// # Errors
    /// [`TkaError::BadChain`] if `updates` is empty or `oldest` is not in `storage`;
    /// [`TkaError::BadParent`] if any update lacks a parent or names an unknown parent;
    /// [`TkaError::UnsignedAum`] / [`TkaError::UntrustedKey`] / [`TkaError::BadSignature`] if
    /// signature verification fails under the state at that update's parent;
    /// [`TkaError::BadKeyState`] / [`TkaError::Decode`] if static validation or state application
    /// fails.
    pub fn inform(
        &self,
        storage: &mut MemAumStore,
        oldest: AumHash,
        updates: &[Aum],
    ) -> Result<Authority, TkaError> {
        self.inform_at(storage, oldest, updates, std::time::SystemTime::now())
    }

    /// Deterministic variant of [`inform`](Self::inform) taking an explicit `now` timestamp for
    /// commit times recorded in `storage`.
    pub fn inform_at(
        &self,
        storage: &mut MemAumStore,
        oldest: AumHash,
        updates: &[Aum],
        now: std::time::SystemTime,
    ) -> Result<Authority, TkaError> {
        // Go `tka/tka.go:585-587`: inform called with empty slice.
        if updates.is_empty() {
            return Err(TkaError::BadChain);
        }
        // Ensure `oldest` is stored before any commit so the slow-path active-chain walk cannot
        // fail after mutating `storage`.
        if storage.aum(&oldest).is_none() {
            return Err(TkaError::BadChain);
        }

        let mut state_at: alloc::collections::BTreeMap<AumHash, ReplayState> =
            alloc::collections::BTreeMap::new();
        let mut to_commit: Vec<Aum> = Vec::with_capacity(updates.len());
        let mut prev_hash = self.head;

        // Go `tka/tka.go:592-594`: prefill state at HEAD so linear extensions avoid walking storage.
        if let Some(ref rs) = self.replay_state {
            state_at.insert(prev_hash, rs.clone());
        }

        // Go `tka/tka.go:596-603`: head-chain fastpath when updates linearly extend HEAD (and HEAD
        // has no competing children already in storage).
        let mut is_head_chain = storage.child_aums(&prev_hash).is_empty();

        for update in updates {
            let hash = update.hash();
            // Go `tka/tka.go:608-611`: already stored -> skip without overwriting commit time.
            if storage.aum(&hash).is_some() {
                is_head_chain = false;
                continue;
            }

            // Go `tka/tka.go:613-616`: every update in Inform must name a parent.
            let Some(parent) = update.prev_aum_hash else {
                return Err(TkaError::BadParent);
            };

            // Go `tka/tka.go:618-625`: look up state at parent (from batch cache or storage).
            let state = if let Some(s) = state_at.get(&parent) {
                s.clone()
            } else {
                let Some(s) = compute_state_at(storage, MAX_SYNC_ITER, parent)? else {
                    return Err(TkaError::BadParent);
                };
                state_at.insert(parent, s.clone());
                s
            };

            // Go `tka/tka.go:627-629`: aumVerify(update, state, false).
            update.static_validate()?;
            if state.last_aum_hash != Some(parent) {
                return Err(TkaError::BadParent);
            }
            state.verify_aum_signatures(update, false)?;

            // Go `tka/tka.go:630-632`: state.applyVerifiedAUM(update) (also enforces last-key
            // guard from `tka/tka.go:447-451`, key add/remove/update rules, checkpoint StateID).
            let mut next_state = state;
            next_state.apply_verified_aum(update)?;
            state_at.insert(hash, next_state);

            if is_head_chain && parent != prev_hash {
                is_head_chain = false;
            }
            prev_hash = hash;
            to_commit.push(update.clone());
        }

        // Go `tka/tka.go:641-643`: CommitVerifiedAUMs — only after every update has verified.
        for aum in to_commit {
            storage.insert_at(aum, now);
        }

        if is_head_chain {
            // Go `tka/tka.go:645-653`: head-chain fastpath.
            let final_state = state_at.remove(&prev_hash).ok_or(TkaError::BadChain)?;
            return Ok(Authority::from_replay_state(prev_hash, final_state));
        }

        // Go `tka/tka.go:655-664`: non-linear / fork / duplicate path — recompute active chain
        // from `oldest` via deterministic fork resolution, through the trust boundary.
        let chain = storage.linear_chain_from(oldest)?;
        let verified = VerifiedAumChain::verify(&chain)?;
        Ok(Authority::from_verified_chain(verified))
    }
}

/// Find where two chains meet (Go `computeSyncIntersection`). See [`Intersection`].
fn compute_sync_intersection(
    storage: &dyn AumStore,
    local_offer: &SyncOffer,
    remote_offer: &SyncOffer,
) -> Result<Intersection, TkaError> {
    // Simple case: identical heads → up to date.
    if remote_offer.head == local_offer.head {
        return Ok(Intersection {
            up_to_date: true,
            head_intersection: Some(local_offer.head),
            tail_intersection: None,
        });
    }

    // Head intersection: if we hold the remote's head, walk back from our head looking for it. If
    // found, their head is an ancestor of ours and we have the AUMs that build on it.
    if storage.aum(&remote_offer.head).is_some() {
        let mut curs = local_offer.head;
        for _ in 0..MAX_SYNC_HEAD_INTERSECTION_ITER {
            let Some(parent) = storage.aum(&curs) else {
                break; // os.ErrNotExist
            };
            if parent.hash() == remote_offer.head {
                return Ok(Intersection {
                    up_to_date: false,
                    head_intersection: Some(parent.hash()),
                    tail_intersection: None,
                });
            }
            match parent.prev_aum_hash {
                Some(prev) => curs = prev,
                None => break,
            }
        }
    }

    // Tail intersection: we don't recognise their head, but if one of the ancestors they offered is
    // on our chain, that's a starting point. Iterate in their order (newest-first) so we pick the
    // most-recent shared ancestor and send the fewest AUMs.
    for ancestor in &remote_offer.ancestors {
        let state = match compute_state_at(storage, MAX_SYNC_ITER, *ancestor)? {
            Some(s) => s,
            None => continue, // os.ErrNotExist: we don't have this ancestor; try the next
        };
        let (end, _) = fast_forward(
            storage,
            MAX_SYNC_ITER,
            state,
            &mut |_: &Aum, _: &mut ReplayState| Ok(false),
            None,
            Some(local_offer.head),
        )?;
        // fast_forward can stop early (no more children) before reaching the target, so re-check.
        if end.hash() == local_offer.head {
            return Ok(Intersection {
                up_to_date: false,
                head_intersection: None,
                tail_intersection: Some(*ancestor),
            });
        }
    }

    Err(TkaError::BadChain) // ErrNoIntersection
}

/// Verify a standard (RFC 8032, non-cofactored) Ed25519 signature.
fn verify_ed25519_std(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), TkaError> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let pk: [u8; 32] = public
        .try_into()
        .map_err(|_| TkaError::Decode("bad pubkey len"))?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| TkaError::Decode("bad ed25519 pubkey"))?;
    let sig: [u8; 64] = sig
        .try_into()
        .map_err(|_| TkaError::Decode("bad sig len"))?;
    vk.verify(msg, &Signature::from_bytes(&sig))
        .map_err(|_| TkaError::BadSignature)
}

/// Verify a ZIP-215 (cofactored) Ed25519 signature, matching Go `ed25519consensus.Verify`.
fn verify_ed25519_zip215(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), TkaError> {
    let pk: [u8; 32] = public
        .try_into()
        .map_err(|_| TkaError::Decode("bad pubkey len"))?;
    let vk = ed25519_zebra::VerificationKey::try_from(pk)
        .map_err(|_| TkaError::Decode("bad ed25519 pubkey"))?;
    let sig_bytes: [u8; 64] = sig
        .try_into()
        .map_err(|_| TkaError::Decode("bad sig len"))?;
    let sig = ed25519_zebra::Signature::from(sig_bytes);
    vk.verify(&sig, msg).map_err(|_| TkaError::BadSignature)
}

/// Decode a [`NodeKeySignature`] from its CBOR bytes (Go `NodeKeySignature.Unserialize`). The bytes
/// come from a map poll, so they are attacker-controlled; this decoder is bounded as Go's
/// `cborDecOpts` (`tka/tka.go`) bounds Go's:
///
/// - **Shape first.** The signature is read straight from the bytes rather than through the
///   generic [`decode_value`]: a node-key signature is a map with unsigned keys 1 to 6, whose
///   values are an unsigned kind, byte strings and (key 5) the nested signature. Anything else,
///   an array or a text-keyed map included, is refused at its head, so no collection is
///   materialized before its shape is checked.
/// - **At most six pairs per map.** A key outside 1 to 6 is refused (fail-closed; Go ignores an
///   unknown field), as is a repeated one (Go's `DupMapKeyEnforcedAPF`), so no map is read past
///   its seventh entry, whatever count its head claims.
/// - **At most 16 maps** (Go `MaxNestedLevels`). A 17th is refused before it is read.
/// - **Byte strings within the input**: a length beyond the remaining bytes is refused before
///   anything is copied, so a copy never exceeds the input.
/// - Indefinite lengths (Go `IndefLengthForbidden`), tags (`TagsForbidden`), negative integers,
///   floats and simple values are refused; so are bytes after the signature.
///
/// Heads are read by the shared [`decode_head`], so a non-shortest head is accepted, as it was
/// before; the signature hash is taken over the canonical re-encoding, never over the input.
/// Decode a canonical CBOR [`NodeKeySignature`] (Go `NodeKeySignature.Unserialize`).
pub fn decode_node_key_signature(buf: &[u8]) -> Result<NodeKeySignature, TkaError> {
    let (sig, rest) = decode_node_key_signature_at(buf, 1)?;
    if !rest.is_empty() {
        return Err(TkaError::Decode("trailing bytes after signature"));
    }
    Ok(sig)
}

/// One signature map at nesting `level` (the outermost is 1), and the bytes after it.
fn decode_node_key_signature_at(
    buf: &[u8],
    level: usize,
) -> Result<(NodeKeySignature, &[u8]), TkaError> {
    if level > MAX_SIG_NESTING_DEPTH {
        return Err(TkaError::Decode("CBOR nesting too deep"));
    }
    let (major, pairs, mut cur) = decode_head(buf)?;
    if major != 5 {
        return Err(TkaError::Decode("signature is not an int-keyed map"));
    }
    let mut sig_kind = None;
    let mut pubkey = Vec::new();
    let mut key_id = Vec::new();
    let mut signature = Vec::new();
    let mut nested = None;
    let mut wrapping_pubkey = Vec::new();
    let mut seen = 0u8;

    for _ in 0..pairs {
        let (key_major, key, rest) = decode_head(cur)?;
        if key_major != 0 {
            return Err(TkaError::Decode("signature is not an int-keyed map"));
        }
        if !(1..=6).contains(&key) {
            return Err(TkaError::Decode("unknown signature field"));
        }
        let bit = 1u8 << key;
        if seen & bit != 0 {
            return Err(TkaError::Decode("duplicate map key"));
        }
        seen |= bit;
        cur = rest;
        match key {
            1 => {
                let (value_major, n, rest) = decode_head(cur)?;
                if value_major != 0 {
                    return Err(TkaError::Decode("sig kind not uint"));
                }
                sig_kind = Some(
                    SigKind::from_u8(
                        u8::try_from(n).map_err(|_| TkaError::Decode("sig kind range"))?,
                    )
                    .ok_or(TkaError::Decode("unknown sig kind"))?,
                );
                cur = rest;
            }
            2 => (pubkey, cur) = decode_byte_string(cur)?,
            3 => (key_id, cur) = decode_byte_string(cur)?,
            4 => (signature, cur) = decode_byte_string(cur)?,
            5 => {
                let (inner, rest) = decode_node_key_signature_at(cur, level + 1)?;
                nested = Some(alloc::boxed::Box::new(inner));
                cur = rest;
            }
            _ => (wrapping_pubkey, cur) = decode_byte_string(cur)?,
        }
    }

    let sig = NodeKeySignature {
        sig_kind: sig_kind.ok_or(TkaError::Decode("signature missing kind"))?,
        pubkey,
        key_id,
        signature,
        nested,
        wrapping_pubkey,
    };
    Ok((sig, cur))
}

/// A CBOR byte string at the start of `buf`, and the bytes after it. The length is checked against
/// the remaining input before anything is copied.
fn decode_byte_string(buf: &[u8]) -> Result<(Vec<u8>, &[u8]), TkaError> {
    let (major, len, rest) = decode_head(buf)?;
    if major != 2 {
        return Err(TkaError::Decode("expected byte string"));
    }
    // A length the input does not hold fails the same way whatever the pointer width.
    // `usize::try_from` rather than `as usize`: on a 32-bit target a `u64` length above
    // `usize::MAX` must fail closed, not truncate to a smaller in-bounds length.
    let len = usize::try_from(len)
        .ok()
        .filter(|&len| len <= rest.len())
        .ok_or(TkaError::Decode("byte string truncated"))?;
    Ok((rest[..len].to_vec(), &rest[len..]))
}

fn expect_bytes(v: Value) -> Result<Vec<u8>, TkaError> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(TkaError::Decode("expected byte string")),
    }
}

/// A byte string, or an empty `Vec` for CBOR `null` — the decode inverse of [`bytes_or_null`]. Go's
/// `fxamacker/cbor` encodes a nil *non*-`omitempty` `[]byte` field as CBOR null (`0xf6`); on decode
/// that round-trips back to an empty `Vec` (the field's zero value). Any other CBOR type is rejected.
fn expect_bytes_or_null(v: Value) -> Result<Vec<u8>, TkaError> {
    match v {
        Value::Bytes(b) => Ok(b),
        Value::Null => Ok(Vec::new()),
        _ => Err(TkaError::Decode("expected byte string or null")),
    }
}

fn expect_uint(v: Value) -> Result<u64, TkaError> {
    match v {
        Value::Uint(n) => Ok(n),
        _ => Err(TkaError::Decode("expected unsigned integer")),
    }
}

/// Decode a `map[string]string` (`Meta`) from a [`Value::TextMap`]. Values must be text strings.
fn meta_from_value(
    v: Value,
) -> Result<Vec<(alloc::string::String, alloc::string::String)>, TkaError> {
    let Value::TextMap(entries) = v else {
        return Err(TkaError::Decode("meta is not a text-keyed map"));
    };
    let mut out = Vec::with_capacity(entries.len());
    for (k, val) in entries {
        let Value::Text(vbytes) = val else {
            return Err(TkaError::Decode("meta value not text"));
        };
        let key = alloc::string::String::from_utf8(k)
            .map_err(|_| TkaError::Decode("meta key not utf-8"))?;
        let value = alloc::string::String::from_utf8(vbytes)
            .map_err(|_| TkaError::Decode("meta value not utf-8"))?;
        out.push((key, value));
    }
    Ok(out)
}

/// Decode a 32-byte [`AumHash`] from a CBOR byte string of exactly 32 bytes.
fn aum_hash_from_bytes(b: Vec<u8>) -> Result<AumHash, TkaError> {
    let arr: [u8; AUM_HASH_LEN] = b
        .try_into()
        .map_err(|_| TkaError::Decode("AUM hash not 32 bytes"))?;
    Ok(AumHash(arr))
}

impl AumKey {
    /// Decode an [`AumKey`] from its CBOR value (Go `tka.Key`; keymap `kind`=1, `votes`=2,
    /// `public`=3, `meta`=12). The inverse of [`AumKey::to_cbor`]. Only `Key25519` (kind `1`) is
    /// supported (the sole [`KeyKind`] this fork models); any other kind is rejected (fail-closed).
    fn from_value(v: Value) -> Result<AumKey, TkaError> {
        let Value::IntMap(entries) = v else {
            return Err(TkaError::Decode("key is not an int-keyed map"));
        };
        let mut kind = None;
        let mut votes = None;
        let mut public = None;
        let mut meta = Vec::new();
        for (k, val) in entries {
            match k {
                1 => {
                    kind = Some(match expect_uint(val)? {
                        1 => KeyKind::Ed25519,
                        _ => return Err(TkaError::Decode("unsupported key kind")),
                    })
                }
                2 => {
                    votes = Some(
                        u32::try_from(expect_uint(val)?)
                            .map_err(|_| TkaError::Decode("key votes out of range"))?,
                    )
                }
                3 => public = Some(expect_bytes_or_null(val)?),
                12 => meta = meta_from_value(val)?,
                _ => return Err(TkaError::Decode("unknown key field")),
            }
        }
        Ok(AumKey {
            kind: kind.ok_or(TkaError::Decode("key missing kind"))?,
            votes: votes.ok_or(TkaError::Decode("key missing votes"))?,
            public: public.ok_or(TkaError::Decode("key missing public"))?,
            meta,
        })
    }
}

impl AumState {
    /// Decode an [`AumState`] from its CBOR value (Go `tka.State`; keymap `last_aum_hash`=1,
    /// `disablement_values`=2, `keys`=3, `state_id1`=4, `state_id2`=5). The inverse of
    /// [`AumState::to_cbor`]: keys 1/2/3 are non-`omitempty`, so a nil one arrives as CBOR null
    /// (`None`); a present array arrives as `Some(vec)` (possibly empty). Keys 4/5 are `omitempty`,
    /// defaulting to 0 when absent.
    fn from_value(v: Value) -> Result<AumState, TkaError> {
        let Value::IntMap(entries) = v else {
            return Err(TkaError::Decode("state is not an int-keyed map"));
        };
        let mut state = AumState::default();
        for (k, val) in entries {
            match k {
                1 => {
                    state.last_aum_hash = match val {
                        Value::Null => None,
                        Value::Bytes(b) => Some(aum_hash_from_bytes(b)?),
                        _ => return Err(TkaError::Decode("last_aum_hash not bytes or null")),
                    }
                }
                2 => {
                    state.disablement_values = match val {
                        Value::Null => None,
                        Value::Array(items) => Some(
                            items
                                .into_iter()
                                .map(expect_bytes)
                                .collect::<Result<Vec<_>, _>>()?,
                        ),
                        _ => return Err(TkaError::Decode("disablement_values not array or null")),
                    }
                }
                3 => {
                    state.keys = match val {
                        Value::Null => None,
                        Value::Array(items) => Some(
                            items
                                .into_iter()
                                .map(AumKey::from_value)
                                .collect::<Result<Vec<_>, _>>()?,
                        ),
                        _ => return Err(TkaError::Decode("state keys not array or null")),
                    }
                }
                4 => state.state_id1 = expect_uint(val)?,
                5 => state.state_id2 = expect_uint(val)?,
                _ => return Err(TkaError::Decode("unknown state field")),
            }
        }
        Ok(state)
    }
}

impl AumSignature {
    /// Decode an [`AumSignature`] from its CBOR value (Go `tkatype.Signature`; keymap `key_id`=1,
    /// `signature`=2, both non-`omitempty` → a nil one is CBOR null → empty `Vec`).
    fn from_value(v: Value) -> Result<AumSignature, TkaError> {
        let Value::IntMap(entries) = v else {
            return Err(TkaError::Decode("signature is not an int-keyed map"));
        };
        let mut key_id = None;
        let mut signature = None;
        for (k, val) in entries {
            match k {
                1 => key_id = Some(expect_bytes_or_null(val)?),
                2 => signature = Some(expect_bytes_or_null(val)?),
                _ => return Err(TkaError::Decode("unknown AUM signature field")),
            }
        }
        Ok(AumSignature {
            key_id: key_id.ok_or(TkaError::Decode("AUM signature missing key_id"))?,
            signature: signature.ok_or(TkaError::Decode("AUM signature missing signature"))?,
        })
    }
}

impl Aum {
    /// Decode an [`Aum`] from its canonical CBOR serialization (the inverse of [`Aum::serialize`] /
    /// `Aum::to_cbor`). This is the acquisition primitive a sync/bootstrap path uses to turn the
    /// raw `MarshaledAUM` bytes control sends into an [`Aum`] before it is verified and replayed
    /// (Go `tka.AUM` CBOR unmarshal).
    ///
    /// The keymap (Go `cbor:"…,keyasint"`): `message_kind`=1 and `prev_aum_hash`=2 are
    /// non-`omitempty` (a nil prev arrives as CBOR null → `None`); `key`=3, `key_id`=4, `state`=5,
    /// `votes`=6, `meta`=7, `signatures`=23 are `omitempty` (absent ⇒ the field's zero value).
    ///
    /// Fail-closed: a trailing byte after the AUM, an unknown field key, a wrong value type, a
    /// `message_kind` above 255, or any malformed CBOR head all return [`TkaError::Decode`]. A kind
    /// this version does not know (6 to 255) decodes as [`AumKind::Unknown`], as Go decodes it. The
    /// decoder does NOT re-canonicalize or validate chain structure — that is the verifier's job; it
    /// only reconstructs the struct the bytes describe.
    ///
    /// # Errors
    ///
    /// Returns [`TkaError::Decode`] if `buf` is not exactly one canonical-shaped AUM CBOR map.
    pub fn from_cbor(buf: &[u8]) -> Result<Aum, TkaError> {
        let (val, rest) = decode_value(buf, 0)?;
        if !rest.is_empty() {
            return Err(TkaError::Decode("trailing bytes after AUM"));
        }
        let Value::IntMap(entries) = val else {
            return Err(TkaError::Decode("AUM is not an int-keyed map"));
        };
        let mut message_kind = None;
        let mut prev_aum_hash = None;
        let mut have_prev = false;
        let mut key = None;
        let mut key_id = Vec::new();
        let mut state = None;
        let mut votes = None;
        let mut meta = Vec::new();
        let mut signatures = Vec::new();
        for (k, v) in entries {
            match k {
                1 => {
                    // Any `u8` is a kind (Go `AUMKind uint8`); 6..=255 are future kinds Go
                    // ignores, not a decode error. Above 255 does not fit, as in Go.
                    message_kind = Some(AumKind::from(
                        u8::try_from(expect_uint(v)?)
                            .map_err(|_| TkaError::Decode("message kind out of range"))?,
                    ))
                }
                2 => {
                    have_prev = true;
                    prev_aum_hash = match v {
                        Value::Null => None,
                        Value::Bytes(b) => Some(aum_hash_from_bytes(b)?),
                        _ => return Err(TkaError::Decode("prev_aum_hash not bytes or null")),
                    }
                }
                3 => key = Some(AumKey::from_value(v)?),
                4 => key_id = expect_bytes_or_null(v)?,
                5 => state = Some(AumState::from_value(v)?),
                6 => {
                    votes = Some(
                        u32::try_from(expect_uint(v)?)
                            .map_err(|_| TkaError::Decode("votes out of range"))?,
                    )
                }
                7 => meta = meta_from_value(v)?,
                23 => {
                    let Value::Array(items) = v else {
                        return Err(TkaError::Decode("signatures not an array"));
                    };
                    signatures = items
                        .into_iter()
                        .map(AumSignature::from_value)
                        .collect::<Result<Vec<_>, _>>()?;
                }
                _ => return Err(TkaError::Decode("unknown AUM field")),
            }
        }
        // `message_kind` (1) and `prev_aum_hash` (2) are non-`omitempty`: both keys must be present
        // on the wire (the prev *value* may be null, but the key itself is always emitted).
        if !have_prev {
            return Err(TkaError::Decode("AUM missing prev_aum_hash"));
        }
        Ok(Aum {
            message_kind: message_kind.ok_or(TkaError::Decode("AUM missing message kind"))?,
            prev_aum_hash,
            key,
            key_id,
            state,
            votes,
            meta,
            signatures,
        })
    }
}

/// Decode one CBOR value (the subset the encoder produces) from `buf`, returning the value and the
/// remaining bytes. Minimal — only the major types TKA uses.
fn decode_value(buf: &[u8], depth: usize) -> Result<(Value, &[u8]), TkaError> {
    // Bound generic CBOR container nesting so a deeply-nested array/map (even a non-signature one,
    // e.g. an AUM with nested arrays) cannot overflow the recursive decoder before shape validation
    // runs. The AUM path decodes through here; a node-key signature has its own decoder
    // (`decode_node_key_signature`), which bounds its nesting with the same limit and message.
    if depth > MAX_SIG_NESTING_DEPTH {
        return Err(TkaError::Decode("CBOR nesting too deep"));
    }
    let (major, arg, rest) = decode_head(buf)?;
    match major {
        0 => Ok((Value::Uint(arg), rest)),
        2 => {
            // `usize::try_from` rather than `as usize`: on a 32-bit target a `u64` length above
            // `usize::MAX` must fail closed, not silently truncate to a smaller in-bounds length.
            let len = usize::try_from(arg).map_err(|_| TkaError::Decode("byte string too long"))?;
            if rest.len() < len {
                return Err(TkaError::Decode("byte string truncated"));
            }
            Ok((Value::Bytes(rest[..len].to_vec()), &rest[len..]))
        }
        3 => {
            let len = usize::try_from(arg).map_err(|_| TkaError::Decode("text string too long"))?;
            if rest.len() < len {
                return Err(TkaError::Decode("text string truncated"));
            }
            Ok((Value::Text(rest[..len].to_vec()), &rest[len..]))
        }
        4 => {
            if arg > MAX_ARRAY_ELEMENTS {
                return Err(TkaError::Decode("CBOR array has too many elements"));
            }
            let mut items = Vec::new();
            let mut cur = rest;
            for _ in 0..arg {
                let (v, next) = decode_value(cur, depth + 1)?;
                items.push(v);
                cur = next;
            }
            Ok((Value::Array(items), cur))
        }
        5 => {
            // A CBOR map decodes to either an `IntMap` (unsigned-integer keys — the `keyasint`
            // structs: AUM, Key, State, signatures) or a `TextMap` (text-string keys — Go
            // `map[string]string` `Meta` fields). The variant is chosen by the FIRST key's major
            // type and every key must match it: TKA never emits a mixed-key map, so a key whose
            // type differs from the first is rejected (fail-closed). An empty map decodes to an
            // empty `IntMap` (matching the prior behavior; an empty `map[string]string` is
            // `omitempty`-dropped by Go, so an empty map on the wire is always a struct).
            decode_map(rest, arg, depth)
        }
        // Major type 7: only the `null` simple value (`0xf6`, argument 22) is accepted. Go's
        // `fxamacker/cbor` emits CBOR null for a nil *non*-`omitempty` byte/slice/pointer field —
        // an AUM's genesis `prev_aum_hash`, `AumSignature.{key_id,signature}`, and an `AumState`'s
        // `last_aum_hash`/`disablement_values`/`keys` (see the encoder's `Value::Null` arm). Any
        // other major-7 simple value or float (booleans, undefined, `f16`/`f32`/`f64`) is rejected:
        // TKA never emits them, so accepting them would only widen the attack surface. The
        // `NodeKeySignature` decoder is unaffected: it accepts only a byte string where it wants
        // bytes, so a null there still fails closed.
        7 if arg == 22 => Ok((Value::Null, rest)),
        // Major types 1 (negative int) and 6 (tag), and any other major-7 value, are unsupported.
        _ => Err(TkaError::Decode("unsupported CBOR major type")),
    }
}

/// Decode the `count` key/value pairs of a CBOR map (major type 5) from `buf`, producing either a
/// [`Value::IntMap`] (unsigned-integer keys) or a [`Value::TextMap`] (text-string keys). The key
/// type is fixed by the first pair; every subsequent key must use the same major type (TKA emits no
/// mixed-key maps). An empty map decodes to an empty `IntMap`. Duplicate keys are rejected
/// (fail-closed), matching the CTAP2 / Go "no duplicate map keys" rule. Map *key ordering is not
/// enforced* on decode: the verify path re-serializes canonically before hashing, so a non-canonical
/// input simply produces a different (still self-consistent) struct, never a hash that silently
/// matches Go's for different bytes.
fn decode_map(buf: &[u8], count: u64, depth: usize) -> Result<(Value, &[u8]), TkaError> {
    if count > MAX_MAP_PAIRS {
        return Err(TkaError::Decode("CBOR map has too many pairs"));
    }
    if count == 0 {
        return Ok((Value::IntMap(Vec::new()), buf));
    }
    // Peek the first key's major type to pick the map variant.
    let (first_major, ..) = decode_head(buf)?;
    match first_major {
        0 => {
            let mut entries: Vec<(u64, Value)> = Vec::new();
            let mut cur = buf;
            for _ in 0..count {
                let (k, next) = decode_head(cur).and_then(|(m, a, r)| {
                    if m == 0 {
                        Ok((a, r))
                    } else {
                        Err(TkaError::Decode("mixed map key types"))
                    }
                })?;
                let (v, next2) = decode_value(next, depth + 1)?;
                entries.push((k, v));
                cur = next2;
            }
            reject_duplicate_keys(entries.iter().map(|(k, _)| *k))?;
            Ok((Value::IntMap(entries), cur))
        }
        3 => {
            let mut entries: Vec<(Vec<u8>, Value)> = Vec::new();
            let mut cur = buf;
            for _ in 0..count {
                // Decode the text-string key via the shared value decoder so its length/truncation
                // checks apply uniformly, then require it to be `Value::Text`.
                let (key_val, next) = decode_value(cur, depth + 1)?;
                let Value::Text(k) = key_val else {
                    return Err(TkaError::Decode("mixed map key types"));
                };
                let (v, next2) = decode_value(next, depth + 1)?;
                entries.push((k, v));
                cur = next2;
            }
            reject_duplicate_keys(entries.iter().map(|(k, _)| k.clone()))?;
            Ok((Value::TextMap(entries), cur))
        }
        _ => Err(TkaError::Decode("map key not uint or text string")),
    }
}

/// Reject a CBOR map with duplicate keys (CTAP2 / Go forbid them) in `O(n log n)` via a sort, rather
/// than the `O(n²)` per-insert linear scan a naive decoder uses. The map element count is
/// attacker-controlled (a CBOR head can claim a large count), so the quadratic form is a latent
/// super-linear CPU-DoS on a hostile control-plane blob; the sort keeps it linear-ish. Insertion
/// order of the map itself is preserved by the caller (the verify path re-serializes canonically
/// before hashing, so wire order never reaches a hash).
fn reject_duplicate_keys<K: Ord>(keys: impl Iterator<Item = K>) -> Result<(), TkaError> {
    let mut ks: Vec<K> = keys.collect();
    ks.sort_unstable();
    if ks.windows(2).any(|w| w[0] == w[1]) {
        return Err(TkaError::Decode("duplicate map key"));
    }
    Ok(())
}

/// Decode a CBOR head: returns `(major, argument, rest)`.
fn decode_head(buf: &[u8]) -> Result<(u8, u64, &[u8]), TkaError> {
    let first = *buf.first().ok_or(TkaError::Decode("empty CBOR"))?;
    let major = first >> 5;
    let info = first & 0x1f;
    let rest = &buf[1..];
    let (arg, rest) = match info {
        n @ 0..=23 => (n as u64, rest),
        24 => {
            let b = *rest.first().ok_or(TkaError::Decode("truncated u8"))?;
            (b as u64, &rest[1..])
        }
        25 => {
            if rest.len() < 2 {
                return Err(TkaError::Decode("truncated u16"));
            }
            (u16::from_be_bytes([rest[0], rest[1]]) as u64, &rest[2..])
        }
        26 => {
            if rest.len() < 4 {
                return Err(TkaError::Decode("truncated u32"));
            }
            (
                u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as u64,
                &rest[4..],
            )
        }
        27 => {
            if rest.len() < 8 {
                return Err(TkaError::Decode("truncated u64"));
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&rest[..8]);
            (u64::from_be_bytes(b), &rest[8..])
        }
        _ => return Err(TkaError::Decode("indefinite/reserved CBOR length")),
    };
    Ok((major, arg, rest))
}

// ----- RFC 4648 base32 (standard alphabet, no padding) -----

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode_nopad(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

fn base32_decode_nopad(text: &str) -> Option<Vec<u8>> {
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for c in text.chars() {
        let val = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node key in the binary form a signature names it in (Go `NodePublic.MarshalBinary`).
    fn np(key: &[u8; 32]) -> Vec<u8> {
        node_key_binary(key).to_vec()
    }

    #[test]
    fn base32_roundtrip_32_bytes() {
        let h = AumHash([0xABu8; 32]);
        let text = h.to_base32();
        let back = AumHash::from_base32(&text).unwrap();
        assert_eq!(h, back);
    }

    #[test]
    fn base32_rejects_wrong_length() {
        // "AAAA" decodes to fewer than 32 bytes.
        assert!(AumHash::from_base32("AAAA").is_none());
        // Lowercase / invalid alphabet rejected.
        assert!(AumHash::from_base32("aaaa").is_none());
    }

    #[test]
    fn base32_matches_known_vector() {
        // RFC 4648 base32 of "foobar" is "MZXW6YTBOI" (with padding "======"); no-pad drops the pad.
        assert_eq!(base32_encode_nopad(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_decode_nopad("MZXW6YTBOI").unwrap(), b"foobar");
    }

    #[test]
    fn credential_signature_cannot_authorize() {
        let auth = Authority::from_state(AumHash([0; 32]), State::default());
        let sig = NodeKeySignature {
            sig_kind: SigKind::Credential,
            pubkey: alloc::vec![1, 2, 3],
            key_id: alloc::vec![4, 5, 6],
            signature: alloc::vec![0; 64],
            nested: None,
            wrapping_pubkey: Vec::new(),
        };
        let cbor = sig.to_cbor(true).to_vec();
        let err = auth.node_key_authorized(&[1; 32], &cbor).unwrap_err();
        assert_eq!(err, TkaError::CredentialCannotAuthorize);
    }

    #[test]
    fn untrusted_key_denied() {
        // A direct signature whose key id is not in the (empty) trusted state.
        let auth = Authority::from_state(AumHash([0; 32]), State::default());
        let sig = NodeKeySignature {
            sig_kind: SigKind::Direct,
            pubkey: alloc::vec![9; 32],
            key_id: alloc::vec![7; 32],
            signature: alloc::vec![0; 64],
            nested: None,
            wrapping_pubkey: Vec::new(),
        };
        let cbor = sig.to_cbor(true).to_vec();
        let err = auth.node_key_authorized(&[9; 32], &cbor).unwrap_err();
        assert_eq!(err, TkaError::UntrustedKey);
    }

    #[test]
    fn key_trusted_reflects_state() {
        let trusted_id = alloc::vec![5u8; 32];
        let auth = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: alloc::vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted_id.clone(),
                }],
            },
        );
        assert!(auth.key_trusted(&trusted_id), "the seeded key is trusted");
        assert!(
            !auth.key_trusted(&[9u8; 32]),
            "an unknown key id is not trusted"
        );
        // An empty-state authority trusts nothing.
        assert!(
            !Authority::from_state(AumHash([0; 32]), State::default()).key_trusted(&trusted_id)
        );
    }

    #[test]
    fn direct_signature_verifies_end_to_end() {
        use ed25519_dalek::{Signer, SigningKey};

        // A trusted Ed25519 key signs a node key directly.
        let signing = SigningKey::from_bytes(&[42u8; 32]);
        let trusted_pub = signing.verifying_key().to_bytes().to_vec();
        let node_key = [7u8; 32];

        let trusted = Key {
            kind: KeyKind::Ed25519,
            votes: 1,
            public: trusted_pub.clone(),
        };
        let auth = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: alloc::vec![trusted],
            },
        );

        // Build the signature, compute its sig-hash preimage, sign, then fill in the signature.
        let mut sig = NodeKeySignature {
            sig_kind: SigKind::Direct,
            pubkey: np(&node_key),
            key_id: trusted_pub.clone(),
            signature: Vec::new(),
            nested: None,
            wrapping_pubkey: Vec::new(),
        };
        let sig_hash = sig.sig_hash();
        // NOTE: Go verifies Direct with ZIP-215; a standard ed25519-dalek signature is accepted by
        // ZIP-215 verification (ZIP-215 is a superset), so signing with dalek here is valid.
        sig.signature = signing.sign(&sig_hash).to_bytes().to_vec();

        let cbor = sig.to_cbor(true).to_vec();
        assert!(auth.node_key_authorized(&node_key, &cbor).is_ok());

        // A different node key must NOT be authorized by this signature.
        let other = [8u8; 32];
        assert_eq!(
            auth.node_key_authorized(&other, &cbor).unwrap_err(),
            TkaError::NodeKeyMismatch
        );
    }

    /// Round-trips the public [`NodeKeySignature::sign_direct`] through our own verify path
    /// ([`Authority::node_key_authorized`]): a Direct signature produced by the signer is accepted for
    /// the node key it authorizes, rejected for any other (`NodeKeyMismatch`), and rejected when the
    /// signer is not a trusted key (`UntrustedKey`). This is the production-signer ↔ production-verifier
    /// drift pin for node-key signatures — the counterpart of `direct_signature_verifies_end_to_end`,
    /// which builds the signature by hand; here the signer builds it.
    #[test]
    fn sign_direct_round_trips_through_node_key_authorized() {
        use ed25519_dalek::SigningKey;

        let signing = SigningKey::from_bytes(&[42u8; 32]);
        let trusted_pub = signing.verifying_key().to_bytes().to_vec();
        let node_key = [7u8; 32];

        let auth = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: alloc::vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted_pub.clone(),
                }],
            },
        );

        // The signer builds the whole signature (Direct kind, pubkey = node_key, key_id = signer pub).
        let sig = NodeKeySignature::sign_direct(&node_key, &signing);
        assert_eq!(sig.sig_kind, SigKind::Direct);
        assert_eq!(
            sig.pubkey,
            np(&node_key),
            "authorizes the given node key, in Go's binary form"
        );
        assert_eq!(
            sig.key_id, trusted_pub,
            "key_id is the signer's pubkey verbatim"
        );
        assert_eq!(sig.signature.len(), 64, "ed25519 signature is 64 bytes");
        assert!(
            sig.nested.is_none() && sig.wrapping_pubkey.is_empty(),
            "no rotation fields"
        );

        let cbor = sig.to_cbor(true).to_vec();
        // Accepted for the node key it authorizes (dalek signature verified cofactored under ZIP-215).
        assert!(auth.node_key_authorized(&node_key, &cbor).is_ok());
        // Rejected for a different node key.
        assert_eq!(
            auth.node_key_authorized(&[8u8; 32], &cbor).unwrap_err(),
            TkaError::NodeKeyMismatch
        );

        // Signed by a key the authority does not trust → UntrustedKey.
        let untrusted = SigningKey::from_bytes(&[99u8; 32]);
        let untrusted_sig = NodeKeySignature::sign_direct(&node_key, &untrusted);
        assert_eq!(
            auth.node_key_authorized(&node_key, &untrusted_sig.to_cbor(true).to_vec())
                .unwrap_err(),
            TkaError::UntrustedKey
        );

        // Fail-closed: flip a signature byte → BadSignature.
        let mut tampered = NodeKeySignature::sign_direct(&node_key, &signing);
        tampered.signature[0] ^= 0x01;
        assert_eq!(
            auth.node_key_authorized(&node_key, &tampered.to_cbor(true).to_vec())
                .unwrap_err(),
            TkaError::BadSignature
        );
    }

    /// [`NodeKeySignature::serialize`] is the public raw-CBOR form a node submits to control (the
    /// `/machine/tka/sign` body). It must equal the (private) `to_cbor(true)` serialization and
    /// round-trip through the decoder back to an equal struct — i.e. it is the decoder's inverse.
    #[test]
    fn node_key_signature_serialize_round_trips() {
        use ed25519_dalek::SigningKey;

        let signing = SigningKey::from_bytes(&[42u8; 32]);
        let node_key = [7u8; 32];
        let sig = NodeKeySignature::sign_direct(&node_key, &signing);

        // `serialize()` == `to_cbor(true).to_vec()` (the with-signature form).
        let bytes = sig.serialize();
        assert_eq!(bytes, sig.to_cbor(true).to_vec());

        // Round-trips through the decoder to an equal struct (serialize is the decoder's inverse).
        let decoded = decode_node_key_signature(&bytes).expect("serialize output must decode");
        assert_eq!(decoded, sig);

        // And the serialized bytes are exactly what a trusted authority accepts for this node key.
        let auth = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: alloc::vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: signing.verifying_key().to_bytes().to_vec(),
                }],
            },
        );
        assert!(auth.node_key_authorized(&node_key, &bytes).is_ok());
    }

    #[test]
    fn tampered_signature_denied() {
        use ed25519_dalek::{Signer, SigningKey};

        let signing = SigningKey::from_bytes(&[42u8; 32]);
        let trusted_pub = signing.verifying_key().to_bytes().to_vec();
        let node_key = [7u8; 32];
        let auth = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: alloc::vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted_pub.clone(),
                }],
            },
        );
        let mut sig = NodeKeySignature {
            sig_kind: SigKind::Direct,
            pubkey: np(&node_key),
            key_id: trusted_pub,
            signature: Vec::new(),
            nested: None,
            wrapping_pubkey: Vec::new(),
        };
        let sig_hash = sig.sig_hash();
        let mut sigbytes = signing.sign(&sig_hash).to_bytes();
        sigbytes[0] ^= 0xff; // tamper
        sig.signature = sigbytes.to_vec();

        let cbor = sig.to_cbor(true).to_vec();
        assert_eq!(
            auth.node_key_authorized(&node_key, &cbor).unwrap_err(),
            TkaError::BadSignature
        );
    }

    #[test]
    fn head_matches_check() {
        let h = AumHash([5u8; 32]);
        let auth = Authority::from_state(h, State::default());
        assert!(auth.head_matches(&h));
        assert!(!auth.head_matches(&AumHash([6u8; 32])));
    }

    // ----- Fix 1: depth cap on attacker-controlled nesting -----

    #[test]
    fn deeply_nested_signature_rejected_without_overflow() {
        // Wrap a NodeKeySignature inside `nested` far past MAX_SIG_NESTING_DEPTH. This is cheap to
        // construct (a few bytes per level) and would overflow an unbounded recursive decoder. The
        // decoder must reject it as a Decode error — never panic / stack-overflow.
        let mut sig = NodeKeySignature {
            sig_kind: SigKind::Direct,
            pubkey: alloc::vec![1u8; 32],
            key_id: alloc::vec![2u8; 32],
            signature: alloc::vec![3u8; 64],
            nested: None,
            wrapping_pubkey: Vec::new(),
        };
        for _ in 0..(MAX_SIG_NESTING_DEPTH + 8) {
            sig = NodeKeySignature {
                sig_kind: SigKind::Rotation,
                pubkey: alloc::vec![1u8; 32],
                key_id: Vec::new(),
                signature: alloc::vec![3u8; 64],
                nested: Some(alloc::boxed::Box::new(sig)),
                wrapping_pubkey: alloc::vec![1u8; 32],
            };
        }
        let cbor = sig.to_cbor(true).to_vec();
        let err = decode_node_key_signature(&cbor).unwrap_err();
        // The signature decoder bounds its maps at Go's `MaxNestedLevels` (16).
        assert_eq!(err, TkaError::Decode("CBOR nesting too deep"));
    }

    // ----- Fix 5: duplicate CBOR map keys rejected -----

    #[test]
    fn duplicate_map_key_rejected() {
        // Hand-craft a CBOR map with key 1 repeated: map(2) { 1:0, 1:1 } => 0xa2 01 00 01 01.
        let blob = [0xa2u8, 0x01, 0x00, 0x01, 0x01];
        let err = decode_node_key_signature(&blob).unwrap_err();
        assert_eq!(err, TkaError::Decode("duplicate map key"));
    }

    // ----- Fix 3: rotation-chain happy path + ZIP-215/std split -----

    // ZIP-215 vs standard ed25519 in TKA, and why this crate carries BOTH verifiers:
    //
    //   * Direct/Credential signatures are verified with `verify_ed25519_zip215` (ed25519-zebra),
    //     matching Go `ed25519consensus.Verify` — the *cofactored* ZIP-215 rule the TKA leaf
    //     signatures are produced under. ZIP-215 is a strict superset of RFC 8032: any standard
    //     (dalek) signature is accepted by it, which is why the tests below can sign leaves with
    //     dalek and still verify under zebra.
    //   * The outer rotation WRAP signature is verified with `verify_ed25519_std` (ed25519-dalek),
    //     matching Go's plain `ed25519.Verify` for the rotation wrap. Collapsing these two
    //     verifiers into one would silently diverge from Go on the wire — hence both deps are kept
    //     (see Cargo.toml comment).
    #[test]
    fn rotation_chain_verifies_end_to_end() {
        use ed25519_dalek::{Signer, SigningKey};

        // Trusted key signs the inner Direct over the wrapping (pivot) pubkey.
        let trusted = SigningKey::from_bytes(&[7u8; 32]);
        let trusted_pub = trusted.verifying_key().to_bytes().to_vec();

        // The rotation pivot: a fresh keypair whose public key the inner Direct authorizes and
        // whose private key signs the outer rotation wrap.
        let wrapping = SigningKey::from_bytes(&[9u8; 32]);
        let wrapping_pub = wrapping.verifying_key().to_bytes().to_vec();

        let node_key = [5u8; 32];

        let auth = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: alloc::vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted_pub.clone(),
                }],
            },
        );

        // Inner Direct: trusted key authorizes the wrapping pubkey. Verified ZIP-215, so a dalek
        // signature is accepted.
        let mut inner = NodeKeySignature {
            sig_kind: SigKind::Direct,
            pubkey: np(&wrapping.verifying_key().to_bytes()),
            key_id: trusted_pub.clone(),
            signature: Vec::new(),
            nested: None,
            wrapping_pubkey: wrapping_pub.clone(),
        };
        let inner_hash = inner.sig_hash();
        inner.signature = trusted.sign(&inner_hash).to_bytes().to_vec();

        // Outer Rotation: signs the node key with the wrapping key (verified STANDARD ed25519).
        let mut outer = NodeKeySignature {
            sig_kind: SigKind::Rotation,
            pubkey: np(&node_key),
            key_id: Vec::new(),
            signature: Vec::new(),
            nested: Some(alloc::boxed::Box::new(inner)),
            wrapping_pubkey: Vec::new(),
        };
        let outer_hash = outer.sig_hash();
        outer.signature = wrapping.sign(&outer_hash).to_bytes().to_vec();

        let cbor = outer.to_cbor(true).to_vec();
        assert!(auth.node_key_authorized(&node_key, &cbor).is_ok());

        // A tampered rotation-wrap signature must be rejected by the STANDARD ed25519 verifier.
        let mut tampered = outer.clone();
        let mut sb = tampered.signature.clone();
        sb[0] ^= 0xff;
        tampered.signature = sb;
        let cbor_bad = tampered.to_cbor(true).to_vec();
        assert_eq!(
            auth.node_key_authorized(&node_key, &cbor_bad).unwrap_err(),
            TkaError::BadSignature
        );
    }

    // ----- tsr-358: nested-Credential `pubkey` is UNUSED (Go parity) -----

    /// A rotation wrapping a nested **Credential** must verify regardless of the credential's
    /// `pubkey` field — Go's `SigCredential` "certifies an indirection key rather than a node key,
    /// so there's no need to check the node key", and `verifySignature` adds NO `nested.pubkey ==
    /// wrappingPublic` bind. The pre-fix code rejected the real Go shape (empty credential `pubkey`)
    /// and only accepted a fork-invented `pubkey == wrapping_pub` construction — a deny-direction
    /// consensus split (legitimate credential-provisioned peers wrongly denied under enforce). This
    /// pins the Go behavior: empty `pubkey` accepted, and an arbitrary (ignored) `pubkey` also
    /// accepted; security comes purely from the two signatures verifying, not from the field.
    #[test]
    fn rotation_nested_credential_pubkey_is_unused() {
        use ed25519_dalek::{Signer, SigningKey};

        let trusted = SigningKey::from_bytes(&[11u8; 32]);
        let trusted_pub = trusted.verifying_key().to_bytes().to_vec();
        let wrapping = SigningKey::from_bytes(&[13u8; 32]);
        let wrapping_pub = wrapping.verifying_key().to_bytes().to_vec();
        let node_key = [6u8; 32];

        let auth = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: alloc::vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted_pub.clone(),
                }],
            },
        );

        // Build a rotation wrapping a nested Credential whose `pubkey` is `cred_pubkey`. The
        // credential is signed by the trusted key over its own sig-hash; the credential's
        // `wrapping_pubkey` is the rotation pivot the outer signature is verified against.
        let build = |cred_pubkey: Vec<u8>| -> Vec<u8> {
            let mut inner = NodeKeySignature {
                sig_kind: SigKind::Credential,
                pubkey: cred_pubkey,
                key_id: trusted_pub.clone(),
                signature: Vec::new(),
                nested: None,
                wrapping_pubkey: wrapping_pub.clone(),
            };
            let inner_hash = inner.sig_hash();
            inner.signature = trusted.sign(&inner_hash).to_bytes().to_vec();

            let mut outer = NodeKeySignature {
                sig_kind: SigKind::Rotation,
                pubkey: np(&node_key),
                key_id: Vec::new(),
                signature: Vec::new(),
                nested: Some(alloc::boxed::Box::new(inner)),
                wrapping_pubkey: Vec::new(),
            };
            let outer_hash = outer.sig_hash();
            outer.signature = wrapping.sign(&outer_hash).to_bytes().to_vec();
            outer.to_cbor(true).to_vec()
        };

        // The real Go shape: a SigCredential leaves `Pubkey` EMPTY. Must be accepted.
        let cbor_empty = build(Vec::new());
        assert!(
            auth.node_key_authorized(&node_key, &cbor_empty).is_ok(),
            "a credential with empty pubkey (the Go shape) must verify"
        );

        // An arbitrary credential `pubkey` is IGNORED by the verify (Go never checks it) — also
        // accepted, as long as it is a node key in Go's binary form, which `rotationDetails` parses.
        let cbor_arbitrary = build(np_of(0xaa));
        assert!(
            auth.node_key_authorized(&node_key, &cbor_arbitrary).is_ok(),
            "a credential's pubkey is unused; an arbitrary value must not change the verdict"
        );

        // Sanity: tampering the OUTER rotation signature is still rejected (the real security gate).
        let mut outer_bad_cbor = {
            let mut inner = NodeKeySignature {
                sig_kind: SigKind::Credential,
                pubkey: Vec::new(),
                key_id: trusted_pub.clone(),
                signature: Vec::new(),
                nested: None,
                wrapping_pubkey: wrapping_pub.clone(),
            };
            let ih = inner.sig_hash();
            inner.signature = trusted.sign(&ih).to_bytes().to_vec();
            let mut outer = NodeKeySignature {
                sig_kind: SigKind::Rotation,
                pubkey: np(&node_key),
                key_id: Vec::new(),
                signature: Vec::new(),
                nested: Some(alloc::boxed::Box::new(inner)),
                wrapping_pubkey: Vec::new(),
            };
            let oh = outer.sig_hash();
            let mut sig = wrapping.sign(&oh).to_bytes().to_vec();
            sig[0] ^= 0xff;
            outer.signature = sig;
            outer.to_cbor(true).to_vec()
        };
        assert_eq!(
            auth.node_key_authorized(&node_key, &outer_bad_cbor)
                .unwrap_err(),
            TkaError::BadSignature,
            "a tampered rotation-wrap signature must still be rejected"
        );
        outer_bad_cbor.clear();
    }

    /// Multi-level rotation: an intermediate rotation layer omits its own `wrapping_pubkey`, so the
    /// outer signature's verify key must be resolved by RECURSING (`wrapping_public`) into the
    /// inner-most layer that defines one — Go `NodeKeySignature.wrappingPublic`. The pre-fix code
    /// read `nested.wrapping_pubkey` directly and rejected this with "wrapping pubkey wrong length"
    /// (the second deny-direction consensus split).
    #[test]
    fn multi_level_rotation_resolves_wrapping_key_by_recursion() {
        use ed25519_dalek::{Signer, SigningKey};

        let trusted = SigningKey::from_bytes(&[21u8; 32]);
        let trusted_pub = trusted.verifying_key().to_bytes().to_vec();
        // The single rotation pivot key, carried only on the INNERMOST signature.
        let pivot = SigningKey::from_bytes(&[23u8; 32]);
        let pivot_pub = pivot.verifying_key().to_bytes().to_vec();
        let node_key = [7u8; 32];

        let auth = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: alloc::vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted_pub.clone(),
                }],
            },
        );

        // Innermost: a Direct signature by the trusted key, carrying the pivot as its wrapping key.
        let mut inner = NodeKeySignature {
            sig_kind: SigKind::Direct,
            pubkey: np(&pivot.verifying_key().to_bytes()),
            key_id: trusted_pub.clone(),
            signature: Vec::new(),
            nested: None,
            wrapping_pubkey: pivot_pub.clone(),
        };
        let inner_hash = inner.sig_hash();
        inner.signature = trusted.sign(&inner_hash).to_bytes().to_vec();

        // Middle rotation: OMITS its own wrapping_pubkey (empty) — wrapping_public must recurse to
        // `inner`'s pivot. Its outer-of-inner signature is verified under the pivot key.
        let mut middle = NodeKeySignature {
            sig_kind: SigKind::Rotation,
            pubkey: np(&pivot.verifying_key().to_bytes()),
            key_id: Vec::new(),
            signature: Vec::new(),
            nested: Some(alloc::boxed::Box::new(inner)),
            wrapping_pubkey: Vec::new(),
        };
        let middle_hash = middle.sig_hash();
        middle.signature = pivot.sign(&middle_hash).to_bytes().to_vec();

        // Outer rotation over `middle`: also resolves its verify key by recursing to the pivot.
        let mut outer = NodeKeySignature {
            sig_kind: SigKind::Rotation,
            pubkey: np(&node_key),
            key_id: Vec::new(),
            signature: Vec::new(),
            nested: Some(alloc::boxed::Box::new(middle)),
            wrapping_pubkey: Vec::new(),
        };
        let outer_hash = outer.sig_hash();
        outer.signature = pivot.sign(&outer_hash).to_bytes().to_vec();

        let cbor = outer.to_cbor(true).to_vec();
        assert!(
            auth.node_key_authorized(&node_key, &cbor).is_ok(),
            "a multi-level rotation with an intermediate omitting wrapping_pubkey must verify via recursion"
        );
    }

    // ----- CTAP2-CBOR byte-exactness FROZEN regression vector -----

    /// A small hex helper for embedding captured bytes in a failure message.
    fn hex(bytes: &[u8]) -> String {
        let mut s = String::new();
        for b in bytes {
            s.push_str(&alloc::format!("{b:02x}"));
        }
        s
    }

    /// FROZEN CTAP2-CBOR byte-exactness vector for the wire/signing serialization.
    ///
    /// The crate docs (and the `cbor` module) state the CTAP2-canonical CBOR encoding is asserted by
    /// construction but NOT cross-validated against Go's `fxamacker/cbor` (CTAP2 mode) in this fork.
    /// The existing TKA tests build a signature, sign it, and verify round-trip — so they would all
    /// still pass if the canonical encoding silently changed (int-map key ordering, smallest-int
    /// rule, omitempty), because both sides of the round-trip use the same encoder. That class of
    /// change would, however, break wire-compat with a live Go TKA.
    ///
    /// This pins the EXACT bytes for a fixed `NodeKeySignature` (Direct, deterministic key material):
    /// the full `to_cbor(true)` serialization, the `to_cbor(false)` SigHash preimage, the resulting
    /// `sig_hash` (BLAKE2s-256 of the preimage), and the `aum_hash` over the full serialization. ANY
    /// accidental change to canonical-CBOR encoding or the BLAKE2s digest breaks this test.
    ///
    /// NOTE: this is a regression-FREEZE vector captured from the current encoder, NOT a Go-sourced
    /// cross-vector. It should be replaced with a real `fxamacker/cbor` CTAP2 vector (the same
    /// `NodeKeySignature` encoded by a live Go `tka`) once one can be captured.
    #[test]
    fn node_key_signature_cbor_frozen_vector() {
        // Deterministic, fixed key material — NOT random. byte i = i, so the bytes are obvious.
        let pubkey: Vec<u8> = (0u8..32).collect();
        let key_id: Vec<u8> = (32u8..64).collect();
        let signature: Vec<u8> = (64u8..128).collect();

        let sig = NodeKeySignature {
            sig_kind: SigKind::Direct,
            pubkey,
            key_id,
            signature,
            nested: None,
            wrapping_pubkey: Vec::new(), // empty -> omitted (omitempty), key 6 must NOT appear
        };

        // 1. Full serialization (include_signature = true): keys 1,2,3,4 present, 5/6 omitted.
        let full = sig.to_cbor(true).to_vec();
        const EXPECTED_FULL: &[u8] = &[
            0xa4, 0x01, 0x01, 0x02, 0x58, 0x20, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
            0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x03, 0x58, 0x20, 0x20,
            0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
            0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c,
            0x3d, 0x3e, 0x3f, 0x04, 0x58, 0x40, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
            0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55,
            0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63,
            0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71,
            0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
        ];
        assert_eq!(
            full,
            EXPECTED_FULL,
            "full CBOR serialization changed (canonical-CBOR encoding drift). actual: {}",
            hex(&full)
        );

        // 2. SigHash preimage (include_signature = false): key 4 (signature) omitted.
        let preimage = sig.to_cbor(false).to_vec();
        const EXPECTED_PREIMAGE: &[u8] = &[
            0xa3, 0x01, 0x01, 0x02, 0x58, 0x20, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
            0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x03, 0x58, 0x20, 0x20,
            0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
            0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c,
            0x3d, 0x3e, 0x3f,
        ];
        assert_eq!(
            preimage,
            EXPECTED_PREIMAGE,
            "SigHash preimage CBOR changed. actual: {}",
            hex(&preimage)
        );

        // 3. sig_hash = BLAKE2s-256(preimage) — pinned.
        let sig_hash = sig.sig_hash();
        const EXPECTED_SIG_HASH: [u8; AUM_HASH_LEN] = [
            0x22, 0x6f, 0x9c, 0xbc, 0x63, 0x73, 0x92, 0x75, 0x2e, 0x0e, 0xb1, 0x32, 0x9c, 0xc4,
            0x99, 0x07, 0x01, 0x4a, 0xb6, 0x4f, 0x8e, 0x5d, 0x82, 0x85, 0xc2, 0x91, 0x42, 0x62,
            0xf6, 0xa6, 0xa8, 0x33,
        ];
        assert_eq!(
            sig_hash,
            EXPECTED_SIG_HASH,
            "sig_hash (BLAKE2s-256 of preimage) changed. actual: {}",
            hex(&sig_hash)
        );

        // 4. aum_hash over the full serialization — pinned (exercises the public `aum_hash` helper
        //    + BLAKE2s digest over a frozen input).
        let aum = aum_hash(&full);
        const EXPECTED_AUM_HASH: [u8; AUM_HASH_LEN] = [
            0xa4, 0x40, 0x71, 0xa3, 0x7a, 0xbf, 0x80, 0x92, 0xd6, 0xff, 0x23, 0x84, 0xb2, 0xb0,
            0xa3, 0x50, 0xc7, 0xcb, 0x48, 0x41, 0xed, 0x68, 0x99, 0x62, 0x41, 0x7c, 0xd4, 0x23,
            0x68, 0xdc, 0x72, 0x49,
        ];
        assert_eq!(
            aum.0,
            EXPECTED_AUM_HASH,
            "aum_hash over full serialization changed. actual: {}",
            hex(&aum.0)
        );
    }

    // ----- ed25519-speccheck KAT: dual-verifier (dalek std vs zebra ZIP-215) -----

    /// Decode an ASCII hex string to bytes. Panics on malformed input (test-only).
    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex length");
        let nib = |c: u8| -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => panic!("bad hex nibble"),
            }
        };
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(s.len() / 2);
        let mut i = 0;
        while i < b.len() {
            out.push((nib(b[i]) << 4) | nib(b[i + 1]));
            i += 2;
        }
        out
    }

    /// The 12 adversarial Ed25519 vectors from `novifinancial/ed25519-speccheck`.
    ///
    /// Provenance: `cases.json` at commit `65519336fda78a3d016e947df6d82848aca0c9da`
    /// (<https://github.com/novifinancial/ed25519-speccheck/blob/main/cases.json>), the canonical
    /// generated vectors backing the "Taming the many EdDSAs" paper (IACR 2020/1244, Table 6c).
    /// The hex below is copied byte-for-byte from that file; the `message` field is itself hex
    /// (the speccheck driver hex-decodes it before verifying), so we decode it the same way.
    ///
    /// Tuple layout: `(message_hex, pubkey_hex, signature_hex)`.
    const SPECCHECK_VECTORS: [(&str, &str, &str); 12] = [
        // 0: S = 0; both A and R small-order.
        (
            "8c93255d71dcab10e8f379c26200f3c7bd5f09d9bc3068d3ef4edeb4853022b6",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a0000000000000000000000000000000000000000000000000000000000000000",
        ),
        // 1: 0 < S < L; small A only.
        (
            "9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
        ),
        // 2: 0 < S < L; small R only.
        (
            "aebf3f2601a0c8c5d39cc7d8911642f740b78168218da8471772b35f9d35b9ab",
            "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa8c4bd45aecaca5b24fb97bc10ac27ac8751a7dfe1baff8b953ec9f5833ca260e",
        ),
        // 3: A and R mixed-order; passes both (unless full-order checked).
        (
            "9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79",
            "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
            "9046a64750444938de19f227bb80485e92b83fdb4b6506c160484c016cc1852f87909e14428a7a1d62e9f22f3d3ad7802db02eb2e688b6c52fcd6648a98bd009",
        ),
        // 4: A and R mixed; passes cofactored, FAILS cofactorless — the cofactored discriminator.
        (
            "e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c",
            "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
            "160a1cb0dc9c0258cd0a7d23e94d8fa878bcb1925f2c64246b2dee1796bed5125ec6bc982a269b723e0668e540911a9a6a58921d6925e434ab10aa7940551a09",
        ),
        // 5: A mixed, R order L; "fails cofactored iff (8h) prereduced".
        (
            "e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c",
            "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
            "21122a84e0b5fca4052f5b1235c80a537878b38f3142356b2c2384ebad4668b7e40bc836dac0f71076f9abe3a53f9c03c1ceeeddb658d0030494ace586687405",
        ),
        // 6: S > L (out of bounds) — malleability vector; std verifier MUST reject.
        (
            "85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40",
            "442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623",
            "e96f66be976d82e60150baecff9906684aebb1ef181f67a7189ac78ea23b6c0e547f7690a0e2ddcd04d87dbc3490dc19b3b3052f7ff0538cb68afb369ba3a514",
        ),
        // 7: S >> L (no canonical serialization with null high bit) — std verifier MUST reject.
        (
            "85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40",
            "442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623",
            "8ce5b96c8f26d0ab6c47958c9e68b937104cd36e13c33566acd2fe8d38aa19427e71f98a473474f2f13f06f97c20d58cc3f54b8bd0d272f42b695dd7e89a8c22",
        ),
        // 8: 0 < S < L; non-canonical R, reduced for hash.
        (
            "9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41",
            "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff03be9678ac102edcd92b0210bb34d7428d12ffc5df5f37e359941266a4e35f0f",
        ),
        // 9: 0 < S < L; non-canonical R, NOT reduced for hash.
        (
            "9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41",
            "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffca8c5b64cd208982aa38d4936621a4775aa233aa0505711d8fdcfdaa943d4908",
        ),
        // 10: 0 < S < L; non-canonical A, reduced for hash.
        (
            "e96b7021eb39c1a163b6da4e3093dcd3f21387da4cc4572be588fafae23c155b",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dca5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
        ),
        // 11: 0 < S < L; non-canonical A, NOT reduced for hash.
        (
            "39a591f5321bbe07fd5a23dc2f39d025d74526615746727ceefd6e82ae65c06f",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dca5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
        ),
    ];

    /// Accept(`true`)/reject(`false`) matrix for [`SPECCHECK_VECTORS`] (vectors 0..=11), the SINGLE
    /// source of truth shared by BOTH `ed25519_speccheck_dual_verifier_kat` (which asserts the pinned
    /// Rust crates produce it) and `ed25519_dual_verifier_matches_go_verdicts` (which asserts Go's
    /// real verifiers produce the same matrix). Sharing one const is deliberate: it makes the
    /// "crate-observed" and "Go-pinned" expectations PHYSICALLY THE SAME bytes, so a dependency bump
    /// that changes crate behavior cannot be silenced by editing the crate-side array to match the
    /// new behavior while leaving the Go-side untouched — there is only one array, and changing it
    /// re-asserts BOTH the crates AND Go.
    ///
    /// REGENERATION CONTRACT — read before touching these arrays. They are pinned to `ed25519-dalek
    /// 2.2.0` (std, cofactorless) == Go `crypto/ed25519.Verify`, and `ed25519-zebra 4.2.0` (ZIP-215,
    /// cofactored) == Go `github.com/hdevalence/ed25519consensus v0.2.0` (toolchain go1.26.4),
    /// cross-validated by the generator at `tests/vectors/gen/zip215`. If a `cargo update` bumps
    /// `ed25519-dalek` or `ed25519-zebra` and a verdict on any vector changes (most plausibly the
    /// non-canonical cases 8..=11), you MUST RE-RUN that Go generator and confirm Go's verdicts STILL
    /// MATCH the new crate behavior before editing these constants — never edit them merely to make
    /// the Rust side pass, or the Go-equivalence proof becomes a Rust-vs-itself tautology and a
    /// Tailnet-Lock consensus split could ship undetected. The SECURITY-CRITICAL rows are NOT
    /// version-tunable regardless: STD must reject the S>=L malleability vectors (6,7), and STD/ZIP215
    /// MUST disagree on the cofactored discriminator (vector 4) — asserted separately below.
    //                                            0    1    2    3    4    5    6    7    8    9   10   11
    const SPECCHECK_STD_ACCEPT: [bool; 12] = [
        true, true, true, true, false, false, false, false, false, false, false, true,
    ];
    const SPECCHECK_ZIP215_ACCEPT: [bool; 12] = [
        true, true, true, true, true, true, false, false, false, true, true, true,
    ];

    /// Known-answer test guarding the dual-verifier split that backs TKA consensus correctness.
    ///
    /// `verify_ed25519_std` wraps `ed25519-dalek 2.x` (standard RFC-8032-ish, cofactorless) and is
    /// used for SigRotation WRAPPING signatures. `verify_ed25519_zip215` wraps `ed25519-zebra 4.x`
    /// (ZIP-215 cofactored) and is used for Direct/Credential signatures to match Go
    /// `ed25519consensus`. If these two ever collapse to identical behavior, Go wire-compat for
    /// Tailnet-Lock silently breaks — this test proves they remain distinct on the adversarial set.
    ///
    /// The accept/reject matrix is asserted **as actually observed** from the pinned crate versions
    /// (`ed25519-dalek 2.2.0`, `ed25519-zebra 4.2.0`). These are newer than the versions tabulated
    /// in the "Taming the many EdDSAs" paper (Table 5: dalek 1.0.0-pre.4, zebra 2.1.1), so the
    /// non-canonical cases (8–11) may differ from the paper; we lock in current behavior as a
    /// regression guard. The SECURITY-CRITICAL invariants are NOT version-tunable: the standard
    /// verifier MUST reject the S >= L malleability vectors (6, 7), and the two verifiers MUST
    /// disagree on the cofactored discriminator (vector 4). Those are hard, separate assertions.
    #[test]
    fn ed25519_speccheck_dual_verifier_kat() {
        // The accept/reject matrix is the SHARED [`SPECCHECK_STD_ACCEPT`] / [`SPECCHECK_ZIP215_ACCEPT`]
        // const — the SAME bytes `ed25519_dual_verifier_matches_go_verdicts` pins to Go. This test
        // asserts the pinned Rust crates produce that matrix; that test asserts Go does too. One array,
        // so the two proofs can never silently diverge on a dependency bump (see the regeneration
        // contract on the const).
        const STD_EXPECT: [bool; 12] = SPECCHECK_STD_ACCEPT;
        const ZIP215_EXPECT: [bool; 12] = SPECCHECK_ZIP215_ACCEPT;

        for (i, (msg_hex, pk_hex, sig_hex)) in SPECCHECK_VECTORS.iter().enumerate() {
            let msg = unhex(msg_hex);
            let pk = unhex(pk_hex);
            let sig = unhex(sig_hex);
            assert_eq!(pk.len(), 32, "vector {i}: pubkey not 32 bytes");
            assert_eq!(sig.len(), 64, "vector {i}: signature not 64 bytes");

            let std_ok = verify_ed25519_std(&pk, &msg, &sig).is_ok();
            let zip_ok = verify_ed25519_zip215(&pk, &msg, &sig).is_ok();

            assert_eq!(
                std_ok, STD_EXPECT[i],
                "speccheck vector {i}: verify_ed25519_std accept={std_ok}, expected {}",
                STD_EXPECT[i]
            );
            assert_eq!(
                zip_ok, ZIP215_EXPECT[i],
                "speccheck vector {i}: verify_ed25519_zip215 accept={zip_ok}, expected {}",
                ZIP215_EXPECT[i]
            );
        }

        // SECURITY-CRITICAL invariant (NOT version-tunable): the standard verifier must reject
        // signatures whose scalar S is out of range (S >= L). These are vectors 6 and 7 — the
        // EdDSA malleability guard. If either ACCEPTS, that is a real security finding.
        for &i in &[6usize, 7usize] {
            let (msg_hex, pk_hex, sig_hex) = SPECCHECK_VECTORS[i];
            let (msg, pk, sig) = (unhex(msg_hex), unhex(pk_hex), unhex(sig_hex));
            assert!(
                verify_ed25519_std(&pk, &msg, &sig).is_err(),
                "SECURITY: verify_ed25519_std ACCEPTED S>=L malleability vector {i}"
            );
        }

        // KEY DISCRIMINATOR (vector 4): cofactored (ZIP-215/zebra) accepts, cofactorless
        // (standard/dalek) rejects, on the SAME (pk, msg, sig). This proves the dual-verifier
        // split is real and not accidentally identical.
        {
            let (msg_hex, pk_hex, sig_hex) = SPECCHECK_VECTORS[4];
            let (msg, pk, sig) = (unhex(msg_hex), unhex(pk_hex), unhex(sig_hex));
            assert!(
                verify_ed25519_zip215(&pk, &msg, &sig).is_ok(),
                "vector 4: ZIP-215 (zebra) should ACCEPT the cofactored discriminator"
            );
            assert!(
                verify_ed25519_std(&pk, &msg, &sig).is_err(),
                "vector 4: standard (dalek) should REJECT the cofactored discriminator"
            );
        }
    }

    // ----- Cross-implementation KATs against real Go `tailscale.com/tka` v1.100.0 -----

    /// Cross-implementation Known-Answer-Test: the CTAP2-CBOR serialization and BLAKE2s-256
    /// `SigHash` of three `NodeKeySignature` shapes must byte-match the REAL Go
    /// `tailscale.com/tka` package, version **v1.100.0** (toolchain **go1.26.4**).
    ///
    /// Provenance: the golden bytes below were produced by a Go generator that imports the real
    /// upstream `tailscale.com/tka` and calls `NodeKeySignature.Serialize()` (full CBOR including
    /// the signature field) and `NodeKeySignature.SigHash()` (BLAKE2s-256 of the CBOR with the
    /// `Signature` field nil'd). They are authoritative upstream output, NOT this fork's own
    /// encoder echoed back — this is the cross-validation the `node_key_signature_cbor_frozen_vector`
    /// freeze-test could not provide. The generator lives alongside the speccheck generator under
    /// `tests/vectors/gen` (Go module pinned to `tailscale.com v1.100.0`).
    ///
    /// Three shapes are covered: a `Direct` leaf, a `Credential` leaf (same fields, different
    /// `sigKind`), and a `Rotation` wrapping a nested `Direct` (the rotation-chain wire form). The
    /// int-map keys are 1=sigKind, 2=pubkey, 3=keyID, 4=signature, 5=nested, 6=wrappingPubkey;
    /// empty byte fields are omitted (`omitempty`).
    #[test]
    fn tka_cbor_matches_go_golden() {
        // Common fixed field material (real Go generator inputs).
        let pubkey32 = unhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf");
        let key_id32 = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let sig64 = unhex(
            "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeffe0e1e2e3e4e5e6e7e8e9eaebecedeeefd0d1d2d3d4d5d6d7d8d9dadbdcdddedfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
        );
        let wrap32 = unhex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f");
        let rot_sig64 = unhex(
            "55565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f9091929394",
        );

        // GOLDEN 1 — Direct.
        {
            let sig = NodeKeySignature {
                sig_kind: SigKind::Direct,
                pubkey: pubkey32.clone(),
                key_id: key_id32.clone(),
                signature: sig64.clone(),
                nested: None,
                wrapping_pubkey: Vec::new(),
            };
            let full = sig.to_cbor(true).to_vec();
            let expected_full = unhex(
                "a40101025820a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf035820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f045840f0f1f2f3f4f5f6f7f8f9fafbfcfdfeffe0e1e2e3e4e5e6e7e8e9eaebecedeeefd0d1d2d3d4d5d6d7d8d9dadbdcdddedfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
            );
            assert_eq!(
                full,
                expected_full,
                "GOLDEN 1 (Direct) full CBOR diverged from Go tka v1.100.0. actual: {}",
                hex(&full)
            );
            let expected_hash =
                unhex("7e9653c97d35485b37b9bf942b1861cd2f3cb0663b5bb154f1178cca72101e74");
            assert_eq!(
                sig.sig_hash().as_slice(),
                expected_hash.as_slice(),
                "GOLDEN 1 (Direct) sig_hash diverged from Go tka v1.100.0. actual: {}",
                hex(&sig.sig_hash())
            );
        }

        // GOLDEN 2 — Credential (same fields as Direct, sigKind=3).
        {
            let sig = NodeKeySignature {
                sig_kind: SigKind::Credential,
                pubkey: pubkey32.clone(),
                key_id: key_id32.clone(),
                signature: sig64.clone(),
                nested: None,
                wrapping_pubkey: Vec::new(),
            };
            let full = sig.to_cbor(true).to_vec();
            let expected_full = unhex(
                "a40103025820a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf035820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f045840f0f1f2f3f4f5f6f7f8f9fafbfcfdfeffe0e1e2e3e4e5e6e7e8e9eaebecedeeefd0d1d2d3d4d5d6d7d8d9dadbdcdddedfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
            );
            assert_eq!(
                full,
                expected_full,
                "GOLDEN 2 (Credential) full CBOR diverged from Go tka v1.100.0. actual: {}",
                hex(&full)
            );
            let expected_hash =
                unhex("b6070ea8bc7ae8989ef4293f5031bedaa4a499803ade99f9e2f34dc2898ac03f");
            assert_eq!(
                sig.sig_hash().as_slice(),
                expected_hash.as_slice(),
                "GOLDEN 2 (Credential) sig_hash diverged from Go tka v1.100.0. actual: {}",
                hex(&sig.sig_hash())
            );
        }

        // GOLDEN 3 — Rotation wrapping a nested Direct.
        //
        // Decoded from the authoritative Go bytes, the OUTER map is `a4` = 4 entries: keys
        // 1=sigKind(Rotation), 2=pubkey(wrap32), 4=signature(rotSig64), 5=nested. The outer has NO
        // key 6 (its `wrapping_pubkey` is EMPTY → omitted) and NO key 3 (its `key_id` is EMPTY →
        // omitted). The trailing `065820<wrap32>` in the hex belongs to the NESTED Direct map
        // (`a5` = 5 entries: keys 1,2,3,4,6), whose `wrapping_pubkey` IS set to wrap32. Constructing
        // the structs this way (outer wrapping_pubkey empty, nested wrapping_pubkey=wrap32)
        // reproduces the Go bytes exactly.
        {
            let nested = NodeKeySignature {
                sig_kind: SigKind::Direct,
                pubkey: pubkey32.clone(),
                key_id: key_id32.clone(),
                signature: sig64.clone(),
                nested: None,
                wrapping_pubkey: wrap32.clone(),
            };
            let sig = NodeKeySignature {
                sig_kind: SigKind::Rotation,
                pubkey: wrap32.clone(),
                key_id: Vec::new(),
                signature: rot_sig64.clone(),
                nested: Some(alloc::boxed::Box::new(nested)),
                wrapping_pubkey: Vec::new(),
            };
            let full = sig.to_cbor(true).to_vec();
            let expected_full = unhex(
                "a40102025820101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f04584055565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939405a50101025820a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf035820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f045840f0f1f2f3f4f5f6f7f8f9fafbfcfdfeffe0e1e2e3e4e5e6e7e8e9eaebecedeeefd0d1d2d3d4d5d6d7d8d9dadbdcdddedfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf065820101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
            );
            assert_eq!(
                full,
                expected_full,
                "GOLDEN 3 (Rotation) full CBOR diverged from Go tka v1.100.0. actual: {}",
                hex(&full)
            );
            let expected_hash =
                unhex("fac0a5a6781bb945369c28a0b3d3eea04e1648b60ec1a990a1ff68a9a566e6a7");
            assert_eq!(
                sig.sig_hash().as_slice(),
                expected_hash.as_slice(),
                "GOLDEN 3 (Rotation) sig_hash diverged from Go tka v1.100.0. actual: {}",
                hex(&sig.sig_hash())
            );
        }
    }

    /// Cross-bind the dual Ed25519 verifier accept/reject matrix to the verdicts produced by the
    /// REAL Go implementations on the adversarial speccheck set (see [`SPECCHECK_VECTORS`]).
    ///
    /// Provenance of the Go verdicts: Go `crypto/ed25519.Verify` (standard, cofactorless) and
    /// `github.com/hdevalence/ed25519consensus v0.2.0` (ZIP-215, cofactored), toolchain
    /// **go1.26.4**, driven by the generator under `tests/vectors/gen/zip215`. These are the SAME
    /// verdicts the pinned Rust crates produce — proving `ed25519-dalek 2.x` == Go-std and
    /// `ed25519-zebra 4.x` == Go-`ed25519consensus` on the adversarial set. The arrays below MUST
    /// therefore equal `STD_EXPECT` / `ZIP215_EXPECT` asserted in
    /// `ed25519_speccheck_dual_verifier_kat`; this test additionally pins them to Go's behavior.
    ///
    /// NOTE: [`SPECCHECK_VECTORS`] is duplicated (byte-for-byte) in the Go generator at
    /// `tests/vectors/gen/zip215/main.go`. Both copies derive from the same upstream
    /// `cases.json` commit; if you edit one you MUST edit the other, or this proof would compare
    /// inputs the Go verdicts were never computed over.
    #[test]
    fn ed25519_dual_verifier_matches_go_verdicts() {
        // Go's verdicts ARE the shared matrix (the SAME const the crate-observed KAT asserts). The
        // bindings below alias the shared const rather than re-listing literals, so the Go-pinning
        // and the crate-observed expectation are physically one array — a dependency bump cannot
        // change one without the other, forcing the regeneration contract (re-run the zip215
        // generator) instead of a silent edit. See the const's doc.
        const GO_STD_ACCEPT: [bool; 12] = SPECCHECK_STD_ACCEPT;
        const GO_ZIP215_ACCEPT: [bool; 12] = SPECCHECK_ZIP215_ACCEPT;

        for (i, (msg_hex, pk_hex, sig_hex)) in SPECCHECK_VECTORS.iter().enumerate() {
            let msg = unhex(msg_hex);
            let pk = unhex(pk_hex);
            let sig = unhex(sig_hex);

            let std_ok = verify_ed25519_std(&pk, &msg, &sig).is_ok();
            let zip_ok = verify_ed25519_zip215(&pk, &msg, &sig).is_ok();

            assert_eq!(
                std_ok, GO_STD_ACCEPT[i],
                "vector {i}: Rust verify_ed25519_std accept={std_ok} disagrees with Go \
                 crypto/ed25519.Verify={}",
                GO_STD_ACCEPT[i]
            );
            assert_eq!(
                zip_ok, GO_ZIP215_ACCEPT[i],
                "vector {i}: Rust verify_ed25519_zip215 accept={zip_ok} disagrees with Go \
                 ed25519consensus.Verify={}",
                GO_ZIP215_ACCEPT[i]
            );
        }
    }

    /// Byte-exact cross-validation of [`Aum::serialize`] against the literal `[]byte` vectors in Go
    /// `tka/aum_test.go` `TestSerialization` (tailscale v1.100.0, fxamacker/cbor v2.9.2 CTAP2 mode).
    /// These are the authoritative oracle: if our CTAP2 CBOR diverges from Go by a single byte, the
    /// `AUM.Hash` chain links and every signature digest break. Each case reproduces the exact Go
    /// `AUM{…}` literal and asserts identical canonical bytes.
    #[test]
    fn aum_serialize_matches_go_test_serialization_vectors() {
        // AddKey: AUM{MessageKind: AUMAddKey, Key: &Key{}}. Go's *zero* Key{} has Kind=0
        // (KeyInvalid) and Public=nil, which our `AumKey` (always a valid KeyKind + Vec) cannot
        // model — that zero-Key encoding (`03 a3 01 00 02 00 03 f6`) is asserted directly at the
        // CBOR layer here, while the AUM keymap around it (map3, kind=AddKey, null prev, Key at
        // key 3) is covered by the structural assertions plus the three full vectors below.
        let add_key_inner_zero_key = cbor::Value::IntMap(alloc::vec![
            (1, cbor::Value::Uint(0)), // Kind = KeyInvalid(0)
            (2, cbor::Value::Uint(0)), // Votes = 0
            (3, cbor::Value::Null),    // Public = nil -> null
        ]);
        assert_eq!(
            add_key_inner_zero_key.to_vec(),
            alloc::vec![0xa3, 0x01, 0x00, 0x02, 0x00, 0x03, 0xf6],
            "Go's zero Key{{}} encodes as map(3){{kind=0, votes=0, public=null}}"
        );

        // RemoveKey: AUM{MessageKind: AUMRemoveKey, KeyID: []byte{1, 2}}
        let remove_key = Aum {
            message_kind: AumKind::RemoveKey,
            prev_aum_hash: None,
            key: None,
            key_id: alloc::vec![1, 2],
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        assert_eq!(
            remove_key.serialize(),
            // a3 (map3) 01 02 (kind=RemoveKey) 02 f6 (prev=null) 04 42 01 02 (KeyID=bytes{1,2})
            alloc::vec![0xa3, 0x01, 0x02, 0x02, 0xf6, 0x04, 0x42, 0x01, 0x02],
            "RemoveKey AUM serialization must match Go TestSerialization byte-for-byte"
        );

        // UpdateKey: AUM{MessageKind: AUMUpdateKey, Votes: &uint(2), KeyID: []byte{1,2},
        //                Meta: map[string]string{"a":"b"}}
        let update_key = Aum {
            message_kind: AumKind::UpdateKey,
            prev_aum_hash: None,
            key: None,
            key_id: alloc::vec![1, 2],
            state: None,
            votes: Some(2),
            meta: alloc::vec![("a".into(), "b".into())],
            signatures: Vec::new(),
        };
        assert_eq!(
            update_key.serialize(),
            // a5 (map5) 01 04 (UpdateKey) 02 f6 (prev null) 04 42 01 02 (KeyID) 06 02 (Votes=2)
            // 07 a1 61 61 61 62 (Meta = {"a":"b"})  — keys ascending 1,2,4,6,7
            alloc::vec![
                0xa5, 0x01, 0x04, 0x02, 0xf6, 0x04, 0x42, 0x01, 0x02, 0x06, 0x02, 0x07, 0xa1, 0x61,
                0x61, 0x61, 0x62
            ],
            "UpdateKey AUM serialization must match Go TestSerialization byte-for-byte"
        );

        // Signature: AUM{MessageKind: AUMAddKey, Signatures: []tkatype.Signature{{KeyID: []byte{1}}}}
        let with_sig = Aum {
            message_kind: AumKind::AddKey,
            prev_aum_hash: None,
            key: None,
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: alloc::vec![AumSignature {
                key_id: alloc::vec![1],
                signature: Vec::new(),
            }],
        };
        assert_eq!(
            with_sig.serialize(),
            // a3 (map3) 01 01 (AddKey) 02 f6 (prev null) 17 (key 23 = Signatures) 81 (array1)
            // a2 (map2) 01 41 01 (Signature.KeyID = bytes{1}) 02 f6 (Signature.Signature = null)
            alloc::vec![
                0xa3, 0x01, 0x01, 0x02, 0xf6, 0x17, 0x81, 0xa2, 0x01, 0x41, 0x01, 0x02, 0xf6
            ],
            "Signature AUM serialization must match Go TestSerialization (key 23 + nil sig = null)"
        );

        // sig_hash must drop key 23 (Go SigHash nils Signatures → omitempty): the with_sig AUM's
        // sig_hash equals the BLAKE2s of the same AUM with no signatures.
        let no_sig = Aum {
            signatures: Vec::new(),
            ..with_sig.clone()
        };
        assert_eq!(
            with_sig.sig_hash(),
            blake2s_256(&no_sig.serialize()),
            "SigHash preimage must omit key 23 (Signatures), matching Go AUM.SigHash"
        );
        // And the full Hash differs from the SigHash (signatures are in the chain-link hash).
        assert_ne!(
            with_sig.hash().0,
            with_sig.sig_hash(),
            "Hash (incl. signatures) must differ from SigHash (excl.) when signatures are present"
        );
    }

    /// Checkpoint AUM with an embedded `State`: exercises [`AumState`]/[`AumKey`] CBOR (the 32-byte
    /// `LastAUMHash` as a definite-length byte string, the `DisablementValues`/`Keys` arrays, and the
    /// `Key.Public` at key 3). Mirrors the structure of Go's `TestSerialization` Checkpoint case.
    #[test]
    fn aum_checkpoint_state_serialization() {
        let checkpoint = Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: Some(AumHash([0u8; AUM_HASH_LEN])),
            key: None,
            key_id: Vec::new(),
            state: Some(AumState {
                last_aum_hash: Some(AumHash([0u8; AUM_HASH_LEN])),
                disablement_values: Some(Vec::new()),
                keys: Some(alloc::vec![AumKey {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: alloc::vec![5, 6],
                    meta: Vec::new(),
                }]),
                state_id1: 0,
                state_id2: 0,
            }),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        let bytes = checkpoint.serialize();
        // Spot-check the structurally-load-bearing pieces (full-vector parity is covered by the
        // three exact vectors above; here we pin the State/Key encoding shape):
        // map3: key1=Checkpoint(5), key2=prev(32-byte bytestring 0x58 0x20 …), key5=State.
        assert_eq!(
            &bytes[0..3],
            &[0xa3, 0x01, 0x05],
            "map(3), MessageKind=Checkpoint(5)"
        );
        assert_eq!(
            &bytes[3..6],
            &[0x02, 0x58, 0x20],
            "key2 prev = 32-byte byte string head"
        );
        // The embedded State map (key 5) must contain: LastAUMHash (1) as 32-byte bytes, an empty
        // DisablementValues array (2 → 0x80), and a Keys array (3 → 0x81 with one Key map).
        // Locate the State map head (key 5) after the 32-byte prev hash: 3 + 3 + 32 = offset 38.
        assert_eq!(bytes[38], 0x05, "key 5 = State");
        // State is a map; its first entry is key1 (LastAUMHash) = 32-byte byte string.
        assert_eq!(
            &bytes[39..42],
            &[0xa3, 0x01, 0x58],
            "State map(3), key1 LastAUMHash bytes"
        );
        // The Key inside Keys carries Public={5,6} at key 3 (…03 42 05 06) and Votes=1 at key 2.
        let tail = &bytes[bytes.len() - 4..];
        assert_eq!(
            tail,
            &[0x03, 0x42, 0x05, 0x06],
            "Key.Public (key 3) = bytes{{5,6}}"
        );
        // Round-trips deterministically (hash is stable).
        assert_eq!(checkpoint.hash(), checkpoint.hash());
    }

    // ---- AUM-chain replay (chunk 1B) -----------------------------------------------------------

    /// A test trusted key from a seed byte (deterministic public key + given votes).
    fn test_aum_key(seed: u8, votes: u32) -> AumKey {
        use ed25519_dalek::SigningKey;
        let pubk = SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
            .to_vec();
        AumKey {
            kind: KeyKind::Ed25519,
            votes,
            public: pubk,
            meta: Vec::new(),
        }
    }

    /// A genesis `AUMAddKey` (no parent) adding `key`.
    fn genesis_add(key: AumKey) -> Aum {
        Aum {
            message_kind: AumKind::AddKey,
            prev_aum_hash: None,
            key: Some(key),
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        }
    }

    /// A child AUM of `parent` of the given kind, optionally carrying a key / key_id.
    fn child(parent: &Aum, kind: AumKind, key: Option<AumKey>, key_id: Vec<u8>) -> Aum {
        Aum {
            message_kind: kind,
            prev_aum_hash: Some(parent.hash()),
            key,
            key_id,
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        }
    }

    /// Linear replay applies each kind: genesis AddKey(k0), AddKey(k1), UpdateKey(k1 votes), then
    /// RemoveKey(k0). The final state has only k1 with its updated votes, and head = last AUM hash.
    #[test]
    fn replay_linear_chain_folds_all_kinds() {
        let k0 = test_aum_key(1, 1);
        let k1 = test_aum_key(2, 1);

        let a0 = genesis_add(k0.clone());
        let a1 = child(&a0, AumKind::AddKey, Some(k1.clone()), Vec::new());
        let mut a2 = child(&a1, AumKind::UpdateKey, None, k1.public.clone());
        a2.votes = Some(5);
        let a3 = child(&a2, AumKind::RemoveKey, None, k0.public.clone());

        let auth = Authority::from_chain(&[a0, a1, a2, a3.clone()]).unwrap();

        // Only k1 remains, with the updated vote weight.
        assert_eq!(auth.state().keys.len(), 1, "k0 removed, k1 remains");
        let remaining = &auth.state().keys[0];
        assert_eq!(remaining.public, k1.public, "k1 is the surviving key");
        assert_eq!(remaining.votes, 5, "UpdateKey raised k1's votes to 5");
        // Head is the hash of the last applied AUM.
        assert_eq!(auth.head(), a3.hash(), "head = last AUM hash");
    }

    /// Round-trips [`Aum::sign`] through the signature-verifying trust boundary: a genesis `AddKey`
    /// AUM self-signed with a raw dalek key (exactly what `Aum::sign` does) is accepted by
    /// [`VerifiedAumChain::verify`], whose AUM-leaf check is the cofactored ZIP-215 verifier
    /// (`ed25519-zebra`). This pins the relationship the verify path relies on — a standard RFC-8032
    /// dalek signature is a valid ZIP-215 signature — but now exercised from OUR signer, so the
    /// sign→verify pair cannot silently drift apart. A second, chained `AddKey` signed by the genesis
    /// key proves a non-genesis link verifies against the state its parent seeded. Tampering a
    /// signature byte fails closed with `BadSignature`; a genesis signed by a key it does not seed is
    /// `UntrustedKey`.
    ///
    /// Goes through `VerifiedAumChain::verify` (the trust boundary), NOT the structural-only
    /// `from_chain` — `from_chain` never inspects signatures, so it could not witness `Aum::sign`.
    ///
    /// The negative assertions here are public-API **smoke-checks**: they prove `Aum::sign`'s output
    /// is gated fail-closed by the real verifier. The canonical, exhaustive error-path coverage lives
    /// in the dedicated `verified_chain_rejects_*` tests (tampered / forged-untrusted / mis-linked)
    /// and in the raw-verifier KATs (`ed25519_speccheck_dual_verifier_kat`, the wycheproof suite);
    /// this test is the production-signer↔production-verifier drift pin, not a replacement for those.
    #[test]
    fn aum_sign_round_trips_through_verified_chain() {
        use ed25519_dalek::SigningKey;

        // k0 bootstraps the lock: `test_aum_key(1, _)`'s public is the dalek pubkey for seed 1, so
        // the matching signing key is `SigningKey::from_bytes(&[1; 32])`.
        let k0 = test_aum_key(1, 1);
        let sk0 = SigningKey::from_bytes(&[1u8; 32]);
        let k1 = test_aum_key(2, 1);
        let sk1 = SigningKey::from_bytes(&[2u8; 32]);

        // Genesis AddKey(k0), self-signed by k0 — a bootstrapping AddKey is verified against the keys
        // it itself seeds, so it must be signed by the key it introduces (see `VerifiedAumChain`).
        let mut a0 = genesis_add(k0.clone());
        a0.sign(&sk0);
        // Child AddKey(k1), signed by the now-trusted k0.
        let mut a1 = child(&a0, AumKind::AddKey, Some(k1.clone()), Vec::new());
        a1.sign(&sk0);

        // The full chain verifies through the trust boundary (dalek signatures accepted by the
        // ZIP-215 leaf verifier) and folds to a state trusting both keys.
        let chain = VerifiedAumChain::verify(&[a0.clone(), a1.clone()])
            .expect("dalek-signed AUM chain must verify under the zebra ZIP-215 leaf verifier");
        let auth = Authority::from_verified_chain(chain);
        assert_eq!(auth.state().keys.len(), 2, "both k0 and k1 are trusted");
        assert_eq!(auth.head(), a1.hash(), "head = last AUM hash");

        // A lone self-signed genesis AddKey also round-trips.
        VerifiedAumChain::verify(&[a0.clone()]).expect("self-signed genesis AddKey verifies");

        // Fail-closed: flip one signature byte → BadSignature, chain rejected.
        let mut tampered = a0.clone();
        tampered.signatures[0].signature[0] ^= 0x01;
        assert_eq!(
            VerifiedAumChain::verify(&[tampered]).unwrap_err(),
            TkaError::BadSignature,
            "a tampered AUM signature must fail the ZIP-215 verify"
        );

        // A genesis AddKey(k0) signed by k1 (a key it does not seed) is untrusted: the signer's
        // key_id is absent from the state the AUM establishes.
        let mut wrong_signer = genesis_add(k0.clone());
        wrong_signer.sign(&sk1);
        assert_eq!(
            VerifiedAumChain::verify(&[wrong_signer]).unwrap_err(),
            TkaError::UntrustedKey,
            "a genesis AddKey signed by a key it does not seed is untrusted"
        );

        // Pin the two classic adversarial signature SHAPES at the AUM layer (not just at the
        // raw-verifier KATs), so a future refactor of `verify_aum_signatures`/`static_validate` can't
        // silently weaken the trust boundary. A hand-forged signature with the right key_id but a
        // 64-byte all-zero body passes the length gate and fails closed in the ZIP-215 verifier.
        let mut zero_sig = genesis_add(k0.clone());
        zero_sig.signatures.push(AumSignature {
            key_id: k0.public.clone(),
            signature: alloc::vec![0u8; 64],
        });
        assert_eq!(
            VerifiedAumChain::verify(&[zero_sig]).unwrap_err(),
            TkaError::BadSignature,
            "an all-zero 64-byte signature must not verify"
        );
        // A wrong-length signature is rejected structurally (static_validate) before any crypto.
        let mut short_sig = genesis_add(k0.clone());
        short_sig.signatures.push(AumSignature {
            key_id: k0.public.clone(),
            signature: alloc::vec![0u8; 63],
        });
        assert!(
            matches!(
                VerifiedAumChain::verify(&[short_sig]).unwrap_err(),
                TkaError::Decode(_)
            ),
            "a malformed (non-64-byte) signature is rejected by static_validate"
        );
    }

    /// A broken chain link (wrong `prev_aum_hash`) is rejected with `BadParent`.
    #[test]
    fn replay_rejects_broken_parent_link() {
        let k0 = test_aum_key(1, 1);
        let k1 = test_aum_key(2, 1);
        let a0 = genesis_add(k0);
        // a1 claims a bogus parent, not a0's hash.
        let mut a1 = child(&a0, AumKind::AddKey, Some(k1), Vec::new());
        a1.prev_aum_hash = Some(AumHash([0xab; 32]));
        assert_eq!(
            Authority::from_chain(&[a0, a1]).unwrap_err(),
            TkaError::BadParent
        );
    }

    /// AddKey of an already-trusted key, and Remove/Update of an absent key, are rejected.
    #[test]
    fn replay_rejects_bad_key_state() {
        let k0 = test_aum_key(1, 1);
        let a0 = genesis_add(k0.clone());
        // Duplicate add of k0.
        let dup = child(&a0, AumKind::AddKey, Some(k0.clone()), Vec::new());
        assert_eq!(
            Authority::from_chain(&[a0.clone(), dup]).unwrap_err(),
            TkaError::BadKeyState
        );
        // Remove of a key that was never added.
        let absent = test_aum_key(9, 1);
        let rm = child(&a0, AumKind::RemoveKey, None, absent.public.clone());
        assert_eq!(
            Authority::from_chain(&[a0, rm]).unwrap_err(),
            TkaError::BadKeyState
        );
    }

    /// An empty chain is rejected.
    #[test]
    fn replay_empty_chain_is_bad_chain() {
        assert_eq!(Authority::from_chain(&[]).unwrap_err(), TkaError::BadChain);
    }

    /// `weight` sums the votes of distinct trusted signing keys: an unknown signer contributes 0, and
    /// a key that signs twice counts once (Go `TestAUMWeight` "Double use" → its votes, not double).
    #[test]
    fn replay_weight_dedups_and_ignores_unknown() {
        let k0 = test_aum_key(1, 2);
        let k1 = test_aum_key(2, 3);
        let state = ReplayState {
            keys: alloc::vec![k0.clone(), k1.clone()],
            disablement_values: Vec::new(),
            last_aum_hash: None,
            state_id: (0, 0),
        };

        // Empty signatures → 0.
        let mut aum = genesis_add(test_aum_key(5, 1));
        assert_eq!(state.weight(&aum), 0);

        // One known signer (k0, votes 2).
        aum.signatures = alloc::vec![AumSignature {
            key_id: k0.public.clone(),
            signature: Vec::new()
        }];
        assert_eq!(state.weight(&aum), 2);

        // Two distinct known signers → 2 + 3 = 5.
        aum.signatures = alloc::vec![
            AumSignature {
                key_id: k0.public.clone(),
                signature: Vec::new()
            },
            AumSignature {
                key_id: k1.public.clone(),
                signature: Vec::new()
            },
        ];
        assert_eq!(state.weight(&aum), 5);

        // Double-use of k0 → counted once (2), not 4.
        aum.signatures = alloc::vec![
            AumSignature {
                key_id: k0.public.clone(),
                signature: Vec::new()
            },
            AumSignature {
                key_id: k0.public.clone(),
                signature: Vec::new()
            },
        ];
        assert_eq!(state.weight(&aum), 2, "a key signing twice counts once");

        // Unknown signer → 0.
        aum.signatures = alloc::vec![AumSignature {
            key_id: alloc::vec![0xff; 32],
            signature: Vec::new()
        }];
        assert_eq!(
            state.weight(&aum),
            0,
            "an untrusted signing key contributes no weight"
        );
    }

    /// `pick_next_aum` rule 3 (the deterministic tiebreak): with equal weight (0, no signatures) and
    /// neither a RemoveKey, the candidate with the lexicographically-lowest `Hash()` wins —
    /// regardless of input order, so two nodes select the same branch.
    #[test]
    fn pick_next_aum_lowest_hash_tiebreak_is_order_independent() {
        let k = test_aum_key(1, 1);
        let a0 = genesis_add(k);
        // Two distinct NoOp children of a0 (differ by key_id so their hashes differ).
        let c1 = child(&a0, AumKind::NoOp, None, alloc::vec![1]);
        let c2 = child(&a0, AumKind::NoOp, None, alloc::vec![2]);
        let state = ReplayState::default();

        let lower = if c1.hash().0 < c2.hash().0 {
            c1.hash()
        } else {
            c2.hash()
        };
        let ab = [c1.clone(), c2.clone()];
        let ba = [c2, c1];
        let pick_ab = pick_next_aum(&state, &ab).hash();
        let pick_ba = pick_next_aum(&state, &ba).hash();
        assert_eq!(pick_ab, lower, "lowest hash wins");
        assert_eq!(
            pick_ab, pick_ba,
            "selection is independent of candidate order"
        );
    }

    /// `pick_next_aum` rule 1 (weight) dominates rule 3 (hash): a signed child with real weight beats
    /// an unsigned child even if the unsigned one has a lower hash.
    #[test]
    fn pick_next_aum_weight_beats_hash() {
        use ed25519_dalek::SigningKey;
        let signer_seed = 3u8;
        let signer_pub = SigningKey::from_bytes(&[signer_seed; 32])
            .verifying_key()
            .to_bytes()
            .to_vec();
        let state = ReplayState {
            keys: alloc::vec![AumKey {
                kind: KeyKind::Ed25519,
                votes: 4,
                public: signer_pub.clone(),
                meta: Vec::new(),
            }],
            disablement_values: Vec::new(),
            last_aum_hash: None,
            state_id: (0, 0),
        };

        let a0 = genesis_add(test_aum_key(1, 1));
        let unsigned = child(&a0, AumKind::NoOp, None, alloc::vec![1]);
        let mut signed = child(&a0, AumKind::NoOp, None, alloc::vec![2]);
        signed.signatures = alloc::vec![AumSignature {
            key_id: signer_pub,
            signature: Vec::new(),
        }];

        // The signed child wins on weight (4 > 0) no matter the hash order.
        let candidates = [unsigned.clone(), signed.clone()];
        let winner = pick_next_aum(&state, &candidates);
        assert_eq!(
            winner.hash(),
            signed.hash(),
            "higher weight wins over lower hash"
        );
    }

    /// `from_forked_chain`: a shared genesis, then two competing RemoveKey vs NoOp branches at equal
    /// weight — rule 2 prefers the RemoveKey branch. The resulting state reflects the chosen branch.
    #[test]
    fn forked_chain_prefers_removekey_branch() {
        let k0 = test_aum_key(1, 1);
        let k1 = test_aum_key(2, 1);
        // Genesis adds both keys (two AUMs).
        let a0 = genesis_add(k0.clone());
        let a1 = child(&a0, AumKind::AddKey, Some(k1.clone()), Vec::new());
        // Fork at a1: branch A removes k0; branch B is a NoOp. Equal weight (0 sigs).
        let branch_remove = child(&a1, AumKind::RemoveKey, None, k0.public.clone());
        let branch_noop = child(&a1, AumKind::NoOp, None, alloc::vec![9]);

        let noop_branch = [branch_noop.clone()];
        let remove_branch = [branch_remove.clone()];
        let auth = Authority::from_forked_chain(&[a0, a1], &[&noop_branch[..], &remove_branch[..]])
            .unwrap();

        // RemoveKey branch wins → k0 gone, only k1 remains; head = the RemoveKey AUM.
        assert_eq!(auth.state().keys.len(), 1);
        assert_eq!(auth.state().keys[0].public, k1.public);
        assert_eq!(
            auth.head(),
            branch_remove.hash(),
            "active head = RemoveKey branch"
        );
    }

    /// End-to-end: replay a chain to an `Authority`, then verify it authorizes a node key signed by a
    /// trusted key — proving the replayed state drives `node_key_authorized` identically to
    /// `from_state`. A key removed by the chain no longer authorizes.
    #[test]
    fn replayed_authority_authorizes_node_end_to_end() {
        use ed25519_dalek::{Signer, SigningKey};

        let signing = SigningKey::from_bytes(&[77u8; 32]);
        let trusted_pub = signing.verifying_key().to_bytes().to_vec();
        let trusted = AumKey {
            kind: KeyKind::Ed25519,
            votes: 1,
            public: trusted_pub.clone(),
            meta: Vec::new(),
        };
        // A second key we'll add then remove, to show a removed key can't authorize.
        let revoked_signing = SigningKey::from_bytes(&[88u8; 32]);
        let revoked_pub = revoked_signing.verifying_key().to_bytes().to_vec();
        let revoked = AumKey {
            kind: KeyKind::Ed25519,
            votes: 1,
            public: revoked_pub.clone(),
            meta: Vec::new(),
        };

        let a0 = genesis_add(trusted);
        let a1 = child(&a0, AumKind::AddKey, Some(revoked), Vec::new());
        let a2 = child(&a1, AumKind::RemoveKey, None, revoked_pub.clone());
        let auth = Authority::from_chain(&[a0, a1, a2]).unwrap();

        let node_key = [7u8; 32];
        // Signature from the still-trusted key authorizes.
        let mut sig = NodeKeySignature {
            sig_kind: SigKind::Direct,
            pubkey: np(&node_key),
            key_id: trusted_pub.clone(),
            signature: Vec::new(),
            nested: None,
            wrapping_pubkey: Vec::new(),
        };
        sig.signature = signing.sign(&sig.sig_hash()).to_bytes().to_vec();
        assert!(
            auth.node_key_authorized(&node_key, &sig.to_cbor(true).to_vec())
                .is_ok(),
            "the replayed authority must authorize a node signed by a still-trusted key"
        );

        // The same node key signed by the REVOKED key must be rejected (key no longer in state).
        let mut bad = NodeKeySignature {
            sig_kind: SigKind::Direct,
            pubkey: np(&node_key),
            key_id: revoked_pub.clone(),
            signature: Vec::new(),
            nested: None,
            wrapping_pubkey: Vec::new(),
        };
        bad.signature = revoked_signing.sign(&bad.sig_hash()).to_bytes().to_vec();
        assert_eq!(
            auth.node_key_authorized(&node_key, &bad.to_cbor(true).to_vec())
                .unwrap_err(),
            TkaError::UntrustedKey,
            "a key the chain removed must not authorize"
        );
    }

    /// Genesis-kind guard (Go `computeStateAt` "invalid genesis update"): a chain whose first AUM is
    /// a `RemoveKey`/`UpdateKey` is rejected. (A genesis `NoOp`/`AddKey`/`Checkpoint` is allowed.)
    #[test]
    fn replay_rejects_invalid_genesis_kind() {
        // A bare RemoveKey as genesis: no key to remove → today this is BadKeyState, but the genesis
        // guard catches an UpdateKey before the key lookup. Use UpdateKey to exercise the guard arm.
        let mut g = genesis_add(test_aum_key(1, 1));
        g.message_kind = AumKind::UpdateKey;
        g.key = None;
        g.key_id = test_aum_key(1, 1).public.clone();
        assert_eq!(
            Authority::from_chain(&[g]).unwrap_err(),
            TkaError::BadChain,
            "an UpdateKey cannot be a genesis AUM"
        );
    }

    /// Genesis must carry no parent: a first AUM with a non-None `prev_aum_hash` (i.e. a chain
    /// *suffix* mis-supplied as a whole chain) is rejected as `BadParent`, not silently re-rooted.
    #[test]
    fn replay_rejects_genesis_with_parent() {
        let mut g = genesis_add(test_aum_key(1, 1));
        g.prev_aum_hash = Some(AumHash([0x11; 32])); // names a parent not in the slice
        assert_eq!(
            Authority::from_chain(&[g]).unwrap_err(),
            TkaError::BadParent,
            "a genesis AUM that names a parent must be rejected (not treated as genesis)"
        );
    }

    /// Checkpoint StateID guard (Go "checkpointed state has an incorrect stateID"): a genesis
    /// checkpoint seeds the StateID; a later checkpoint with a different StateID is rejected.
    #[test]
    fn replay_rejects_checkpoint_stateid_mismatch() {
        let k = test_aum_key(1, 1);
        // Genesis checkpoint seeds StateID (7, 0).
        let genesis = Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: None,
            key: None,
            key_id: Vec::new(),
            state: Some(AumState {
                last_aum_hash: None,
                disablement_values: Some(Vec::new()),
                keys: Some(alloc::vec![k.clone()]),
                state_id1: 7,
                state_id2: 0,
            }),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        // A second checkpoint, correctly chained, but with a FOREIGN StateID (8, 0).
        let bad = Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: Some(genesis.hash()),
            key: None,
            key_id: Vec::new(),
            state: Some(AumState {
                last_aum_hash: Some(genesis.hash()),
                disablement_values: Some(Vec::new()),
                keys: Some(alloc::vec![k.clone()]),
                state_id1: 8, // ← mismatch
                state_id2: 0,
            }),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        assert_eq!(
            Authority::from_chain(&[genesis.clone(), bad]).unwrap_err(),
            TkaError::BadKeyState,
            "a checkpoint with a foreign StateID belongs to another authority and must be rejected"
        );
        // A matching-StateID second checkpoint is accepted.
        let ok = Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: Some(genesis.hash()),
            key: None,
            key_id: Vec::new(),
            state: Some(AumState {
                last_aum_hash: Some(genesis.hash()),
                disablement_values: Some(Vec::new()),
                keys: Some(alloc::vec![k]),
                state_id1: 7,
                state_id2: 0,
            }),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        assert!(Authority::from_chain(&[genesis, ok]).is_ok());
    }

    /// `from_forked_chain` rejects a multi-step branch rather than mis-resolving it (Go re-runs
    /// pickNextAUM per link; judging a whole branch by its first AUM could diverge).
    #[test]
    fn forked_chain_rejects_multistep_branch() {
        let k0 = test_aum_key(1, 1);
        let a0 = genesis_add(k0.clone());
        let b1 = child(&a0, AumKind::NoOp, None, alloc::vec![1]);
        // A two-AUM branch (b1 → b2): must be rejected as BadChain.
        let b2 = child(&b1, AumKind::NoOp, None, alloc::vec![2]);
        let single = [child(&a0, AumKind::NoOp, None, alloc::vec![3])];
        let multi = [b1, b2];
        assert_eq!(
            Authority::from_forked_chain(&[a0], &[&single[..], &multi[..]]).unwrap_err(),
            TkaError::BadChain,
            "a multi-step branch must be rejected, not judged by its first AUM"
        );
    }

    /// Cross-implementation Known-Answer-Test for the **AUM** type: [`Aum::serialize`],
    /// [`Aum::hash`] (Go `AUM.Hash`), and [`Aum::sig_hash`] (Go `AUM.SigHash`) must byte-match the
    /// REAL `tailscale.com/tka` package, version **v1.100.0** (toolchain **go1.26.3+**).
    ///
    /// Provenance: every golden below is authoritative upstream output produced by the Go generator
    /// at `tests/vectors/gen/tka/main.go` (which imports the real `tailscale.com/tka`, builds one
    /// `tka.AUM` per `MessageKind`, and dumps `AUM.Serialize()`/`AUM.Hash()`/`AUM.SigHash()` hex).
    /// The same values are committed for provenance at `tests/vectors/tka_aum_hash_golden.json`.
    /// This is the missing half of axis-B for AUM: the sibling
    /// [`aum_serialize_matches_go_test_serialization_vectors`] test pins Go's *Serialize()* literals
    /// from `tka/aum_test.go`, but no Go-produced *AUM.Hash()* digest was pinned until now — so an
    /// error in the BLAKE2s-over-canonical-CBOR digest (the value that links the whole chain and is
    /// signed) would have gone undetected. Here `hash`/`sig_hash` are pinned to Go directly.
    ///
    /// Covered kinds: AddKey (genesis, with a real Key25519 + meta), RemoveKey, UpdateKey
    /// (votes+meta), a signed AddKey (Signatures at CBOR key 23), and a Checkpoint with a populated
    /// `State`. The signed AUM additionally proves `hash() != sig_hash()` — i.e. `Hash()` covers the
    /// signatures and `SigHash()` excludes them, exactly as Go's `AUM.SigHash` nils `Signatures`
    /// before serializing.
    #[test]
    fn aum_hash_sighash_matches_go_golden() {
        // Deterministic field material — identical to the Go generator's inputs.
        let prev = AumHash({
            let mut a = [0u8; AUM_HASH_LEN];
            let mut i = 0;
            while i < AUM_HASH_LEN {
                a[i] = 0x20u8.wrapping_add(i as u8);
                i += 1;
            }
            a
        });
        let key_pub: Vec<u8> = (0..32u16).map(|i| 0x40u8.wrapping_add(i as u8)).collect();
        let key_pub2: Vec<u8> = (0..32u16).map(|i| 0x60u8.wrapping_add(i as u8)).collect();
        let sig_bytes: Vec<u8> = (0..64u16).map(|i| 0x80u8.wrapping_add(i as u8)).collect();

        // Assert one AUM's serialize/hash/sig_hash against the authoritative Go hex.
        let check = |label: &str, aum: &Aum, ser_hex: &str, hash_hex: &str, sig_hash_hex: &str| {
            assert_eq!(
                hex(&aum.serialize()),
                ser_hex,
                "{label}: Aum::serialize diverged from Go tka v1.100.0"
            );
            assert_eq!(
                hex(&aum.hash().0),
                hash_hex,
                "{label}: Aum::hash (Go AUM.Hash) diverged from Go tka v1.100.0"
            );
            assert_eq!(
                hex(&aum.sig_hash()),
                sig_hash_hex,
                "{label}: Aum::sig_hash (Go AUM.SigHash) diverged from Go tka v1.100.0"
            );
        };

        // (a) AddKey genesis (nil prev) with a real Key25519 + meta {"name":"alpha"}.
        let add_key = Aum {
            message_kind: AumKind::AddKey,
            prev_aum_hash: None,
            key: Some(AumKey {
                kind: KeyKind::Ed25519,
                votes: 7,
                public: key_pub.clone(),
                meta: alloc::vec![("name".into(), "alpha".into())],
            }),
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        check(
            "AddKey",
            &add_key,
            "a3010102f603a401010207035820404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f0ca1646e616d6565616c706861",
            "921ca301077ae2b892ca8c40b3315e5f2a9ccc9ac99eec784e93b323577e1e14",
            "921ca301077ae2b892ca8c40b3315e5f2a9ccc9ac99eec784e93b323577e1e14",
        );

        // (b) RemoveKey with a non-nil prev.
        let remove_key = Aum {
            message_kind: AumKind::RemoveKey,
            prev_aum_hash: Some(prev),
            key: None,
            key_id: key_pub.clone(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        check(
            "RemoveKey",
            &remove_key,
            "a30102025820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f045820404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
            "46be17c398760d2e649147b06a68e8576ee37c59cf0558046182f48ba20aa912",
            "46be17c398760d2e649147b06a68e8576ee37c59cf0558046182f48ba20aa912",
        );

        // (c) UpdateKey with votes=2 + meta {"role":"ci"}.
        let update_key = Aum {
            message_kind: AumKind::UpdateKey,
            prev_aum_hash: Some(prev),
            key: None,
            key_id: key_pub.clone(),
            state: None,
            votes: Some(2),
            meta: alloc::vec![("role".into(), "ci".into())],
            signatures: Vec::new(),
        };
        check(
            "UpdateKey",
            &update_key,
            "a50104025820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f045820404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f060207a164726f6c65626369",
            "42d160d81a0922511b4ce60050dba76569f79423b6e721c5040faf414c250e43",
            "42d160d81a0922511b4ce60050dba76569f79423b6e721c5040faf414c250e43",
        );

        // (e) AddKey carrying one Signature (CBOR key 23). hash (incl sigs) MUST differ from
        // sig_hash (excl sigs) — the property the whole signing scheme depends on.
        let signed = Aum {
            message_kind: AumKind::AddKey,
            prev_aum_hash: Some(prev),
            key: Some(AumKey {
                kind: KeyKind::Ed25519,
                votes: 1,
                public: key_pub.clone(),
                meta: Vec::new(),
            }),
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: alloc::vec![AumSignature {
                key_id: key_pub2.clone(),
                signature: sig_bytes.clone(),
            }],
        };
        check(
            "AddKey+Signature",
            &signed,
            "a40101025820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f03a301010201035820404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f1781a2015820606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f025840808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
            "e70332d9a03b205577204f1896bb8dcb7c8f8894cc87a5b5c4d5dabcdf6ef135",
            "0a7a0ecdf854ad99e8728a1de89ac23c1f08457132a537a3add9594749a7f536",
        );
        assert_ne!(
            hex(&signed.hash().0),
            hex(&signed.sig_hash()),
            "Hash() must cover Signatures while SigHash() excludes them (Go AUM.SigHash nils them)"
        );

        // (f) Checkpoint carrying a State with a POPULATED DisablementValues [{0xaa,0xbb}] + 1 key.
        // This is the common real shape and matches Go byte-for-byte (the array encoding is correct).
        let checkpoint = Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: Some(prev),
            key: None,
            key_id: Vec::new(),
            state: Some(AumState {
                last_aum_hash: Some(prev),
                disablement_values: Some(alloc::vec![alloc::vec![0xaa, 0xbb]]),
                keys: Some(alloc::vec![AumKey {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: key_pub.clone(),
                    meta: Vec::new(),
                }]),
                state_id1: 0,
                state_id2: 0,
            }),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        check(
            "Checkpoint(populated DisablementValues)",
            &checkpoint,
            "a30105025820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f05a3015820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f028142aabb0381a301010201035820404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
            "38c35c51580dcb75212d79c07695c8ec8b399b59ba552ea93f080b126fdaa0ae",
            "38c35c51580dcb75212d79c07695c8ec8b399b59ba552ea93f080b126fdaa0ae",
        );
    }

    /// Go-match golden for the nil-`DisablementValues` checkpoint — the case that was a recorded
    /// interop bug (Rust forced an empty array `0x80` where Go emits CBOR null `0xf6`) and is now
    /// FIXED by making `AumState.{disablement_values,keys}` `Option` (None = Go nil = `0xf6`).
    ///
    /// [`disablement_value`] (Go `tka.DisablementKDF`, Argon2i) byte-for-byte vs the authoritative Go
    /// goldens emitted from the real `tailscale.com/tka.DisablementKDF` (v1.100.0). The same values are
    /// committed for provenance at `tests/vectors/tka_disablement_golden.json`. A divergence means a
    /// lock this node creates via `tka_init` could never be disabled (the operator's secret would
    /// hash to a value not in the stored `DisablementValues`) — so this is the load-bearing parity
    /// guard for the disablement KDF. Notably proves we use Argon2**i** (RustCrypto defaults to
    /// Argon2id, which would produce entirely different digests).
    #[test]
    fn disablement_value_matches_go_golden() {
        let check = |label: &str, secret: &[u8], want_hex: &str| {
            assert_eq!(
                hex(&disablement_value(secret)),
                want_hex,
                "{label}: disablement_value diverged from Go tka.DisablementKDF v1.100.0"
            );
        };
        // Goldens straight from `tka.DisablementKDF` (tests/vectors/gen/tka → tka_disablement_golden.json).
        check(
            "all-0xA5 (tka test-helper secret)",
            &[0xA5u8; 32],
            "c3fea8a0d70ede2555990ca60d70a8a03cbe627d2c9f3cb0e2ba7093d0884e2f",
        );
        check(
            "all-zero 32B",
            &[0u8; 32],
            "f56df7e85d257a51c0aa17d2600502182359a1224b892ff4667002a7bc71aa56",
        );
        check(
            "all-0xFF 32B",
            &[0xFFu8; 32],
            "fe74d82e0971202e69143984381f1834f0f3364e61e239a7d935c218e321811f",
        );
        // Short secret — the KDF accepts any length (Go feeds 32B but imposes no bound).
        check(
            "short secret \"hello\"",
            b"hello",
            "61d3beb9f247d9bc31a677599a919e67332af3cced412722256d6f1cf2adbf8d",
        );
        // The derived value is exactly DISABLEMENT_LENGTH (32) bytes — the checkpoint validator's
        // per-value length requirement is satisfied by construction.
        assert_eq!(disablement_value(b"x").len(), DISABLEMENT_LENGTH);
    }

    /// [`Aum::new_genesis_checkpoint`] builds a valid genesis Checkpoint that, signed by a key it
    /// contains (the "lock yourself in" case `tka_init` uses), self-certifies through the trust
    /// boundary [`VerifiedAumChain::verify`] — and folds to an authority trusting that key. Also
    /// pins the structural guards: empty keys / a wrong-length disablement value are rejected by the
    /// builder (it static_validates before returning), and a genesis signed by a key it does NOT
    /// contain is UntrustedKey.
    #[test]
    fn genesis_checkpoint_builds_signs_and_self_certifies() {
        use ed25519_dalek::SigningKey;

        let sk = SigningKey::from_bytes(&[1u8; 32]);
        let pubk = sk.verifying_key().to_bytes().to_vec();
        let key = AumKey {
            kind: KeyKind::Ed25519,
            votes: 1,
            public: pubk.clone(),
            meta: Vec::new(),
        };
        let dval = disablement_value(b"the-operator-disablement-secret").to_vec();

        // Build + self-sign the genesis with the key it establishes.
        let mut genesis =
            Aum::new_genesis_checkpoint(alloc::vec![key.clone()], alloc::vec![dval.clone()])
                .expect("a 1-key, 1-disablement-value checkpoint is valid");
        assert_eq!(genesis.message_kind, AumKind::Checkpoint);
        assert!(genesis.prev_aum_hash.is_none(), "genesis has no parent");
        // Parity guard for the secret-vs-hash distinction tka_init relies on: the genesis stores the
        // Argon2i DISABLEMENT VALUE (the hash), never the raw secret. A swap (storing the raw secret)
        // would make the lock undisablable; this pins it. The stored value must equal
        // disablement_value(secret) AND differ from the raw secret bytes.
        let secret = b"the-operator-disablement-secret";
        let stored = genesis
            .state
            .as_ref()
            .unwrap()
            .disablement_values
            .as_ref()
            .unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(
            stored[0],
            disablement_value(secret).to_vec(),
            "genesis must store the Argon2i disablement VALUE (hash), not the raw secret"
        );
        assert_ne!(
            stored[0].as_slice(),
            secret.as_slice(),
            "the stored value must be the hash, never the raw secret"
        );
        genesis.sign(&sk);

        // Self-certifies through the trust boundary (genesis Checkpoint is verified against the keys
        // it embeds), folding to an authority that trusts the key.
        let chain = VerifiedAumChain::verify(&[genesis.clone()])
            .expect("a genesis checkpoint self-signed by an embedded key must verify");
        let auth = Authority::from_verified_chain(chain);
        assert_eq!(auth.head(), genesis.hash());
        assert!(auth.key_trusted(&pubk), "the seeded key is trusted");
        // Go `ValidDisablement`: the secret whose value the genesis stores disables the lock; any
        // other secret, the stored value itself and an empty one do not.
        assert!(
            auth.valid_disablement(secret),
            "the operator's secret disables"
        );
        assert!(!auth.valid_disablement(b"another secret"));
        assert!(
            !auth.valid_disablement(&disablement_value(secret)),
            "the stored value is not the secret"
        );
        assert!(!auth.valid_disablement(b""));

        // A genesis signed by a key it does NOT establish is untrusted.
        let other = SigningKey::from_bytes(&[2u8; 32]);
        let mut wrong = Aum::new_genesis_checkpoint(alloc::vec![key], alloc::vec![dval]).unwrap();
        wrong.sign(&other);
        assert_eq!(
            VerifiedAumChain::verify(&[wrong]).unwrap_err(),
            TkaError::UntrustedKey
        );

        // Builder rejects structurally-invalid genesis up front (static_validate).
        assert!(
            Aum::new_genesis_checkpoint(Vec::new(), alloc::vec![disablement_value(b"s").to_vec()])
                .is_err(),
            "a checkpoint with no trusted keys is rejected"
        );
        assert!(
            Aum::new_genesis_checkpoint(
                alloc::vec![AumKey {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: alloc::vec![9u8; 32],
                    meta: Vec::new(),
                }],
                alloc::vec![alloc::vec![0u8; 31]] // 31 bytes ≠ DISABLEMENT_LENGTH
            )
            .is_err(),
            "a wrong-length disablement value is rejected"
        );
    }

    /// When an `AUMCheckpoint`'s embedded `State` has a **nil** `DisablementValues` (Go's zero value,
    /// the overwhelmingly common case), Go's `fxamacker/cbor` CTAP2 encoder emits the field as
    /// **CBOR null `0xf6`**; a populated slice encodes as an array (proven by the populated case in
    /// [`aum_hash_sighash_matches_go_golden`]). This test pins the Go bytes + Hash for the nil case
    /// and asserts the Rust output now byte-matches — guarding the fix against regression.
    #[test]
    fn aum_checkpoint_nil_disablement_matches_go() {
        let prev = AumHash({
            let mut a = [0u8; AUM_HASH_LEN];
            let mut i = 0;
            while i < AUM_HASH_LEN {
                a[i] = 0x20u8.wrapping_add(i as u8);
                i += 1;
            }
            a
        });
        let key_pub: Vec<u8> = (0..32u16).map(|i| 0x40u8.wrapping_add(i as u8)).collect();
        let key_pub2: Vec<u8> = (0..32u16).map(|i| 0x60u8.wrapping_add(i as u8)).collect();

        // Checkpoint with a State whose DisablementValues is EMPTY (== Go nil zero value), 2 keys.
        let checkpoint = Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: Some(prev),
            key: None,
            key_id: Vec::new(),
            state: Some(AumState {
                last_aum_hash: Some(prev),
                disablement_values: Some(Vec::new()),
                keys: Some(alloc::vec![
                    AumKey {
                        kind: KeyKind::Ed25519,
                        votes: 1,
                        public: key_pub.clone(),
                        meta: Vec::new(),
                    },
                    AumKey {
                        kind: KeyKind::Ed25519,
                        votes: 3,
                        public: key_pub2.clone(),
                        meta: alloc::vec![("k".into(), "v".into())],
                    },
                ]),
                state_id1: 0,
                state_id2: 0,
            }),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };

        // Authoritative Go bytes (generator case "checkpoint: State w/ nil DisablementValues"):
        // the State map is `…02 f6 03 82 …` — a NIL DisablementValues encodes as CBOR null (0xf6).
        // FIXED: `AumState.disablement_values` is now `Option`, so the nil case (`None`) is
        // representable and encodes as null, byte-matching Go. (Was a recorded interop bug where the
        // `Vec` type forced an empty array `0x80` and diverged the checkpoint Hash from Go.)
        const GO_SERIALIZE: &str = "a30105025820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f05a3015820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f02f60382a301010201035820404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5fa401010203035820606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f0ca1616b6176";
        const GO_HASH: &str = "cae17cc938c5a954cd4389d83c6afe4d3487edac38b94824bec3312b82f35710";

        // Re-point the checkpoint's State to a genuinely-nil DisablementValues (`None`), which is the
        // case the Go golden above was generated from.
        let checkpoint = {
            let mut c = checkpoint;
            if let Some(state) = c.state.as_mut() {
                state.disablement_values = None;
            }
            c
        };

        assert_eq!(
            hex(&checkpoint.serialize()),
            GO_SERIALIZE,
            "nil DisablementValues must encode as CBOR null (0xf6), byte-matching Go"
        );
        assert_eq!(
            hex(&checkpoint.hash().0),
            GO_HASH,
            "with the nil-vs-empty fix, the checkpoint chain-link Hash matches Go"
        );
    }

    // =======================================================================================
    // MUST-1: AUM signature verification (`VerifiedAumChain` / Go `aumVerify`). The trust
    // boundary for a control-supplied chain — an AUM may advance the trusted-key state only if
    // every signature on it verifies against a key already trusted at its parent.
    // =======================================================================================

    /// The signing key whose public key `test_aum_key(seed, _)` derives — so a key trusted via
    /// `test_aum_key(seed, v)` can be made to actually sign an AUM.
    fn signer_for(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    /// Sign `aum` with each `(seed)` signer, appending a real `AumSignature` over `aum.sig_hash()`.
    /// The signer's public key is `test_aum_key(seed, _).public`, so signing with `seed` produces a
    /// signature that a state trusting `test_aum_key(seed, _)` will accept.
    fn sign_aum(aum: &mut Aum, seeds: &[u8]) {
        // Delegate to the production `Aum::sign` so this helper and the public signer can never
        // drift. `Aum::sign` recomputes `sig_hash()` per call, which is identical for every signer
        // because the preimage omits ALL signatures (CBOR key 23) — appending one signer's signature
        // never perturbs the next signer's preimage. Behaviourally identical to the old inline loop.
        for &seed in seeds {
            aum.sign(&signer_for(seed));
        }
    }

    /// A genesis `AddKey` that adds `test_aum_key(seed, votes)` and is self-signed by that very key
    /// — the bootstrapping shape (Go verifies a genesis against the keys it itself establishes).
    fn signed_genesis_add(seed: u8, votes: u32) -> Aum {
        let mut g = genesis_add(test_aum_key(seed, votes));
        sign_aum(&mut g, &[seed]);
        g
    }

    /// Happy path: a self-signed genesis followed by a child signed by the trusted genesis key
    /// verifies, and `from_verified_chain` yields the same state as the structural `from_chain`.
    #[test]
    fn verified_chain_accepts_properly_signed_chain() {
        let g = signed_genesis_add(1, 1);
        // Child adds a second key, signed by the trusted key from the genesis (seed 1).
        let mut a1 = child(&g, AumKind::AddKey, Some(test_aum_key(2, 1)), Vec::new());
        sign_aum(&mut a1, &[1]);

        let chain = [g.clone(), a1.clone()];
        let verified = VerifiedAumChain::verify(&chain).expect("a properly signed chain verifies");
        let auth = Authority::from_verified_chain(verified);

        assert_eq!(auth.head(), a1.hash(), "head = last AUM");
        assert_eq!(auth.state().keys.len(), 2, "both keys trusted");
        // The verified-path state must equal the structural-path state for an authentic chain.
        let structural = Authority::from_chain(&chain).unwrap();
        assert_eq!(auth.state(), structural.state());
        assert_eq!(auth.head(), structural.head());
    }

    /// An unsigned AUM (no signatures at all) is rejected — Go `aumVerify` "unsigned AUM". This
    /// holds even for the genesis.
    #[test]
    fn verified_chain_rejects_unsigned_aum() {
        // Unsigned genesis.
        let g = genesis_add(test_aum_key(1, 1));
        assert_eq!(
            VerifiedAumChain::verify(core::slice::from_ref(&g)).unwrap_err(),
            TkaError::UnsignedAum,
            "an unsigned genesis must be rejected"
        );

        // Signed genesis, but an unsigned child.
        let sg = signed_genesis_add(1, 1);
        let a1 = child(&sg, AumKind::AddKey, Some(test_aum_key(2, 1)), Vec::new());
        assert_eq!(
            VerifiedAumChain::verify(&[sg, a1]).unwrap_err(),
            TkaError::UnsignedAum,
            "an unsigned non-genesis AUM must be rejected"
        );
    }

    /// THE headline security property: a malicious control plane inserts an `AddKey` that adds the
    /// attacker's own key, signed by the attacker (a key NOT trusted in the current state). MUST-1
    /// rejects it as `UntrustedKey` — so the forged key never reaches a live `Authority`. Without
    /// the signature gate, `from_chain` would happily fold it (demonstrated) — which is exactly the
    /// tailnet-lock-defeating forgery the type-enforced `VerifiedAumChain` prevents.
    #[test]
    fn verified_chain_rejects_forged_addkey_from_untrusted_signer() {
        let g = signed_genesis_add(1, 1); // only key seed=1 is trusted
        // Attacker forges an AddKey inserting their own key (seed 9), signed by seed 9 (untrusted).
        let mut forged = child(&g, AumKind::AddKey, Some(test_aum_key(9, 99)), Vec::new());
        sign_aum(&mut forged, &[9]);

        assert_eq!(
            VerifiedAumChain::verify(&[g.clone(), forged.clone()]).unwrap_err(),
            TkaError::UntrustedKey,
            "an AddKey signed only by an untrusted key must be rejected"
        );
        // Contrast: the structural-only `from_chain` (NOT a trust boundary) DOES fold the forgery,
        // proving why the type-enforced verified path is necessary.
        let structural = Authority::from_chain(&[g, forged]).unwrap();
        assert_eq!(
            structural.state().keys.len(),
            2,
            "structural from_chain folds the forged key — exactly why it is not a trust boundary"
        );
    }

    /// A signature whose `key_id` IS trusted but whose bytes were produced over different content
    /// (here: signed by the wrong private key but labelled with the trusted key's id) fails the
    /// cryptographic check → `BadSignature`.
    #[test]
    fn verified_chain_rejects_tampered_signature() {
        let g = signed_genesis_add(1, 1);
        let mut a1 = child(&g, AumKind::AddKey, Some(test_aum_key(2, 1)), Vec::new());
        // Label the signature with the trusted key's id (seed 1) but sign with the WRONG key.
        use ed25519_dalek::Signer;
        let wrong = signer_for(42);
        a1.signatures.push(AumSignature {
            key_id: signer_for(1).verifying_key().to_bytes().to_vec(),
            signature: wrong.sign(&a1.sig_hash()).to_bytes().to_vec(),
        });
        assert_eq!(
            VerifiedAumChain::verify(&[g, a1]).unwrap_err(),
            TkaError::BadSignature,
            "a signature that doesn't verify under the named trusted key is rejected"
        );
    }

    /// Every signature must verify (Go loops over all, failing on the first bad one): a child with
    /// one valid trusted signature AND one bad/untrusted signature is still rejected.
    #[test]
    fn verified_chain_requires_all_signatures_valid() {
        let g = signed_genesis_add(1, 1);
        let mut a1 = child(&g, AumKind::AddKey, Some(test_aum_key(2, 1)), Vec::new());
        // First a valid signature by the trusted key, then a second by an untrusted key.
        sign_aum(&mut a1, &[1]); // valid (seed 1 trusted)
        sign_aum(&mut a1, &[7]); // untrusted (seed 7 not in state)
        assert_eq!(
            VerifiedAumChain::verify(&[g, a1]).unwrap_err(),
            TkaError::UntrustedKey,
            "a single untrusted signature rejects the AUM even alongside a valid one"
        );
    }

    /// A genesis `Checkpoint` self-certifies against the keys it embeds (Go
    /// `aumVerify(bootstrap, *bootstrap.State, true)`): the checkpoint's signature must verify
    /// against a key inside its own `State`. The embedded `State` must itself be Go-valid (≥1
    /// disablement value of 32 bytes, ≥1 key) — `static_validate_checkpoint` enforces that.
    #[test]
    fn verified_chain_genesis_checkpoint_self_certifies() {
        let trusted = test_aum_key(1, 1);
        let mut g = Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: None,
            key: None,
            key_id: Vec::new(),
            state: Some(AumState {
                last_aum_hash: None,
                // A valid checkpoint needs ≥1 disablement value, each exactly 32 bytes.
                disablement_values: Some(alloc::vec![alloc::vec![0xD5u8; DISABLEMENT_LENGTH]]),
                keys: Some(alloc::vec![trusted.clone()]),
                state_id1: 0,
                state_id2: 0,
            }),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        // Unsigned → rejected.
        assert_eq!(
            VerifiedAumChain::verify(&[g.clone()]).unwrap_err(),
            TkaError::UnsignedAum
        );
        // Signed by the key embedded in its own State → accepted.
        sign_aum(&mut g, &[1]);
        let verified = VerifiedAumChain::verify(&[g.clone()])
            .expect("a checkpoint signed by an embedded key self-certifies");
        let auth = Authority::from_verified_chain(verified);
        assert_eq!(auth.state().keys.len(), 1);
        assert_eq!(auth.head(), g.hash());
    }

    /// A genesis `Checkpoint` whose embedded `State` is malformed is rejected by
    /// `static_validate_checkpoint` (Go `staticValidateCheckpoint`), before any signature check.
    #[test]
    fn verified_chain_rejects_malformed_checkpoint_state() {
        let trusted = test_aum_key(1, 1);
        let mk = |state: AumState| {
            let mut g = Aum {
                message_kind: AumKind::Checkpoint,
                prev_aum_hash: None,
                key: None,
                key_id: Vec::new(),
                state: Some(state),
                votes: None,
                meta: Vec::new(),
                signatures: Vec::new(),
            };
            sign_aum(&mut g, &[1]);
            g
        };
        let base = AumState {
            last_aum_hash: None,
            disablement_values: Some(alloc::vec![alloc::vec![0xD5u8; DISABLEMENT_LENGTH]]),
            keys: Some(alloc::vec![trusted.clone()]),
            state_id1: 0,
            state_id2: 0,
        };

        // No disablement values → rejected.
        let no_disable = AumState {
            disablement_values: None,
            ..base.clone()
        };
        assert_eq!(
            VerifiedAumChain::verify(&[mk(no_disable)]).unwrap_err(),
            TkaError::BadKeyState,
            "a checkpoint with no disablement value is rejected"
        );

        // Disablement value of the wrong length → rejected.
        let bad_len = AumState {
            disablement_values: Some(alloc::vec![alloc::vec![0u8; 16]]),
            ..base.clone()
        };
        assert_eq!(
            VerifiedAumChain::verify(&[mk(bad_len)]).unwrap_err(),
            TkaError::BadKeyState,
            "a disablement value of the wrong length is rejected"
        );

        // No keys → rejected.
        let no_keys = AumState {
            keys: Some(Vec::new()),
            ..base.clone()
        };
        assert_eq!(
            VerifiedAumChain::verify(&[mk(no_keys)]).unwrap_err(),
            TkaError::BadKeyState,
            "a checkpoint with no keys is rejected"
        );

        // Duplicate keys → rejected.
        let dup_keys = AumState {
            keys: Some(alloc::vec![trusted.clone(), trusted.clone()]),
            ..base.clone()
        };
        assert_eq!(
            VerifiedAumChain::verify(&[mk(dup_keys)]).unwrap_err(),
            TkaError::BadKeyState,
            "a checkpoint with duplicate key ids is rejected"
        );

        // F5: a NON-adjacent duplicate ([a, b, a]) is also caught (the prefix-scan dedup checks all
        // earlier elements, not just the neighbor).
        let nonadjacent_dup = AumState {
            keys: Some(alloc::vec![
                test_aum_key(1, 1),
                test_aum_key(2, 1),
                test_aum_key(1, 1)
            ]),
            ..base.clone()
        };
        assert_eq!(
            VerifiedAumChain::verify(&[mk(nonadjacent_dup)]).unwrap_err(),
            TkaError::BadKeyState,
            "a non-adjacent duplicate key id is rejected"
        );

        // F4: more than MAX_KEYS (512) keys → rejected. Use distinct 32-byte public keys (index-
        // encoded) so there are no duplicate ids — only the `> MAX_KEYS` cap can be the failure.
        let distinct_over_cap: alloc::vec::Vec<AumKey> = (0u32..=(MAX_KEYS as u32))
            .map(|i| AumKey {
                kind: KeyKind::Ed25519,
                votes: 1,
                // Distinct 32-byte public keys by encoding the index — no dup, so only the >512 cap trips.
                public: {
                    let mut p = alloc::vec![0u8; 32];
                    p[0..4].copy_from_slice(&i.to_le_bytes());
                    p
                },
                meta: Vec::new(),
            })
            .collect();
        assert_eq!(distinct_over_cap.len(), MAX_KEYS + 1);
        let over_keys = AumState {
            keys: Some(distinct_over_cap),
            ..base.clone()
        };
        assert_eq!(
            VerifiedAumChain::verify(&[mk(over_keys)]).unwrap_err(),
            TkaError::BadKeyState,
            "a checkpoint with > MAX_KEYS keys is rejected"
        );

        // F4: more than MAX_DISABLEMENT_VALUES (32) disablement values → rejected (each distinct).
        let over_disablements = AumState {
            disablement_values: Some(
                (0u8..=(MAX_DISABLEMENT_VALUES as u8))
                    .map(|i| {
                        let mut d = alloc::vec![0u8; DISABLEMENT_LENGTH];
                        d[0] = i;
                        d
                    })
                    .collect(),
            ),
            ..base
        };
        assert_eq!(
            VerifiedAumChain::verify(&[mk(over_disablements)]).unwrap_err(),
            TkaError::BadKeyState,
            "a checkpoint with > MAX_DISABLEMENT_VALUES disablement values is rejected"
        );
    }

    /// A broken parent link is still caught on the verified path (the structural fold runs after the
    /// signature check for non-genesis AUMs).
    #[test]
    fn verified_chain_rejects_broken_parent_link() {
        let g = signed_genesis_add(1, 1);
        let mut orphan = child(&g, AumKind::NoOp, None, alloc::vec![9]);
        orphan.prev_aum_hash = Some(AumHash([0xAB; 32])); // wrong parent
        sign_aum(&mut orphan, &[1]); // validly signed, but mis-linked
        assert_eq!(
            VerifiedAumChain::verify(&[g, orphan]).unwrap_err(),
            TkaError::BadParent,
            "a validly-signed but mis-linked AUM is still rejected"
        );
    }

    // ===== Aum::from_cbor — the decode inverse of Aum::serialize (issue #7 chunk 2, tsr-2dr) =====

    /// `Aum::from_cbor(aum.serialize())` reconstructs the exact `Aum` for every message kind and
    /// optional-field combination. This is the core round-trip contract the sync/bootstrap path
    /// relies on: bytes control sends → `Aum` → verify/replay.
    #[test]
    fn aum_from_cbor_roundtrips_every_shape() {
        let cases: alloc::vec::Vec<(&str, Aum)> = alloc::vec![
            (
                "RemoveKey, genesis (null prev), key_id",
                Aum {
                    message_kind: AumKind::RemoveKey,
                    prev_aum_hash: None,
                    key: None,
                    key_id: alloc::vec![1, 2],
                    state: None,
                    votes: None,
                    meta: Vec::new(),
                    signatures: Vec::new(),
                },
            ),
            (
                "UpdateKey with votes + meta (text-keyed map)",
                Aum {
                    message_kind: AumKind::UpdateKey,
                    prev_aum_hash: None,
                    key: None,
                    key_id: alloc::vec![1, 2],
                    state: None,
                    votes: Some(2),
                    meta: alloc::vec![("a".into(), "b".into())],
                    signatures: Vec::new(),
                },
            ),
            (
                "AddKey with an embedded Key + non-null prev + signatures",
                Aum {
                    message_kind: AumKind::AddKey,
                    prev_aum_hash: Some(AumHash([0x11; AUM_HASH_LEN])),
                    key: Some(AumKey {
                        kind: KeyKind::Ed25519,
                        votes: 3,
                        public: alloc::vec![9, 8, 7],
                        meta: alloc::vec![("k".into(), "v".into())],
                    }),
                    key_id: Vec::new(),
                    state: None,
                    votes: None,
                    meta: Vec::new(),
                    signatures: alloc::vec![
                        AumSignature {
                            key_id: alloc::vec![1],
                            signature: Vec::new(), // nil → null on the wire
                        },
                        AumSignature {
                            key_id: alloc::vec![2, 3],
                            signature: alloc::vec![4, 5, 6],
                        },
                    ],
                },
            ),
            (
                "Checkpoint with full State (null + empty-array + populated arms)",
                Aum {
                    message_kind: AumKind::Checkpoint,
                    prev_aum_hash: Some(AumHash([0u8; AUM_HASH_LEN])),
                    key: None,
                    key_id: Vec::new(),
                    state: Some(AumState {
                        last_aum_hash: Some(AumHash([0xAB; AUM_HASH_LEN])),
                        disablement_values: Some(alloc::vec![alloc::vec![1, 2], alloc::vec![3]]),
                        keys: Some(alloc::vec![AumKey {
                            kind: KeyKind::Ed25519,
                            votes: 1,
                            public: alloc::vec![5, 6],
                            meta: Vec::new(),
                        }]),
                        state_id1: 7,
                        state_id2: 0, // omitted (omitempty)
                    }),
                    votes: None,
                    meta: Vec::new(),
                    signatures: Vec::new(),
                },
            ),
            (
                "Checkpoint with nil State arms (null) and empty disablement array",
                Aum {
                    message_kind: AumKind::Checkpoint,
                    prev_aum_hash: Some(AumHash([0u8; AUM_HASH_LEN])),
                    key: None,
                    key_id: Vec::new(),
                    state: Some(AumState {
                        last_aum_hash: None,                  // null
                        disablement_values: Some(Vec::new()), // empty array 0x80
                        keys: None,                           // null
                        state_id1: 0,
                        state_id2: 9,
                    }),
                    votes: None,
                    meta: Vec::new(),
                    signatures: Vec::new(),
                },
            ),
            (
                "NoOp, non-null prev, nothing else",
                Aum {
                    message_kind: AumKind::NoOp,
                    prev_aum_hash: Some(AumHash([0x42; AUM_HASH_LEN])),
                    key: None,
                    key_id: Vec::new(),
                    state: None,
                    votes: None,
                    meta: Vec::new(),
                    signatures: Vec::new(),
                },
            ),
        ];

        for (label, aum) in cases {
            let bytes = aum.serialize();
            let decoded = Aum::from_cbor(&bytes)
                .unwrap_or_else(|e| panic!("from_cbor failed for {label:?}: {e}"));
            assert_eq!(decoded, aum, "round-trip mismatch for {label:?}");
            // And the decoded AUM re-serializes to the identical bytes (canonical-form preserved →
            // hash/sig_hash are stable across a decode/encode cycle, which the chain replayer needs).
            assert_eq!(
                decoded.serialize(),
                bytes,
                "re-serialize must be byte-identical for {label:?}"
            );
            assert_eq!(
                decoded.hash(),
                aum.hash(),
                "hash must survive round-trip for {label:?}"
            );
        }
    }

    /// Decode the exact frozen Go `TestSerialization` byte vectors (the same literals asserted on the
    /// encode side) straight into `Aum`s — proving the decoder consumes real Go-produced bytes, not
    /// just our own encoder's output.
    #[test]
    fn aum_from_cbor_decodes_frozen_go_vectors() {
        // RemoveKey: a3 01 02 02 f6 04 42 01 02
        let remove_key = Aum::from_cbor(&[0xa3, 0x01, 0x02, 0x02, 0xf6, 0x04, 0x42, 0x01, 0x02])
            .expect("decode RemoveKey vector");
        assert_eq!(remove_key.message_kind, AumKind::RemoveKey);
        assert_eq!(remove_key.prev_aum_hash, None);
        assert_eq!(remove_key.key_id, alloc::vec![1, 2]);

        // UpdateKey: a5 01 04 02 f6 04 42 01 02 06 02 07 a1 61 61 61 62
        let update_key = Aum::from_cbor(&[
            0xa5, 0x01, 0x04, 0x02, 0xf6, 0x04, 0x42, 0x01, 0x02, 0x06, 0x02, 0x07, 0xa1, 0x61,
            0x61, 0x61, 0x62,
        ])
        .expect("decode UpdateKey vector");
        assert_eq!(update_key.message_kind, AumKind::UpdateKey);
        assert_eq!(update_key.votes, Some(2));
        assert_eq!(
            update_key.meta,
            alloc::vec![(
                alloc::string::String::from("a"),
                alloc::string::String::from("b")
            )],
            "the text-keyed Meta map must decode to {{\"a\":\"b\"}}"
        );

        // Signature: a3 01 01 02 f6 17 81 a2 01 41 01 02 f6
        let with_sig = Aum::from_cbor(&[
            0xa3, 0x01, 0x01, 0x02, 0xf6, 0x17, 0x81, 0xa2, 0x01, 0x41, 0x01, 0x02, 0xf6,
        ])
        .expect("decode Signature vector");
        assert_eq!(with_sig.message_kind, AumKind::AddKey);
        assert_eq!(with_sig.signatures.len(), 1);
        assert_eq!(with_sig.signatures[0].key_id, alloc::vec![1]);
        assert_eq!(
            with_sig.signatures[0].signature,
            Vec::<u8>::new(),
            "the nil Signature (CBOR null) must decode to an empty Vec"
        );
        // Byte-exact re-encode of every frozen vector.
        assert_eq!(
            with_sig.serialize(),
            alloc::vec![
                0xa3, 0x01, 0x01, 0x02, 0xf6, 0x17, 0x81, 0xa2, 0x01, 0x41, 0x01, 0x02, 0xf6
            ]
        );
    }

    /// The `null` (0xf6) major-7 arm is accepted ONLY for null; other major-7 simple/float values
    /// are still rejected (fail-closed), and the `NodeKeySignature` decoder is unaffected because it
    /// accepts only a byte string where it wants bytes.
    #[test]
    fn decode_value_accepts_only_null_in_major7() {
        // Bare null decodes.
        assert_eq!(decode_value(&[0xf6], 0).unwrap().0, Value::Null);
        // true (0xf5), false (0xf4), undefined (0xf7), a float64 (0xfb …) → rejected.
        for bad in [
            alloc::vec![0xf5u8],
            alloc::vec![0xf4],
            alloc::vec![0xf7],
            alloc::vec![0xfb, 0x40, 0x09, 0x21, 0xfb, 0x54, 0x44, 0x2d, 0x18],
        ] {
            assert!(
                decode_value(&bad, 0).is_err(),
                "major-7 value {bad:02x?} other than null must be rejected"
            );
        }
    }

    /// `Aum::from_cbor` fails closed on malformed / adversarial input — never panics, never `Ok` on
    /// garbage. Complements the `cbor_decode_smoke` integration test (which targets the signature
    /// path) for the AUM path.
    #[test]
    fn aum_from_cbor_fails_closed() {
        // Empty input.
        assert!(Aum::from_cbor(&[]).is_err());
        // Not a map (a bare uint).
        assert!(Aum::from_cbor(&[0x00]).is_err());
        // Map missing the non-omitempty prev_aum_hash (only message_kind present): a1 01 03.
        assert!(
            Aum::from_cbor(&[0xa1, 0x01, 0x03]).is_err(),
            "an AUM without key 2 (prev_aum_hash) must be rejected (non-omitempty)"
        );
        // Unknown field key (99): a2 01 03 18 63 00.
        assert!(
            Aum::from_cbor(&[0xa2, 0x01, 0x03, 0x18, 0x63, 0x00]).is_err(),
            "an unknown AUM field key must be rejected"
        );
        // An unknown message kind (9) is not malformed: Go decodes any `uint8` kind and ignores
        // one it does not know (`tka/aum.go:117-124`). One above 255 does not fit a `uint8`.
        assert_eq!(
            Aum::from_cbor(&[0xa2, 0x01, 0x09, 0x02, 0xf6]).map(|aum| aum.message_kind),
            Ok(AumKind::Unknown(9)),
        );
        assert!(
            Aum::from_cbor(&[0xa2, 0x01, 0x19, 0x01, 0x00, 0x02, 0xf6]).is_err(),
            "a message_kind above 255 must be rejected"
        );
        // Trailing byte after a complete AUM: (a2 01 03 02 f6) + 00.
        assert!(
            Aum::from_cbor(&[0xa2, 0x01, 0x03, 0x02, 0xf6, 0x00]).is_err(),
            "trailing bytes after the AUM must be rejected"
        );
        // prev_aum_hash present but wrong length (31 bytes) → rejected.
        let mut short_prev = alloc::vec![0xa2u8, 0x01, 0x03, 0x02, 0x58, 0x1f];
        short_prev.extend(core::iter::repeat_n(0u8, 31));
        assert!(
            Aum::from_cbor(&short_prev).is_err(),
            "a prev_aum_hash that is not 32 bytes must be rejected"
        );
    }

    /// A text-keyed map (`Meta`) and an int-keyed map are distinguished on decode, and a mixed-key
    /// map is rejected (TKA emits no mixed-key maps).
    #[test]
    fn decode_map_rejects_mixed_key_types() {
        // map(2){ 1: 0, "a": "b" } — int key then text key. a2 01 00 61 61 61 62
        assert!(
            decode_value(&[0xa2, 0x01, 0x00, 0x61, 0x61, 0x61, 0x62], 0).is_err(),
            "a map mixing uint and text keys must be rejected"
        );
        // A pure text map decodes to TextMap.
        let (v, rest) = decode_value(&[0xa1, 0x61, 0x61, 0x61, 0x62], 0).unwrap();
        assert!(rest.is_empty());
        assert_eq!(
            v,
            Value::TextMap(alloc::vec![(b"a".to_vec(), Value::Text(b"b".to_vec()))])
        );
    }

    // ===== Review follow-ups (PR #48 review): close decode coverage gaps =====

    /// Gap 2 (highest value): decode the authoritative frozen **Go checkpoint** bytes — the most
    /// complex AUM shape (null `disablement_values` arm, two nested keys, the second carrying a
    /// `Meta`, 32-byte hashes). The encode side asserts these exact bytes
    /// (`aum_checkpoint_nil_disablement_matches_go`); here we prove the *decoder* consumes them and
    /// round-trips byte-identically (so `hash()` is stable), exercising `AumState::from_value` +
    /// nested `AumKey::from_value` against real Go output rather than our own encoder.
    #[test]
    fn aum_from_cbor_decodes_frozen_go_checkpoint() {
        const GO_SERIALIZE: &str = "a30105025820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f05a3015820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f02f60382a301010201035820404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5fa401010203035820606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f0ca1616b6176";
        const GO_HASH: &str = "cae17cc938c5a954cd4389d83c6afe4d3487edac38b94824bec3312b82f35710";
        let bytes = unhex(GO_SERIALIZE);

        let aum = Aum::from_cbor(&bytes).expect("decode the frozen Go checkpoint");
        assert_eq!(aum.message_kind, AumKind::Checkpoint);
        let st = aum.state.as_ref().expect("checkpoint carries a State");
        assert_eq!(
            st.disablement_values, None,
            "nil DisablementValues → the null arm → None"
        );
        let keys = st.keys.as_ref().expect("State has keys");
        assert_eq!(keys.len(), 2, "two nested keys");
        assert_eq!(keys[0].votes, 1);
        assert_eq!(keys[1].votes, 3);
        assert_eq!(
            keys[1].meta,
            alloc::vec![(
                alloc::string::String::from("k"),
                alloc::string::String::from("v")
            )],
            "the second nested key carries Meta {{\"k\":\"v\"}}"
        );
        // Byte-exact re-encode → the chain-link Hash matches Go's golden hash.
        assert_eq!(
            aum.serialize(),
            bytes,
            "re-serialize must be byte-identical to the Go bytes"
        );
        assert_eq!(
            hex(&aum.hash().0),
            GO_HASH,
            "decoded checkpoint's Hash matches Go golden"
        );
    }

    /// Gap 1: round-trip the field combinations the original cases missed — multi-entry `Meta`
    /// (canonical-ordering), both `state_id`s non-zero (key-4/key-5 routing), `votes` at the u32
    /// boundary, a both-empty (`null`/`null`) `AumSignature`, and `key`+`key_id`+`signatures`
    /// coexisting (key 3/4/23 cross-talk).
    #[test]
    fn aum_from_cbor_roundtrips_review_gap_shapes() {
        let cases: alloc::vec::Vec<(&str, Aum)> = alloc::vec![
            (
                "multi-entry meta, pre-sorted (serialize() canonicalises key order)",
                Aum {
                    message_kind: AumKind::UpdateKey,
                    prev_aum_hash: None,
                    key: None,
                    key_id: alloc::vec![1],
                    state: None,
                    votes: Some(1),
                    // Pre-sorted: `serialize()` emits TextMap keys in CTAP2 order, so the decoded
                    // meta is sorted; supplying sorted input keeps the `==` round-trip exact.
                    meta: alloc::vec![
                        ("a".into(), "2".into()),
                        ("mid".into(), "3".into()),
                        ("zebra".into(), "1".into()),
                    ],
                    signatures: Vec::new(),
                },
            ),
            (
                "both state_ids non-zero (key 4 and key 5 must not be swapped)",
                Aum {
                    message_kind: AumKind::Checkpoint,
                    prev_aum_hash: Some(AumHash([0u8; AUM_HASH_LEN])),
                    key: None,
                    key_id: Vec::new(),
                    state: Some(AumState {
                        last_aum_hash: None,
                        disablement_values: None,
                        keys: Some(Vec::new()),
                        state_id1: 7,
                        state_id2: 9,
                    }),
                    votes: None,
                    meta: Vec::new(),
                    signatures: Vec::new(),
                },
            ),
            (
                "votes at u32::MAX + AddKey with key.votes at u32::MAX and multi-meta",
                Aum {
                    message_kind: AumKind::AddKey,
                    prev_aum_hash: Some(AumHash([0x33; AUM_HASH_LEN])),
                    key: Some(AumKey {
                        kind: KeyKind::Ed25519,
                        votes: u32::MAX,
                        public: alloc::vec![1, 2, 3],
                        meta: alloc::vec![("a".into(), "x".into()), ("b".into(), "y".into())],
                    }),
                    key_id: Vec::new(),
                    state: None,
                    votes: None,
                    meta: Vec::new(),
                    signatures: Vec::new(),
                },
            ),
            (
                "both-empty AumSignature (key_id null AND signature null)",
                Aum {
                    message_kind: AumKind::AddKey,
                    prev_aum_hash: None,
                    key: None,
                    key_id: Vec::new(),
                    state: None,
                    votes: None,
                    meta: Vec::new(),
                    signatures: alloc::vec![AumSignature {
                        key_id: Vec::new(),
                        signature: Vec::new(),
                    }],
                },
            ),
            (
                "key + key_id + signatures coexisting (keys 3, 4, 23)",
                Aum {
                    message_kind: AumKind::AddKey,
                    prev_aum_hash: Some(AumHash([0x55; AUM_HASH_LEN])),
                    key: Some(AumKey {
                        kind: KeyKind::Ed25519,
                        votes: 2,
                        public: alloc::vec![7, 7, 7],
                        meta: Vec::new(),
                    }),
                    key_id: alloc::vec![9, 9],
                    state: None,
                    votes: None,
                    meta: Vec::new(),
                    signatures: alloc::vec![AumSignature {
                        key_id: alloc::vec![1],
                        signature: alloc::vec![2, 3, 4],
                    }],
                },
            ),
            (
                "votes = 0 (boundary; Some(0) must survive, distinct from None)",
                Aum {
                    message_kind: AumKind::UpdateKey,
                    prev_aum_hash: None,
                    key: None,
                    key_id: alloc::vec![1],
                    state: None,
                    votes: Some(0),
                    meta: Vec::new(),
                    signatures: Vec::new(),
                },
            ),
        ];
        for (label, aum) in cases {
            let bytes = aum.serialize();
            let decoded = Aum::from_cbor(&bytes)
                .unwrap_or_else(|e| panic!("from_cbor failed for {label:?}: {e}"));
            assert_eq!(decoded, aum, "round-trip mismatch for {label:?}");
            assert_eq!(
                decoded.serialize(),
                bytes,
                "re-serialize differs for {label:?}"
            );
        }
    }

    /// Gap 3: additional fail-closed guards on the AUM entry point — truncated map (count > entries),
    /// a duplicate key at the AUM level, votes > u32::MAX, an unsupported key kind, and a malformed
    /// (non-map) `state` value. Each must `Err`, never panic, never `Ok`.
    #[test]
    fn aum_from_cbor_fails_closed_review_gaps() {
        // Truncated map: header claims 3 pairs, only 2 present then EOF.
        assert!(
            Aum::from_cbor(&[0xa3, 0x01, 0x03, 0x02, 0xf6]).is_err(),
            "a map claiming more pairs than present must be rejected"
        );
        // Duplicate key at the AUM level: key 1 appears twice (a3 01 03 02 f6 01 04).
        assert!(
            Aum::from_cbor(&[0xa3, 0x01, 0x03, 0x02, 0xf6, 0x01, 0x04]).is_err(),
            "a duplicate AUM map key must be rejected"
        );
        // votes > u32::MAX: 06 1b 0000_0001_0000_0000 (= 2^32).
        assert!(
            Aum::from_cbor(&[
                0xa3, 0x01, 0x04, 0x02, 0xf6, 0x06, 0x1b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x00,
            ])
            .is_err(),
            "votes above u32::MAX must be rejected (fail-closed narrowing)"
        );
        // Unsupported key kind: AddKey embedding a key with kind=2. a3 01 01 02 f6 03 a3 01 02 02 01 03 41 09
        assert!(
            Aum::from_cbor(&[
                0xa3, 0x01, 0x01, 0x02, 0xf6, 0x03, 0xa3, 0x01, 0x02, 0x02, 0x01, 0x03, 0x41, 0x09,
            ])
            .is_err(),
            "an unsupported key kind must be rejected (not silently treated as Ed25519)"
        );
        // Malformed state: key 5 is a uint, not a map. a2 01 05 05 00 — but prev (key 2) missing too;
        // use a3 with prev null: a3 01 05 02 f6 05 00.
        assert!(
            Aum::from_cbor(&[0xa3, 0x01, 0x05, 0x02, 0xf6, 0x05, 0x00]).is_err(),
            "a non-map `state` value must be rejected"
        );
        // A deeply-nested array inside an AUM field must error (shared depth cap), not overflow.
        let mut nested = alloc::vec![0xa2u8, 0x01, 0x03, 0x02]; // map(2){1:3, 2: <nested>}
        nested.extend(core::iter::repeat_n(0x81u8, MAX_SIG_NESTING_DEPTH + 8)); // array(1) per level
        nested.push(0x00); // innermost uint
        assert!(
            Aum::from_cbor(&nested).is_err(),
            "an AUM field nested past the depth cap must be rejected, not overflow the stack"
        );
    }

    /// Gap 5 + Finding L2: a NON-canonical encoding decodes to the SAME `Aum` (and thus the same
    /// `hash()`) as its canonical form — pinning the property that makes the lenient decode benign
    /// (the verify path re-serializes canonically, so wire-form variation can never forge a hash).
    #[test]
    fn aum_from_cbor_noncanonical_decodes_to_same_hash() {
        // Canonical NoOp with null prev: a2 01 03 02 f6.
        let canonical = [0xa2u8, 0x01, 0x03, 0x02, 0xf6];
        // Non-canonical variants that must decode to the SAME struct:
        //  (a) message_kind via a non-minimal 2-byte int head (0x18 0x03 instead of 0x03):
        let noncanon_int = [0xa2u8, 0x01, 0x18, 0x03, 0x02, 0xf6];
        //  (b) prev=null via the 2-byte simple-value form (0xf8 0x16 instead of 0xf6):
        let noncanon_null = [0xa2u8, 0x01, 0x03, 0x02, 0xf8, 0x16];
        //  (c) map keys in DESCENDING order (2 before 1):
        let noncanon_order = [0xa2u8, 0x02, 0xf6, 0x01, 0x03];

        let base = Aum::from_cbor(&canonical).expect("canonical decodes");
        for (label, bytes) in [
            ("non-minimal int head", &noncanon_int[..]),
            ("2-byte null simple value", &noncanon_null[..]),
            ("descending key order", &noncanon_order[..]),
        ] {
            let got = Aum::from_cbor(bytes)
                .unwrap_or_else(|e| panic!("non-canonical ({label}) should still decode: {e}"));
            assert_eq!(
                got, base,
                "non-canonical ({label}) must decode to the same Aum"
            );
            assert_eq!(
                got.hash(),
                base.hash(),
                "non-canonical ({label}) must hash identically (re-serialized canonically)"
            );
            // And it normalises: re-serialize equals the canonical bytes.
            assert_eq!(
                got.serialize(),
                canonical,
                "non-canonical ({label}) must re-serialize to the canonical form"
            );
        }
    }
    // ---- StaticValidate cluster (tsr-uvg): Go `AUM/Key/State.StaticValidate` parity ----

    /// `Key::static_validate` — votes must be 1..=4096 (Go `Key.StaticValidate`).
    #[test]
    fn key_static_validate_votes_range() {
        let mut k = test_aum_key(1, 1);
        assert!(k.static_validate().is_ok(), "votes=1 ok");
        k.votes = 4096;
        assert!(k.static_validate().is_ok(), "votes=4096 ok (boundary)");
        k.votes = 0;
        assert_eq!(
            k.static_validate().unwrap_err(),
            TkaError::BadKeyState,
            "votes=0 rejected"
        );
        k.votes = 4097;
        assert_eq!(
            k.static_validate().unwrap_err(),
            TkaError::BadKeyState,
            "votes>4096 rejected"
        );
    }

    /// `Key::static_validate` — metadata byte total must be ≤ MAX_META_BYTES.
    #[test]
    fn key_static_validate_meta_size() {
        let mut k = test_aum_key(2, 1);
        // 256-byte key + 256-byte value = 512 total = exactly MAX_META_BYTES → ok.
        k.meta = alloc::vec![(
            String::from_utf8(alloc::vec![b'k'; 256]).unwrap(),
            String::from_utf8(alloc::vec![b'v'; 256]).unwrap(),
        )];
        assert!(k.static_validate().is_ok(), "512 meta bytes ok (boundary)");
        // One more byte → rejected.
        k.meta[0].1.push('x');
        assert_eq!(
            k.static_validate().unwrap_err(),
            TkaError::BadKeyState,
            "meta>512 rejected"
        );
    }

    /// `Aum::static_validate` — per-kind field allow-lists (Go `AUM.StaticValidate`).
    #[test]
    fn aum_static_validate_per_kind_field_allow_lists() {
        // AddKey must have a key and nothing else.
        let mut a = genesis_add(test_aum_key(1, 1));
        assert!(a.static_validate().is_ok());
        a.key_id = alloc::vec![1, 2, 3]; // foreign field
        assert!(
            a.static_validate().is_err(),
            "AddKey with a stray KeyID rejected"
        );

        // RemoveKey must have a key_id and nothing else.
        let g = signed_genesis_add(1, 1);
        let mut rm = child(
            &g,
            AumKind::RemoveKey,
            None,
            test_aum_key(2, 1).public.clone(),
        );
        assert!(rm.static_validate().is_ok());
        rm.votes = Some(3); // foreign field
        assert!(
            rm.static_validate().is_err(),
            "RemoveKey with stray Votes rejected"
        );

        // UpdateKey must have key_id AND (votes or meta).
        let mut up = child(
            &g,
            AumKind::UpdateKey,
            None,
            test_aum_key(2, 1).public.clone(),
        );
        assert!(
            up.static_validate().is_err(),
            "UpdateKey with neither votes nor meta rejected"
        );
        up.votes = Some(2);
        assert!(up.static_validate().is_ok(), "UpdateKey with votes ok");
        up.key = Some(test_aum_key(3, 1)); // foreign field
        assert!(
            up.static_validate().is_err(),
            "UpdateKey with a stray Key rejected"
        );

        // Checkpoint must have state and nothing else.
        let mut cp = child(&g, AumKind::Checkpoint, None, Vec::new());
        cp.state = Some(AumState {
            last_aum_hash: None,
            disablement_values: Some(alloc::vec![alloc::vec![0xD5u8; DISABLEMENT_LENGTH]]),
            keys: Some(alloc::vec![test_aum_key(1, 1)]),
            state_id1: 0,
            state_id2: 0,
        });
        assert!(cp.static_validate().is_ok());
        cp.votes = Some(1); // foreign field
        assert!(
            cp.static_validate().is_err(),
            "Checkpoint with stray Votes rejected"
        );
    }

    /// `Aum::static_validate` — every signature must have a 32-byte key_id and 64-byte signature.
    #[test]
    fn aum_static_validate_signature_lengths() {
        let mut a = genesis_add(test_aum_key(1, 1));
        a.signatures = alloc::vec![AumSignature {
            key_id: alloc::vec![0u8; 31], // wrong length (should be 32)
            signature: alloc::vec![0u8; 64],
        }];
        assert!(a.static_validate().is_err(), "31-byte keyID rejected");
        a.signatures[0].key_id = alloc::vec![0u8; 32];
        a.signatures[0].signature = alloc::vec![0u8; 63]; // wrong length (should be 64)
        assert!(a.static_validate().is_err(), "63-byte signature rejected");
    }

    /// The last-key guard (Go `aumVerify`): a `RemoveKey` removing the only remaining trusted key is
    /// rejected — otherwise the authority would be left with an empty key set (lock disabled).
    #[test]
    fn verified_chain_rejects_removing_last_key() {
        let g = signed_genesis_add(1, 1); // exactly one trusted key (seed 1)
        let mut rm = child(
            &g,
            AumKind::RemoveKey,
            None,
            test_aum_key(1, 1).public.clone(),
        );
        sign_aum(&mut rm, &[1]); // validly signed by the trusted key
        assert_eq!(
            VerifiedAumChain::verify(&[g, rm]).unwrap_err(),
            TkaError::BadKeyState,
            "removing the last trusted key must be refused"
        );
    }

    /// Removing a non-last key is fine: with two trusted keys, one can be removed.
    #[test]
    fn verified_chain_allows_removing_non_last_key() {
        let g = signed_genesis_add(1, 1);
        let mut add = child(&g, AumKind::AddKey, Some(test_aum_key(2, 1)), Vec::new());
        sign_aum(&mut add, &[1]);
        let mut rm = child(
            &add,
            AumKind::RemoveKey,
            None,
            test_aum_key(2, 1).public.clone(),
        );
        sign_aum(&mut rm, &[1]);
        let verified = VerifiedAumChain::verify(&[g, add, rm]).expect("removing a non-last key ok");
        let auth = Authority::from_verified_chain(verified);
        assert_eq!(
            auth.state().keys.len(),
            1,
            "back to one key after the remove"
        );
    }

    /// `UpdateKey` is re-validated after mutation (Go re-runs `Key.StaticValidate`): an update that
    /// sets votes out of range is rejected.
    #[test]
    fn verified_chain_rejects_updatekey_to_invalid_votes() {
        let g = signed_genesis_add(1, 1);
        let mut up = child(
            &g,
            AumKind::UpdateKey,
            None,
            test_aum_key(1, 1).public.clone(),
        );
        up.votes = Some(5000); // > 4096 → invalid after mutation
        sign_aum(&mut up, &[1]);
        assert_eq!(
            VerifiedAumChain::verify(&[g, up]).unwrap_err(),
            TkaError::BadKeyState,
            "an UpdateKey that sets votes > 4096 is rejected (post-mutation re-validate)"
        );
    }

    // ===== AUM-chain sync: store + SyncOffer + MissingAUMs (issue #7 chunk 2, tsr-5po) =====

    /// Build a simple linear chain `genesis(AddKey) -> NoOp -> NoOp -> ...` of `len` AUMs, returning
    /// the AUMs in parent→child order. The genesis adds `test_aum_key(1, 1)`.
    fn linear_chain(len: usize) -> Vec<Aum> {
        assert!(len >= 1);
        let mut chain = alloc::vec![genesis_add(test_aum_key(1, 1))];
        for _ in 1..len {
            let parent = chain.last().unwrap();
            chain.push(child(parent, AumKind::NoOp, None, Vec::new()));
        }
        chain
    }

    /// A `Checkpoint` child of `parent` snapshotting `keys` — the AUM kind `sync_offer` now offers.
    /// The embedded state is a valid checkpoint state (one disablement value, a non-empty key set)
    /// with the default all-zero StateID, so a chain may carry several of them.
    fn checkpoint_child(parent: &Aum, keys: &[AumKey]) -> Aum {
        let mut cp = child(parent, AumKind::Checkpoint, None, Vec::new());
        cp.state = Some(AumState {
            last_aum_hash: None,
            disablement_values: Some(alloc::vec![alloc::vec![0xaa; DISABLEMENT_LENGTH]]),
            keys: Some(keys.to_vec()),
            state_id1: 0,
            state_id2: 0,
        });
        cp
    }

    /// A linear chain of `len` AUMs: a genesis `AddKey(k1)`, then `NoOp`s, except that every
    /// `checkpoint_every`-th index is a `Checkpoint` snapshotting `k1`. Long enough that the old
    /// exponential ancestor sample and the checkpoint list are genuinely different sets.
    fn checkpointed_chain(len: usize, checkpoint_every: usize) -> Vec<Aum> {
        let k1 = test_aum_key(1, 1);
        let mut chain = alloc::vec![genesis_add(k1.clone())];
        for i in 1..len {
            let parent = chain.last().unwrap();
            let next = if i % checkpoint_every == 0 {
                checkpoint_child(parent, core::slice::from_ref(&k1))
            } else {
                child(parent, AumKind::NoOp, None, Vec::new())
            };
            chain.push(next);
        }
        chain
    }

    /// An [`Authority`] whose head is the last AUM of `chain` (via the structural `from_chain`; the
    /// sync layer is signature-agnostic, so unsigned test chains are fine here).
    fn authority_at_head(chain: &[Aum]) -> Authority {
        Authority::from_chain(chain).expect("linear test chain replays")
    }

    #[test]
    fn mem_store_indexes_by_hash_and_children() {
        let chain = linear_chain(3);
        let store = MemAumStore::from_aums(chain.clone());
        assert_eq!(store.len(), 3);
        // by-hash lookup
        assert_eq!(store.aum(&chain[1].hash()).as_ref(), Some(&chain[1]));
        assert!(store.aum(&AumHash([0xFF; AUM_HASH_LEN])).is_none());
        // child index: genesis has one child (chain[1]); the tail has none.
        let kids = store.child_aums(&chain[0].hash());
        assert_eq!(kids.len(), 1);
        assert_eq!(kids[0], chain[1]);
        assert!(store.child_aums(&chain[2].hash()).is_empty());
        // insert is idempotent on hash + child edge.
        let mut s2 = store.clone();
        s2.insert(chain[1].clone());
        assert_eq!(s2.len(), 3, "re-insert must not grow the store");
        assert_eq!(
            s2.child_aums(&chain[0].hash()).len(),
            1,
            "child edge not duplicated"
        );
    }

    #[test]
    fn sync_offer_head_and_oldest_bookend() {
        let chain = linear_chain(5);
        let store = MemAumStore::from_aums(chain.clone());
        let auth = authority_at_head(&chain);
        let oldest = chain[0].hash();

        let offer = auth.sync_offer(&store, oldest).expect("offer");
        assert_eq!(offer.head, chain[4].hash(), "offer head is the chain head");
        assert_eq!(
            *offer.ancestors.last().unwrap(),
            oldest,
            "the last ancestor is always the oldest AUM"
        );
        // Every ancestor is a real hash in the chain.
        for a in &offer.ancestors {
            assert!(
                store.aum(a).is_some(),
                "ancestor {a:?} must be in the store"
            );
        }
    }

    #[test]
    fn sync_offer_truncates_on_a_gap() {
        // A store missing an interior AUM: the backward walk breaks early, but `oldest` is still
        // appended (matching Go's break-then-append). Drop chain[1] so walking back from head hits
        // a gap.
        let chain = linear_chain(4);
        let store = MemAumStore::from_aums(
            chain
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != 1)
                .map(|(_, a)| a.clone()),
        );
        let auth = authority_at_head(&chain);
        let offer = auth
            .sync_offer(&store, chain[0].hash())
            .expect("offer despite gap");
        assert_eq!(*offer.ancestors.last().unwrap(), chain[0].hash());
    }

    #[test]
    fn missing_aums_empty_when_up_to_date() {
        let chain = linear_chain(4);
        let store = MemAumStore::from_aums(chain.clone());
        let auth = authority_at_head(&chain);
        let oldest = chain[0].hash();
        // Peer offers the SAME head → nothing missing.
        let peer_offer = auth.sync_offer(&store, oldest).expect("offer");
        let missing = auth
            .missing_aums(&store, &peer_offer, oldest)
            .expect("missing");
        assert!(missing.is_empty(), "an up-to-date peer is missing nothing");
    }

    #[test]
    fn missing_aums_head_intersection_sends_the_tail() {
        // We are at head chain[4]; the peer is behind at chain[2] (their head is an ancestor of
        // ours). We must send them chain[3] and chain[4] (everything after the intersection).
        let chain = linear_chain(5);
        let store = MemAumStore::from_aums(chain.clone());
        let oldest = chain[0].hash();
        let us = authority_at_head(&chain); // head = chain[4]

        // The peer's offer: head = chain[2], ancestors back to oldest. Build it from a peer authority
        // whose head is chain[2] over a store holding the prefix [0..=2].
        let peer_prefix: Vec<Aum> = chain[0..=2].to_vec();
        let peer_store = MemAumStore::from_aums(peer_prefix.clone());
        let peer = authority_at_head(&peer_prefix); // head = chain[2]
        let peer_offer = peer.sync_offer(&peer_store, oldest).expect("peer offer");

        let missing = us
            .missing_aums(&store, &peer_offer, oldest)
            .expect("missing");
        let missing_hashes: Vec<AumHash> = missing.iter().map(Aum::hash).collect();
        assert_eq!(
            missing_hashes,
            alloc::vec![chain[3].hash(), chain[4].hash()],
            "must send exactly the AUMs after the peer's head, in order"
        );
    }

    #[test]
    fn missing_aums_excludes_the_intersection_itself() {
        // The intersection AUM (the peer's head) must NOT be in the sent set — they already have it.
        let chain = linear_chain(4);
        let store = MemAumStore::from_aums(chain.clone());
        let oldest = chain[0].hash();
        let us = authority_at_head(&chain);

        let peer_prefix: Vec<Aum> = chain[0..=1].to_vec();
        let peer = authority_at_head(&peer_prefix);
        let peer_offer = peer
            .sync_offer(&MemAumStore::from_aums(peer_prefix.clone()), oldest)
            .expect("peer offer");

        let missing = us
            .missing_aums(&store, &peer_offer, oldest)
            .expect("missing");
        assert!(
            !missing.iter().any(|a| a.hash() == chain[1].hash()),
            "the intersection AUM (peer's head) must be excluded"
        );
        assert_eq!(missing.len(), 2, "only chain[2] and chain[3] are missing");
    }

    #[test]
    fn missing_aums_no_intersection_errors() {
        // Two totally unrelated chains (different genesis keys → different hashes everywhere): no
        // intersection, so `missing_aums` fails closed rather than mis-rooting.
        let ours = linear_chain(3);
        let store = MemAumStore::from_aums(ours.clone());
        let us = authority_at_head(&ours);

        // A foreign chain the peer offers; we hold none of it.
        let theirs = {
            let mut c = alloc::vec![genesis_add(test_aum_key(9, 1))];
            c.push(child(&c[0], AumKind::NoOp, None, Vec::new()));
            c
        };
        let foreign_offer = SyncOffer {
            head: theirs[1].hash(),
            ancestors: alloc::vec![theirs[1].hash(), theirs[0].hash()],
        };
        assert!(
            us.missing_aums(&store, &foreign_offer, ours[0].hash())
                .is_err(),
            "no intersection must fail closed, not mis-root"
        );
    }

    #[test]
    fn compute_state_at_matches_replay_at_each_point() {
        // The state computed at an interior AUM via the store walk must equal a direct linear replay
        // of the prefix up to that AUM (the verify-only Authority's state).
        let chain = linear_chain(4);
        let store = MemAumStore::from_aums(chain.clone());
        for i in 0..chain.len() {
            let want = chain[i].hash();
            let via_store = compute_state_at(&store, MAX_SYNC_ITER, want)
                .expect("compute_state_at ok")
                .expect("hash present");
            let via_replay = Authority::from_chain(&chain[0..=i]).expect("prefix replays");
            assert_eq!(
                via_store.to_state(),
                *via_replay.state(),
                "computed state at chain[{i}] must match a direct prefix replay"
            );
        }
    }

    #[test]
    fn compute_state_at_starts_from_a_mid_chain_checkpoint() {
        // A checkpoint that is not the genesis is the normal kind, and it is what `sync_offer` now
        // offers, so every tail-intersection candidate is computed from one. The state computed at
        // (and after) such a checkpoint must equal a full replay of the prefix — and, unlike a
        // genesis fold, must not be refused for naming a parent.
        let chain = checkpointed_chain(24, 8); // checkpoints at 8 and 16
        assert_eq!(chain[8].message_kind, AumKind::Checkpoint);
        let store = MemAumStore::from_aums(chain.clone());
        for i in [8usize, 9, 16, 23] {
            let via_store = compute_state_at(&store, MAX_SYNC_ITER, chain[i].hash())
                .expect("compute_state_at ok")
                .expect("hash present");
            let via_replay = Authority::from_chain(&chain[0..=i]).expect("prefix replays");
            assert_eq!(
                via_store.to_state(),
                *via_replay.state(),
                "computed state at chain[{i}] must match a direct prefix replay"
            );
        }
    }

    #[test]
    fn sync_offer_ancestors_are_every_checkpoint() {
        // The offer carries every Checkpoint between head and oldest, newest-first, and nothing
        // else; `oldest` is still the bookend. Checkpoints at 10, 25 and 40 of a 60-AUM chain.
        let k1 = test_aum_key(1, 1);
        let mut chain = alloc::vec![genesis_add(k1.clone())];
        let checkpoints = [10usize, 25, 40];
        for i in 1..60 {
            let parent = chain.last().unwrap();
            let next = if checkpoints.contains(&i) {
                checkpoint_child(parent, core::slice::from_ref(&k1))
            } else {
                child(parent, AumKind::NoOp, None, Vec::new())
            };
            chain.push(next);
        }
        let store = MemAumStore::from_aums(chain.clone());
        let auth = authority_at_head(&chain);

        let offer = auth.sync_offer(&store, chain[0].hash()).expect("offer");
        assert_eq!(
            offer.ancestors,
            alloc::vec![
                chain[40].hash(),
                chain[25].hash(),
                chain[10].hash(),
                chain[0].hash(),
            ],
            "every checkpoint, newest-first, then the oldest bookend — and no NoOp ancestors"
        );

        // The head itself is offered when the head is a checkpoint (the walk starts at i=0, unlike
        // the sample it replaces, which never offered the head).
        let head_is_checkpoint = authority_at_head(&chain[0..=40]);
        let offer = head_is_checkpoint
            .sync_offer(&store, chain[0].hash())
            .expect("offer");
        assert_eq!(offer.head, chain[40].hash());
        assert_eq!(
            offer.ancestors[0],
            chain[40].hash(),
            "head checkpoint offered"
        );
    }

    #[test]
    fn missing_aums_intersects_a_chain_compacted_back_to_one_checkpoint() {
        // The failure this change exists for. A node compacts down to its last checkpoint plus the
        // AUMs after it, so its storage is a small window in the middle of a long chain. The remote
        // is far ahead. An offer built from position-sampled ancestors (4, 16, 64, ... AUMs back
        // from the remote's head) can be wholly outside that window, and then the node finds no
        // common ancestor at all and re-polls forever with a stale view. Offering checkpoints fixes
        // it because compaction is guaranteed to leave a checkpoint behind.
        let chain = checkpointed_chain(100, 10); // checkpoints at 10, 20, ... 90

        // The remote holds everything and is at chain[99].
        let remote_store = MemAumStore::from_aums(chain.clone());
        let remote = authority_at_head(&chain);
        let remote_offer = remote
            .sync_offer(&remote_store, chain[0].hash())
            .expect("remote offer");

        // We forked at the checkpoint chain[80] with one AUM the remote has never seen, and have
        // since compacted: storage holds that checkpoint and nothing older.
        let ours = child(
            &chain[80],
            AumKind::AddKey,
            Some(test_aum_key(7, 1)),
            Vec::new(),
        );
        let mut full: Vec<Aum> = chain[0..=80].to_vec();
        full.push(ours.clone());
        let us = authority_at_head(&full);
        let store = MemAumStore::from_aums(alloc::vec![chain[80].clone(), ours.clone()]);
        let oldest = chain[80].hash();

        // The remote's head and its recent ancestors are not in our window at all...
        assert!(
            store.aum(&remote_offer.head).is_none(),
            "remote head unknown"
        );
        for far in [95usize, 83, 35, 0] {
            assert!(
                store.aum(&chain[far].hash()).is_none(),
                "chain[{far}] — a position an exponential sample would offer — is compacted away"
            );
        }
        // ...but the checkpoint we kept is in the remote's offer, which is the whole point.
        assert!(
            remote_offer.ancestors.contains(&oldest),
            "the remote offers the checkpoint we compacted back to"
        );

        // So the intersection is findable, and we send the remote exactly the AUM it lacks.
        let missing = us
            .missing_aums(&store, &remote_offer, oldest)
            .expect("a compacted chain still intersects a far-ahead remote offer");
        assert_eq!(
            missing.iter().map(Aum::hash).collect::<Vec<_>>(),
            alloc::vec![ours.hash()],
            "gather starts at the checkpoint intersection and excludes it"
        );
    }

    #[test]
    fn linear_chain_from_returns_ordered_chain() {
        // A store built from a linear chain returns it genesis→head in order, regardless of insert
        // order, so it round-trips through `VerifiedAumChain`/`from_chain`.
        let chain = linear_chain(5);
        // Insert in reverse to prove ordering is by chain links, not insert order.
        let mut store = MemAumStore::new();
        for aum in chain.iter().rev() {
            store.insert(aum.clone());
        }
        let ordered = store.linear_chain_from(chain[0].hash()).expect("walk");
        let got: Vec<AumHash> = ordered.iter().map(Aum::hash).collect();
        let want: Vec<AumHash> = chain.iter().map(Aum::hash).collect();
        assert_eq!(got, want, "linear_chain_from must yield genesis→head order");
        // And it replays into the same head a direct from_chain produces.
        assert_eq!(
            Authority::from_chain(&ordered).unwrap().head(),
            chain[4].hash()
        );
    }

    #[test]
    fn linear_chain_from_missing_genesis_errors() {
        let chain = linear_chain(3);
        let store = MemAumStore::from_aums(chain.clone());
        // A genesis hash not in the store is BadChain, not a panic.
        assert_eq!(
            store
                .linear_chain_from(AumHash([0xEE; AUM_HASH_LEN]))
                .unwrap_err(),
            TkaError::BadChain
        );
    }

    #[test]
    fn linear_chain_from_single_genesis() {
        // A store with only the genesis returns just it (the bootstrap case before any sync).
        let g = genesis_add(test_aum_key(1, 1));
        let store = MemAumStore::from_aums([g.clone()]);
        let ordered = store.linear_chain_from(g.hash()).expect("walk");
        assert_eq!(ordered.len(), 1);
        assert_eq!(ordered[0].hash(), g.hash());
    }

    /// `AumKind::as_str` must return the exact Go `AUMKind.String()` strings (`tka/aum.go`,
    /// v1.100.0) — these are the `Change` values rendered by `tailscale lock log`, so a drift would
    /// silently produce a non-Go log row. Freeze every variant→string pair.
    #[test]
    fn aum_kind_as_str_matches_go() {
        let cases = [
            (AumKind::AddKey, "add-key"),
            (AumKind::RemoveKey, "remove-key"),
            (AumKind::UpdateKey, "update-key"),
            (AumKind::Checkpoint, "checkpoint"),
            (AumKind::NoOp, "no-op"),
            (AumKind::Invalid, "invalid"),
        ];
        for (kind, want) in cases {
            assert_eq!(kind.as_str(), want, "as_str for {kind:?}");
        }
    }

    /// Consensus regression (tsr-3x4): at a genuine **weight-decided** fork, `linear_chain_from` must
    /// pick the branch with the higher signing weight — the branch a Go node picks (Go folds the real
    /// trusted-key state before each `pickNextAUM`). The previous code resolved the fork against an
    /// empty (zero-key) `ReplayState`, so every candidate scored weight 0 and the tiebreak collapsed
    /// to lowest-hash; on a fork where the lowest-hash branch is NOT the highest-weight branch, that
    /// diverged from Go = an accept-direction consensus split. This test constructs exactly that
    /// adversarial shape (the low-weight branch has the lower hash) and asserts weight wins.
    #[test]
    fn linear_chain_from_resolves_fork_by_real_weight_not_empty_state() {
        use ed25519_dalek::{Signer, SigningKey};

        // Two trusted keys with very different vote weights, established by a checkpoint genesis.
        let key_light = test_aum_key(0x10, 1); // votes = 1
        let key_heavy = test_aum_key(0x20, 100); // votes = 100
        let signer_light = SigningKey::from_bytes(&[0x10; 32]);
        let signer_heavy = SigningKey::from_bytes(&[0x20; 32]);

        let genesis = Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: None,
            key: None,
            key_id: Vec::new(),
            state: Some(AumState {
                last_aum_hash: None,
                disablement_values: Some(alloc::vec![alloc::vec![0x33u8; DISABLEMENT_LENGTH]]),
                keys: Some(alloc::vec![key_light.clone(), key_heavy.clone()]),
                state_id1: 0,
                state_id2: 0,
            }),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        let gh = genesis.hash();

        // Build a child NoOp signed by the given key. `salt` perturbs the AUM bytes (via meta) so we
        // can search for the hash ordering we need without changing which key signs it.
        let child_signed_by = |signer: &SigningKey, key: &AumKey, salt: u8| -> Aum {
            let mut aum = Aum {
                message_kind: AumKind::NoOp,
                prev_aum_hash: Some(gh),
                key: None,
                key_id: Vec::new(),
                state: None,
                votes: None,
                meta: alloc::vec![("s".to_string(), alloc::format!("{salt}"))],
                signatures: Vec::new(),
            };
            let sh = aum.sig_hash();
            aum.signatures = alloc::vec![AumSignature {
                key_id: key.id().to_vec(),
                signature: signer.sign(&sh).to_bytes().to_vec(),
            }];
            aum
        };

        // Find a salt pair where the LIGHT-weight branch has the LOWER hash (the adversarial case:
        // lowest-hash != highest-weight). With content-derived hashes this is found by probing salts.
        let (light_child, heavy_child) = (0u8..64)
            .flat_map(|ls| (0u8..64).map(move |hs| (ls, hs)))
            .find_map(|(ls, hs)| {
                let light = child_signed_by(&signer_light, &key_light, ls);
                let heavy = child_signed_by(&signer_heavy, &key_heavy, hs);
                (light.hash().0 < heavy.hash().0).then_some((light, heavy))
            })
            .expect("a salt pair where the light branch sorts lower must exist");

        // Sanity: the adversarial precondition actually holds.
        assert!(
            light_child.hash().0 < heavy_child.hash().0,
            "test setup: light (low-weight) branch must have the lower hash"
        );

        let store =
            MemAumStore::from_aums([genesis.clone(), light_child.clone(), heavy_child.clone()]);
        let ordered = store.linear_chain_from(gh).expect("walk");

        // The walk must pick the HEAVY (weight-100) branch as the genesis's successor — matching Go —
        // NOT the light/low-hash branch the old empty-state code would have chosen.
        assert_eq!(ordered.len(), 2, "genesis + the chosen branch head");
        assert_eq!(ordered[0].hash(), gh);
        assert_eq!(
            ordered[1].hash(),
            heavy_child.hash(),
            "fork must resolve to the higher-WEIGHT branch (Go parity), not the lower-HASH one"
        );
        assert_ne!(
            ordered[1].hash(),
            light_child.hash(),
            "the lower-hash low-weight branch must NOT be chosen (the pre-fix empty-state bug)"
        );
    }

    /// Consensus regression (tsr-3x4), the state-ACCUMULATION case: the fork is resolved by a key
    /// that was added by a **mid-chain `AddKey`**, not by the genesis. This is the scenario that
    /// distinguishes a walk that folds *every AUM up to the fork* (correct, Go `advanceByPrimary`)
    /// from one that only ever reflects the genesis state — the genesis-only test above would pass
    /// even if `state` failed to advance past the genesis, so this fork lives two AUMs deep and its
    /// weight winner depends on the intervening `AddKey` having been folded in.
    #[test]
    fn linear_chain_from_resolves_deep_fork_using_mid_chain_added_key_weight() {
        use ed25519_dalek::{Signer, SigningKey};

        // Genesis trusts only a bootstrap key (votes 1). A mid-chain AddKey then introduces the
        // heavy key (votes 100). The fork below the AddKey is decided by that heavy key's weight —
        // so it can only resolve correctly if the AddKey was folded into the walk's state.
        let key_boot = test_aum_key(0x40, 1);
        let key_heavy = test_aum_key(0x50, 100);
        let signer_boot = SigningKey::from_bytes(&[0x40; 32]);
        let signer_heavy = SigningKey::from_bytes(&[0x50; 32]);

        let genesis = Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: None,
            key: None,
            key_id: Vec::new(),
            state: Some(AumState {
                last_aum_hash: None,
                disablement_values: Some(alloc::vec![alloc::vec![0x44u8; DISABLEMENT_LENGTH]]),
                keys: Some(alloc::vec![key_boot.clone()]),
                state_id1: 0,
                state_id2: 0,
            }),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        let gh = genesis.hash();

        // Mid-chain AddKey introducing the heavy key, signed by the bootstrap key (the only trusted
        // key at this point). prev = genesis.
        let mut add_heavy = Aum {
            message_kind: AumKind::AddKey,
            prev_aum_hash: Some(gh),
            key: Some(key_heavy.clone()),
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        let ah_sh = add_heavy.sig_hash();
        add_heavy.signatures = alloc::vec![AumSignature {
            key_id: key_boot.id().to_vec(),
            signature: signer_boot.sign(&ah_sh).to_bytes().to_vec(),
        }];
        let ah = add_heavy.hash();

        // Two competing children of the AddKey: one signed by the heavy key (weight 100), one by the
        // bootstrap key (weight 1). Arrange (via salt) so the LIGHT (boot-signed) branch sorts lower.
        let child_signed_by = |signer: &SigningKey, key: &AumKey, salt: u8| -> Aum {
            let mut aum = Aum {
                message_kind: AumKind::NoOp,
                prev_aum_hash: Some(ah),
                key: None,
                key_id: Vec::new(),
                state: None,
                votes: None,
                meta: alloc::vec![("s".to_string(), alloc::format!("{salt}"))],
                signatures: Vec::new(),
            };
            let sh = aum.sig_hash();
            aum.signatures = alloc::vec![AumSignature {
                key_id: key.id().to_vec(),
                signature: signer.sign(&sh).to_bytes().to_vec(),
            }];
            aum
        };
        let (light_child, heavy_child) = (0u8..64)
            .flat_map(|ls| (0u8..64).map(move |hs| (ls, hs)))
            .find_map(|(ls, hs)| {
                let light = child_signed_by(&signer_boot, &key_boot, ls);
                let heavy = child_signed_by(&signer_heavy, &key_heavy, hs);
                (light.hash().0 < heavy.hash().0).then_some((light, heavy))
            })
            .expect("a salt pair where the light branch sorts lower must exist");

        let store = MemAumStore::from_aums([
            genesis.clone(),
            add_heavy.clone(),
            light_child.clone(),
            heavy_child.clone(),
        ]);
        let ordered = store.linear_chain_from(gh).expect("walk");

        // genesis → AddKey → the HEAVY branch (resolved by the mid-chain-added key's weight).
        assert_eq!(
            ordered.len(),
            3,
            "genesis + AddKey + the chosen branch head"
        );
        assert_eq!(ordered[0].hash(), gh);
        assert_eq!(ordered[1].hash(), ah, "the AddKey is on the walked chain");
        assert_eq!(
            ordered[2].hash(),
            heavy_child.hash(),
            "the deep fork must resolve by the mid-chain-added key's weight (state was accumulated past genesis)"
        );
    }

    // ----- tsr-jo1: RotationDetails extraction (Go `NodeKeySignature.rotationDetails`) -----

    /// Build a verified rotation chain: a trusted key signs an inner `Direct` over `wrapping_pub`,
    /// then `rotations` successive `Rotation` layers each re-wrap, the outermost authorizing
    /// `node_key`. Returns `(authority, node_key, signed_cbor, wrapping_pub)`. Every layer's pivot is
    /// the same `wrapping` keypair (the simplest chain that still has `prev_node_keys` entries).
    #[cfg(test)]
    fn rotation_chain(
        rotations: usize,
        inner_kind: SigKind,
    ) -> (Authority, [u8; 32], Vec<u8>, Vec<u8>) {
        use ed25519_dalek::{Signer, SigningKey};

        let trusted = SigningKey::from_bytes(&[7u8; 32]);
        let trusted_pub = trusted.verifying_key().to_bytes().to_vec();
        let wrapping = SigningKey::from_bytes(&[9u8; 32]);
        let wrapping_pub = wrapping.verifying_key().to_bytes().to_vec();
        let node_key = [5u8; 32];

        let auth = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: alloc::vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted_pub.clone(),
                }],
            },
        );

        // Inner signature: the trusted key signs over `wrapping_pub`. A `Credential` inner is
        // exercised by `initial_sig_kind` tests; it still verifies (security is the two signatures,
        // not the kind).
        let mut inner = NodeKeySignature {
            sig_kind: inner_kind,
            pubkey: np(&wrapping.verifying_key().to_bytes()),
            key_id: trusted_pub.clone(),
            signature: Vec::new(),
            nested: None,
            wrapping_pubkey: wrapping_pub.clone(),
        };
        let inner_hash = inner.sig_hash();
        inner.signature = trusted.sign(&inner_hash).to_bytes().to_vec();

        // Successive Rotation layers, each wrapping the previous and signed by the wrapping key.
        let mut current = inner;
        for _ in 0..rotations {
            let mut outer = NodeKeySignature {
                sig_kind: SigKind::Rotation,
                pubkey: np(&node_key),
                key_id: Vec::new(),
                signature: Vec::new(),
                nested: Some(alloc::boxed::Box::new(current)),
                wrapping_pubkey: Vec::new(),
            };
            let h = outer.sig_hash();
            outer.signature = wrapping.sign(&h).to_bytes().to_vec();
            current = outer;
        }
        let cbor = current.to_cbor(true).to_vec();
        (auth, node_key, cbor, wrapping_pub)
    }

    /// A single-level rotation (Direct inner) yields `Some` details: one prior node key (the inner's
    /// `pubkey` = the wrapping pubkey), `initial_sig_kind == Direct`, and the initial wrapping pubkey.
    #[test]
    fn rotation_details_extracts_prev_node_keys() {
        let (auth, node_key, cbor, wrapping_pub) = rotation_chain(1, SigKind::Direct);
        let details = auth
            .node_key_authorized_with_details(&node_key, &cbor)
            .expect("must verify")
            .expect("rotation sig yields details");
        assert_eq!(details.prev_node_keys, alloc::vec![wrapping_pub.clone()]);
        assert_eq!(details.initial_sig_kind, SigKind::Direct);
        assert_eq!(details.initial_wrapping_pubkey, wrapping_pub);
    }

    /// A plain `Direct` signature (no rotation) yields `None` details (and still authorizes).
    #[test]
    fn rotation_details_none_for_direct() {
        use ed25519_dalek::{Signer, SigningKey};
        let trusted = SigningKey::from_bytes(&[7u8; 32]);
        let trusted_pub = trusted.verifying_key().to_bytes().to_vec();
        let node_key = [5u8; 32];
        let auth = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: alloc::vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted_pub.clone(),
                }],
            },
        );
        let mut direct = NodeKeySignature {
            sig_kind: SigKind::Direct,
            pubkey: np(&node_key),
            key_id: trusted_pub.clone(),
            signature: Vec::new(),
            nested: None,
            wrapping_pubkey: np(&node_key),
        };
        let h = direct.sig_hash();
        direct.signature = trusted.sign(&h).to_bytes().to_vec();
        let cbor = direct.to_cbor(true).to_vec();
        let details = auth
            .node_key_authorized_with_details(&node_key, &cbor)
            .expect("must verify");
        assert_eq!(details, None, "a Direct sig has no rotation details");
    }

    /// A multi-level rotation collects every nested pubkey in outer→inner order, and the innermost
    /// (Direct) signature determines `initial_sig_kind`. Here both rotation layers share the same
    /// wrapping pivot, so both prior-key entries equal the wrapping pubkey.
    #[test]
    fn rotation_details_multi_level_order() {
        let (auth, node_key, cbor, wrapping_pub) = rotation_chain(2, SigKind::Direct);
        let details = auth
            .node_key_authorized_with_details(&node_key, &cbor)
            .expect("must verify")
            .expect("rotation yields details");
        // Two rotation layers ⇒ two nested signatures walked (the inner Rotation's pubkey = node_key
        // pivot is its own; the innermost Direct's pubkey = wrapping_pub). Both nested `pubkey`s are
        // collected; the innermost is the Direct over `wrapping_pub`.
        assert_eq!(
            details.prev_node_keys.len(),
            2,
            "both nested layers contribute a prior key"
        );
        assert_eq!(details.initial_sig_kind, SigKind::Direct);
        assert_eq!(details.initial_wrapping_pubkey, wrapping_pub);
    }

    /// A `Credential`-rooted rotation chain reports `initial_sig_kind == Credential`, so the netmap
    /// rotation filter will exempt it from the clone-uniqueness rule (reusable-authkey carve-out).
    #[test]
    fn rotation_details_credential_root_kind() {
        let (auth, node_key, cbor, _wrapping_pub) = rotation_chain(1, SigKind::Credential);
        let details = auth
            .node_key_authorized_with_details(&node_key, &cbor)
            .expect("must verify")
            .expect("rotation yields details");
        assert_eq!(
            details.initial_sig_kind,
            SigKind::Credential,
            "a credential-rooted chain is reported so the uniqueness rule can exempt it"
        );
    }

    /// Fail-closed parity with Go `rotationDetails` (which errors when a nested pubkey fails
    /// `NodePublic.UnmarshalBinary`): a rotation chain whose nested signature carries a pubkey of the
    /// wrong length must be REJECTED, not admitted with a junk prior-key entry. The crafted case is a
    /// nested **Credential** layer — the verify path does not bind a credential's `pubkey` to a node
    /// key, so without this check a bad-length credential pubkey would slip through (fail-open).
    #[test]
    fn rotation_details_rejects_malformed_nested_pubkey() {
        use ed25519_dalek::{Signer, SigningKey};
        let trusted = SigningKey::from_bytes(&[7u8; 32]);
        let trusted_pub = trusted.verifying_key().to_bytes().to_vec();
        let wrapping = SigningKey::from_bytes(&[9u8; 32]);
        let wrapping_pub = wrapping.verifying_key().to_bytes().to_vec();
        let node_key = [5u8; 32];
        let auth = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: alloc::vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: trusted_pub.clone(),
                }],
            },
        );

        // Inner Credential with a deliberately MALFORMED pubkey: 3 bytes, the 32 key bytes without
        // Go's `np` prefix, and a wrong prefix. The credential is signed by the trusted key over the
        // wrapping pubkey; the verify path does not constrain its `pubkey`.
        for malformed in [
            alloc::vec![1u8, 2u8, 3u8],
            alloc::vec![0x11u8; 32],
            [&b"nq"[..], &[0x11u8; 32]].concat(),
            [&b"np"[..], &[0x11u8; 33]].concat(),
        ] {
            let mut inner = NodeKeySignature {
                sig_kind: SigKind::Credential,
                pubkey: malformed.clone(),
                key_id: trusted_pub.clone(),
                signature: Vec::new(),
                nested: None,
                wrapping_pubkey: wrapping_pub.clone(),
            };
            let inner_hash = inner.sig_hash();
            inner.signature = trusted.sign(&inner_hash).to_bytes().to_vec();

            let mut outer = NodeKeySignature {
                sig_kind: SigKind::Rotation,
                pubkey: np(&node_key),
                key_id: Vec::new(),
                signature: Vec::new(),
                nested: Some(alloc::boxed::Box::new(inner)),
                wrapping_pubkey: Vec::new(),
            };
            let outer_hash = outer.sig_hash();
            outer.signature = wrapping.sign(&outer_hash).to_bytes().to_vec();
            let cbor = outer.to_cbor(true).to_vec();

            // The signatures themselves verify, but details extraction rejects the malformed nested
            // pubkey fail-closed (Go drops the peer here).
            let err = auth
                .node_key_authorized_with_details(&node_key, &cbor)
                .unwrap_err();
            assert_eq!(
                err,
                TkaError::Decode("nested rotation pubkey is not a node key"),
                "{malformed:02x?}"
            );
            // And the bool authorize path rejects identically (no fail-open).
            assert!(auth.node_key_authorized(&node_key, &cbor).is_err());
        }
    }

    /// The verify verdict of `node_key_authorized` is byte-identical to the details path across the
    /// good rotation case and the bad (tampered) case — the refactor that made the former a wrapper
    /// of the latter must not change a single verdict.
    #[test]
    fn node_key_authorized_matches_details_path() {
        let (auth, node_key, cbor, _wp) = rotation_chain(1, SigKind::Direct);
        assert_eq!(
            auth.node_key_authorized(&node_key, &cbor).is_ok(),
            auth.node_key_authorized_with_details(&node_key, &cbor)
                .is_ok(),
        );
        // Tamper a byte of the CBOR so verification fails; both paths must reject identically.
        let mut bad = cbor.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert_eq!(
            auth.node_key_authorized(&node_key, &bad).is_err(),
            auth.node_key_authorized_with_details(&node_key, &bad)
                .is_err(),
        );
    }

    // ----- tka.ResignNKS (Go `tka/sig_test.go`) -----

    /// Sign `sig` with `key` over its signature hash, as Go's tests do (`ed25519.Sign`).
    fn signed(mut sig: NodeKeySignature, key: &ed25519_dalek::SigningKey) -> NodeKeySignature {
        use ed25519_dalek::Signer;
        sig.signature = key.sign(&sig.sig_hash()).to_bytes().to_vec();
        sig
    }

    /// Go `TestResignNKS`'s fixture with fixed keys: the trusted key (seed 1), the node's
    /// tailnet-lock key (seed 2), and the direct signature of the original node key `node(0x30)`,
    /// whose wrapping key is the tailnet-lock key. `node` gives a node key in the form signatures
    /// carry it.
    fn resign_fixture(
        node: fn(u8) -> Vec<u8>,
    ) -> (Key, ed25519_dalek::SigningKey, NodeKeySignature) {
        let auth = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]);
        let tl = ed25519_dalek::SigningKey::from_bytes(&[2u8; 32]);
        let auth_key = Key {
            kind: KeyKind::Ed25519,
            votes: 2,
            public: auth.verifying_key().to_bytes().to_vec(),
        };
        let direct = signed(
            NodeKeySignature {
                sig_kind: SigKind::Direct,
                pubkey: node(0x30),
                key_id: auth_key.public.clone(),
                signature: Vec::new(),
                nested: None,
                wrapping_pubkey: tl.verifying_key().to_bytes().to_vec(),
            },
            &auth,
        );
        (auth_key, tl, direct)
    }

    /// Go `mkSig`: `direct` wrapped in one rotation per id, over `node(0x40 + id)`.
    fn resign_chain(
        direct: &NodeKeySignature,
        tl: &ed25519_dalek::SigningKey,
        node: fn(u8) -> Vec<u8>,
        ids: core::ops::Range<u8>,
    ) -> Vec<u8> {
        ids.fold(direct.clone(), |sig, i| {
            sign_rotation_wrap(&node(0x40 + i), Some(sig), tl)
        })
        .serialize()
    }

    /// The number of signatures in a chain (Go `sigChainLength`).
    fn sig_chain_length(sig: &NodeKeySignature) -> usize {
        1 + sig.nested.as_deref().map_or(0, sig_chain_length)
    }

    /// A node key `[b; 32]` in Go's binary form, as signatures name it (`NodePublic.MarshalBinary`).
    fn np_of(b: u8) -> Vec<u8> {
        np(&[b; 32])
    }

    /// Go `TestResignNKS`, case for case: the re-signed chain verifies for the new key, names the
    /// expected previous keys (the 32 key bytes, as Go's `[]key.NodePublic`), and a 16-key chain is
    /// trimmed to 15. Node keys in signatures are in Go's binary form (`np` and the key), as Go's
    /// test marshals them.
    #[test]
    fn resign_nks_go_cases() {
        let raw = |b: u8| alloc::vec![b; 32];
        let (auth_key, tl, direct) = resign_fixture(np_of);
        let cases = [
            ("first-rotation", direct.serialize(), alloc::vec![0x30]),
            (
                "second-rotation",
                resign_chain(&direct, &tl, np_of, 0..1),
                alloc::vec![0x40, 0x30],
            ),
            (
                "truncate-chain",
                resign_chain(&direct, &tl, np_of, 0..15),
                (0x41..=0x4e).rev().chain([0x30]).collect(),
            ),
        ];
        for (name, old, want_prev) in cases {
            let new_node = [0x90; 32];
            let got = resign_nks(&tl, &new_node, &old).unwrap();
            let got = decode_node_key_signature(&got).unwrap();
            got.verify_signature(&np(&new_node), &auth_key)
                .unwrap_or_else(|e| panic!("{name}: verify: {e}"));
            let details = got.rotation_details().unwrap().unwrap();
            let want: Vec<Vec<u8>> = want_prev.into_iter().map(raw).collect();
            assert_eq!(sig_chain_length(&got), want.len() + 1, "{name}");
            assert_eq!(details.prev_node_keys, want, "{name}");
        }
    }

    /// `ResignNKS` returns the old signature unchanged when it already certifies the node key (Go's
    /// early return, which `TestResignNKS` does not reach).
    #[test]
    fn resign_nks_same_key_returns_old_signature() {
        let (_, tl, direct) = resign_fixture(np_of);
        let old = resign_chain(&direct, &tl, np_of, 0..1);
        assert_eq!(resign_nks(&tl, &[0x40; 32], &old).unwrap(), old);
        assert!(matches!(
            resign_nks(&tl, &[0x40; 32], &old[..old.len() - 1]),
            Err(TkaError::Decode(_))
        ));
    }

    /// Byte parity with Go's `tka.ResignNKS` (`ts_tka/tests/data/tka_resign_nks_golden.json`, from
    /// `tests/vectors/gen/tka_resign`): the same fixture, with node keys in Go's binary form (`np`
    /// and the 32 bytes), gives the same old signature and the same re-signed bytes, and this crate's
    /// decoder accepts the result exactly when Go's does. Go's does not accept the two chains of 15
    /// keys that hold a signature naming no key (a credential at the bottom, or a rotation with an
    /// empty pubkey): they are not trimmed, and their re-signed form is 17 maps deep.
    #[test]
    fn resign_nks_matches_go_golden() {
        let golden: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../tests/data/tka_resign_nks_golden.json")).unwrap();
        let np = |b: u8| [&b"np"[..], &[b; 32]].concat();
        let (_, tl, direct) = resign_fixture(np);
        let auth = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]);
        let credential = signed(
            NodeKeySignature {
                sig_kind: SigKind::Credential,
                pubkey: Vec::new(),
                key_id: auth.verifying_key().to_bytes().to_vec(),
                signature: Vec::new(),
                nested: None,
                wrapping_pubkey: tl.verifying_key().to_bytes().to_vec(),
            },
            &auth,
        );
        // "empty-pubkey-15-keys": Go `mkSig(seq(15)...)` with no pubkey on rotation 7.
        let empty_pubkey = (0..15u8)
            .fold(direct.clone(), |sig, i| {
                let pubkey = if i == 7 { Vec::new() } else { np(0x40 + i) };
                sign_rotation_wrap(&pubkey, Some(sig), &tl)
            })
            .serialize();
        // "repeated": 32 successive re-signs from the direct signature, step j to `np(0xc0 + j)`.
        let repeated = (0..32u8).fold(direct.serialize(), |sig, j| {
            resign_nks(&tl, &[0xc0 + j; 32], &sig).unwrap()
        });
        let cases = [
            ("first-rotation", direct.serialize(), 0x90, None),
            (
                "second-rotation",
                resign_chain(&direct, &tl, np, 0..1),
                0x90,
                None,
            ),
            (
                "no-trim-at-15-keys",
                resign_chain(&direct, &tl, np, 0..14),
                0x90,
                None,
            ),
            (
                "truncate-chain",
                resign_chain(&direct, &tl, np, 0..15),
                0x90,
                None,
            ),
            ("same-key", resign_chain(&direct, &tl, np, 0..1), 0x40, None),
            (
                "credential-root-15-keys",
                resign_chain(&credential, &tl, np, 0..15),
                0x90,
                None,
            ),
            ("empty-pubkey-15-keys", empty_pubkey, 0x90, None),
            ("repeated", direct.serialize(), 0xc0 + 31, Some(repeated)),
        ];
        assert_eq!(golden.len(), cases.len());
        for ((name, old, new_key, out), want) in cases.into_iter().zip(&golden) {
            let field = |k: &str| want[k].as_str().unwrap();
            assert_eq!(field("desc"), name);
            assert_eq!(
                hex(&blake2s_256(&old)),
                field("old_blake2s_hex"),
                "{name}: old"
            );
            assert_eq!(
                hex(&np(new_key)),
                field("new_node_key_hex"),
                "{name}: new key"
            );
            let want_out = unhex(field("out_hex"));
            assert_eq!(
                hex(&blake2s_256(&want_out)),
                field("out_blake2s_hex"),
                "{name}"
            );
            assert_eq!(
                want_out.len() as u64,
                want["out_len"].as_u64().unwrap(),
                "{name}"
            );

            let out = out.unwrap_or_else(|| resign_nks(&tl, &[new_key; 32], &old).unwrap());
            assert!(out == want_out, "{name}: re-signed bytes differ from Go's");
            assert_eq!(
                decode_node_key_signature(&out).is_ok(),
                want["out_go_decodes"].as_bool().unwrap(),
                "{name}: decodes"
            );
        }
    }

    /// Go `TestNodeKeySignatureRotationDetails`, case for case: each signature verifies for its node
    /// key, and the details name the previous keys and the initial signature's kind and wrapping key.
    /// Signatures name node keys in Go's binary form (`np` and the key, as Go's test marshals them);
    /// the details hold the 32 key bytes, outermost first, as Go's `[]key.NodePublic`.
    #[test]
    fn node_key_signature_rotation_details_go_cases() {
        let k_priv = ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]);
        let pubk = k_priv.verifying_key().to_bytes().to_vec();
        let k = Key {
            kind: KeyKind::Ed25519,
            votes: 2,
            public: pubk.clone(),
        };
        let c_priv = ed25519_dalek::SigningKey::from_bytes(&[2u8; 32]);
        let c_pub = c_priv.verifying_key().to_bytes().to_vec();
        let (n1, n2, n3) = (np_of(0x11), np_of(0x12), np_of(0x13));
        fn sig(
            sig_kind: SigKind,
            pubkey: &[u8],
            key_id: &[u8],
            wrapping: &[u8],
            nested: Option<NodeKeySignature>,
        ) -> NodeKeySignature {
            NodeKeySignature {
                sig_kind,
                pubkey: pubkey.to_vec(),
                key_id: key_id.to_vec(),
                signature: Vec::new(),
                nested: nested.map(alloc::boxed::Box::new),
                wrapping_pubkey: wrapping.to_vec(),
            }
        }
        let initial = signed(sig(SigKind::Direct, &n1, &pubk, &c_pub, None), &k_priv);
        let rotation = signed(
            sig(SigKind::Rotation, &n2, &[], &[], Some(initial.clone())),
            &c_priv,
        );
        let credential = signed(sig(SigKind::Credential, &[], &pubk, &c_pub, None), &k_priv);
        let details = |prev: &[&Vec<u8>], kind| RotationDetails {
            prev_node_keys: prev.iter().map(|p| p[2..].to_vec()).collect(),
            initial_sig_kind: kind,
            initial_wrapping_pubkey: c_pub.clone(),
        };
        let cases = [
            (
                "SigDirect",
                &n1,
                signed(sig(SigKind::Direct, &n1, &pubk, &[], None), &k_priv),
                None,
            ),
            (
                "SigWrappedCredential",
                &n1,
                signed(
                    sig(SigKind::Rotation, &n1, &[], &[], Some(credential)),
                    &c_priv,
                ),
                Some(details(&[], SigKind::Credential)),
            ),
            (
                "SigRotation",
                &n2,
                rotation.clone(),
                Some(details(&[&n1], SigKind::Direct)),
            ),
            (
                "SigRotationNestedTwice",
                &n3,
                signed(
                    sig(SigKind::Rotation, &n3, &[], &[], Some(rotation)),
                    &c_priv,
                ),
                Some(details(&[&n2, &n1], SigKind::Direct)),
            ),
        ];
        for (name, node_key, s, want) in cases {
            s.verify_signature(node_key, &k)
                .unwrap_or_else(|e| panic!("{name}: verify: {e}"));
            assert_eq!(s.rotation_details().unwrap(), want, "{name}");
        }
    }

    // ----- The bounded signature decoder against hostile input -----

    /// A signature from a map poll is attacker-controlled, so its decoder checks each value's shape
    /// at its head: a collection where a signature has none is refused before a single element of
    /// it is decoded. Each blob below claims more elements than it holds, which a decoder that
    /// materialized the collection first would report instead.
    #[test]
    fn signature_shape_is_checked_before_a_collection_is_decoded() {
        let cases: [(&[u8], &str); 6] = [
            // array(1_048_576), no elements.
            (
                &[0x9a, 0x00, 0x10, 0x00, 0x00],
                "signature is not an int-keyed map",
            ),
            // map(1_048_576), no pairs: read pair by pair, so the first is found missing.
            (&[0xba, 0x00, 0x10, 0x00, 0x00], "empty CBOR"),
            // { "a": … }: a text-keyed map.
            (
                &[0xa1, 0x61, 0x61, 0x00],
                "signature is not an int-keyed map",
            ),
            // { 2: array(4096) holding one element }.
            (
                &[0xa1, 0x02, 0x99, 0x10, 0x00, 0x00],
                "expected byte string",
            ),
            // { 5: array(4096) holding one element }: the nested signature is not a map.
            (
                &[0xa1, 0x05, 0x99, 0x10, 0x00, 0x00],
                "signature is not an int-keyed map",
            ),
            // { 7: array(4096) holding one element }: no seventh field.
            (
                &[0xa1, 0x07, 0x99, 0x10, 0x00, 0x00],
                "unknown signature field",
            ),
        ];
        for (blob, want) in cases {
            assert_eq!(
                decode_node_key_signature(blob),
                Err(TkaError::Decode(want)),
                "{blob:02x?}"
            );
        }
    }

    /// A valid `Direct` signature by the trusted key for node key `[7; 32]`, the authority that
    /// trusts that key, and the signature's bytes.
    fn trusted_direct() -> (Authority, Vec<u8>) {
        let signer = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        let auth = Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: alloc::vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: signer.verifying_key().to_bytes().to_vec(),
                }],
            },
        );
        let sig = NodeKeySignature::sign_direct(&[7; 32], &signer).serialize();
        assert_eq!(auth.node_key_authorized(&[7; 32], &sig), Ok(()));
        (auth, sig)
    }

    /// Hostile CBOR in place of a node-key signature (Go `cborDecOpts`, `tka/tka.go:22-32`): each
    /// fails the check through the public API with a decode error, never a panic and never an
    /// authorization. The valid signature it is built from authorizes, so each failure is the
    /// mutation's own.
    #[test]
    fn a_hostile_signature_fails_the_check() {
        let (auth, valid) = trusted_direct();
        let with = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut blob = valid.clone();
            f(&mut blob);
            blob
        };
        let cases: [(&str, Vec<u8>, &str); 17] = [
            ("empty", Vec::new(), "empty CBOR"),
            (
                "a trailing byte",
                with(&|b| b.push(0x00)),
                "trailing bytes after signature",
            ),
            (
                "a second signature after the first",
                with(&|b| b.extend(valid.clone())),
                "trailing bytes after signature",
            ),
            (
                "truncated by one byte",
                with(&|b| {
                    b.pop();
                }),
                "byte string truncated",
            ),
            (
                "an indefinite-length map",
                alloc::vec![0xbf, 0x01, 0x01, 0xff],
                "indefinite/reserved CBOR length",
            ),
            (
                "an indefinite-length byte string",
                alloc::vec![0xa2, 0x01, 0x01, 0x02, 0x5f, 0x41, 0x00, 0xff],
                "indefinite/reserved CBOR length",
            ),
            (
                "a tagged signature",
                [&[0xc0][..], &valid].concat(),
                "signature is not an int-keyed map",
            ),
            (
                "a tagged byte string",
                alloc::vec![0xa2, 0x01, 0x01, 0x02, 0xc2, 0x41, 0x00],
                "expected byte string",
            ),
            (
                "a byte string claiming 2^64-1 bytes",
                alloc::vec![
                    0xa2, 0x01, 0x01, 0x02, 0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                ],
                "byte string truncated",
            ),
            (
                // 2^32 + 1: its low 32 bits, 1, fit the byte that follows.
                "a byte string claiming 2^32+1 bytes",
                alloc::vec![
                    0xa2, 0x01, 0x01, 0x02, 0x5b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
                    0x00,
                ],
                "byte string truncated",
            ),
            (
                "a negative key",
                alloc::vec![0xa1, 0x20, 0x01],
                "signature is not an int-keyed map",
            ),
            (
                "a duplicate key",
                alloc::vec![0xa2, 0x01, 0x01, 0x01, 0x01],
                "duplicate map key",
            ),
            (
                "a float kind",
                alloc::vec![0xa1, 0x01, 0xf9, 0x3c, 0x00],
                "sig kind not uint",
            ),
            (
                "an unknown kind",
                alloc::vec![0xa1, 0x01, 0x09],
                "unknown sig kind",
            ),
            ("no kind", alloc::vec![0xa0], "signature missing kind"),
            (
                "a nested value that is not a signature",
                alloc::vec![0xa2, 0x01, 0x02, 0x05, 0x41, 0x00],
                "signature is not an int-keyed map",
            ),
            (
                "a map claiming 2^32 pairs",
                alloc::vec![0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x01, 0x01],
                "empty CBOR",
            ),
        ];
        for (name, blob, want) in cases {
            assert_eq!(
                auth.node_key_authorized_with_details(&[7; 32], &blob),
                Err(TkaError::Decode(want)),
                "{name}"
            );
        }
    }

    /// A head that is not in shortest form is read as it was before this decoder (the shared
    /// head reader accepts it), and the signature hash is taken over the canonical re-encoding,
    /// so the same signature still authorizes.
    #[test]
    fn a_non_shortest_head_decodes_to_the_same_signature() {
        let (auth, valid) = trusted_direct();
        assert_eq!(valid[0], 0xa4, "a Direct signature is map(4)");
        // map(4) written with a one-byte argument: 0xb8 0x04.
        let long_head = [&[0xb8, 0x04][..], &valid[1..]].concat();
        assert_eq!(
            decode_node_key_signature(&long_head),
            decode_node_key_signature(&valid)
        );
        assert_eq!(auth.node_key_authorized(&[7; 32], &long_head), Ok(()));
    }

    /// Go's `verifySignature` parses a rotation's nested node key (`nestedPub.UnmarshalBinary`,
    /// `tka/sig.go:281-285`) before it recurses, so a nested `Direct` whose key is empty, raw or
    /// otherwise not `np` and 32 bytes fails even when every signature in the chain is valid. An
    /// empty key is the case nothing later catches: the rotation details skip an empty key, as
    /// Go's `rotationDetails` does.
    #[test]
    fn a_nested_key_not_in_binary_form_fails_the_check() {
        let (priv_key, k) = go_testing_key(1);
        let (r_priv, _) = go_testing_key(2);
        let r_pub = r_priv.verifying_key().to_bytes().to_vec();
        let auth = go_authority(&k);
        for nested_key in [
            Vec::new(),
            alloc::vec![1u8; 32],
            [&b"nq"[..], &[1u8; 32]].concat(),
            [&b"nP"[..], &[1u8; 32]].concat(),
            [&b"np"[..], &[1u8; 31]].concat(),
            [&b"np"[..], &[1u8; 33]].concat(),
        ] {
            let nested = go_signed(
                NodeKeySignature {
                    sig_kind: SigKind::Direct,
                    pubkey: nested_key.clone(),
                    key_id: k.id().to_vec(),
                    signature: Vec::new(),
                    nested: None,
                    wrapping_pubkey: r_pub.clone(),
                },
                &priv_key,
            );
            assert_eq!(nested.verify_signature(&nested_key, &k), Ok(()));
            let sig = go_rotation(go_node_key(2), nested, &r_priv);
            assert_eq!(
                auth.node_key_authorized_with_details(&[2; 32], &sig.serialize()),
                Err(TkaError::Decode("nested pubkey is not a node key")),
                "{nested_key:02x?}"
            );
        }
    }

    // ----- Go `tka/sig_test.go` (v1.106.0), case for case -----

    /// Go `testingKey25519(t, seed)` with `Key{Kind: Key25519, Votes: 2}`: a signing key and the
    /// lock key it is.
    fn go_testing_key(seed: u8) -> (ed25519_dalek::SigningKey, Key) {
        let signer = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let key = Key {
            kind: KeyKind::Ed25519,
            votes: 2,
            public: signer.verifying_key().to_bytes().to_vec(),
        };
        (signer, key)
    }

    /// Go `key.NewNode().Public().MarshalBinary()`, from a fixed seed: `np` and the 32 key bytes.
    fn go_node_key(seed: u8) -> Vec<u8> {
        np(&[seed; 32])
    }

    /// `sig` with its `Signature` made by `signer` over its `SigHash` (Go
    /// `sig.Signature = ed25519.Sign(priv, sigHash[:])`).
    fn go_signed(
        mut sig: NodeKeySignature,
        signer: &ed25519_dalek::SigningKey,
    ) -> NodeKeySignature {
        use ed25519_dalek::Signer;
        sig.signature = signer.sign(&sig.sig_hash()).to_bytes().to_vec();
        sig
    }

    /// Go `NodeKeySignature{SigKind: SigRotation, Pubkey: node_key, Nested: &nested}`, signed.
    fn go_rotation(
        node_key: Vec<u8>,
        nested: NodeKeySignature,
        signer: &ed25519_dalek::SigningKey,
    ) -> NodeKeySignature {
        go_signed(
            NodeKeySignature {
                sig_kind: SigKind::Rotation,
                pubkey: node_key,
                key_id: Vec::new(),
                signature: Vec::new(),
                nested: Some(alloc::boxed::Box::new(nested)),
                wrapping_pubkey: Vec::new(),
            },
            signer,
        )
    }

    /// Go `copy(sig.Signature, []byte{1, 2, 3, 4})`.
    fn go_corrupted(mut sig: NodeKeySignature) -> NodeKeySignature {
        sig.signature[..4].copy_from_slice(&[1, 2, 3, 4]);
        sig
    }

    /// An authority trusting `k` alone.
    fn go_authority(k: &Key) -> Authority {
        Authority::from_state(
            AumHash([0; 32]),
            State {
                keys: alloc::vec![k.clone()],
            },
        )
    }

    /// Go `TestSigDirect`.
    #[test]
    fn go_sig_direct() {
        let node = go_node_key(1);
        let (priv_key, mut k) = go_testing_key(1);
        let unsigned = NodeKeySignature {
            sig_kind: SigKind::Direct,
            pubkey: node.clone(),
            key_id: k.id().to_vec(),
            signature: Vec::new(),
            nested: None,
            wrapping_pubkey: Vec::new(),
        };
        let sig_hash = unsigned.sig_hash();
        let sig = go_signed(unsigned, &priv_key);
        assert_eq!(sig.sig_hash(), sig_hash, "sigHash changed after signing");

        assert_eq!(sig.verify_signature(&node, &k), Ok(()));
        assert_eq!(
            go_authority(&k).node_key_authorized(&[1; 32], &sig.serialize()),
            Ok(())
        );
        assert_eq!(
            sig.verify_signature(&go_node_key(2), &k),
            Err(TkaError::NodeKeyMismatch),
            "a different node key"
        );
        assert_eq!(
            go_authority(&k).node_key_authorized(&[2; 32], &sig.serialize()),
            Err(TkaError::NodeKeyMismatch),
            "a different node key, through the authority"
        );
        k.public[..4].copy_from_slice(&[1, 2, 3, 4]);
        assert!(
            sig.verify_signature(&node, &k).is_err(),
            "the wrong verification key"
        );
    }

    /// Go `TestSigNested`. Where Go corrupts the inner signature in place, the outer is signed
    /// again over the corrupted inner here, so the failure is the inner signature's own.
    #[test]
    fn go_sig_nested() {
        let (priv_key, k) = go_testing_key(1);
        let (r_priv, _) = go_testing_key(2);
        let r_pub = r_priv.verifying_key().to_bytes().to_vec();
        let old_node = go_node_key(1);
        let node = go_node_key(2);

        let nested_sig = go_signed(
            NodeKeySignature {
                sig_kind: SigKind::Direct,
                pubkey: old_node.clone(),
                key_id: k.id().to_vec(),
                signature: Vec::new(),
                nested: None,
                wrapping_pubkey: r_pub,
            },
            &priv_key,
        );
        assert_eq!(nested_sig.verify_signature(&old_node, &k), Ok(()));
        assert_eq!(sig_chain_length(&nested_sig), 1);

        let sig = go_rotation(node.clone(), nested_sig.clone(), &r_priv);
        assert_eq!(sig.verify_signature(&node, &k), Ok(()));
        assert_eq!(sig_chain_length(&sig), 2);
        assert_eq!(
            go_authority(&k).node_key_authorized(&[2; 32], &sig.serialize()),
            Ok(())
        );

        let k_bad = Key {
            kind: KeyKind::Ed25519,
            votes: 2,
            public: alloc::vec![1, 2, 3, 4],
        };
        assert!(
            sig.verify_signature(&node, &k_bad).is_err(),
            "the wrong verification key"
        );

        let bad_inner = go_rotation(node.clone(), go_corrupted(nested_sig.clone()), &r_priv);
        assert_eq!(
            bad_inner.verify_signature(&node, &k),
            Err(TkaError::BadSignature),
            "a bad inner signature"
        );

        assert_eq!(
            go_corrupted(sig.clone()).verify_signature(&node, &k),
            Err(TkaError::BadSignature),
            "a bad outer signature"
        );

        let wrong_signer = go_rotation(node.clone(), nested_sig, &priv_key);
        assert_eq!(
            wrong_signer.verify_signature(&node, &k),
            Err(TkaError::BadSignature),
            "an outer signature by a key other than the WrappingPubkey"
        );
    }

    /// Go `TestSigNested_DeepNesting`: a `Direct` and 15 rotations, Go's `MaxNestedLevels` of 16
    /// maps, authorize the last node key through the public API; one more level does not decode.
    /// A corrupt inner or intermediate signature fails (the layers above it are signed again
    /// over it, so the failure is that signature's own).
    #[test]
    fn go_sig_nested_deep_nesting() {
        let (priv_key, k) = go_testing_key(1);
        let (r_priv, _) = go_testing_key(2);
        let r_pub = r_priv.verifying_key().to_bytes().to_vec();
        let old_node = go_node_key(1);
        let nested_sig = go_signed(
            NodeKeySignature {
                sig_kind: SigKind::Direct,
                pubkey: old_node.clone(),
                key_id: k.id().to_vec(),
                signature: Vec::new(),
                nested: None,
                wrapping_pubkey: r_pub,
            },
            &priv_key,
        );
        assert_eq!(nested_sig.verify_signature(&old_node, &k), Ok(()));

        // Rotation layer `i` (1-based) names node key `i + 1`; `corrupt` is the layer, counted
        // from the innermost `Direct` (0), whose signature is corrupted.
        let chain = |layers: u8, corrupt: Option<u8>| {
            let mut outer = nested_sig.clone();
            if corrupt == Some(0) {
                outer = go_corrupted(outer);
            }
            for layer in 1..=layers {
                outer = go_rotation(go_node_key(layer + 1), outer, &r_priv);
                if corrupt == Some(layer) {
                    outer = go_corrupted(outer);
                }
            }
            outer
        };
        let last_node_key = go_node_key(16);

        let outer = chain(15, None);
        assert_eq!(outer.verify_signature(&last_node_key, &k), Ok(()));
        let auth = go_authority(&k);
        let details = auth
            .node_key_authorized_with_details(&[16; 32], &outer.serialize())
            .expect("16 levels authorize")
            .expect("a rotation has details");
        let prev: Vec<Vec<u8>> = (1..=15u8).rev().map(|seed| [seed; 32].to_vec()).collect();
        assert_eq!(
            details.prev_node_keys, prev,
            "the prior node keys, outermost first"
        );

        let too_deep = chain(16, None);
        assert_eq!(
            auth.node_key_authorized(&[17; 32], &too_deep.serialize()),
            Err(TkaError::Decode("CBOR nesting too deep")),
            "17 levels is past Go's MaxNestedLevels"
        );

        assert_eq!(
            chain(15, Some(0)).verify_signature(&last_node_key, &k),
            Err(TkaError::BadSignature),
            "a bad inner signature"
        );
        // Go's `outer.Nested.Nested`: two layers in from the outermost.
        assert_eq!(
            chain(15, Some(13)).verify_signature(&last_node_key, &k),
            Err(TkaError::BadSignature),
            "a bad intermediate signature"
        );
    }

    /// Go `TestSigCredential`. Where Go corrupts the inner signature in place, the outer is signed
    /// again over the corrupted inner here, so the failure is the inner signature's own.
    #[test]
    fn go_sig_credential() {
        let (priv_key, k) = go_testing_key(1);
        let (c_priv, _) = go_testing_key(2);
        let c_pub = c_priv.verifying_key().to_bytes().to_vec();
        let node = go_node_key(1);

        let nested_sig = go_signed(
            NodeKeySignature {
                sig_kind: SigKind::Credential,
                pubkey: Vec::new(),
                key_id: k.id().to_vec(),
                signature: Vec::new(),
                nested: None,
                wrapping_pubkey: c_pub,
            },
            &priv_key,
        );
        let sig = go_rotation(node.clone(), nested_sig.clone(), &c_priv);
        assert_eq!(sig.verify_signature(&node, &k), Ok(()));

        let k_bad = Key {
            kind: KeyKind::Ed25519,
            votes: 2,
            public: alloc::vec![1, 2, 3, 4],
        };
        assert!(
            sig.verify_signature(&node, &k_bad).is_err(),
            "the wrong verification key"
        );

        let auth = go_authority(&k);
        assert_eq!(
            auth.node_key_authorized(&[1; 32], &nested_sig.serialize()),
            Err(TkaError::CredentialCannotAuthorize),
            "a SigCredential alone"
        );
        assert_eq!(auth.node_key_authorized(&[1; 32], &sig.serialize()), Ok(()));

        let bad_inner = go_rotation(node.clone(), go_corrupted(nested_sig.clone()), &c_priv);
        assert_eq!(
            bad_inner.verify_signature(&node, &k),
            Err(TkaError::BadSignature),
            "a bad inner signature"
        );
        assert_eq!(
            go_corrupted(sig.clone()).verify_signature(&node, &k),
            Err(TkaError::BadSignature),
            "a bad outer signature"
        );
        assert_eq!(
            sig.verify_signature(&go_node_key(2), &k),
            Err(TkaError::NodeKeyMismatch),
            "a different node key"
        );
        let wrong_signer = go_rotation(node.clone(), nested_sig, &priv_key);
        assert_eq!(
            wrong_signer.verify_signature(&node, &k),
            Err(TkaError::BadSignature),
            "an outer signature by a key other than the WrappingPubkey"
        );
    }

    /// Go `TestSigSerializeUnserialize`: a `Direct` holding a nested `Direct`, which no verify
    /// accepts, still decodes to the signature that was encoded.
    #[test]
    fn go_sig_serialize_unserialize() {
        let node_key_pub = alloc::vec![1, 2, 3, 4];
        let (priv_key, k) = go_testing_key(1);
        let sig = go_signed(
            NodeKeySignature {
                sig_kind: SigKind::Direct,
                pubkey: node_key_pub.clone(),
                key_id: k.id().to_vec(),
                signature: Vec::new(),
                nested: Some(alloc::boxed::Box::new(NodeKeySignature {
                    sig_kind: SigKind::Direct,
                    pubkey: node_key_pub,
                    key_id: k.id().to_vec(),
                    signature: Vec::new(),
                    nested: None,
                    wrapping_pubkey: Vec::new(),
                })),
                wrapping_pubkey: Vec::new(),
            },
            &priv_key,
        );
        assert_eq!(decode_node_key_signature(&sig.serialize()), Ok(sig));
    }

    // ---- Wave 6 Go-parity regressions (tka/aum.go, tka/state.go, tka/tka.go, v1.106.0) ----------

    /// A genesis checkpoint trusting `seeds` (one vote each), signed by the first, with the given
    /// StateIDs and one disablement value.
    fn signed_checkpoint_genesis(seeds: &[u8], state_id1: u64) -> Aum {
        let mut g = Aum {
            message_kind: AumKind::Checkpoint,
            prev_aum_hash: None,
            key: None,
            key_id: Vec::new(),
            state: Some(AumState {
                last_aum_hash: None,
                disablement_values: Some(alloc::vec![alloc::vec![0x11; 32]]),
                keys: Some(seeds.iter().map(|&s| test_aum_key(s, 1)).collect()),
                state_id1,
                state_id2: 0,
            }),
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        sign_aum(&mut g, &seeds[..1]);
        g
    }

    /// Go decodes any `uint8` AUM kind and treats one it does not know as a signed no-op
    /// (`tka/aum.go:117-124`, `:216-223`; `tka/state.go:243-253`): the chain goes on past it. A
    /// decoder that refused it would stop every later AUM from applying, a revocation included, so
    /// the removed key would stay trusted on this node only.
    #[test]
    fn a_future_aum_kind_is_a_signed_no_op_and_the_chain_goes_on() {
        let genesis = signed_checkpoint_genesis(&[1, 2], 0);
        // A NoOp child, re-labelled on the wire as kind 6, which no released Tailscale defines.
        let noop = child(&genesis, AumKind::NoOp, None, Vec::new());
        let mut wire = noop.serialize();
        assert_eq!(&wire[..3], &[0xa2, 0x01, 0x03], "kind is the third byte");
        wire[2] = 0x06;
        let mut future = Aum::from_cbor(&wire).expect("Go decodes every uint8 kind");
        assert_eq!(future.serialize(), wire, "an unknown kind keeps its hash");
        // The usual fields are included in the hash, even when the kind has no effect on state
        // (Go tka/aum.go:159-180,213-224 and tka/state.go:243-253).
        future.key = Some(test_aum_key(3, 1));
        sign_aum(&mut future, &[1]);
        let decoded = Aum::from_cbor(&future.serialize()).expect("signed future kind");
        assert_eq!(decoded.hash(), future.hash());
        let before = VerifiedAumChain::verify(core::slice::from_ref(&genesis)).expect("genesis");
        let after = VerifiedAumChain::verify(&[genesis.clone(), decoded]).expect("future kind");
        assert_eq!(after.head, future.hash());
        assert_eq!(after.state.keys, before.state.keys);
        assert_eq!(after.state.state_id, before.state.state_id);
        assert_eq!(
            after.state.disablement_values,
            before.state.disablement_values
        );

        // The revocation after it applies.
        let mut remove = child(&future, AumKind::RemoveKey, None, test_aum_key(2, 1).public);
        sign_aum(&mut remove, &[1]);
        let chain = [genesis, future.clone(), remove.clone()];
        let authority = Authority::from_verified_chain(
            VerifiedAumChain::verify(&chain).expect("a signed future kind verifies"),
        );
        assert_eq!(authority.head(), remove.hash());
        assert!(authority.key_trusted(&test_aum_key(1, 1).public));
        assert!(
            !authority.key_trusted(&test_aum_key(2, 1).public),
            "the revocation after the unknown kind applied"
        );

        // A kind above 255 does not fit Go's `uint8` either.
        assert!(Aum::from_cbor(&[0xa2, 0x01, 0x19, 0x01, 0x00, 0x02, 0xf6]).is_err());
    }

    /// `tailscale lock log` names an unknown kind as Go's `AUMKind.String()` default does.
    #[test]
    fn an_unknown_aum_kind_reads_as_go_names_it() {
        assert_eq!(AumKind::from_u8(5), Some(AumKind::Checkpoint));
        assert_eq!(AumKind::from_u8(6), None);
        assert_eq!(AumKind::from(6).as_str(), "AUM?<6>");
        assert_eq!(AumKind::from(255).as_str(), "AUM?<255>");
        for n in 0..=u8::MAX {
            assert_eq!(AumKind::from(n).to_u8(), n);
        }
    }

    /// Every validated kind has a unique wire representation (Go tka/aum.go:69-94).
    #[test]
    fn unknown_is_reserved_for_future_wire_values() {
        let mut aum = signed_checkpoint_genesis(&[1], 0);
        for n in 0..=5 {
            aum.message_kind = AumKind::Unknown(n);
            assert!(aum.static_validate().is_err(), "known wire kind {n}");
        }
    }

    /// Go's AUM decoder allows at most 4096 array elements and 1024 map pairs
    /// (`cborDecOpts`, `tka/tka.go:23-32`). Copies of one valid signature verify one by one, so
    /// without the limit an AUM a Go node cannot even decode would verify and advance this node's
    /// chain alone.
    #[test]
    fn aum_arrays_and_maps_beyond_go_decoder_limits_are_refused() {
        let genesis = signed_checkpoint_genesis(&[1], 0);
        let mut update = child(&genesis, AumKind::NoOp, None, Vec::new());
        sign_aum(&mut update, &[1]);
        let one = update.signatures[0].clone();

        update.signatures = alloc::vec![one.clone(); 4096];
        let at_limit = Aum::from_cbor(&update.serialize()).expect("4096 elements is Go's maximum");
        assert!(VerifiedAumChain::verify(&[genesis.clone(), at_limit]).is_ok());

        update.signatures.push(one);
        assert_eq!(
            Aum::from_cbor(&update.serialize()),
            Err(TkaError::Decode("CBOR array has too many elements")),
            "Go: exceeded max number of elements 4096 for CBOR array"
        );

        // A map of 1025 pairs (an UpdateKey's `Meta`) is refused before its contents are read.
        let mut meta = child(
            &genesis,
            AumKind::UpdateKey,
            None,
            test_aum_key(1, 1).public,
        );
        meta.meta = (0..1025u32)
            .map(|i| (alloc::format!("{i:04}"), String::new()))
            .collect();
        assert_eq!(
            Aum::from_cbor(&meta.serialize()),
            Err(TkaError::Decode("CBOR map has too many pairs"))
        );
        meta.meta.truncate(1024);
        assert!(Aum::from_cbor(&meta.serialize()).is_ok());
    }

    /// Go `Bootstrap` accepts "the returned genesis AUM from Create(), or a later checkpoint AUM"
    /// (`tka/tka.go:530-560`), and `computeStateAt` starts at any checkpoint whatever its parent
    /// (`tka/tka.go:272-275`). A chain that starts at a later checkpoint verifies and goes on.
    #[test]
    fn a_chain_may_start_at_a_later_checkpoint() {
        let mut later = signed_checkpoint_genesis(&[1], 9);
        later.prev_aum_hash = Some(AumHash([0x42; 32]));
        later.signatures.clear();
        sign_aum(&mut later, &[1]);
        let mut add = child(
            &later,
            AumKind::AddKey,
            Some(test_aum_key(2, 1)),
            Vec::new(),
        );
        sign_aum(&mut add, &[1]);

        let authority = Authority::from_verified_chain(
            VerifiedAumChain::verify(&[later.clone(), add.clone()])
                .expect("a chain may start at a checkpoint with a parent"),
        );
        assert_eq!(authority.head(), add.hash());
        assert!(authority.key_trusted(&test_aum_key(2, 1).public));
        // The store walks, offers and serves it from that checkpoint too.
        let store = MemAumStore::from_aums([later.clone(), add.clone()]);
        assert_eq!(
            store.linear_chain_from(later.hash()).map(|c| c.len()),
            Ok(2)
        );
        let offer = authority.sync_offer(&store, later.hash()).expect("offer");
        assert_eq!(offer.ancestors, alloc::vec![later.hash()]);
    }

    /// Go's zero `State` has StateIDs `(0, 0)`, so after an `AddKey` genesis a checkpoint with any
    /// other StateID is refused (`tka/state.go:176-183`), as after a checkpoint genesis
    /// (`TestApplyUpdateErrors` "Bad StateID", `tka/state_test.go:235-238`).
    #[test]
    fn a_checkpoint_must_carry_the_state_ids_of_the_chain_it_extends() {
        let genesis = signed_genesis_add(1, 1);
        let mut snapshot = signed_checkpoint_genesis(&[1], 7);
        snapshot.prev_aum_hash = Some(genesis.hash());
        snapshot.signatures.clear();
        sign_aum(&mut snapshot, &[1]);
        assert_eq!(
            VerifiedAumChain::verify(&[genesis.clone(), snapshot]).map(|_| ()),
            Err(TkaError::BadKeyState),
            "Go: checkpointed state has an incorrect stateID"
        );

        let mut same = signed_checkpoint_genesis(&[1], 0);
        same.prev_aum_hash = Some(genesis.hash());
        same.signatures.clear();
        sign_aum(&mut same, &[1]);
        assert!(VerifiedAumChain::verify(&[genesis, same]).is_ok());

        // Go computeStateAt also starts a NoOp at State{} (tka/tka.go:284-289).
        // This is structural replay only, since a NoOp seeds no signing keys.
        let mut noop = genesis_add(test_aum_key(1, 1));
        noop.message_kind = AumKind::NoOp;
        noop.key = None;
        let mut second = signed_checkpoint_genesis(&[1], 0);
        second.prev_aum_hash = Some(noop.hash());
        second.state.as_mut().expect("checkpoint").state_id2 = 1;
        assert_eq!(
            Authority::from_chain(&[noop, second]).unwrap_err(),
            TkaError::BadKeyState
        );

        // Go "Bad StateID": a state with StateID1 42 refuses a checkpoint with StateID1 1.
        let g42 = signed_checkpoint_genesis(&[1], 42);
        let mut c1 = signed_checkpoint_genesis(&[1], 1);
        c1.prev_aum_hash = Some(g42.hash());
        c1.signatures.clear();
        sign_aum(&mut c1, &[1]);
        assert_eq!(
            VerifiedAumChain::verify(&[g42, c1]).map(|_| ()),
            Err(TkaError::BadKeyState)
        );
    }

    /// Port of Go `TestAuthorityInformLinear` (`tka/tka_test.go:469-507`): a linear chain
    /// extending HEAD verifies, commits all updates, and advances HEAD via the fastpath.
    #[test]
    fn inform_linear_head_chain_commits_and_advances() {
        use std::time::{Duration, SystemTime};

        let g = signed_checkpoint_genesis(&[1], 1);
        let mut l1 = child(&g, AumKind::AddKey, Some(test_aum_key(2, 1)), Vec::new());
        sign_aum(&mut l1, &[1]);
        let mut l2 = child(&l1, AumKind::NoOp, None, Vec::new());
        sign_aum(&mut l2, &[2]); // signed by key added in l1
        let mut l3 = child(&l2, AumKind::AddKey, Some(test_aum_key(3, 1)), Vec::new());
        sign_aum(&mut l3, &[2]);

        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let t1 = t0 + Duration::from_secs(60);
        let mut store = MemAumStore::new();
        store.insert_at(g.clone(), t0);
        let auth = Authority::from_verified_chain(
            VerifiedAumChain::verify(core::slice::from_ref(&g)).expect("genesis"),
        );

        let advanced = auth
            .inform_at(
                &mut store,
                g.hash(),
                &[l1.clone(), l2.clone(), l3.clone()],
                t1,
            )
            .expect("linear inform succeeds");
        assert_eq!(advanced.head(), l3.hash());
        assert!(advanced.key_trusted(&test_aum_key(2, 1).public));
        assert!(advanced.key_trusted(&test_aum_key(3, 1).public));
        assert_eq!(store.len(), 4);
        assert_eq!(store.commit_time(&g.hash()), Some(t0));
        assert_eq!(store.commit_time(&l1.hash()), Some(t1));
        assert_eq!(store.commit_time(&l2.hash()), Some(t1));
        assert_eq!(store.commit_time(&l3.hash()), Some(t1));
    }

    /// Port of Go `TestAuthorityInformNonLinear` (`tka/tka_test.go:420-467`): a forked batch
    /// disables the head-chain fastpath, verifies every branch against its parent's state, commits
    /// all updates, and converges to the winning branch under `pick_next_aum`.
    #[test]
    fn inform_nonlinear_forks_resolve_and_commit_all() {
        use std::time::{Duration, SystemTime};

        let g = signed_checkpoint_genesis(&[1, 2], 1);
        // L1 signed only by key 1 (weight 1); L2 signed by keys 1 & 2 (weight 2) -> L2 wins at G.
        let mut l1 = child(&g, AumKind::AddKey, Some(test_aum_key(3, 1)), Vec::new());
        sign_aum(&mut l1, &[1]);
        let mut l2 = child(&g, AumKind::AddKey, Some(test_aum_key(4, 1)), Vec::new());
        sign_aum(&mut l2, &[1, 2]);
        // At L2: L3 signed by keys 1 & 2 (weight 2) vs L4 signed by key 1 (weight 1) -> L3 wins.
        let mut l3 = child(&l2, AumKind::AddKey, Some(test_aum_key(5, 1)), Vec::new());
        sign_aum(&mut l3, &[1, 2]);
        let mut l4 = child(&l2, AumKind::AddKey, Some(test_aum_key(6, 1)), Vec::new());
        sign_aum(&mut l4, &[1]);
        let mut l5 = child(&l4, AumKind::NoOp, None, Vec::new());
        sign_aum(&mut l5, &[1]);

        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let mut store = MemAumStore::new();
        store.insert_at(g.clone(), t0);
        let auth = Authority::from_verified_chain(
            VerifiedAumChain::verify(core::slice::from_ref(&g)).expect("genesis"),
        );

        let updates = [l1.clone(), l2.clone(), l3.clone(), l4.clone(), l5.clone()];
        let advanced = auth
            .inform_at(&mut store, g.hash(), &updates, t0)
            .expect("non-linear inform succeeds");

        for u in &updates {
            assert!(
                store.aum(&u.hash()).is_some(),
                "verified fork AUM must be stored"
            );
        }
        assert_eq!(advanced.head(), l3.hash(), "authority must converge to L3");
        assert!(advanced.key_trusted(&test_aum_key(4, 1).public));
        assert!(advanced.key_trusted(&test_aum_key(5, 1).public));
        assert!(!advanced.key_trusted(&test_aum_key(3, 1).public));
        assert!(!advanced.key_trusted(&test_aum_key(6, 1).public));
    }

    /// Go `Authority.InformIdempotent` (`tka/tka.go:605-643`): an orphan AUM (unknown parent or
    /// missing parent) anywhere in the batch refuses the whole Inform and leaves `storage`
    /// completely unchanged — even earlier valid AUMs in the same batch are not committed.
    #[test]
    fn inform_rejects_orphan_without_mutating_store() {
        use std::time::{Duration, SystemTime};

        let g = signed_checkpoint_genesis(&[1], 1);
        let mut a1 = child(&g, AumKind::AddKey, Some(test_aum_key(2, 1)), Vec::new());
        sign_aum(&mut a1, &[1]);

        let mut orphan_unknown_parent = Aum {
            message_kind: AumKind::NoOp,
            prev_aum_hash: Some(AumHash([0xCC; 32])),
            key: None,
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        sign_aum(&mut orphan_unknown_parent, &[1]);

        let mut orphan_no_parent = Aum {
            message_kind: AumKind::NoOp,
            prev_aum_hash: None,
            key: None,
            key_id: Vec::new(),
            state: None,
            votes: None,
            meta: Vec::new(),
            signatures: Vec::new(),
        };
        sign_aum(&mut orphan_no_parent, &[1]);

        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let mut store = MemAumStore::new();
        store.insert_at(g.clone(), t0);
        let auth = Authority::from_verified_chain(
            VerifiedAumChain::verify(core::slice::from_ref(&g)).expect("genesis"),
        );

        for bad in [orphan_unknown_parent, orphan_no_parent] {
            let err = auth
                .inform_at(&mut store, g.hash(), &[a1.clone(), bad], t0)
                .unwrap_err();
            assert_eq!(err, TkaError::BadParent);
            assert_eq!(
                store.len(),
                1,
                "store must remain untouched on failed Inform"
            );
            assert!(
                store.aum(&a1.hash()).is_none(),
                "earlier valid AUM must not commit"
            );
        }
    }

    /// Go `Authority.InformIdempotent` (`tka/tka.go:627-632`): unsigned, untrusted-key, and
    /// corrupted-signature AUMs — including on non-active forks — refuse the whole Inform and
    /// leave `storage` untouched.
    #[test]
    fn inform_rejects_badly_signed_aum_without_mutating_store() {
        use std::time::{Duration, SystemTime};

        let g = signed_checkpoint_genesis(&[1], 1);
        let mut a1 = child(&g, AumKind::AddKey, Some(test_aum_key(2, 1)), Vec::new());
        sign_aum(&mut a1, &[1]);

        let unsigned_fork = child(&g, AumKind::NoOp, None, Vec::new());

        let mut untrusted_fork = child(&g, AumKind::NoOp, None, Vec::new());
        sign_aum(&mut untrusted_fork, &[99]);

        let mut bad_sig_fork = child(&g, AumKind::NoOp, None, Vec::new());
        sign_aum(&mut bad_sig_fork, &[1]);
        bad_sig_fork.signatures[0].signature[0] ^= 0xFF;

        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let mut store = MemAumStore::new();
        store.insert_at(g.clone(), t0);
        let auth = Authority::from_verified_chain(
            VerifiedAumChain::verify(core::slice::from_ref(&g)).expect("genesis"),
        );

        for (bad, want) in [
            (unsigned_fork, TkaError::UnsignedAum),
            (untrusted_fork, TkaError::UntrustedKey),
            (bad_sig_fork, TkaError::BadSignature),
        ] {
            let err = auth
                .inform_at(&mut store, g.hash(), &[a1.clone(), bad], t0)
                .unwrap_err();
            assert_eq!(err, want);
            assert_eq!(
                store.len(),
                1,
                "store must remain untouched on failed Inform"
            );
        }
    }

    /// Go `Authority.InformIdempotent` (`tka/tka.go:618-632`): fork AUMs are checked against the
    /// state at their parent (not HEAD), enforcing key-trust timeline, last-key guard, duplicate
    /// add-key, and checkpoint StateID rules.
    #[test]
    fn inform_rejects_fork_rule_violations_without_mutating_store() {
        use std::time::{Duration, SystemTime};

        let g = signed_checkpoint_genesis(&[1], 42);
        let mut a1 = child(&g, AumKind::AddKey, Some(test_aum_key(2, 1)), Vec::new());
        sign_aum(&mut a1, &[1]);
        let mut a2 = child(&a1, AumKind::NoOp, None, Vec::new());
        sign_aum(&mut a2, &[1]);

        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let mut store = MemAumStore::new();
        store.insert_at(g.clone(), t0);
        store.insert_at(a1.clone(), t0);
        let auth = Authority::from_verified_chain(
            VerifiedAumChain::verify(&[g.clone(), a1.clone()]).expect("initial chain"),
        );

        // 1. Fork off genesis signed by key 2 (not yet trusted at genesis).
        let mut future_key_fork = child(&g, AumKind::NoOp, None, Vec::new());
        sign_aum(&mut future_key_fork, &[2]);
        assert_eq!(
            auth.inform_at(&mut store, g.hash(), &[a2.clone(), future_key_fork], t0)
                .unwrap_err(),
            TkaError::UntrustedKey
        );
        assert_eq!(store.len(), 2);

        // 2. Fork off genesis removing the sole trusted key (last-key guard).
        let mut remove_last = child(
            &g,
            AumKind::RemoveKey,
            None,
            test_aum_key(1, 1).id().to_vec(),
        );
        sign_aum(&mut remove_last, &[1]);
        assert_eq!(
            auth.inform_at(&mut store, g.hash(), &[a2.clone(), remove_last], t0)
                .unwrap_err(),
            TkaError::BadKeyState
        );
        assert_eq!(store.len(), 2);

        // 3. Fork off genesis with a checkpoint carrying a mismatched StateID.
        let mut bad_state_id = signed_checkpoint_genesis(&[1], 99);
        bad_state_id.prev_aum_hash = Some(g.hash());
        bad_state_id.signatures.clear();
        sign_aum(&mut bad_state_id, &[1]);
        assert_eq!(
            auth.inform_at(&mut store, g.hash(), &[a2, bad_state_id], t0)
                .unwrap_err(),
            TkaError::BadKeyState
        );
        assert_eq!(store.len(), 2);
    }

    /// Go `Authority.InformIdempotent` (`tka/tka.go:618-625`, `computeStateAt`): a fork off a
    /// stored AUM that is neither HEAD nor a checkpoint gets its parent's state by walking storage
    /// back to the checkpoint. A key added after that parent does not count; a key trusted there
    /// does.
    #[test]
    fn inform_verifies_fork_off_stored_non_checkpoint_against_its_parent_state() {
        use std::time::{Duration, SystemTime};

        let g = signed_checkpoint_genesis(&[1], 1);
        let mut a1 = child(&g, AumKind::AddKey, Some(test_aum_key(2, 1)), Vec::new());
        sign_aum(&mut a1, &[1]);
        let mut a2 = child(&a1, AumKind::NoOp, None, Vec::new());
        sign_aum(&mut a2, &[1]);
        let mut a3 = child(&a2, AumKind::AddKey, Some(test_aum_key(3, 1)), Vec::new());
        sign_aum(&mut a3, &[1]);

        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let mut store = MemAumStore::new();
        for aum in [&g, &a1, &a2, &a3] {
            store.insert_at(aum.clone(), t0);
        }
        let auth = Authority::from_verified_chain(
            VerifiedAumChain::verify(&[g.clone(), a1.clone(), a2.clone(), a3.clone()])
                .expect("initial chain"),
        );

        // Key 3 is trusted at HEAD (a3) but not at a1.
        let mut late_key_fork = child(&a1, AumKind::NoOp, None, Vec::new());
        sign_aum(&mut late_key_fork, &[3]);
        assert_eq!(
            auth.inform_at(&mut store, g.hash(), &[late_key_fork], t0)
                .unwrap_err(),
            TkaError::UntrustedKey
        );
        assert_eq!(
            store.len(),
            4,
            "store must remain untouched on failed Inform"
        );

        // Key 2 is trusted at a1, so the same fork signed by it verifies and is stored.
        let mut fork = child(&a1, AumKind::NoOp, None, Vec::new());
        sign_aum(&mut fork, &[2]);
        auth.inform_at(&mut store, g.hash(), core::slice::from_ref(&fork), t0)
            .expect("fork signed by a key trusted at its parent verifies");
        assert!(store.aum(&fork.hash()).is_some());
    }

    /// Go `Authority.InformIdempotent` (`tka/tka.go:585-587`, `:608-611`): empty updates fail;
    /// already-stored AUMs are skipped without overwriting their original commit times.
    #[test]
    fn inform_empty_errors_and_existing_aums_preserve_commit_time() {
        use std::time::{Duration, SystemTime};

        let g = signed_checkpoint_genesis(&[1], 1);
        let mut a1 = child(&g, AumKind::AddKey, Some(test_aum_key(2, 1)), Vec::new());
        sign_aum(&mut a1, &[1]);
        let mut a2 = child(&a1, AumKind::NoOp, None, Vec::new());
        sign_aum(&mut a2, &[1]);

        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let t1 = t0 + Duration::from_secs(3600);
        let mut store = MemAumStore::new();
        store.insert_at(g.clone(), t0);
        store.insert_at(a1.clone(), t0);
        let auth = Authority::from_verified_chain(
            VerifiedAumChain::verify(&[g.clone(), a1.clone()]).expect("initial"),
        );

        assert_eq!(
            auth.inform_at(&mut store, g.hash(), &[], t1).unwrap_err(),
            TkaError::BadChain
        );

        let advanced = auth
            .inform_at(&mut store, g.hash(), &[a1.clone(), a2.clone()], t1)
            .expect("inform with already-stored a1 + new a2");
        assert_eq!(advanced.head(), a2.hash());
        assert_eq!(
            store.commit_time(&a1.hash()),
            Some(t0),
            "existing AUM must keep its original commit time"
        );
        assert_eq!(store.commit_time(&a2.hash()), Some(t1));
    }

    /// Go `Authority.InformIdempotent` head-chain fastpath (`tka/tka.go:645-653`): a single linear
    /// batch of >2000 AUMs extending HEAD succeeds without hitting `MAX_SYNC_ITER`.
    #[test]
    fn inform_head_chain_fastpath_accepts_over_2000_aums_in_one_batch() {
        use std::time::{Duration, SystemTime};

        let g = signed_checkpoint_genesis(&[1], 1);
        let mut batch = Vec::with_capacity(2050);
        let mut prev = g.clone();
        for _ in 0..2050 {
            let mut next = child(&prev, AumKind::NoOp, None, Vec::new());
            sign_aum(&mut next, &[1]);
            prev = next.clone();
            batch.push(next);
        }

        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let mut store = MemAumStore::new();
        store.insert_at(g.clone(), t0);
        let auth = Authority::from_verified_chain(
            VerifiedAumChain::verify(core::slice::from_ref(&g)).expect("genesis"),
        );

        let advanced = auth
            .inform_at(&mut store, g.hash(), &batch, t0)
            .expect("head-chain fastpath handles >2000 linear AUMs");
        assert_eq!(advanced.head(), batch.last().expect("non-empty").hash());
        assert_eq!(store.len(), 2051);
    }

    #[test]
    fn authority_exposes_state_ids() {
        let mut g = signed_checkpoint_genesis(&[1], 101);
        g.state.as_mut().expect("checkpoint").state_id2 = 202;
        g.signatures.clear();
        sign_aum(&mut g, &[1]);

        let verified =
            Authority::from_verified_chain(VerifiedAumChain::verify(&[g.clone()]).unwrap());
        assert_eq!(verified.state_ids(), (101, 202));

        let unverified = Authority::from_chain(&[g]).unwrap();
        assert_eq!(unverified.state_ids(), (101, 202));
    }
}

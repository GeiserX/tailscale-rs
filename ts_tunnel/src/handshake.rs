use std::time::Instant;

use aead::AeadInPlace;
use blake2::{Blake2s256, Digest};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use hkdf::SimpleHkdf;
use ts_keys::{NodeKeyPair, NodePrivateKey, NodePublicKey};
use ts_packet::PacketMut;
use zerocopy::{FromZeros, IntoBytes};

use crate::{
    config::Psk,
    kem::{self, DecapKey, EncapKey},
    macs::{MACReceiver, MACSender, Mac},
    messages::*,
    session::{Keypair, ReceiveSession, TransmitSession},
    time::TAI64N,
};

/// The symmetric session keys produced by a WireGuard handshake.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct SessionKeys {
    initiator_to_responder: chacha20poly1305::Key,
    responder_to_initiator: chacha20poly1305::Key,
}

/// The state of a partially processed handshake.
///
/// Has to be cloneable because we may have to attempt finalization of the handshake
/// as the initiator multiple times, if rogue invalid responses are received. It's
/// deliberately not Copy, because cloning and allowing potential reuse of the cipher
/// state is risky and needs to be a deliberate act.
///
/// Wipes its secret key-derivation material on drop: each `mix_*` step consumes `self` and produces
/// a fresh state, so the superseded `chaining_key` (a live HKDF chaining secret) is dropped — and
/// now zeroized — every step rather than lingering in freed stack memory. `cipher` is skipped
/// because `ChaCha20Poly1305` is itself `ZeroizeOnDrop` (and not `Zeroize`); it wipes its own key
/// via drop-glue. `hash` is not secret (it is a public transcript hash) but zeroizes for free as a
/// fixed array. No `Debug` is derived, so none of this can leak through `{:?}`.
///
/// `cipher` is keyed by the last MixKey and used with an incrementing `nonce`, as in a Noise
/// CipherState. Only the hybrid initiation seals twice under one key (the ML-KEM key at nonce 0,
/// then the static key at nonce 1); every other key is used once, at nonce 0.
#[derive(Clone, zeroize::ZeroizeOnDrop)]
struct HandshakeState {
    hash: [u8; 32],
    chaining_key: [u8; 32],
    #[zeroize(skip)]
    cipher: Option<ChaCha20Poly1305>,
    #[zeroize(skip)]
    nonce: u64,
}

/// The protocol name of the classic WireGuard handshake.
const CLASSIC_CONSTRUCTION: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// The protocol name of Tailscale's hybrid post-quantum handshake (wireguard-go
/// `HybridNoiseConstruction`): Noise IK with the HFS extension's ephemeral ML-KEM-768 exchange.
const HYBRID_CONSTRUCTION: &str = "Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s";

/// Initialize a ChaCha20Poly1305 cipher with the given key.
///
/// # Panics
/// Panics if the key isn't exactly 32 bytes.
fn must_cipher(key: &[u8]) -> ChaCha20Poly1305 {
    assert_eq!(key.len(), 32);
    ChaCha20Poly1305::new_from_slice(key).unwrap()
}

/// The X25519 shared secret of `secret` and `public`, or `None` if it is all zeros.
///
/// A public key of small order gives zero whatever the private key is, so such a secret is known to
/// everyone and proves nothing about who holds which key. Every key exchange of the handshake goes
/// through here (wireguard-go `sharedSecret`, `device/noise-helpers.go`, which returns
/// `errInvalidPublicKey`). `was_contributory` compares in constant time.
fn dh(
    secret: &x25519_dalek::StaticSecret,
    public: &x25519_dalek::PublicKey,
) -> Option<x25519_dalek::SharedSecret> {
    let shared = secret.diffie_hellman(public);
    shared.was_contributory().then_some(shared)
}

/// Use HKDF to derive two 32-byte values (wireguard-go `KDF2`; the first is `KDF1`).
///
/// The chaining key is always 32 bytes in the handshake; it is a slice so that the KDF can be
/// checked against Go's `TestKDF` vectors, whose keys have other lengths.
fn must_hkdf2(chaining_key: &[u8], key: &[u8]) -> ([u8; 32], [u8; 32]) {
    let kdf = SimpleHkdf::<Blake2s256>::new(Some(chaining_key), key);
    // `Zeroizing` wipes the derived key material (the next chaining key + an AEAD key) when this
    // buffer drops, rather than leaving it in freed stack memory. The returned halves flow into a
    // `ZeroizeOnDrop` `HandshakeState.chaining_key` or a `ZeroizeOnDrop` cipher, which wipe in turn.
    let mut expanded = zeroize::Zeroizing::new([0u8; 64]);
    // Expansion only fails if you request more bytes than the KDF can provide. This KDF can always
    // provide 64 bytes.
    kdf.expand(&[], expanded.as_mut_slice()).unwrap();
    (
        expanded[..32].try_into().unwrap(),
        expanded[32..].try_into().unwrap(),
    )
}

/// Use HKDF to derive three 32-byte values (wireguard-go `KDF3`).
fn must_hkdf3(chaining_key: &[u8], key: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let kdf = SimpleHkdf::<Blake2s256>::new(Some(chaining_key), key);
    // Zeroized on drop — see `must_hkdf2`.
    let mut expanded = zeroize::Zeroizing::new([0u8; 96]);
    // Expansion only fails if you request more bytes than the KDF can provide. This KDF can always
    // provide 96 bytes.
    kdf.expand(&[], expanded.as_mut_slice()).unwrap();
    (
        expanded[..32].try_into().unwrap(),
        expanded[32..64].try_into().unwrap(),
        expanded[64..].try_into().unwrap(),
    )
}

impl HandshakeState {
    fn new(responder_static: NodePublicKey, hybrid: bool) -> HandshakeState {
        // TODO: precompute initial hash and chaining key, unless the compiler
        // is clever enough to figure it out by itself?
        let init = Blake2s256::digest(if hybrid {
            HYBRID_CONSTRUCTION
        } else {
            CLASSIC_CONSTRUCTION
        });
        HandshakeState {
            hash: init.into(),
            chaining_key: init.into(),
            cipher: None,
            nonce: 0,
        }
        .mix_hash(b"WireGuard v1 zx2c4 Jason@zx2c4.com")
        .mix_hash(responder_static.as_bytes())
    }

    /// Mix data into the handshake state.
    ///
    /// This is the MixHash() operation in the Noise spec.
    fn mix_hash(mut self, data: &[u8]) -> Self {
        let mut h = Blake2s256::new_with_prefix(self.hash);
        h.update(data);
        h.finalize_into(self.hash.as_mut_bytes().into());
        self
    }

    /// Mix a symmetric key into the handshake state, producing a fresh AEAD
    /// cipher able to encrypt/decrypt the next portion of the handshake.
    ///
    /// This is the MixKey() operation in the Noise spec.
    fn mix_key(self, key: &[u8; 32]) -> HandshakeState {
        let (ck, k) = must_hkdf2(&self.chaining_key, key);
        HandshakeState {
            hash: self.hash,
            chaining_key: ck,
            cipher: Some(must_cipher(&k)),
            nonce: 0,
        }
    }

    /// Derive a one-time AEAD from the pre-shared symmetric key.
    ///
    /// This is the `psk` handshake step.
    fn mix_psk(self, psk: &Psk) -> HandshakeState {
        let (ck, h, k) = must_hkdf3(&self.chaining_key, psk.as_ref());
        HandshakeState {
            hash: self.hash,
            chaining_key: ck,
            cipher: Some(must_cipher(&k)),
            nonce: 0,
        }
        .mix_hash(&h)
    }

    /// Finalize the handshake and return a pair of symmetric session keys.
    ///
    /// This is the Split() operation in the Noise spec.
    fn finish(self) -> SessionKeys {
        let (k1, k2) = must_hkdf2(&self.chaining_key, &[]);
        let k1 = zeroize::Zeroizing::new(k1);
        let k2 = zeroize::Zeroizing::new(k2);
        SessionKeys {
            initiator_to_responder: chacha20poly1305::Key::clone_from_slice(k1.as_ref()),
            responder_to_initiator: chacha20poly1305::Key::clone_from_slice(k2.as_ref()),
        }
    }

    /// The next nonce for `cipher`: 4 zero bytes, then the little-endian counter (wireguard-go
    /// `ZeroNonce`, `OneNonce`).
    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&self.nonce.to_le_bytes());
        self.nonce += 1;
        nonce
    }

    /// Encrypt cleartext into dst.
    ///
    /// dst must be 16 bytes longer than cleartext, and is overwritten.
    ///
    /// This is the EncryptAndHash() operation in the Noise spec.
    ///
    /// # Panics
    /// Panics if dst is not exactly 16 bytes longer than cleartext, or if called at an
    /// incorrect stage of the handshake where encryption is forbidden.
    fn encrypt(mut self, cleartext: &[u8], dst: &mut [u8]) -> HandshakeState {
        assert_eq!(
            dst.len(),
            cleartext.len() + 16,
            "output slice provided to encrypt must be 16 bytes longer than the input"
        );
        let nonce = self.next_nonce();
        let cipher = self.cipher.as_ref().unwrap();
        // The cipher API here is awkward: we can either encrypt into a fresh Vec (causing an alloc), or we
        // can encrypt in place. The operation we want, encrypting into a provided slice of the right size,
        // isn't available.
        //
        // So, we do a little dance of copying the cleartext to the destination slice, then encrypt in place
        // and add the authentication tag to the end. This is unwieldy, but being able to pass in a destination
        // slice plays much nicer with zerocopy's transmutations.
        cleartext.write_to_prefix(dst).unwrap(); // destination size verified by assert above
        // ChaCha20Poly1305 only fails if you try to encrypt more than ~274GiB in a single call.
        // If you're from the future with 300GiB MTUs and debugging a panic here: hello!
        let tag = cipher
            .encrypt_in_place_detached(&nonce.into(), &self.hash, &mut dst[..cleartext.len()])
            .unwrap();
        tag.write_to_suffix(dst).unwrap(); // destination size verified by assert above
        self.mix_hash(dst)
    }

    /// Decrypt ciphertext and return the cleartext.
    ///
    /// This is the DecryptAndHash() operation in the Noise spec.
    ///
    /// # Panics
    /// Panics if ciphertext is not exactly 16 bytes longer than dst, or if called at an
    /// incorrect stage of the handshake where decryption is forbidden.
    fn decrypt(mut self, ciphertext: &[u8], dst: &mut [u8]) -> Option<HandshakeState> {
        assert_eq!(
            dst.len(),
            ciphertext.len() - 16,
            "output slice provided to decrypt must be 16 bytes shorter than the input"
        );
        let nonce = self.next_nonce();
        let cipher = self.cipher.as_ref().unwrap();
        // Awkward API, see the longer comment in encrypt() for details.
        ciphertext[..dst.len()].write_to(dst).unwrap(); // destination size verified by assert above
        cipher
            .decrypt_in_place_detached(
                &nonce.into(),
                &self.hash,
                dst,
                ciphertext[dst.len()..].into(),
            )
            .inspect_err(|e| {
                // Remote input: the caller drops the message and logs at debug.
                tracing::trace!(error = %e, "handshake decryption failed");
            })
            .ok()?;
        Some(self.mix_hash(ciphertext))
    }
}

/// A partially completed incoming handshake.
pub struct ReceivedHandshake {
    send_id: SessionId,

    // Info decrypted from the HandshakeInitiation
    peer_ephemeral: x25519_dalek::PublicKey,
    peer_static: NodePublicKey,
    pub timestamp: TAI64N,
    /// The initiator's ML-KEM key, present exactly when the initiation was hybrid.
    peer_kem: Option<EncapKey>,
    /// Whether the initiation carried the retry bit. A hybrid response echoes it.
    retry: bool,

    // State needed to complete the handshake
    handshake: HandshakeState,
}

impl ReceivedHandshake {
    /// Process a peer's handshake initiation message, classic or hybrid.
    pub fn new(
        pkt: Initiation<'_>,
        my_static: &NodeKeyPair,
        macs: &MACReceiver,
    ) -> Option<ReceivedHandshake> {
        if !macs.verify_macs(pkt.as_bytes()) {
            return None;
        };

        // Cookie (under-load DoS) enforcement deliberately does NOT live here: it needs the
        // endpoint's load state and the origin the packet was attributed to, neither of which
        // belongs in the core Noise handshake. See `Endpoint::recv_from`, which runs the mac1
        // check, the under-load decision and the cookie challenge before it ever gets here — so
        // by this point the X25519 work below has already been judged worth doing.
        let peer_ephemeral = x25519_dalek::PublicKey::from(*pkt.ephemeral_pub());
        let my_static_dalek = x25519_dalek::StaticSecret::from(&my_static.private);
        let mut peer_static_bytes = [0; 32];
        let mut timestamp = TAI64N::new_zeroed();
        let mut handshake = HandshakeState::new(my_static.public, pkt.is_hybrid())
            .mix_hash(pkt.ephemeral_pub()) // e
            .mix_key(pkt.ephemeral_pub()) // e (extra mixing required by psk variant)
            .mix_key(dh(&my_static_dalek, &peer_ephemeral)?.as_bytes()); // es (reversed because this is the responder)
        let mut peer_kem = None;
        if let Some(sealed) = pkt.kem_ek_sealed() {
            // e1: the initiator's ML-KEM key, sealed at nonce 0. An invalid key (the FIPS 203
            // modulus check) drops the initiation, as in wireguard-go `ConsumeMessageInitiation`.
            let mut ek = [0; kem::EK_LEN];
            handshake = handshake.decrypt(sealed, &mut ek)?;
            peer_kem = Some(EncapKey::new(&ek)?);
        }
        let handshake = handshake
            .decrypt(pkt.static_pub_sealed(), &mut peer_static_bytes)? // s (nonce 1 after e1)
            .mix_key(dh(&my_static_dalek, &peer_static_bytes.into())?.as_bytes()) // ss
            .decrypt(pkt.timestamp_sealed(), timestamp.as_mut_bytes())?; // payload

        Some(ReceivedHandshake {
            handshake,
            timestamp,
            peer_static: NodePublicKey::from(peer_static_bytes),
            peer_ephemeral,
            send_id: pkt.sender_id(),
            peer_kem,
            retry: is_retry(pkt.as_bytes()),
        })
    }

    /// Whether the initiation was a hybrid (post-quantum) one.
    pub fn is_hybrid(&self) -> bool {
        self.peer_kem.is_some()
    }

    /// Finalize the handshake, producing a handshake response of the initiation's kind and the
    /// keypair it derives, which receives on `session_id` (wireguard-go `CreateMessageResponse`
    /// and the responder half of `BeginSymmetricSession`). Also returns the response's `mac1`, which
    /// authenticates a cookie reply to it. `None` if a key exchange gives zero.
    pub(crate) fn respond(
        self,
        session_id: SessionId,
        psk: &Psk,
        macs: &MACSender,
        now: Instant,
    ) -> Option<(Box<Keypair>, PacketMut, Mac)> {
        let peer_id = self.send_id;
        let kem = self.peer_kem.as_ref().map(EncapKey::encapsulate);
        let my_ephemeral = x25519_dalek::StaticSecret::random();
        let (session_keys, pkt, mac1) =
            self.respond_with(&my_ephemeral, kem, session_id, psk, macs)?;

        let keypair = Keypair::new(
            TransmitSession::new(session_keys.responder_to_initiator, peer_id, now),
            ReceiveSession::new(session_keys.initiator_to_responder, session_id, now),
            false,
        );
        Some((keypair, pkt, mac1))
    }

    /// [`Self::respond`] with the responder's ephemeral key and, for a hybrid initiation, the
    /// KEM ciphertext and shared secret supplied by the caller. Tests pass recorded values.
    fn respond_with(
        self,
        my_ephemeral: &x25519_dalek::StaticSecret,
        kem: Option<kem::Encapsulated>,
        session_id: SessionId,
        psk: &Psk,
        macs: &MACSender,
    ) -> Option<(SessionKeys, PacketMut, Mac)> {
        let my_ephemeral_pub = x25519_dalek::PublicKey::from(my_ephemeral).to_bytes();
        let mut kem_ct_sealed = [0; KEM_CT_SEALED_LEN];
        let mut auth_tag = [0; 16];

        let mut handshake = self
            .handshake
            .mix_hash(&my_ephemeral_pub) // e
            .mix_key(&my_ephemeral_pub) // e (extra mixing required by psk variant)
            .mix_key(dh(my_ephemeral, &self.peer_ephemeral)?.as_bytes()); // ee
        if let Some((ct, ss)) = &kem {
            // ekem1: seal the KEM ciphertext under the `ee` key, then mix the KEM secret into the
            // chaining key before `se` (wireguard-go `CreateMessageResponse`).
            handshake = handshake.encrypt(&ct[..], &mut kem_ct_sealed).mix_key(ss);
        }
        let session_keys = handshake
            .mix_key(dh(my_ephemeral, &self.peer_static.into())?.as_bytes()) // se (reversed because this is the responder)
            .mix_psk(psk) // psk
            .encrypt(&[], &mut auth_tag) // payload (empty, but must encrypt to generate an auth tag)
            .finish();

        let mut pkt = if kem.is_some() {
            let mut pkt = PacketMut::from(
                HandshakeResponseHybrid {
                    sender_id: session_id,
                    receiver_id: self.send_id,
                    ephemeral_pub: my_ephemeral_pub,
                    kem_ct_sealed,
                    auth_tag,
                    ..Default::default()
                }
                .as_bytes(),
            );
            // A hybrid response echoes the initiation's retry bit (wireguard-go
            // `SendHandshakeResponse`); a classic one never carries it.
            if self.retry {
                set_retry(pkt.as_mut());
            }
            pkt
        } else {
            PacketMut::from(
                HandshakeResponse {
                    sender_id: session_id,
                    receiver_id: self.send_id,
                    ephemeral_pub: my_ephemeral_pub,
                    auth_tag,
                    ..Default::default()
                }
                .as_bytes(),
            )
        };
        let mac1 = macs.write_macs(pkt.as_mut());
        Some((session_keys, pkt, mac1))
    }

    pub fn peer_static(&self) -> NodePublicKey {
        self.peer_static
    }
}

/// Generate a handshake initiation message for a peer, without MACs. With `hybrid` it is a
/// 1348-byte hybrid initiation carrying a fresh ML-KEM-768 key.
///
/// `None` if the peer's static key is of small order: no session with it could be secret
/// (wireguard-go `CreateMessageInitiation`).
pub fn initiate_handshake(
    endpoint_static: NodePrivateKey,
    peer_static: NodePublicKey,
    session_id: SessionId,
    timestamp: TAI64N,
    hybrid: bool,
) -> Option<(SentHandshake, PacketMut)> {
    initiate_with(
        endpoint_static,
        peer_static,
        session_id,
        timestamp,
        x25519_dalek::StaticSecret::random(),
        hybrid.then(DecapKey::generate),
    )
}

/// [`initiate_handshake`] with the ephemeral keys supplied by the caller. Tests pass recorded
/// values.
fn initiate_with(
    endpoint_static: NodePrivateKey,
    peer_static: NodePublicKey,
    session_id: SessionId,
    timestamp: TAI64N,
    ephemeral: x25519_dalek::StaticSecret,
    kem: Option<DecapKey>,
) -> Option<(SentHandshake, PacketMut)> {
    let ephemeral_pub = x25519_dalek::PublicKey::from(&ephemeral).to_bytes();
    // Derive from borrows: `endpoint_static` is moved into `SentHandshake.my_static` below and is
    // no longer `Copy`, so the public-key and DH derivations must not consume it here.
    let endpoint_static_pub = NodePublicKey::from(&endpoint_static);
    let mut kem_ek_sealed = [0; KEM_EK_SEALED_LEN];
    let mut static_pub_sealed = [0; 32 + 16];
    let mut timestamp_sealed = [0; 12 + 16];

    let mut handshake = HandshakeState::new(peer_static, kem.is_some())
        .mix_hash(&ephemeral_pub) // e
        .mix_key(&ephemeral_pub) // e (extra mixing required by psk variant)
        .mix_key(dh(&ephemeral, &peer_static.into())?.as_bytes()); // es
    if let Some(kem) = &kem {
        // e1: the ML-KEM key, sealed at nonce 0 under the `es` key. `s` follows at nonce 1.
        handshake = handshake.encrypt(&kem.ek_bytes(), &mut kem_ek_sealed);
    }
    let handshake = handshake
        .encrypt(endpoint_static_pub.as_bytes(), &mut static_pub_sealed) // s
        .mix_key(dh(&(&endpoint_static).into(), &peer_static.into())?.as_bytes()) // ss
        .encrypt(timestamp.as_bytes(), &mut timestamp_sealed); // payload

    let pkt = if kem.is_some() {
        PacketMut::from(
            HandshakeInitiationHybrid {
                sender_id: session_id,
                ephemeral_pub,
                kem_ek_sealed,
                static_pub_sealed,
                timestamp_sealed,
                ..Default::default()
            }
            .as_bytes(),
        )
    } else {
        PacketMut::from(
            HandshakeInitiation {
                sender_id: session_id,
                ephemeral_pub,
                static_pub_sealed,
                timestamp_sealed,
                ..Default::default()
            }
            .as_bytes(),
        )
    };

    let ret = SentHandshake {
        id: session_id,
        my_ephemeral: ephemeral,
        my_static: endpoint_static,
        kem,
        handshake,
    };

    Some((ret, pkt))
}

/// A partially completed sent handshake.
pub struct SentHandshake {
    pub id: SessionId,
    my_ephemeral: x25519_dalek::StaticSecret,
    my_static: NodePrivateKey,
    /// The ML-KEM key of a hybrid initiation.
    kem: Option<DecapKey>,
    handshake: HandshakeState,
}

impl SentHandshake {
    /// Process the peer's response to this initiation and derive the session keys. A response
    /// of the other kind (classic for a hybrid initiation, or the reverse) is rejected.
    fn consume_response(&self, packet: Response<'_>, psk: &Psk) -> Option<SessionKeys> {
        if packet.is_hybrid() != self.kem.is_some() {
            return None;
        }
        let peer_ephemeral = x25519_dalek::PublicKey::from(*packet.ephemeral_pub());
        let mut handshake = self
            .handshake
            .clone()
            .mix_hash(packet.ephemeral_pub()) // e
            .mix_key(packet.ephemeral_pub()) // e (extra mixing required by psk variant)
            .mix_key(dh(&self.my_ephemeral, &peer_ephemeral)?.as_bytes()); // ee
        if let (Some(sealed), Some(kem)) = (packet.kem_ct_sealed(), &self.kem) {
            // ekem1: open the KEM ciphertext under the `ee` key and mix in the secret. A forged
            // ciphertext decapsulates to an unrelated secret, and the auth tag below fails.
            let mut ct = Box::new([0; kem::CT_LEN]);
            handshake = handshake.decrypt(sealed, &mut ct[..])?;
            handshake = handshake.mix_key(&kem.decapsulate(&ct));
        }
        handshake
            .mix_key(dh(&(&self.my_static).into(), &peer_ephemeral)?.as_bytes()) // se
            .mix_psk(psk) // psk
            .decrypt(packet.auth_tag(), &mut []) // payload (empty, but must decrypt to verify auth tag)
            .map(|handshake| handshake.finish())
    }
}

/// A peer's handshake state: the initiation we are waiting on a response to, and the newest
/// initiation we answered (wireguard-go `Handshake`, `device/noise-protocol.go:281-299`).
///
/// Derived keys are not kept here. A completed handshake hands its keypair to the peer's keypair
/// slots (`Keypairs`), as wireguard-go's `BeginSymmetricSession` does.
///
/// Both roles are tracked at once. WireGuard handshakes are symmetric: a peer that has sent its own
/// initiation must still answer the other peer's (real wireguard-go / Tailscale / kernel peers
/// expect a response and do not converge otherwise). Unlike wireguard-go, whose single handshake
/// state is overwritten when it consumes the peer's initiation, answering here leaves our own
/// initiation in flight, so both handshakes of a simultaneous initiation can complete. If it is
/// still in flight when the peer confirms the keypair we derived while answering, it is dropped
/// then (`Peer::initiation_superseded`), where Go's handshake state and ours agree again.
pub(crate) struct Handshake {
    /// Initiator role: we sent a [`HandshakeInitiation`] and are awaiting a [`HandshakeResponse`]
    /// (msg2). Holds the initiation's session id, the in-progress [`SentHandshake`] and our mac1
    /// (needed to authenticate a cookie reply). Its `REKEY_TIMEOUT` retransmit timer is one of
    /// the peer's timers, not part of this slot.
    ///
    /// The [`SentHandshake`] is boxed so that a key change can retire it by moving a pointer and
    /// leave the wipe of its secrets (and, for a hybrid initiation, its ML-KEM key) to the caller,
    /// where they are stored ([`Self::take_initiated`]). The id sits beside the box so that
    /// retiring it does not read the box.
    initiated: Option<(SessionId, Box<SentHandshake>, Mac)>,
    /// Responder role: the TAI64N timestamp of the newest initiation we answered (wireguard-go
    /// `Handshake.lastTimestamp`). An initiation that is not strictly newer is a replay.
    last_timestamp: Option<TAI64N>,
}

impl Handshake {
    /// No initiation in flight and none answered yet.
    pub(crate) const fn none() -> Handshake {
        Handshake {
            initiated: None,
            last_timestamp: None,
        }
    }

    /// Record a freshly sent initiation as the initiator role, leaving the responder role alone.
    ///
    /// The caller (`Peer::send_initiation`) guarantees no initiation is in flight, so this never
    /// overwrites one (which would orphan its allocated id).
    pub(crate) fn set_initiated(&mut self, sent: SentHandshake, mac1: Mac) {
        debug_assert!(
            self.initiated.is_none(),
            "an initiation is sent only with none in flight"
        );
        self.initiated = Some((sent.id, Box::new(sent), mac1));
    }

    /// Whether an *initiation* of ours is in flight (awaiting a response).
    pub(crate) fn is_active(&self) -> bool {
        self.initiated.is_some()
    }

    /// Test seam: the session id we allocated for the in-flight initiation, if any: the receive
    /// id of the keypair that completing it will produce.
    #[cfg(test)]
    pub(crate) fn initiated_session_id(&self) -> Option<SessionId> {
        self.initiated.as_ref().map(|(id, ..)| *id)
    }

    /// Test seam: where the in-flight initiation is stored.
    #[cfg(test)]
    pub(crate) fn initiated_addr(&self) -> Option<*const SentHandshake> {
        self.initiated
            .as_ref()
            .map(|(_, sent, _)| &**sent as *const SentHandshake)
    }

    /// Take the in-flight initiation out, if any, with its session id for the caller to free.
    /// Its secrets are wiped where they are stored when the box is dropped.
    pub(crate) fn take_initiated(&mut self) -> Option<(SessionId, Box<SentHandshake>)> {
        self.initiated.take().map(|(id, sent, _)| (id, sent))
    }

    /// The session id and mac1 of the in-flight initiation: what a response or a cookie reply to
    /// it has to match.
    pub(crate) fn initiated_mac1(&self) -> Option<(SessionId, &Mac)> {
        self.initiated.as_ref().map(|(id, _, mac1)| (*id, mac1))
    }

    /// Whether an initiation carrying `timestamp` is a replay.
    ///
    /// Mirrors wireguard-go `ConsumeMessageInitiation`, which accepts only
    /// `timestamp.After(lastTimestamp)`: an initiation whose timestamp is equal to or below the
    /// last accepted one is a replay, whatever its other bytes. A correct peer re-stamps every
    /// retransmit (its TAI64N clock is strictly increasing), so its retransmits pass this check
    /// (the caller's per-peer rate check is separate).
    pub(crate) fn is_replay(&self, timestamp: TAI64N) -> bool {
        self.last_timestamp.is_some_and(|last| timestamp <= last)
    }

    /// Record the timestamp of an initiation we answer as the newest one (Go sets
    /// `lastTimestamp` only once the initiation passed both the replay and the flood check).
    pub(crate) fn record_timestamp(&mut self, timestamp: TAI64N) {
        debug_assert!(!self.is_replay(timestamp), "a replay is never recorded");
        self.last_timestamp = Some(timestamp);
    }

    /// Test seam: the newest initiation timestamp accepted, if any.
    #[cfg(test)]
    pub(crate) fn last_timestamp(&self) -> Option<TAI64N> {
        self.last_timestamp
    }

    /// Finish a handshake as the initiator, returning the keypair it derives. Its receive id is
    /// the initiation's.
    ///
    /// Consumes the pending initiation on success; the replay floor is untouched. Changes
    /// nothing if no initiation is in flight, the response is not addressed to its index
    /// (wireguard-go `ConsumeMessageResponse` looks the handshake up by the receiver index and
    /// checks `localIndex == msg.Receiver`), or the response is not a valid completion of it.
    ///
    /// `hybrid` is the peer's current mode. A response of the other kind is dropped even if it
    /// matches the initiation, so a mode change takes effect at the next handshake and there is
    /// no fallback between kinds (wireguard-go `ConsumeMessageResponse`).
    pub(crate) fn finish(
        &mut self,
        packet: Response<'_>,
        psk: &Psk,
        cookies: &MACReceiver,
        hybrid: bool,
        now: Instant,
    ) -> Option<Box<Keypair>> {
        let (id, sent_handshake, _) = self.initiated.as_ref()?;

        if packet.receiver_id() != *id {
            return None;
        }
        if packet.is_hybrid() != hybrid {
            return None;
        }
        if !cookies.verify_macs(packet.as_bytes()) {
            return None;
        };

        let session_keys = sent_handshake.consume_response(packet, psk)?;

        let keypair = Keypair::new(
            TransmitSession::new(session_keys.initiator_to_responder, packet.sender_id(), now),
            ReceiveSession::new(session_keys.responder_to_initiator, *id, now),
            true,
        );

        // Crypto succeeded: consume the initiator role. The caller cancels the retransmit timer.
        self.initiated = None;

        Some(keypair)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use ts_keys::{NodeKeyPair, NodePrivateKey};

    use super::*;

    #[test]
    fn derived_session_keys_wipe_both_directions() {
        use zeroize::Zeroize;
        let mut keys = SessionKeys {
            initiator_to_responder: [0x42; 32].into(),
            responder_to_initiator: [0x69; 32].into(),
        };
        keys.zeroize();
        assert!(keys.initiator_to_responder.iter().all(|&b| b == 0));
        assert!(keys.responder_to_initiator.iter().all(|&b| b == 0));
        fn assert_drop_wipe<T: zeroize::ZeroizeOnDrop>() {}
        assert_drop_wipe::<SessionKeys>();
    }

    /// What a key change retires into `KeyChanged`: every secret of a pending initiation, hybrid
    /// included, wipes itself where it is stored when the box is dropped. None of them is a
    /// transport key, so this holds with either transport backend. The exhaustive pattern fails to
    /// compile if a field is added.
    #[test]
    fn a_pending_initiation_wipes_its_secrets_on_drop() {
        fn wipes<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let (sent, _) = initiate_handshake(
            NodePrivateKey::random(),
            NodeKeyPair::new().public,
            SessionId::from(1),
            TAI64N::from(std::time::SystemTime::now()),
            true,
        )
        .unwrap();
        let SentHandshake {
            id: _,
            my_ephemeral,
            my_static,
            kem,
            handshake,
        } = sent;
        wipes(&my_ephemeral);
        wipes(&my_static);
        wipes(&kem.expect("a hybrid initiation"));
        wipes(&handshake);
    }

    /// The transport send path zero-pads each payload up to a 16-byte boundary before sealing
    /// (wireguard-go parity — see `session::PADDING_MULTIPLE`); the receiver delivers the decrypted
    /// payload with that padding intact. So a payload that round-trips through encrypt/decrypt comes
    /// back as `payload || zeros` up to the next multiple of 16. Helper to build that expected form.
    fn pad16(payload: &[u8]) -> Vec<PacketMut> {
        let mut v = payload.to_vec();
        v.resize(payload.len().next_multiple_of(16), 0);
        vec![PacketMut::from(v.as_slice())]
    }

    fn fixed_static(b: u8) -> x25519_dalek::StaticSecret {
        x25519_dalek::StaticSecret::from([b; 32])
    }

    /// Cross-implementation KAT for the WireGuard `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`
    /// handshake. We drive the real private [`HandshakeState`] mix sequence — the exact calls
    /// that production [`initiate_handshake`] and [`ReceivedHandshake::respond`] make — but with
    /// FIXED ephemeral and static keys, so the derived transport (split) keys are deterministic.
    /// The reference keys are produced by an independent Go reimplementation of wireguard-go's
    /// `device/noise-protocol.go` construction over `golang.org/x/crypto` v0.52.0 (go1.26.4);
    /// generator `tests/vectors/gen/wg`. Two independent implementations of the same KDF/AEAD/DH
    /// schedule agreeing byte-for-byte on the final transport keys proves our Noise handshake is
    /// wire-compatible with Go Tailscale / wireguard-go. A divergence fails closed (the responder
    /// can never decrypt the initiator's first transport frame) but breaks real interop.
    ///
    /// Fixed inputs (little-endian 32-byte fill): init static = 0x01, resp static = 0x02,
    /// init ephemeral = 0x03, resp ephemeral = 0x04, psk = 0x05, timestamp payload = 0x07×12.
    #[test]
    fn handshake_transport_keys_match_go_kat() {
        fn unhex32(s: &str) -> [u8; 32] {
            let mut out = [0u8; 32];
            for (i, byte) in out.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("valid hex");
            }
            out
        }

        // Fixed keypairs.
        let init_static_priv = NodePrivateKey::from([0x01; 32]);
        let init_static = NodeKeyPair::from(init_static_priv);
        let resp_static = NodeKeyPair::from(NodePrivateKey::from([0x02; 32]));
        let init_ephem = fixed_static(0x03);
        let resp_ephem = fixed_static(0x04);
        let init_ephem_pub = x25519_dalek::PublicKey::from(&init_ephem);
        let resp_ephem_pub = x25519_dalek::PublicKey::from(&resp_ephem);
        let psk = Psk::from([0x05; 32]);
        let timestamp = [0x07u8; 12];

        let init_static_dalek = x25519_dalek::StaticSecret::from(&init_static.private);
        let resp_static_pub_dalek = x25519_dalek::PublicKey::from(resp_static.public);

        // Confirm our clamped public keys match Go's curve25519 output (a guard that the fixed
        // inputs really are what the Go vectors were generated from).
        assert_eq!(
            init_ephem_pub.to_bytes(),
            unhex32("5dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22"),
            "init ephemeral public mismatch — fixed inputs diverged from the Go vector"
        );
        assert_eq!(
            resp_ephem_pub.to_bytes(),
            unhex32("ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10b"),
            "resp ephemeral public mismatch"
        );
        assert_eq!(
            NodePublicKey::from(&init_static.private).to_bytes(),
            unhex32("a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209"),
            "init static public mismatch"
        );
        assert_eq!(
            resp_static_pub_dalek.to_bytes(),
            unhex32("ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59"),
            "resp static public mismatch"
        );

        // --- Initiator builds the initiation (mirrors `initiate_handshake`). ---
        let mut static_sealed = [0u8; 32 + 16];
        let mut ts_sealed = [0u8; 12 + 16];
        let handshake = HandshakeState::new(resp_static.public, false)
            .mix_hash(init_ephem_pub.as_bytes()) // e
            .mix_key(init_ephem_pub.as_bytes()) // e (psk double-mix)
            .mix_key(init_ephem.diffie_hellman(&resp_static_pub_dalek).as_bytes()) // es
            .encrypt(
                NodePublicKey::from(&init_static.private).as_bytes(),
                &mut static_sealed,
            ); // s
        let handshake = handshake
            .mix_key(
                init_static_dalek
                    .diffie_hellman(&resp_static_pub_dalek)
                    .as_bytes(),
            ) // ss
            .encrypt(&timestamp, &mut ts_sealed); // payload

        // --- Responder continues from the same running state (mirrors `respond`). The decrypt
        // side on the real responder reconstructs an identical hash/chaining-key, so continuing
        // the initiator's state here is equivalent to the two-party transcript. ---
        let mut auth_tag = [0u8; 16];
        let init_static_pub_dalek = x25519_dalek::PublicKey::from(init_static.public);
        let session_keys = handshake
            .mix_hash(resp_ephem_pub.as_bytes()) // e
            .mix_key(resp_ephem_pub.as_bytes()) // e (psk double-mix)
            .mix_key(resp_ephem.diffie_hellman(&init_ephem_pub).as_bytes()) // ee
            .mix_key(resp_ephem.diffie_hellman(&init_static_pub_dalek).as_bytes()) // se (responder)
            .mix_psk(&psk) // psk
            .encrypt(&[], &mut auth_tag) // empty payload → auth tag
            .finish();

        // Go split: kdf2(ck, empty) → (send_key_i2r, recv_key_r2i), matching `finish()`'s
        // (initiator_to_responder, responder_to_initiator).
        let i2r: [u8; 32] = session_keys.initiator_to_responder.into();
        let r2i: [u8; 32] = session_keys.responder_to_initiator.into();
        assert_eq!(
            i2r,
            unhex32("a18cc809fd05b6b5f99644cf506f89dce368c2f54a9dbeb9a384f36c274317ef"),
            "initiator→responder transport key diverges from Go reference"
        );
        assert_eq!(
            r2i,
            unhex32("b1aa1b797d3a45da97552b8084ade493aa767f15af95854bc86557f6dacd851d"),
            "responder→initiator transport key diverges from Go reference"
        );

        // Also pin the three INTERMEDIATE sealed values against the Go vector, not just the final
        // transport keys. The keys transitively cover the chaining-key/hash schedule, but a divergence
        // in an AEAD seal (wrong nonce, wrong AAD = running hash, wrong key) that still happened to
        // land on the same final keys would slip past a keys-only assertion. These are the exact
        // ciphertext+tag bytes that go on the wire in the HandshakeInitiation (`s`, `timestamp`) and
        // HandshakeResponse (`empty`), so pinning them proves the on-wire sealed fields are
        // byte-identical to wireguard-go, closing the gap noted in the crypto-validation audit.
        fn unhex(s: &str) -> Vec<u8> {
            (0..s.len() / 2)
                .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("valid hex"))
                .collect()
        }
        assert_eq!(
            static_sealed.as_slice(),
            unhex("0a26599fb2188bb723276fc173af67616c817fc32fd04d686d87ec152fac10eed2bda3bb3b6f1eded6977684082284d8").as_slice(),
            "initiation `s` (init static, sealed) diverges from Go reference"
        );
        assert_eq!(
            ts_sealed.as_slice(),
            unhex("50fc41b4cbcf9deeba2039d1c21710e7081f158a3f5bb6ceb5c344e3").as_slice(),
            "initiation `timestamp` (sealed) diverges from Go reference"
        );
        assert_eq!(
            auth_tag.as_slice(),
            unhex("dad1dbbeb72c29c492bd43373a62c58b").as_slice(),
            "response `empty` payload auth tag (sealed) diverges from Go reference"
        );

        // Finally, pin the ASSEMBLED on-wire frame byte layout (everything except mac1/mac2) against
        // a Go-emitted frame. The sealed-value asserts above prove each field's *contents*; this
        // proves the `#[repr(C)]` struct serializes to the exact WireGuard wire order + offsets
        // (msg_type, little-endian sender/receiver indices, field sequence) Go produces — catching a
        // layout/endianness/padding divergence that field-content asserts can't. The Go vector uses
        // fixed indices (init sender = 0x11111111, resp sender = 0x22222222, resp receiver = init
        // sender); build the structs with the same and compare `as_bytes()` minus the trailing 32
        // mac bytes (mac1+mac2, a separate keyed-hash concern out of scope here). Closes tsr-dtr.
        use crate::messages::{HandshakeResponse, MessageType};
        const MAC_BYTES: usize = 32; // mac1[16] + mac2[16]

        let init_frame = HandshakeInitiation {
            msg_type: MessageType::HandshakeInitiation,
            _reserved: [0; 3],
            sender_id: SessionId::from(0x1111_1111u32),
            ephemeral_pub: init_ephem_pub.to_bytes(),
            static_pub_sealed: static_sealed,
            timestamp_sealed: ts_sealed,
            mac1: [0; 16],
            mac2: [0; 16],
        };
        let init_bytes = init_frame.as_bytes();
        assert_eq!(
            &init_bytes[..init_bytes.len() - MAC_BYTES],
            unhex("01000000111111115dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef220a26599fb2188bb723276fc173af67616c817fc32fd04d686d87ec152fac10eed2bda3bb3b6f1eded6977684082284d850fc41b4cbcf9deeba2039d1c21710e7081f158a3f5bb6ceb5c344e3").as_slice(),
            "HandshakeInitiation wire layout (pre-mac) diverges from the Go-emitted frame"
        );

        let resp_frame = HandshakeResponse {
            msg_type: MessageType::HandshakeResponse,
            _reserved: [0; 3],
            sender_id: SessionId::from(0x2222_2222u32),
            receiver_id: SessionId::from(0x1111_1111u32),
            ephemeral_pub: resp_ephem_pub.to_bytes(),
            auth_tag,
            mac1: [0; 16],
            mac2: [0; 16],
        };
        let resp_bytes = resp_frame.as_bytes();
        assert_eq!(
            &resp_bytes[..resp_bytes.len() - MAC_BYTES],
            unhex("020000002222222211111111ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10bdad1dbbeb72c29c492bd43373a62c58b").as_slice(),
            "HandshakeResponse wire layout (pre-mac) diverges from the Go-emitted frame"
        );
    }

    /// Parse a packet that must be a handshake initiation.
    pub(crate) fn as_init(pkt: &PacketMut) -> Initiation<'_> {
        match Message::try_from(pkt.as_ref()) {
            Ok(Message::HandshakeInitiation(init)) => init,
            _ => panic!("not a handshake initiation"),
        }
    }

    /// Parse a packet that must be a handshake response.
    pub(crate) fn as_resp(pkt: &PacketMut) -> Response<'_> {
        match Message::try_from(pkt.as_ref()) {
            Ok(Message::HandshakeResponse(resp)) => resp,
            _ => panic!("not a handshake response"),
        }
    }

    /// Port of wireguard-go `TestKDF`: `KDF1`, `KDF2` and `KDF3` on Go's three vectors (HKDF
    /// with BLAKE2s, the key as the HMAC key).
    #[test]
    fn kdf_matches_go_vectors() {
        let vectors: [(&[u8], &[u8], [&str; 3]); 3] = [
            (
                b"test-key",
                b"test-input",
                [
                    "6f0e5ad38daba1bea8a0d213688736f19763239305e0f58aba697f9ffc41c633",
                    "df1194df20802a4fe594cde27e92991c8cae66c366e8106aaa937a55fa371e8a",
                    "fac6e2745a325f5dc5d11a5b165aad08b0ada28e7b4e666b7c077934a4d76c24",
                ],
            ),
            (
                b"wireguard",
                b"wireguard",
                [
                    "491d43bbfdaa8750aaf535e334ecbfe5129967cd64635101c566d4caefda96e8",
                    "1e71a379baefd8a79aa4662212fcafe19a23e2b609a3db7d6bcba8f560e3d25f",
                    "31e1ae48bddfbe5de38f295e5452b1909a1b4e38e183926af3780b0c1e1f0160",
                ],
            ),
            (
                b"",
                b"",
                [
                    "8387b46bf43eccfcf349552a095d8315c4055beb90208fb1be23b894bc2ed5d0",
                    "58a0e5f6faefccf4807bff1f05fa8a9217945762040bcec2f4b4a62bdfe0e86e",
                    "0ce6ea98ec548f8e281e93e32db65621c45eb18dc6f0a7ad94178610a2f7338e",
                ],
            ),
        ];
        for (key, input, [t0, t1, t2]) in vectors {
            let (a, b, c) = must_hkdf3(key, input);
            assert_eq!(
                [hex::encode(a), hex::encode(b), hex::encode(c)],
                [t0, t1, t2]
            );
            let (a, b) = must_hkdf2(key, input);
            assert_eq!([hex::encode(a), hex::encode(b)], [t0, t1]);
        }
    }

    /// Every encoding of a point of small order that has 255 bits: 0, 1, the two points of order 8,
    /// and p-1, p and p+1. A key exchange with any of them gives zero, whatever the private key.
    fn low_order_points() -> Vec<[u8; 32]> {
        let near_p = |last: u8| {
            let mut point = [0xff; 32];
            (point[0], point[31]) = (last, 0x7f);
            point
        };
        let order_8 = [
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        ];
        let mut one = [0; 32];
        one[0] = 1;
        let mut points = vec![[0; 32], one, near_p(0xec), near_p(0xed), near_p(0xee)];
        points.extend(order_8.map(|hex| <[u8; 32]>::try_from(hex::decode(hex).unwrap()).unwrap()));
        points
    }

    /// An initiation to `to` whose sender knows no private key, or only the one of its static key:
    /// every value a low-order public key makes zero is sealed as zero. `mac1` is valid.
    fn initiation_with_zero_secrets(
        to: &NodeKeyPair,
        ephemeral: ([u8; 32], [u8; 32]),
        from: ([u8; 32], [u8; 32]),
    ) -> PacketMut {
        let ((ephemeral_pub, es), (static_pub, ss)) = (ephemeral, from);
        let mut msg = HandshakeInitiation {
            sender_id: SessionId::from(7),
            ephemeral_pub,
            ..Default::default()
        };
        HandshakeState::new(to.public, false)
            .mix_hash(&ephemeral_pub)
            .mix_key(&ephemeral_pub)
            .mix_key(&es)
            .encrypt(&static_pub, &mut msg.static_pub_sealed)
            .mix_key(&ss)
            .encrypt(TAI64N::now().as_bytes(), &mut msg.timestamp_sealed);
        let mut pkt = PacketMut::from(msg.as_bytes());
        MACSender::new(&to.public).write_macs(pkt.as_mut());
        pkt
    }

    /// The responder drops an initiation whose ephemeral key (`es`) or static key (`ss`) makes the
    /// shared secret zero, although each of its fields opens (wireguard-go
    /// `ConsumeMessageInitiation`, `device/noise-protocol.go:477-480,540-543`).
    #[test]
    fn an_initiation_with_a_zero_shared_secret_is_dropped() {
        let (me, peer) = (NodeKeyPair::new(), NodeKeyPair::new());
        let secret = |private: &x25519_dalek::StaticSecret| {
            *private.diffie_hellman(&me.public.into()).as_bytes()
        };
        let ephemeral = fixed_static(3);
        let ephemeral = (
            x25519_dalek::PublicKey::from(&ephemeral).to_bytes(),
            secret(&ephemeral),
        );
        let from = (
            peer.public.to_bytes(),
            secret(&x25519_dalek::StaticSecret::from(&peer.private)),
        );
        let received = |pkt: PacketMut| {
            ReceivedHandshake::new(as_init(&pkt), &me, &MACReceiver::new(&me.public)).is_some()
        };
        assert!(
            received(initiation_with_zero_secrets(&me, ephemeral, from)),
            "control: the same construction with honest keys is accepted"
        );
        for point in low_order_points() {
            let low = (point, [0; 32]);
            let name = hex::encode(point);
            assert!(
                !received(initiation_with_zero_secrets(&me, low, from)),
                "es {name}"
            );
            assert!(
                !received(initiation_with_zero_secrets(&me, ephemeral, low)),
                "ss {name}"
            );
        }
    }

    /// The responder refuses to answer when its ephemeral key meets a low-order key of the peer, in
    /// `ee` or in `se` (wireguard-go `CreateMessageResponse`, `device/noise-protocol.go`). Reading
    /// the initiation already refuses both keys, so the handshake is altered after that.
    #[test]
    fn a_response_with_a_zero_shared_secret_is_not_sent() {
        let (me, peer) = (NodeKeyPair::new(), NodeKeyPair::new());
        let respond = |ephemeral: Option<[u8; 32]>, from: Option<[u8; 32]>, hybrid| {
            let (_, mut pkt) = initiate_handshake(
                peer.private.clone(),
                me.public,
                SessionId::from(1),
                TAI64N::now(),
                hybrid,
            )
            .unwrap();
            MACSender::new(&me.public).write_macs(pkt.as_mut());
            let mut received =
                ReceivedHandshake::new(as_init(&pkt), &me, &MACReceiver::new(&me.public)).unwrap();
            if let Some(point) = ephemeral {
                received.peer_ephemeral = point.into();
            }
            if let Some(point) = from {
                received.peer_static = point.into();
            }
            let macs = MACSender::new(&peer.public);
            received
                .respond(SessionId::from(2), &[0; 32].into(), &macs, Instant::now())
                .is_some()
        };
        for hybrid in [false, true] {
            assert!(respond(None, None, hybrid), "control: honest keys");
            for point in low_order_points() {
                let name = hex::encode(point);
                assert!(!respond(Some(point), None, hybrid), "ee {name}");
                assert!(!respond(None, Some(point), hybrid), "se {name}");
            }
        }
    }

    /// The initiator drops a response whose ephemeral key makes `ee` and `se` zero, although its
    /// tag verifies (wireguard-go `ConsumeMessageResponse`, `device/noise-protocol.go`), and the
    /// initiation stays in flight for the real response.
    #[test]
    fn a_response_with_a_zero_shared_secret_is_dropped() {
        let (me, peer) = (NodeKeyPair::new(), NodeKeyPair::new());
        let psk = Psk::from([0; 32]);
        let (sent, mut initiation) = initiate_handshake(
            me.private.clone(),
            peer.public,
            SessionId::from(1),
            TAI64N::now(),
            false,
        )
        .unwrap();
        let state = sent.handshake.clone();
        let mac1 = MACSender::new(&peer.public).write_macs(initiation.as_mut());
        let mut handshake = Handshake::none();
        handshake.set_initiated(sent, mac1);
        let macs = MACReceiver::new(&me.public);
        let mut finish = |pkt: &PacketMut| {
            handshake
                .finish(as_resp(pkt), &psk, &macs, false, Instant::now())
                .is_some()
        };
        for point in low_order_points() {
            let mut msg = HandshakeResponse {
                sender_id: SessionId::from(2),
                receiver_id: SessionId::from(1),
                ephemeral_pub: point,
                ..Default::default()
            };
            state
                .clone()
                .mix_hash(&point)
                .mix_key(&point)
                .mix_key(&[0; 32]) // ee
                .mix_key(&[0; 32]) // se
                .mix_psk(&psk)
                .encrypt(&[], &mut msg.auth_tag);
            let mut pkt = PacketMut::from(msg.as_bytes());
            MACSender::new(&me.public).write_macs(pkt.as_mut());
            assert!(!finish(&pkt), "{}", hex::encode(point));
        }
        let (_, response, _) =
            ReceivedHandshake::new(as_init(&initiation), &peer, &MACReceiver::new(&peer.public))
                .unwrap()
                .respond(
                    SessionId::from(2),
                    &psk,
                    &MACSender::new(&me.public),
                    Instant::now(),
                )
                .unwrap();
        assert!(finish(&response), "the real response still completes");
    }

    /// No initiation is built for a static key of small order.
    #[test]
    fn an_initiation_to_a_low_order_static_key_is_not_built() {
        for point in low_order_points() {
            for hybrid in [false, true] {
                let sent = initiate_handshake(
                    NodePrivateKey::random(),
                    point.into(),
                    SessionId::from(1),
                    TAI64N::now(),
                    hybrid,
                );
                assert!(sent.is_none(), "{}", hex::encode(point));
            }
        }
    }

    /// The helper itself: zero for each low-order point, the plain X25519 result otherwise.
    #[test]
    fn dh_refuses_exactly_a_zero_result() {
        let secret = fixed_static(3);
        for point in low_order_points() {
            assert_eq!(secret.diffie_hellman(&point.into()).as_bytes(), &[0; 32]);
            assert!(dh(&secret, &point.into()).is_none());
        }
        let public = x25519_dalek::PublicKey::from(&fixed_static(4));
        assert_eq!(
            dh(&secret, &public).unwrap().as_bytes(),
            secret.diffie_hellman(&public).as_bytes()
        );
    }

    #[test]
    fn test_handshake() {
        handshake_round_trip(false);
        handshake_round_trip(true);
    }

    fn handshake_round_trip(hybrid: bool) {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let psk = rand::random();

        // Peer A sends a handshake initiation...
        let a_mac_send = MACSender::new(&b_static.public);
        let a_mac_recv = MACReceiver::new(&a_static.public);
        let a_session = SessionId::random(); // A wants to receive at this ID
        let a_init_time = TAI64N::now();
        let (a_handshake, mut init_pkt) = initiate_handshake(
            a_static.private,
            b_static.public,
            a_session,
            a_init_time,
            hybrid,
        )
        .unwrap();
        assert_eq!(init_pkt.as_ref().len(), if hybrid { 1348 } else { 148 });
        let handshake_mac = a_mac_send.write_macs(init_pkt.as_mut());

        let mut a_handshake = Handshake {
            initiated: Some((a_handshake.id, Box::new(a_handshake), handshake_mac)),
            last_timestamp: None,
        };

        // Peer B receives it and responds
        let init_pkt = as_init(&init_pkt);
        assert_eq!(init_pkt.is_hybrid(), hybrid);
        if let Some(sealed) = init_pkt.kem_ek_sealed() {
            // Go `TestHybridHandshake`: the (sealed) ML-KEM key is not the all-zero key.
            assert_ne!(sealed[..], [0; KEM_EK_SEALED_LEN][..]);
        }
        let b_mac_send = MACSender::new(&a_static.public);
        let b_mac_recv = MACReceiver::new(&b_static.public);
        let b_handshake = ReceivedHandshake::new(init_pkt, &b_static, &b_mac_recv)
            .expect("peer B should successfully process A's handshake initiation");
        assert_eq!(b_handshake.peer_static, a_static.public);
        assert_eq!(b_handshake.timestamp, a_init_time);
        assert_eq!(b_handshake.is_hybrid(), hybrid);
        // Go `TestNoiseHandshake`: after the initiation both sides hold the same chaining key and
        // transcript hash.
        let a_state = &a_handshake.initiated.as_ref().unwrap().1.handshake;
        assert_eq!(a_state.chaining_key, b_handshake.handshake.chaining_key);
        assert_eq!(a_state.hash, b_handshake.handshake.hash);
        let b_session = SessionId::random(); // B wants to receive at this ID
        let (mut b_session, response_pkt, _) = b_handshake
            .respond(b_session, &psk, &b_mac_send, Instant::now())
            .unwrap();

        // Peer A receives response
        assert_eq!(response_pkt.as_ref().len(), if hybrid { 1196 } else { 92 });
        let response_pkt = as_resp(&response_pkt);
        if let Some(sealed) = response_pkt.kem_ct_sealed() {
            assert_ne!(sealed[..], [0; KEM_CT_SEALED_LEN][..]);
        }
        let Some(mut a_session) =
            a_handshake.finish(response_pkt, &psk, &a_mac_recv, hybrid, Instant::now())
        else {
            panic!("failed to process handshake response from peer B");
        };
        // Go `TestNoiseHandshake` derives the initiator's keypair as initiator and the
        // responder's as responder (`BeginSymmetricSession`).
        assert!(a_session.is_initiator && !b_session.is_initiator);

        // They can now communicate
        let mut packets = vec![PacketMut::from("xyzzy".as_bytes())];
        a_session.send.encrypt(packets.iter_mut(), 0);
        let b_received = b_session.recv.decrypt(packets);
        assert_eq!(b_received, pad16(b"xyzzy"));

        let mut packets = vec![PacketMut::from("plover".as_bytes())];
        b_session.send.encrypt(&mut packets, 0);
        let a_received = a_session.recv.decrypt(packets);
        assert_eq!(a_received, pad16(b"plover"));
    }
}

#[cfg(test)]
#[path = "handshake_hybrid_kat.rs"]
mod hybrid_kat;

//! Pre-signed Tailnet Lock auth keys (`<authkey>--TL<sig>-<priv>`), mirroring Go `tka/sig.go:442-498`
//! and `ipn/ipnlocal/tailnet-lock.go:1226-1258`.
//!
//! A trusted signing node can wrap a pre-auth key with a [`SigKind::Credential`] signature and the
//! corresponding ephemeral Ed25519 signing key. A joining node unwraps the suffix during
//! registration, sends only the plain pre-auth key to control, and signs its own node public key
//! with [`sign_by_credential`] to produce `RegisterRequest.NodeKeySignature`.

use alloc::{string::String, vec::Vec};
use core::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};

use crate::{
    NodeKeySignature, SigKind, TkaError, decode_node_key_signature, node_key_binary,
    sign_rotation_wrap,
};

/// Delimiter separating the plain auth key from the Tailnet Lock credential suffix
/// (Go `tka.DecodeWrappedAuthkey`, `tka/sig.go:468`; `TailnetLockWrapPreauthKey`,
/// `ipn/ipnlocal/tailnet-lock.go:1257`).
const WRAPPED_AUTHKEY_PREFIX: &str = "--TL";

/// The unwrapped components of a Tailnet Lock pre-signed auth key
/// (`<authkey>--TL<base64(cbor(SigCredential))>-<base64(ed25519_priv64)>`).
///
/// Produced by [`decode_wrapped_authkey`] (Go `tka.DecodeWrappedAuthkey`, `tka/sig.go:467-498`).
/// `Debug` redacts both `auth_key` and `signing_key` so secrets cannot leak into logs.
#[derive(Clone)]
pub struct WrappedAuthkey<'a> {
    /// The plain pre-auth key with the `--TL...` suffix removed.
    pub auth_key: &'a str,
    /// The decoded [`NodeKeySignature`] (expected to have [`SigKind::Credential`]).
    pub sig: NodeKeySignature,
    /// The Ed25519 credential signing key authorized by `sig.wrapping_pubkey`.
    pub signing_key: ed25519_dalek::SigningKey,
}

impl fmt::Debug for WrappedAuthkey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedAuthkey")
            .field("auth_key", &"<redacted>")
            .field("sig", &self.sig)
            .field("signing_key", &"<redacted>")
            .finish()
    }
}

/// Errors returned when a `--TL`-suffixed auth key cannot be decoded (Go
/// `tka.DecodeWrappedAuthkey`, `tka/sig.go:467-498`).
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum WrappedAuthkeyError {
    /// The `--TL` suffix did not contain the `-` delimiter separating signature and private key.
    #[error("decoding wrapped auth-key: did not find delimiter")]
    MissingDelimiter,
    /// The signature portion was not valid unpadded standard base64 (`base64.RawStdEncoding`).
    #[error("decoding wrapped auth-key: signature base64 decode failed")]
    SignatureBase64,
    /// The private-key portion was not valid unpadded standard base64 (`base64.RawStdEncoding`).
    #[error("decoding wrapped auth-key: private key base64 decode failed")]
    PrivateKeyBase64,
    /// The signature CBOR failed to decode into a [`NodeKeySignature`].
    #[error("decoding wrapped auth-key: signature decode failed: {0}")]
    SignatureDecode(TkaError),
    /// The private key was not a valid 64-byte Go `ed25519.PrivateKey` (`seed || pubkey`).
    #[error("decoding wrapped auth-key: invalid Ed25519 private key")]
    InvalidPrivateKey,
}

/// Separate Tailnet Lock wrapping information from an auth key, if present (Go
/// `tka.DecodeWrappedAuthkey`, `tka/sig.go:467-498`).
///
/// - Returns `Ok(None)` if `wrapped_auth_key` does not contain `--TL` (an ordinary auth key).
/// - Returns `Ok(Some(WrappedAuthkey))` if the suffix decoded into a [`NodeKeySignature`] and a
///   valid 64-byte Ed25519 private key (`seed || pubkey`, matching Go `crypto/ed25519.PrivateKey`).
/// - Returns `Err(WrappedAuthkeyError)` if `--TL` was present but the suffix could not be decoded.
///   Callers matching Go's `doLogin` log the error and fall back to sending the original auth key
///   unchanged.
pub fn decode_wrapped_authkey(
    wrapped_auth_key: &str,
) -> Result<Option<WrappedAuthkey<'_>>, WrappedAuthkeyError> {
    let Some((auth_key, suffix)) = wrapped_auth_key.split_once(WRAPPED_AUTHKEY_PREFIX) else {
        return Ok(None);
    };
    let Some((sig_b64, priv_b64)) = suffix.split_once('-') else {
        return Err(WrappedAuthkeyError::MissingDelimiter);
    };

    let raw_sig = STANDARD_NO_PAD
        .decode(sig_b64)
        .map_err(|_| WrappedAuthkeyError::SignatureBase64)?;
    let mut raw_priv = STANDARD_NO_PAD
        .decode(priv_b64)
        .map_err(|_| WrappedAuthkeyError::PrivateKeyBase64)?;

    let sig = decode_node_key_signature(&raw_sig).map_err(WrappedAuthkeyError::SignatureDecode)?;

    let mut keypair = [0u8; 64];
    if raw_priv.len() != keypair.len() {
        raw_priv.fill(0);
        return Err(WrappedAuthkeyError::InvalidPrivateKey);
    }
    keypair.copy_from_slice(&raw_priv);
    raw_priv.fill(0);

    let signing_key = ed25519_dalek::SigningKey::from_keypair_bytes(&keypair)
        .map_err(|_| WrappedAuthkeyError::InvalidPrivateKey);
    keypair.fill(0);
    let signing_key = signing_key?;

    Ok(Some(WrappedAuthkey {
        auth_key,
        sig,
        signing_key,
    }))
}

/// Sign `node_key` using a credential key whose signing authority was delegated by a
/// [`SigKind::Credential`] signature (Go `tka.SignByCredential`, `tka/sig.go:442-460`).
///
/// Produces the canonical CBOR bytes of `NodeKeySignature { SigKind: SigRotation, Pubkey:
/// node_key_binary(node_key), Nested: wrapped }` signed with RFC 8032 Ed25519 (`ed25519.Sign`).
///
/// # Errors
///
/// Returns [`TkaError::Decode`] if `wrapped.sig_kind != SigKind::Credential` (matching Go
/// `tka/sig.go:443-445`).
pub fn sign_by_credential(
    signing_key: &ed25519_dalek::SigningKey,
    wrapped: &NodeKeySignature,
    node_key: &[u8; 32],
) -> Result<Vec<u8>, TkaError> {
    if wrapped.sig_kind != SigKind::Credential {
        return Err(TkaError::Decode("wrapped signature must be a credential"));
    }
    let nk = node_key_binary(node_key);
    Ok(sign_rotation_wrap(&nk, Some(wrapped.clone()), signing_key).serialize())
}

impl NodeKeySignature {
    /// Build a **`Credential`** [`NodeKeySignature`] delegating node-key signing authority to
    /// `wrapping_pubkey`, signed by the trusted Tailnet Lock key `tka_key` (Go
    /// `LocalBackend.TailnetLockWrapPreauthKey`, `ipn/ipnlocal/tailnet-lock.go:1246-1254`).
    pub fn sign_credential(
        tka_key: &ed25519_dalek::SigningKey,
        wrapping_pubkey: &[u8; 32],
    ) -> NodeKeySignature {
        use ed25519_dalek::Signer;
        let mut sig = NodeKeySignature {
            sig_kind: SigKind::Credential,
            pubkey: Vec::new(),
            key_id: tka_key.verifying_key().to_bytes().to_vec(),
            signature: Vec::new(),
            nested: None,
            wrapping_pubkey: wrapping_pubkey.to_vec(),
        };
        let sig_hash = sig.sig_hash();
        sig.signature = tka_key.sign(&sig_hash).to_bytes().to_vec();
        sig
    }
}

/// Wrap `preauth_key` with a Tailnet Lock [`SigKind::Credential`] signature and its Ed25519
/// signing key (`<preauth_key>--TL<base64(cbor(sig))>-<base64(ed25519_priv64)>`), matching Go
/// `LocalBackend.TailnetLockWrapPreauthKey` (`ipn/ipnlocal/tailnet-lock.go:1226-1258`).
pub fn encode_wrapped_authkey(
    preauth_key: &str,
    tka_key: &ed25519_dalek::SigningKey,
    credential_key: &ed25519_dalek::SigningKey,
) -> String {
    let pub_bytes = credential_key.verifying_key().to_bytes();
    let sig = NodeKeySignature::sign_credential(tka_key, &pub_bytes);
    let mut keypair = credential_key.to_keypair_bytes();
    let encoded = alloc::format!(
        "{preauth_key}{WRAPPED_AUTHKEY_PREFIX}{}-{}",
        STANDARD_NO_PAD.encode(sig.serialize()),
        STANDARD_NO_PAD.encode(keypair),
    );
    keypair.fill(0);
    encoded
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::{AumHash, Authority, Key, KeyKind, State};

    /// Literal wrapped auth-key vector from Go `tka/sig_test.go:479`.
    const GO_WRAPPED_AUTH_KEY: &str = "tskey-auth-k7UagY1CNTRL-ZZZZZ--TLpAEDA1ggnXuw4/fWnNWUwcoOjLemhOvml1juMl5lhLmY5sBUsj8EWEAfL2gdeD9g8VDw5tgcxCiHGlEb67BgU2DlFzZApi4LheLJraA+pYjTGChVhpZz1iyiBPD+U2qxDQAbM3+WFY0EBlggxmVqG53Hu0Rg+KmHJFMlUhfgzo+AQP6+Kk9GzvJJOs4-k36RdoSFqaoARfQo0UncHAV0t3YTqrkD5r/z2jTrE43GZWobnce7RGD4qYckUyVSF+DOj4BA/r4qT0bO8kk6zg";

    /// Go `tka/sig_test.go:464-501` (`TestDecodeWrappedAuthkey`): an unwrapped auth key returns
    /// `Ok(None)`; Go's literal wrapped vector decodes cleanly, its inner `SigCredential` verifies,
    /// and `sign_by_credential` produces a signature accepted by `Authority::node_key_authorized`.
    #[test]
    fn decode_and_sign_go_wrapped_authkey_vector() {
        assert!(
            decode_wrapped_authkey("tskey-32mjsdkdsffds9o87dsfkjlh")
                .unwrap()
                .is_none()
        );

        let wrapped = decode_wrapped_authkey(GO_WRAPPED_AUTH_KEY)
            .expect("valid wrapped key")
            .expect("wrapped");
        assert_eq!(wrapped.auth_key, "tskey-auth-k7UagY1CNTRL-ZZZZZ");
        assert_eq!(wrapped.sig.sig_kind, SigKind::Credential);
        assert_eq!(
            wrapped.signing_key.verifying_key().to_bytes().as_slice(),
            wrapped.sig.wrapping_pubkey.as_slice()
        );

        // Build an Authority trusting the key that signed Go's SigCredential vector.
        let auth = Authority::from_state(
            AumHash([0u8; 32]),
            State {
                keys: alloc::vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 2,
                    public: wrapped.sig.key_id.clone(),
                }],
            },
        );

        // A bare SigCredential cannot authorize a node (Go `tka/sig_test.go:241`).
        let node_a = [0xAAu8; 32];
        assert_eq!(
            auth.node_key_authorized(&node_a, &wrapped.sig.serialize()),
            Err(TkaError::CredentialCannotAuthorize)
        );

        // Two distinct nodes signed by the same wrapped auth key are both authorized
        // (Go `ipn/ipnlocal/tailnet-lock_test.go:651-675`), and neither signature authorizes a
        // third node.
        let node_b = [0xBBu8; 32];
        let node_c = [0xCCu8; 32];
        let sig_a = sign_by_credential(&wrapped.signing_key, &wrapped.sig, &node_a).unwrap();
        let sig_b = sign_by_credential(&wrapped.signing_key, &wrapped.sig, &node_b).unwrap();

        auth.node_key_authorized(&node_a, &sig_a).unwrap();
        auth.node_key_authorized(&node_b, &sig_b).unwrap();
        assert_eq!(
            auth.node_key_authorized(&node_c, &sig_a),
            Err(TkaError::NodeKeyMismatch)
        );
    }

    /// Round-trip `encode_wrapped_authkey` -> `decode_wrapped_authkey` -> `sign_by_credential` ->
    /// `Authority::node_key_authorized`, matching Go `ipn/ipnlocal/tailnet-lock.go:1234-1258`.
    #[test]
    fn encode_decode_sign_roundtrip() {
        let tka_key = SigningKey::from_bytes(&[0x11u8; 32]);
        let cred_key = SigningKey::from_bytes(&[0x22u8; 32]);
        let node_key = [0x33u8; 32];

        let wrapped_str = encode_wrapped_authkey("tskey-auth-abc123", &tka_key, &cred_key);
        let wrapped = decode_wrapped_authkey(&wrapped_str).unwrap().unwrap();
        assert_eq!(wrapped.auth_key, "tskey-auth-abc123");
        assert_eq!(wrapped.sig.sig_kind, SigKind::Credential);
        assert_eq!(wrapped.signing_key.to_bytes(), cred_key.to_bytes());

        let nks = sign_by_credential(&wrapped.signing_key, &wrapped.sig, &node_key).unwrap();
        let auth = Authority::from_state(
            AumHash([0u8; 32]),
            State {
                keys: alloc::vec![Key {
                    kind: KeyKind::Ed25519,
                    votes: 1,
                    public: tka_key.verifying_key().to_bytes().to_vec(),
                }],
            },
        );
        auth.node_key_authorized(&node_key, &nks).unwrap();
    }

    /// Go `tka/sig.go:443-445`: `sign_by_credential` refuses non-`Credential` signatures.
    #[test]
    fn sign_by_credential_rejects_non_credential_signatures() {
        let tka_key = SigningKey::from_bytes(&[0x11u8; 32]);
        let cred_key = SigningKey::from_bytes(&[0x22u8; 32]);
        let node_key = [0x33u8; 32];

        let direct = NodeKeySignature::sign_direct(&node_key, &tka_key);
        assert!(matches!(
            sign_by_credential(&cred_key, &direct, &node_key),
            Err(TkaError::Decode(_))
        ));

        let rotation = NodeKeySignature::sign_rotation(&node_key, &tka_key, &cred_key);
        assert!(matches!(
            sign_by_credential(&cred_key, &rotation, &node_key),
            Err(TkaError::Decode(_))
        ));
    }

    /// Malformed `--TL` suffixes return typed errors rather than panicking.
    #[test]
    fn decode_wrapped_authkey_rejects_malformed_suffixes() {
        assert_eq!(
            decode_wrapped_authkey("tskey-auth-abc--TLnodelimiter").unwrap_err(),
            WrappedAuthkeyError::MissingDelimiter
        );
        assert_eq!(
            decode_wrapped_authkey("tskey-auth-abc--TL!!!-AAAA").unwrap_err(),
            WrappedAuthkeyError::SignatureBase64
        );
        // Padded base64 is rejected because Go uses base64.RawStdEncoding.
        assert_eq!(
            decode_wrapped_authkey("tskey-auth-abc--TLAA==-AAAA").unwrap_err(),
            WrappedAuthkeyError::SignatureBase64
        );
        assert_eq!(
            decode_wrapped_authkey("tskey-auth-abc--TLpA-!!!").unwrap_err(),
            WrappedAuthkeyError::PrivateKeyBase64
        );
        assert!(matches!(
            decode_wrapped_authkey("tskey-auth-abc--TLAAAA-AAAA").unwrap_err(),
            WrappedAuthkeyError::SignatureDecode(_)
        ));

        // Valid CBOR signature + wrong-length private key (32 bytes instead of 64).
        let tka_key = SigningKey::from_bytes(&[0x11u8; 32]);
        let cred_key = SigningKey::from_bytes(&[0x22u8; 32]);
        let sig = NodeKeySignature::sign_credential(&tka_key, &cred_key.verifying_key().to_bytes());
        let short_priv = alloc::format!(
            "tskey-auth-abc--TL{}-{}",
            STANDARD_NO_PAD.encode(sig.serialize()),
            STANDARD_NO_PAD.encode(cred_key.to_bytes()),
        );
        assert_eq!(
            decode_wrapped_authkey(&short_priv).unwrap_err(),
            WrappedAuthkeyError::InvalidPrivateKey
        );

        // Valid CBOR signature + 64-byte private key whose public half does not match the seed.
        let mut bad_keypair = cred_key.to_keypair_bytes();
        bad_keypair[63] ^= 0xFF;
        let mismatched_priv = alloc::format!(
            "tskey-auth-abc--TL{}-{}",
            STANDARD_NO_PAD.encode(sig.serialize()),
            STANDARD_NO_PAD.encode(bad_keypair),
        );
        assert_eq!(
            decode_wrapped_authkey(&mismatched_priv).unwrap_err(),
            WrappedAuthkeyError::InvalidPrivateKey
        );
    }

    /// `WrappedAuthkey`'s `Debug` implementation must redact both the auth key and signing key.
    #[test]
    fn wrapped_authkey_debug_is_redacted() {
        let wrapped = decode_wrapped_authkey(GO_WRAPPED_AUTH_KEY)
            .unwrap()
            .unwrap();
        let dbg = alloc::format!("{wrapped:?}");
        assert!(dbg.contains("<redacted>"), "Debug should redact: {dbg}");
        assert!(
            !dbg.contains("k7UagY1CNTRL"),
            "Debug must not leak auth_key: {dbg}"
        );
        assert!(
            !dbg.contains("k36RdoSF"),
            "Debug must not leak signing_key: {dbg}"
        );
    }
}

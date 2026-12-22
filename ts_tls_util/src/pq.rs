//! The `X25519MLKEM768` TLS 1.3 key exchange (`draft-ietf-tls-ecdhe-mlkem`) for rustls' ring
//! provider, which has no ML-KEM group of its own.
//!
//! X25519 comes from ring and ML-KEM-768 from `ml-kem`, the crate `ts_tunnel` uses. The ML-KEM part
//! comes first in both key shares and in the shared secret.

use ml_kem::{
    Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Generate, KeyExport, MlKem768,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use tokio_rustls::rustls::{
    Error, NamedGroup, PeerMisbehaved, ProtocolVersion,
    crypto::{
        ActiveKeyExchange, CompletedKeyExchange, GetRandomFailed, SharedSecret, SupportedKxGroup,
        ring::kx_group::X25519,
    },
    ffdhe_groups::FfdheGroup,
};
use zeroize::Zeroize;

/// Length of an encoded ML-KEM-768 encapsulation key, the client's ML-KEM share.
const EK_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext, the server's ML-KEM share.
const CT_LEN: usize = 1088;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// The hybrid post-quantum group `X25519MLKEM768`.
pub(crate) static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let x25519 = X25519.start()?;
        let decap = DecapsulationKey::<MlKem768>::try_generate_from_rng(&mut SysRng)
            .map_err(|_| GetRandomFailed)?;
        let pub_key = concat(&decap.encapsulation_key().to_bytes(), x25519.pub_key());
        Ok(Box::new(Active {
            x25519,
            decap: Box::new(decap),
            pub_key,
        }))
    }

    // The server's side. A KEM's response depends on the client's share, so the default, which
    // starts an independent exchange, would be wrong.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (ek, x25519_share) = client_share
            .split_first_chunk::<EK_LEN>()
            .ok_or(INVALID_KEY_SHARE)?;
        let ek = EncapsulationKey::<MlKem768>::new(&(*ek).into()).map_err(|_| INVALID_KEY_SHARE)?;
        let x25519 = X25519.start_and_complete(x25519_share)?;
        let (ct, mut ss) = ek.encapsulate_with_rng(&mut UnwrapErr(SysRng));
        let secret = concat(&ss, x25519.secret.secret_bytes());
        ss.zeroize();
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: concat(&ct, &x25519.pub_key),
            secret: secret.into(),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    x25519: Box<dyn ActiveKeyExchange>,
    /// Wiped on drop by `ml-kem`.
    decap: Box<DecapsulationKey<MlKem768>>,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        let (ct, x25519_share) = server_share
            .split_first_chunk::<CT_LEN>()
            .ok_or(INVALID_KEY_SHARE)?;
        // ring rejects an X25519 share of the wrong length and an all-zero result.
        let x25519 = self.x25519.complete(x25519_share)?;
        // A ciphertext that was not made for this key yields an unrelated secret (implicit
        // rejection), and the handshake fails at the Finished message.
        let mut ss = self.decap.decapsulate(&(*ct).into());
        let secret = concat(&ss, x25519.secret_bytes());
        ss.zeroize();
        Ok(secret.into())
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// `a || b`, allocated once so that no copy of a secret is left behind by a reallocation.
fn concat(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_agree_and_shares_have_the_draft_layout() {
        let client = X25519MLKEM768.start().unwrap();
        assert_eq!(client.pub_key().len(), EK_LEN + 32);
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), CT_LEN + 32);
        let secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(secret.secret_bytes().len(), 64);
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
    }

    /// The client's secret against a server put together from the primitives, so that a wrong order of
    /// the parts cannot cancel out as it would between two ends of the same code.
    #[test]
    fn client_puts_ml_kem_first_in_shares_and_secret() {
        let client = X25519MLKEM768.start().unwrap();
        let (ek, x25519) = client.pub_key().split_first_chunk::<EK_LEN>().unwrap();
        let ek = EncapsulationKey::<MlKem768>::new(&(*ek).into()).unwrap();
        let (ct, ml_kem_secret) = ek.encapsulate_with_rng(&mut UnwrapErr(SysRng));
        let x25519 = X25519.start_and_complete(x25519).unwrap();

        let secret = client
            .complete(&[&ct[..], &x25519.pub_key].concat())
            .unwrap();
        assert_eq!(
            secret.secret_bytes(),
            [&ml_kem_secret[..], x25519.secret.secret_bytes()].concat()
        );
    }

    #[test]
    fn malformed_shares_are_rejected() {
        let client_share = X25519MLKEM768.start().unwrap().pub_key().to_vec();
        for len in [0, 32, EK_LEN, client_share.len() - 1] {
            assert!(
                X25519MLKEM768
                    .start_and_complete(&client_share[..len])
                    .is_err(),
                "client share of {len} bytes"
            );
        }
        // Not reduced modulo q, which FIPS 203 requires the peer to reject.
        let mut unreduced = client_share.clone();
        unreduced[..3].fill(0xff);
        assert!(X25519MLKEM768.start_and_complete(&unreduced).is_err());

        let server_share = X25519MLKEM768
            .start_and_complete(&client_share)
            .unwrap()
            .pub_key;
        for share in [&server_share[..CT_LEN], &server_share[..CT_LEN + 31], &[]] {
            assert!(X25519MLKEM768.start().unwrap().complete(share).is_err());
        }
        // A low-order X25519 point contributes nothing.
        let mut low_order = server_share.clone();
        low_order[CT_LEN..].fill(0);
        assert!(
            X25519MLKEM768
                .start()
                .unwrap()
                .complete(&low_order)
                .is_err()
        );
    }
}

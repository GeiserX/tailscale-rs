//! ML-KEM-768 for the hybrid handshake, kept behind this small module so the backend can be
//! swapped (for example for `libcrux-ml-kem`) without touching the Noise code.

use ml_kem::{
    Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Generate, KeyExport, MlKem768,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zeroize::{Zeroize, Zeroizing};

/// Length of an encoded ML-KEM-768 encapsulation key.
pub const EK_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext.
pub const CT_LEN: usize = 1088;

/// A KEM ciphertext and the shared secret it encapsulates.
pub type Encapsulated = (Box<[u8; CT_LEN]>, Zeroizing<[u8; 32]>);

/// The initiator's ephemeral ML-KEM-768 decapsulation key. Wiped on drop by `ml-kem`.
pub struct DecapKey(DecapsulationKey<MlKem768>);

impl DecapKey {
    /// A fresh key from the OS CSPRNG.
    pub fn generate() -> Self {
        Self(DecapsulationKey::generate_from_rng(&mut UnwrapErr(SysRng)))
    }

    /// The key for a FIPS 203 seed `d || z` (Go `mlkem.NewDecapsulationKey768`).
    #[cfg(test)]
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        Self(DecapsulationKey::from_seed((*seed).into()))
    }

    /// The encoded encapsulation key.
    pub fn ek_bytes(&self) -> [u8; EK_LEN] {
        self.0.encapsulation_key().to_bytes().into()
    }

    /// Decapsulate. A ciphertext that was not made for this key yields an unrelated secret
    /// (implicit rejection), so the handshake fails later at the authentication tag.
    pub fn decapsulate(&self, ct: &[u8; CT_LEN]) -> Zeroizing<[u8; 32]> {
        let mut ss = self.0.decapsulate(&(*ct).into());
        wiped_secret(&mut ss)
    }
}

/// The initiator's encapsulation key, as received and validated by the responder.
pub struct EncapKey(EncapsulationKey<MlKem768>);

impl EncapKey {
    /// Decode and validate an encapsulation key (the FIPS 203 modulus check, Go
    /// `mlkem.NewEncapsulationKey768`). `None` if the key is invalid.
    pub fn new(ek: &[u8; EK_LEN]) -> Option<Self> {
        EncapsulationKey::new(&(*ek).into()).ok().map(Self)
    }

    /// Encapsulate a fresh secret with randomness from the OS CSPRNG.
    pub fn encapsulate(&self) -> Encapsulated {
        let (ct, mut ss) = self.0.encapsulate_with_rng(&mut UnwrapErr(SysRng));
        (Box::new(ct.into()), wiped_secret(&mut ss))
    }
}

/// Copy a KEM shared secret into a `Zeroizing` buffer and wipe the source. `ml_kem::SharedKey` is
/// a plain `Copy` array with no drop wipe, so converting it with `into()` would leave the raw
/// value behind on the stack. This covers the values this module owns, not the backend's own
/// scratch.
fn wiped_secret(ss: &mut [u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0; 32]);
    out.copy_from_slice(ss);
    ss.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both sides of the exchange end up with the same, non-zero secret: the copy into the
    /// `Zeroizing` buffer happens before the source is wiped.
    #[test]
    fn encapsulated_secret_decapsulates_to_the_same_value() {
        let dk = DecapKey::generate();
        let ek = EncapKey::new(&dk.ek_bytes()).expect("a generated key is valid");
        let (ct, ss) = ek.encapsulate();
        assert_ne!(*ss, [0; 32]);
        assert_eq!(*dk.decapsulate(&ct), *ss);
    }

    #[test]
    fn wiped_secret_copies_then_wipes_the_source() {
        let mut raw = [7u8; 32];
        let out = wiped_secret(&mut raw);
        assert_eq!(*out, [7; 32]);
        assert_eq!(raw, [0; 32]);
    }
}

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

// The only field wipes itself on drop (`ml-kem`'s `ZeroizeOnDrop`).
impl zeroize::ZeroizeOnDrop for DecapKey {}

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
        let out = wiped_secret(&mut ss);
        #[cfg(test)]
        tests::note_raw_secret_after_use(&ss);
        out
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
        let out = wiped_secret(&mut ss);
        #[cfg(test)]
        tests::note_raw_secret_after_use(&ss);
        (Box::new(ct.into()), out)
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
    use std::cell::Cell;

    use super::*;

    thread_local! {
        /// How many raw shared secrets this thread's KEM calls held all-zero once done with them.
        static WIPED: Cell<usize> = const { Cell::new(0) };
    }

    /// Called by [`EncapKey::encapsulate`] and [`DecapKey::decapsulate`] with their own raw
    /// `SharedKey` once they are done with it; counts it if it is all zero.
    pub(super) fn note_raw_secret_after_use(ss: &[u8]) {
        if ss.iter().all(|&b| b == 0) {
            WIPED.with(|n| n.set(n.get() + 1));
        }
    }

    /// Run `f` and return how many raw secrets it left wiped on this thread.
    fn wipes_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
        let before = WIPED.with(Cell::get);
        let out = f();
        (out, WIPED.with(Cell::get) - before)
    }

    /// Both production paths leave their own raw shared secret zeroed, exactly once each.
    /// Converting the `SharedKey` directly, or wiping a copy of it, would leave the raw value
    /// behind and still agree on the secret, so
    /// [`encapsulated_secret_decapsulates_to_the_same_value`] alone cannot catch that.
    #[test]
    fn encapsulate_and_decapsulate_each_wipe_their_raw_secret() {
        let dk = DecapKey::generate();
        let ek = EncapKey::new(&dk.ek_bytes()).expect("a generated key is valid");
        let ((ct, ss), wiped) = wipes_during(|| ek.encapsulate());
        assert_eq!(wiped, 1, "encapsulate must wipe its raw secret");
        let (dss, wiped) = wipes_during(|| dk.decapsulate(&ct));
        assert_eq!(wiped, 1, "decapsulate must wipe its raw secret");
        assert_eq!(*dss, *ss);
    }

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

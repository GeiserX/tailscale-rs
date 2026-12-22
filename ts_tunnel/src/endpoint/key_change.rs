//! Private-key changes: [`Endpoint::set_private_key`], a port of wireguard-go `Device.SetPrivateKey`
//! (`device/device.go:471-524`). Tailscale calls it when the node key rotates, after magicsock has
//! the new key (`wgengine/userspace.go:888-899`).
//!
//! The call does at most one peer removal and one pass over the peers that writes pointers and
//! counters. The initiations it takes out of the peers leave in the returned [`KeyChanged`], to be
//! wiped when the caller drops it, after releasing any lock it shares with the packet path. The old
//! identity and a removed peer are dropped inside the call.

use core::fmt;

use subtle::ConstantTimeEq;
use ts_keys::{NodeKeyPair, NodePrivateKey, NodePublicKey};
use zeroize::Zeroizing;

use super::Endpoint;
use crate::{
    PeerId,
    handshake::SentHandshake,
    macs::{CookieGenerator, MACReceiver},
};

/// The endpoint's static identity: the private key and the state derived from its public half.
///
/// wireguard-go keeps the same three in `device.staticIdentity` and `device.cookieChecker` and
/// replaces them together (`device/device.go:501-505`).
pub(super) struct Identity {
    pub(super) key: NodeKeyPair,
    /// Verifies `mac1` on inbound handshake messages addressed to `key.public`.
    pub(super) my_cookie: MACReceiver,
    /// Responder-side cookie issuance under `key.public`, consulted only while the endpoint is
    /// under load, with no secret drawn yet (Go `CookieChecker.Init`).
    pub(super) cookies: CookieGenerator,
}

impl Identity {
    pub(super) fn new(key: NodeKeyPair) -> Self {
        Self {
            my_cookie: MACReceiver::new(&key.public),
            cookies: CookieGenerator::new(&key.public),
            key,
        }
    }
}

/// Whether two private keys are the same key: wireguard-go `NoisePrivateKey.Equals`
/// (`device/noise-types.go:47-49`), a constant-time comparison of the stored bytes. Keys that
/// differ only in bits X25519 clamping ignores have the same public half and are still different
/// keys, as in Go.
fn same_private_key(a: &NodePrivateKey, b: &NodePrivateKey) -> bool {
    // Copies that wipe themselves on drop.
    let (a, b) = (Zeroizing::new(a.to_bytes()), Zeroizing::new(b.to_bytes()));
    a.ct_eq(&*b).into()
}

/// The outcome of [`Endpoint::set_private_key`]: the peer it removed, if any, and the handshake
/// initiations it took out of the peers.
///
/// The initiations were made with the old key and hold their secrets (a copy of the old private
/// key, the ephemeral key, the chaining key and, for a hybrid initiation, the ML-KEM decapsulation
/// key). They are no longer reachable from the endpoint. Dropping this wipes them where they are
/// stored; for a hybrid initiation that takes microseconds, so drop it after releasing any lock
/// shared with the packet path.
#[must_use = "drop it after releasing the lock; it holds the retired initiations"]
#[derive(Default)]
pub struct KeyChanged {
    removed: Option<PeerId>,
    #[allow(
        clippy::vec_box,
        reason = "boxed where they were stored, so retiring one moves a pointer and its secrets are wiped in place"
    )]
    retired: Vec<Box<SentHandshake>>,
}

impl KeyChanged {
    /// The peer removed because its node key is the new public key (wireguard-go removes it in
    /// `SetPrivateKey`, `device/device.go:490-499`), if there was one.
    pub fn removed_peer(&self) -> Option<PeerId> {
        self.removed
    }

    /// How many initiations in flight the key change took out.
    pub fn retired_initiations(&self) -> usize {
        self.retired.len()
    }
}

#[cfg(test)]
impl KeyChanged {
    /// Test seam: where the retired initiations are stored.
    pub(super) fn retired_addrs(&self) -> Vec<*const SentHandshake> {
        self.retired
            .iter()
            .map(|sent| &**sent as *const SentHandshake)
            .collect()
    }
}

impl fmt::Debug for KeyChanged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the secrets.
        f.debug_struct("KeyChanged")
            .field("removed", &self.removed)
            .field("retired_initiations", &self.retired.len())
            .finish()
    }
}

impl Endpoint {
    /// The public half of the endpoint's private key.
    pub fn public_key(&self) -> NodePublicKey {
        self.state.identity.key.public
    }

    /// Install a new private key: wireguard-go `Device.SetPrivateKey` (`device/device.go:471-524`).
    /// As in Go, the call takes the private key alone and derives its public half once, so the
    /// identity, the `mac1` state and the peer it removes always follow the key that handshakes.
    ///
    /// - The same private key as the current one (compared in constant time) changes nothing.
    /// - The peer whose node key is the new public key is removed as [`Self::remove_peer`] removes
    ///   it, and reported in [`KeyChanged::removed_peer`].
    /// - The key, the `mac1` key and the responder-side cookie state are replaced. The old key is
    ///   wiped where it is stored.
    /// - Every other peer's keypairs are expired (Go `ExpireCurrentKeypairs`,
    ///   `device/peer.go:395-417`): an initiation in flight is taken out into the returned
    ///   [`KeyChanged`]; `current` and a `next` waiting for confirmation may no longer send; every
    ///   keypair stays receivable until it is retired as usual. The session state hook hears
    ///   [`PeerWireGuardState::Expired`](crate::PeerWireGuardState::Expired) for each active peer.
    /// - As in Go, the retired initiation's retransmit timer stays armed. When it fires it sends a
    ///   retry under the new key and counts the attempt, if attempts remain; if the retired
    ///   initiation already used them all, it gives up at that deadline and drops the staged
    ///   packets instead (`expiredRetransmitHandshake`, `device/timers.go:87-116`). Either way a
    ///   send, a keepalive or a completed handshake may get there first. A peer with no
    ///   initiation in flight starts its handshake on its next send, including either keepalive.
    ///
    /// No Diffie-Hellman work happens here: this crate derives the static-static secret per
    /// handshake.
    pub fn set_private_key(&mut self, private: NodePrivateKey) -> KeyChanged {
        if same_private_key(&private, &self.state.identity.key.private) {
            return KeyChanged::default();
        }
        let key = NodeKeyPair::from(private);

        // Go removes every peer whose key is the new public key; the node-key index holds at most
        // one.
        let removed = self
            .state
            .ids
            .get_by_nodekey(&key.public)
            .filter(|&id| self.remove_peer(id));

        self.state.identity = Identity::new(key);
        let mut retired = Vec::new();
        for peer in self.peers.values_mut() {
            retired.extend(peer.retire_initiation(&mut self.state.ids));
            peer.keypairs.expire_send();
            peer.note_keypairs_expired(&self.state);
        }
        #[cfg(test)]
        self.assert_slot_index_invariant();
        KeyChanged { removed, retired }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The constant-time comparison is on the stored bytes, not the public half.
    #[test]
    fn same_private_key_compares_the_stored_bytes() {
        let key = NodePrivateKey::from([7; 32]);
        let mut other = [7; 32];
        other[0] ^= 1; // cleared by clamping: same public half
        let other = NodePrivateKey::from(other);
        assert_eq!(key.public_key(), other.public_key());
        assert!(same_private_key(&key, &key.clone()));
        assert!(!same_private_key(&key, &other));
    }
}

//! Private-key changes and the whole-peer-state swap: [`Endpoint::set_private_key`] (wireguard-go
//! `Device.SetPrivateKey`, `device/device.go:471-524`) and [`Endpoint::take_peers`] (`Device.RemoveAllPeers`,
//! `device/device.go:670-679`).
//!
//! wireguard-go does a key change entirely under its own locks. A caller of this sans-io endpoint
//! usually holds it behind one lock shared with the packet path, so the work that does not depend
//! on the endpoint's state is done first, into a [`PreparedKeyChange`], and what the endpoint does
//! under the lock is a version check, at most one peer removal, and one pass of pointer and counter
//! writes. The retained peers' retired initiations, and everything [`Endpoint::take_peers`] takes,
//! leave in the returned values, to be wiped when the caller drops them after releasing the lock;
//! the old identity and a removed peer are dropped inside the call. The steps and their Go lines
//! are in `docs/S4A2-SCOPE.md`.

use core::fmt;
use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use subtle::ConstantTimeEq;
use ts_keys::{NodeKeyPair, NodePrivateKey, NodePublicKey};
use ts_time::{Scheduler, TimeRange};
use zeroize::Zeroizing;

use super::{Endpoint, Event, IdMap, Peer};
use crate::{
    PeerId,
    handshake::SentHandshake,
    macs::{CookieGenerator, MACReceiver},
};

/// One counter for the whole process, so a version read from one endpoint never equals a version
/// of another.
static NEXT_VERSION: AtomicU64 = AtomicU64::new(1);

/// The identity of an endpoint's peer set and private key at one moment.
///
/// It changes whenever a peer is added, removed or given a new key or pre-shared key, when the
/// peers are taken out with [`Endpoint::take_peers`], and when a different private key is
/// installed. A configuration-only update of an existing peer does not change it. Values are
/// unique across all endpoints in the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PeerSetVersion(u64);

impl PeerSetVersion {
    /// A version no endpoint has had before.
    pub(super) fn next() -> Self {
        Self(NEXT_VERSION.fetch_add(1, Ordering::Relaxed))
    }
}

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

/// A private-key change prepared against one [`PeerSetVersion`] of an endpoint.
///
/// [`Endpoint::set_private_key`] commits it only while the endpoint is still at that version, and
/// otherwise hands it back in [`StalePrepared`]. There is no way to move the key back out: it
/// stays in its box until it is installed or dropped, and dropping it wipes the private key there.
///
/// A key of `None` withdraws the key (the design's inert key; wireguard-go has no such state: its
/// zero private key is still a key it derives and handshakes with). The endpoint then creates no
/// handshake and answers none, while receive keypairs it already has still decrypt; a peer that
/// wanted a handshake gets one after the next change to a key.
pub struct PreparedKeyChange {
    base: PeerSetVersion,
    /// Boxed so that installing it is a pointer write and the key is not copied on the way.
    identity: Option<Box<Identity>>,
    /// The jittered delay of the key-change recovery (D-K2), drawn here so the commit draws no
    /// random number: the thread that commits may not have initialised its generator yet, and
    /// that would allocate under the caller's lock (review 96 R2-B2).
    recovery_delay: Duration,
}

impl PreparedKeyChange {
    /// Prepare installing `key` on the endpoint whose [`Endpoint::peer_set_version`] is `base`.
    ///
    /// This derives the key's `mac1` and cookie state and draws the jitter of the recovery the
    /// change may schedule; it does not touch the endpoint.
    pub fn new(key: Option<NodeKeyPair>, base: PeerSetVersion) -> Self {
        Self {
            base,
            identity: key.map(|key| Box::new(Identity::new(key))),
            recovery_delay: super::rekey_retransmit_delay(),
        }
    }

    /// Test seam: the recovery delay this change schedules, in place of the drawn jitter.
    #[cfg(test)]
    pub(super) fn with_recovery_delay(mut self, delay: Duration) -> Self {
        self.recovery_delay = delay;
        self
    }

    /// The endpoint version this change was prepared against.
    pub fn base(&self) -> PeerSetVersion {
        self.base
    }

    /// The public half of the key this change installs, or `None` for the inert key.
    pub fn public_key(&self) -> Option<NodePublicKey> {
        self.identity.as_ref().map(|identity| identity.key.public)
    }
}

impl fmt::Debug for PreparedKeyChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the private key.
        f.debug_struct("PreparedKeyChange")
            .field("base", &self.base)
            .field("public_key", &self.public_key())
            .finish()
    }
}

/// Whether two private keys are the same key: wireguard-go `NoisePrivateKey.Equals`
/// (`device/noise-types.go:47-49`), a constant-time comparison of the stored bytes. Keys that
/// differ only in bits X25519 clamping ignores have the same public half and are still different
/// keys, as in Go. `None` (the inert key) equals only `None`.
fn same_private_key(a: Option<&NodePrivateKey>, b: Option<&NodePrivateKey>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            // Copies that wipe themselves on drop.
            let (a, b) = (Zeroizing::new(a.to_bytes()), Zeroizing::new(b.to_bytes()));
            a.ct_eq(&*b).into()
        }
        _ => false,
    }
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

/// [`Endpoint::set_private_key`] refused a change prepared against another version of the
/// endpoint. The endpoint was not changed.
pub struct StalePrepared {
    change: PreparedKeyChange,
    current: PeerSetVersion,
}

impl StalePrepared {
    /// The endpoint's version when it refused the change.
    pub fn current(&self) -> PeerSetVersion {
        self.current
    }

    /// The refused change, unchanged. To retry, prepare the key again against
    /// [`Self::current`]; dropping the refused change wipes its private key where it is stored.
    pub fn into_inner(self) -> PreparedKeyChange {
        self.change
    }
}

impl fmt::Debug for StalePrepared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StalePrepared")
            .field("change", &self.change)
            .field("current", &self.current)
            .finish()
    }
}

impl fmt::Display for StalePrepared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "key change prepared against {:?}, but the endpoint is at {:?}",
            self.change.base, self.current
        )
    }
}

impl std::error::Error for StalePrepared {}

/// The whole peer state taken out of an [`Endpoint`] by [`Endpoint::take_peers`]: the peers with
/// their keypairs, handshakes and staged packets, the node-key and session-id indexes, and the
/// timer scheduler holding every peer timer.
///
/// It only holds them until it is dropped, and nothing in it is reachable from the endpoint.
/// Dropping it frees them as [`Endpoint::remove_peer`] would: handshake secrets are wiped, and so
/// are session keys with the default transport AEAD (with the opt-in `ring-aead` feature ring's own
/// copy of a session key is not; see the crate README). Drop it after releasing any lock shared
/// with the packet path.
pub struct RetiredPeers {
    peers: HashMap<PeerId, Peer>,
    // Held only so that they are dropped with the peers; never used again.
    _ids: IdMap,
    _scheduler: Scheduler<Event>,
}

impl RetiredPeers {
    /// How many peers were taken out.
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// Whether no peer was taken out.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}

impl fmt::Debug for RetiredPeers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetiredPeers")
            .field("peers", &self.peers.len())
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    /// The public half of the endpoint's private key, or `None` when it has none.
    pub fn public_key(&self) -> Option<NodePublicKey> {
        self.state
            .identity
            .as_ref()
            .map(|identity| identity.key.public)
    }

    /// The endpoint's current [`PeerSetVersion`], to prepare a [`PreparedKeyChange`] against.
    pub fn peer_set_version(&self) -> PeerSetVersion {
        self.version
    }

    /// Install the key of a [`PreparedKeyChange`]: wireguard-go `Device.SetPrivateKey`
    /// (`device/device.go:471-524`).
    ///
    /// Refused with [`StalePrepared`], changing nothing, unless the endpoint is still at the
    /// [`PeerSetVersion`] the change was prepared against. Otherwise, as in Go:
    ///
    /// - The same private key as the current one (compared in constant time; `None` included)
    ///   changes nothing.
    /// - The peer whose node key is the new public key is removed as [`Self::remove_peer`] removes
    ///   it, and reported in [`KeyChanged::removed_peer`].
    /// - The key, the `mac1` key and the responder-side cookie state are replaced. The old key is
    ///   wiped where it is stored.
    /// - Every other peer's keypairs are expired (Go `ExpireCurrentKeypairs`,
    ///   `device/peer.go:395-417`): an initiation in flight is taken out into the returned
    ///   [`KeyChanged`]; `current` and a `next` waiting for confirmation may no longer send; every
    ///   keypair stays receivable until it is retired as usual. The retired initiation's
    ///   retransmit timer goes with it.
    /// - A peer that still wants a handshake (its initiation was retired, or packets are staged)
    ///   is left to the endpoint's recovery. A change to a key schedules it a retransmit period
    ///   later, with the usual coalescing tail; an earlier pending range is kept. Each
    ///   [`Endpoint::dispatch_events`] call that finds it due starts fresh handshakes under the
    ///   current key for up to eight waiting peers (timers due in the same call run as usual)
    ///   and, if more wait, schedules the next pass at that call's `now` (see
    ///   [`Endpoint::next_event`]). A change to `None` schedules no recovery; a pass that runs
    ///   without a key starts nothing and clears the schedule, and the peers keep the intent
    ///   for the next change to a key. Before a peer's turn, an ordinary send or a due keepalive
    ///   starts its handshake. A confirming packet of the peer's own handshake settles it if the
    ///   keypair it promotes may send; if not (a `next` this change expired), it starts a
    ///   handshake only when packets are staged, and otherwise leaves it to the recovery. Go
    ///   instead retries or gives up at each retired retransmit timer's own deadline, unless a
    ///   confirmation cancels that timer first (`device/timers.go:87-116`, `:205-211`).
    ///
    /// No Diffie-Hellman work happens here: this crate derives the static-static secret per
    /// handshake. The cost is one pass over the peers writing pointers and counters. Dropped
    /// inside the call: the old identity, and the removed peer if there is one.
    pub fn set_private_key(
        &mut self,
        change: PreparedKeyChange,
    ) -> Result<KeyChanged, StalePrepared> {
        if change.base != self.version {
            return Err(StalePrepared {
                change,
                current: self.version,
            });
        }
        let current = self.state.identity.as_deref();
        if same_private_key(
            change
                .identity
                .as_deref()
                .map(|identity| &identity.key.private),
            current.map(|identity| &identity.key.private),
        ) {
            return Ok(KeyChanged::default());
        }

        // Go removes every peer whose key is the new public key; the node-key index holds at most
        // one.
        let removed = change
            .public_key()
            .and_then(|key| self.state.ids.get_by_nodekey(&key))
            .filter(|&id| self.remove_peer(id));

        self.state.identity = change.identity;
        let mut retired = Vec::new();
        let mut owed = false;
        for peer in self.peers.values_mut() {
            retired.extend(peer.retire_initiation(&mut self.state.ids));
            peer.keypairs.expire_send();
            owed |= peer.owes_handshake();
        }
        // The peers left wanting a handshake share one recovery (D-K2), a retransmit period out
        // as Go's kept retransmit is at most; an earlier pending range is kept. Without a key none
        // is scheduled: the intent stays on the peers for the next change to a key.
        if owed && self.state.identity.is_some() {
            let at = Instant::now() + change.recovery_delay;
            let window = TimeRange::new(at, at + super::HANDSHAKE_RETRANSMIT_COALESCE);
            self.recovery = Some(match self.recovery {
                Some(earlier) if earlier.start() <= at => earlier,
                _ => window,
            });
        }
        self.version = PeerSetVersion::next();
        #[cfg(test)]
        self.assert_slot_index_invariant();
        Ok(KeyChanged { removed, retired })
    }

    /// Take out the whole peer state at once: the peers, the node-key and session-id indexes, and
    /// the timer scheduler with every peer timer in it (wireguard-go `RemoveAllPeers`,
    /// `device/device.go:670-679`). The endpoint is left with no peers.
    ///
    /// The private key, the `mac1` and cookie state, the handshake load counter and the handshake
    /// timestamp clock are kept. Peers added afterwards start from an empty index, so a node key
    /// that was present can come back under a new [`PeerId`], and no timer of a taken peer runs
    /// on this endpoint again, whatever its id.
    ///
    /// The call does constant work. Dropping the returned [`RetiredPeers`] does the per-peer
    /// teardown, so a caller holding a lock shared with the packet path drops it after releasing
    /// the lock.
    pub fn take_peers(&mut self) -> RetiredPeers {
        self.version = PeerSetVersion::next();
        self.recovery = None;
        RetiredPeers {
            peers: core::mem::take(&mut self.peers),
            _ids: core::mem::take(&mut self.state.ids),
            _scheduler: core::mem::take(&mut self.state.scheduler),
        }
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
        assert!(same_private_key(Some(&key), Some(&key.clone())));
        assert!(!same_private_key(Some(&key), Some(&other)));
        assert!(!same_private_key(Some(&key), None));
        assert!(!same_private_key(None, Some(&key)));
        assert!(same_private_key(None, None));
    }
}

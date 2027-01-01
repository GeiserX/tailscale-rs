//! A peer's keypair slots and their transitions (wireguard-go `Keypairs`, `device/keypair.go`, and
//! its rotations in `BeginSymmetricSession` and `ReceivedWithKeypair`,
//! `device/noise-protocol.go:851-966`).
//!
//! The slots are private to this module: a keypair enters, leaves or moves between slots only
//! through the methods below, and each of them that does also updates the endpoint's session
//! index ([`IdMap`]) in the same call.
//!
//! Comments and tests cite the rows of this table ("row 4") and the deliberate differences below
//! it ("D3"). Go lines are wireguard-go a8c4fbf.
//!
//! | Row | Transition | Rust | wireguard-go |
//! |---|---|---|---|
//! | 1 | One initiation in flight | `Peer::start_handshake` guard | none: Go guards on `lastSentHandshake` (D1) |
//! | 2 | Initiator install | [`Keypairs::install_initiator`] | `BeginSymmetricSession`, `device/noise-protocol.go:929-938` |
//! | 3 | Responder install | [`Keypairs::install_responder`] | `device/noise-protocol.go:939-944` |
//! | 4 | First authenticated packet on `next` | [`Keypairs::receive`], promotion | `ReceivedWithKeypair`, `device/noise-protocol.go:949-966` |
//! | 5 | Send expiry | [`Keypairs::retire_expired`] | `SendStagedPackets`, `device/send.go:573-578` (D4) |
//! | 6 | Rekey: 6a send side, 6b receive side | `Peer::start_handshake` | `keepKeyFreshSending`, `keepKeyFreshReceiving` |
//! | 7 | Handshake retry | `Peer::handshake_timeout` | `expiredRetransmitHandshake`, `device/timers.go:87-116` |
//! | 8 | Give-up | `Peer::handshake_timeout` | `expiredRetransmitHandshake`, `device/timers.go:87-116` (D5) |
//! | 9 | Removal / identity change | [`Keypairs::clear`] | `DeleteKeypair` / `ZeroAndFlushAll`, `device/keypair.go:50-54`, `device/peer.go:361-377` |
//! | 10 | Response receiver-index check | `Handshake::finish` | `ConsumeMessageResponse` |
//!
//! Deliberate differences from wireguard-go:
//!
//! - **D1.** The guard is one initiation in flight, not Go's 5 s `lastSentHandshake`. A
//!   receive-side rekey (row 6b) refused by the guard does not use up the keypair's one attempt:
//!   the guard can hold for the whole retry window, where Go's holds for 5 s.
//! - **D2.** An initiation of ours in flight when we answer the peer's stays in flight until the
//!   answer's keypair is promoted. Go overwrites its single handshake state
//!   (`device/noise-protocol.go:589-601`).
//! - **D3.** An initiation sent after that answer keeps its retransmit at promotion. Go's
//!   `timersHandshakeComplete` cancels it; here the D1 guard would then strand the initiation.
//! - **D4.** Keypairs past `REJECT_AFTER_TIME` are also retired before the `zeroKeyMaterial` timer
//!   (`device/timers.go:135-146`, `Peer::zero_key_material`) drops all three: on send expiry,
//!   staged send and give-up. Until one of these, a rotation or the peer's removal, an expired
//!   keypair stays and refuses every packet. While `current` can still send, a send leaves an
//!   expired `previous` in place.
//! - **D5.** Give-up drops the initiation in flight. Otherwise the D1 guard would refuse every
//!   later one.

use ts_packet::PacketMut;

use super::IdMap;
use crate::{
    messages::SessionId,
    session::{Clocks, Keypair},
};

/// Invariant: every keypair in a slot has its receive id registered to this peer in the
/// [`IdMap`], and `previous` and `next` are never both occupied (as in Go: a responder install
/// clears `previous`; an initiator install or a promotion empties `next`).
///
/// Keypairs are boxed once, when a handshake derives them, and move between slots as pointers.
/// Retiring one removes its receive id and drops the box in place; with the default RustCrypto
/// backend that wipes its keys where they live (the opt-in ring backend's keys cannot be wiped,
/// see the crate README).
#[derive(Default)]
pub(super) struct Keypairs {
    /// The keypair we send on (and receive on).
    current: Option<Box<Keypair>>,
    /// The keypair `current` replaced, kept for receiving packets still in flight.
    previous: Option<Box<Keypair>>,
    /// A keypair we derived as responder, waiting for the initiator's first packet to confirm it.
    next: Option<Box<Keypair>>,
}

/// Go `DeleteKeypair` (`device/keypair.go:50-54`): free the receive id and drop the keypair.
fn retire(ids: &mut IdMap, keypair: Option<Box<Keypair>>) {
    if let Some(keypair) = keypair {
        ids.remove_session(keypair.recv.id());
    }
}

impl Keypairs {
    /// Install the keypair our initiation produced (wireguard-go `BeginSymmetricSession`,
    /// initiator, `device/noise-protocol.go:929-938`). A waiting `next` can no longer become
    /// current: it becomes `previous`, and the old `current` is retired. Otherwise the old
    /// `current` becomes `previous`. The old `previous` is retired either way.
    ///
    /// The keypair's receive id is the initiation's, already registered.
    pub(super) fn install_initiator(&mut self, ids: &mut IdMap, keypair: Box<Keypair>) {
        debug_assert!(keypair.is_initiator);
        let old_current = self.current.replace(keypair);
        let old_previous = match self.next.take() {
            Some(next) => {
                retire(ids, old_current);
                self.previous.replace(next)
            }
            None => core::mem::replace(&mut self.previous, old_current),
        };
        retire(ids, old_previous);
    }

    /// Install a keypair we derived as responder (wireguard-go `BeginSymmetricSession`,
    /// responder, `device/noise-protocol.go:939-944`): it waits in `next`, replacing (and
    /// retiring) any earlier one, and `previous` is retired. `current` stays.
    ///
    /// The caller registered the keypair's receive id.
    pub(super) fn install_responder(&mut self, ids: &mut IdMap, keypair: Box<Keypair>) {
        debug_assert!(!keypair.is_initiator);
        retire(ids, self.next.replace(keypair));
        retire(ids, self.previous.take());
    }

    /// Decrypt `packets` addressed to receive id `id` with the keypair that holds it, if it has
    /// not expired (wireguard-go refuses a keypair past `RejectAfterTime` in any slot,
    /// `device/receive.go:155-159`). Returns the packets that authenticated, and whether that
    /// promoted `next` to `current`: the first authenticated packet on `next` confirms it
    /// (wireguard-go `ReceivedWithKeypair`, `device/noise-protocol.go:949-966`).
    pub(super) fn receive(
        &mut self,
        ids: &mut IdMap,
        id: SessionId,
        packets: Vec<PacketMut>,
        now: Clocks,
    ) -> (Vec<PacketMut>, bool) {
        let receives = |slot: &Option<Box<Keypair>>| {
            slot.as_ref()
                .is_some_and(|keypair| keypair.recv.id() == id && !keypair.recv.expired(now))
        };
        let (slot, on_next) = if receives(&self.current) {
            (&mut self.current, false)
        } else if receives(&self.previous) {
            (&mut self.previous, false)
        } else if receives(&self.next) {
            (&mut self.next, true)
        } else {
            return (Vec::new(), false);
        };
        let Some(keypair) = slot else {
            unreachable!("the slot was just found occupied");
        };
        let packets = keypair.recv.decrypt(packets);
        let promote = on_next && !packets.is_empty();
        if promote {
            self.promote_next(ids);
        }
        (packets, promote)
    }

    /// wireguard-go `ReceivedWithKeypair`: `next` becomes `current`, `current` becomes
    /// `previous`, and the old `previous` is retired.
    fn promote_next(&mut self, ids: &mut IdMap) {
        let Some(next) = self.next.take() else {
            return;
        };
        let old_previous = core::mem::replace(&mut self.previous, self.current.replace(next));
        retire(ids, old_previous);
    }

    /// Retire every keypair that can no longer receive (older than `REJECT_AFTER_TIME`).
    ///
    /// Earlier than wireguard-go, whose `zeroKeyMaterial` timer (`device/timers.go:135-146`) drops
    /// them `RejectAfterTime * 3` after the last derivation (D4). Called where a send finds no
    /// keypair that may send, and at give-up. No packet that would have been accepted is refused.
    pub(super) fn retire_expired(&mut self, ids: &mut IdMap, now: Clocks) {
        for slot in [&mut self.current, &mut self.previous, &mut self.next] {
            if slot
                .as_ref()
                .is_some_and(|keypair| keypair.recv.expired(now))
            {
                retire(ids, slot.take());
            }
        }
    }

    /// Whether a keypair in any slot may still receive at `now`.
    pub(super) fn any_receives(&self, now: Clocks) -> bool {
        let slots = [&self.current, &self.previous, &self.next];
        let mut keypairs = slots.into_iter().flatten();
        keypairs.any(|keypair| !keypair.recv.expired(now))
    }

    /// Retire all three (wireguard-go `ZeroAndFlushAll`, `device/peer.go:361-377`).
    pub(super) fn clear(&mut self, ids: &mut IdMap) {
        retire(ids, self.current.take());
        retire(ids, self.previous.take());
        retire(ids, self.next.take());
    }

    /// wireguard-go `ExpireCurrentKeypairs` (`device/peer.go:403-411`): `current` and `next` may
    /// no longer send (their send nonce is put at `RejectAfterMessages`). No keypair enters,
    /// leaves or moves, so every slot stays receivable until it is retired as usual, and a `next`
    /// can still be confirmed.
    pub(super) fn expire_send(&mut self) {
        for keypair in [&mut self.current, &mut self.next].into_iter().flatten() {
            keypair.send.expire();
        }
    }

    /// The keypair to send on: `current`, if it may still send (wireguard-go
    /// `SendStagedPackets`: not past `RejectAfterTime` and below `RejectAfterMessages`,
    /// `device/send.go:573-578`).
    pub(super) fn sendable(&self, now: Clocks) -> Option<&Keypair> {
        self.current
            .as_deref()
            .filter(|keypair| !keypair.send.expired(now))
    }

    /// Whether a send should start a rekey: there is no `current`, or it is stale on age or
    /// message count (`TransmitSession::stale`; wireguard-go `keepKeyFreshSending`).
    pub(super) fn needs_rekey(&self, now: Clocks) -> bool {
        self.current
            .as_ref()
            .is_none_or(|keypair| keypair.send.stale(now))
    }

    /// Whether a receive should start a rekey now (wireguard-go `keepKeyFreshReceiving`,
    /// `device/receive.go:63-72`): we initiated `current`, it is older than the receive rekey
    /// threshold, and we have not asked for one on it yet. A `true` return records that we have,
    /// so call it only when an initiation can be sent (D1).
    pub(super) fn keep_key_fresh_receiving(&mut self, now: Clocks) -> bool {
        if let Some(keypair) = self.current.as_mut()
            && keypair.is_initiator
            && !keypair.last_minute_handshake_sent
            && keypair.send.needs_receive_rekey(now)
        {
            keypair.last_minute_handshake_sent = true;
            return true;
        }
        false
    }

    /// Whether `current` or `previous` holds receive id `id`, expired or not.
    pub(super) fn holds_established(&self, id: SessionId) -> bool {
        [&self.current, &self.previous]
            .into_iter()
            .flatten()
            .any(|keypair| keypair.recv.id() == id)
    }

    /// Whether there is a `current` keypair, usable or not.
    pub(super) fn has_current(&self) -> bool {
        self.current.is_some()
    }

    /// Test seam: the receive ids of `current`, `previous` and `next`.
    #[cfg(test)]
    pub(super) fn recv_ids(&self) -> [Option<SessionId>; 3] {
        [&self.current, &self.previous, &self.next]
            .map(|slot| slot.as_ref().map(|keypair| keypair.recv.id()))
    }

    /// Test seam: the keypair holding receive id `id`, in whichever slot.
    #[cfg(test)]
    pub(super) fn find(&self, id: SessionId) -> Option<&Keypair> {
        [&self.current, &self.previous, &self.next]
            .into_iter()
            .flatten()
            .map(|keypair| &**keypair)
            .find(|keypair| keypair.recv.id() == id)
    }

    /// Test seam: `current`, to age it or spend its nonces in place.
    #[cfg(test)]
    pub(super) fn current_mut(&mut self) -> Option<&mut Keypair> {
        self.current.as_deref_mut()
    }

    /// Test seam: `next`, to age it or spend its nonces in place.
    #[cfg(test)]
    pub(super) fn next_mut(&mut self) -> Option<&mut Keypair> {
        self.next.as_deref_mut()
    }

    /// Test seam: every keypair, to age them in place.
    #[cfg(test)]
    pub(super) fn all_mut(&mut self) -> impl Iterator<Item = &mut Keypair> {
        [&mut self.current, &mut self.previous, &mut self.next]
            .into_iter()
            .flatten()
            .map(|keypair| &mut **keypair)
    }

    /// Test seam: whether `previous` and `next` are both occupied, which no transition allows.
    #[cfg(test)]
    pub(super) fn previous_and_next(&self) -> bool {
        self.previous.is_some() && self.next.is_some()
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use super::*;
    use crate::{
        PeerId,
        session::{ReceiveSession, TransmitSession},
    };

    const PEER: PeerId = PeerId(1);
    const EXPIRED: Duration = Duration::from_secs(300);

    /// A keypair with a fresh receive id for [`PEER`], and a sender holding the other end's key.
    fn keypair(ids: &mut IdMap, is_initiator: bool) -> (Box<Keypair>, TransmitSession) {
        let now = Clocks::now();
        let id = ids.allocate_session(PEER);
        let key: chacha20poly1305::Key = rand::random::<[u8; 32]>().into();
        let send = TransmitSession::new(rand::random::<[u8; 32]>().into(), id, now);
        let keypair = Keypair::new(send, ReceiveSession::new(key, id, now), is_initiator);
        (keypair, TransmitSession::new(key, id, now))
    }

    fn sealed(sender: &TransmitSession) -> Vec<PacketMut> {
        let mut packets = vec![PacketMut::from(&b"data"[..])];
        sender.encrypt(&mut packets, 0);
        packets
    }

    fn age(keypairs: &mut Keypairs, id: SessionId, by: Duration) {
        let keypair = keypairs
            .all_mut()
            .find(|keypair| keypair.recv.id() == id)
            .unwrap();
        keypair.send.backdate(by);
        keypair.recv.backdate(by);
    }

    /// `receive` checks the expiry of the keypair it decrypts with, in each slot.
    #[test]
    fn receive_checks_the_expiry_of_the_keypair_it_uses() {
        for expire_previous in [true, false] {
            let mut ids = IdMap::default();
            let mut keypairs = Keypairs::default();
            let (old, old_sender) = keypair(&mut ids, true);
            let (new, new_sender) = keypair(&mut ids, true);
            let (old_id, new_id) = (old.recv.id(), new.recv.id());
            keypairs.install_initiator(&mut ids, old);
            keypairs.install_initiator(&mut ids, new);
            assert_eq!(keypairs.recv_ids(), [Some(new_id), Some(old_id), None]);
            let (expired, live) = if expire_previous {
                ((old_id, &old_sender), (new_id, &new_sender))
            } else {
                ((new_id, &new_sender), (old_id, &old_sender))
            };
            age(&mut keypairs, expired.0, EXPIRED);
            let now = Clocks::now();
            let refused = keypairs.receive(&mut ids, expired.0, sealed(expired.1), now);
            assert!(refused.0.is_empty(), "an expired keypair must not decrypt");
            let accepted = keypairs.receive(&mut ids, live.0, sealed(live.1), now);
            assert_eq!(accepted.0.len(), 1, "a live keypair decrypts in any slot");
            assert!(!accepted.1, "neither slot is next");
        }
    }

    /// `keep_key_fresh_receiving` fires only for a keypair we initiated, only once it is older
    /// than the receive rekey threshold, and only once per keypair.
    #[test]
    fn keep_key_fresh_receiving_is_initiator_only_aged_and_one_shot() {
        let now = Clocks::now();
        let mut ids = IdMap::default();
        let mut keypairs = Keypairs::default();
        assert!(
            !keypairs.keep_key_fresh_receiving(now),
            "no current, no rekey"
        );

        let (responder, _) = keypair(&mut ids, false);
        let id = responder.recv.id();
        keypairs.install_responder(&mut ids, responder);
        keypairs.receive(&mut ids, id, Vec::new(), now);
        assert!(
            !keypairs.has_current(),
            "an empty batch does not confirm next"
        );
        keypairs.clear(&mut ids);

        let (initiator, _) = keypair(&mut ids, true);
        let id = initiator.recv.id();
        keypairs.install_initiator(&mut ids, initiator);
        // Read the clock after the fixture is made, so its age at `now` is the backdate alone.
        let now = Clocks::now();
        assert!(!keypairs.keep_key_fresh_receiving(now), "young: not yet");
        age(&mut keypairs, id, Duration::from_secs(170));
        assert!(keypairs.keep_key_fresh_receiving(now), "past 165s: rekey");
        assert!(!keypairs.keep_key_fresh_receiving(now), "once per keypair");
    }

    /// A responder keypair confirmed as current never asks for a receive-path rekey (else both
    /// ends would initiate at once).
    #[test]
    fn keep_key_fresh_receiving_never_fires_for_a_responder_keypair() {
        let mut ids = IdMap::default();
        let mut keypairs = Keypairs::default();
        let (responder, sender) = keypair(&mut ids, false);
        let id = responder.recv.id();
        keypairs.install_responder(&mut ids, responder);
        let (packets, promoted) = keypairs.receive(&mut ids, id, sealed(&sender), Clocks::now());
        assert!(promoted && packets.len() == 1);
        age(&mut keypairs, id, Duration::from_secs(170));
        assert!(!keypairs.keep_key_fresh_receiving(Clocks::now()));
    }

    /// `retire_expired` frees the receive ids of the keypairs it retires and keeps the others.
    #[test]
    fn retire_expired_frees_the_receive_ids() {
        let mut ids = IdMap::default();
        let mut keypairs = Keypairs::default();
        let (old, _) = keypair(&mut ids, true);
        let (current, _) = keypair(&mut ids, true);
        let (old_id, current_id) = (old.recv.id(), current.recv.id());
        keypairs.install_initiator(&mut ids, old);
        keypairs.install_initiator(&mut ids, current);
        age(&mut keypairs, old_id, EXPIRED);
        age(&mut keypairs, current_id, EXPIRED);
        keypairs.retire_expired(&mut ids, Clocks::now());
        assert_eq!(keypairs.recv_ids(), [None, None, None]);
        assert!(ids.sessions.is_empty(), "both receive ids freed");

        let (next, _) = keypair(&mut ids, false);
        let next_id = next.recv.id();
        keypairs.install_responder(&mut ids, next);
        keypairs.retire_expired(&mut ids, Clocks::now());
        assert_eq!(keypairs.recv_ids(), [None, None, Some(next_id)]);
        assert_eq!(ids.sessions.len(), 1);
    }
}

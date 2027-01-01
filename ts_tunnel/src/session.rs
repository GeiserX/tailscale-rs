use core::fmt::{Debug, Formatter};
use std::{
    sync::Mutex,
    time::{Duration, Instant, SystemTime},
};

#[cfg(test)]
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};
use ts_packet::PacketMut;
use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned,
    little_endian::{U32, U64},
};

use crate::{
    messages::{SessionId, TransportDataHeader},
    replay::ReplayWindow,
    transport_aead::TransportCipher,
};

type SessionKey = chacha20poly1305::Key;

/// Session age past which the transmit side is considered stale and a key rotation
/// (rehandshake) should be initiated. This is `REKEY-AFTER-TIME` from the WireGuard
/// whitepaper §6.1 ("Transport Message Limits"), 120 seconds.
pub(crate) const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);

/// Session age past which a session must no longer be used to send any transport data. This is
/// `REJECT-AFTER-TIME` from the WireGuard whitepaper §6.1, 180 seconds. Applied to the **transmit**
/// side, where it is self-correcting: a `Peer::send` past this age finds the send session expired
/// and triggers a fresh handshake, so an actively-sending peer rekeys well before it (rekey is
/// driven at `REKEY_AFTER_TIME` = 120s).
pub(crate) const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);

/// Keypair age past which the **receive** path triggers a rekey, mirroring Go wireguard-go's
/// `keepKeyFreshReceiving` threshold `RejectAfterTime - KeepaliveTimeout - RekeyTimeout`
/// = 180 − 10 − 5 = **165s**. When an authenticated transport packet is received on a keypair this
/// old *and we were its initiator*, a fresh handshake is enqueued — so a mostly-*inbound*,
/// send-idle session rekeys ~15s before its receive keys would hard-expire at [`REJECT_AFTER_TIME`],
/// keeping live inbound traffic flowing. Initiator-only (the responder must not rekey, per WireGuard,
/// or both sides initiate at once).
pub(crate) const REKEY_AFTER_TIME_RECEIVING: Duration = Duration::from_secs(165);

/// Age past which a **receive** session is dropped — now the canonical `REJECT_AFTER_TIME` (180s),
/// matching the transmit side and the WireGuard spec. This was held at a lenient 240s while the fork
/// lacked a receive-triggered rekey (a send-idle, mostly-inbound session had nothing to refresh its
/// keys, so a strict 180s bound would silently drop inbound traffic). With receive-triggered rekey
/// now in place ([`REKEY_AFTER_TIME_RECEIVING`] = 165s, initiator-side), a live inbound session
/// rehandshakes before the 180s ceiling, so the spec bound is safe. Kept as a named alias of
/// `REJECT_AFTER_TIME` (rather than folded into it) to document that the receive teardown is a
/// distinct decision that only became spec-tight once receive-rekey landed.
pub(crate) const REJECT_AFTER_TIME_RECV: Duration = REJECT_AFTER_TIME;

/// Hard message-count ceiling for a keypair: no transport message may be sent with a nonce at or
/// beyond this, and none is accepted with one (wireguard-go `ValidateCounter`'s limit). Matches wireguard-go `device/constants.go` `RejectAfterMessages = (1 << 64) - (1 << 13) - 1`.
/// Since `u64::MAX == (1 << 64) - 1`, that equals `u64::MAX - (1 << 13)` — NOT `u64::MAX - (1 << 13) - 1`,
/// which is one short (a prior off-by-one this corrects). Time-based rekey/expiry (120s/180s) makes
/// this physically unreachable on any real link, but enforcing it removes the only `panic!` on the
/// send path and makes rotation volume-aware exactly like Go.
pub(crate) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

/// Message count past which a key rotation (rehandshake) should be initiated — the volume analog of
/// [`REKEY_AFTER_TIME`]. Matches wireguard-go `device/constants.go` `RekeyAfterMessages = (1 << 60)`
/// (NOT `MaxUint64 - 2^16 - 1`, which a prior comment fabricated; Go uses the whitepaper's 2^60). An
/// actively-sending peer rekeys on whichever of time-or-volume it reaches first, so the nonce never
/// approaches [`REJECT_AFTER_MESSAGES`].
pub(crate) const REKEY_AFTER_MESSAGES: u64 = 1 << 60;

/// Every transport payload is zero-padded up to a multiple of this many bytes *before* it is
/// AEAD-sealed. Matches wireguard-go `device/constants.go` `PaddingMultiple = 16`. Padding the
/// plaintext rounds the on-the-wire ciphertext length to a 16-byte multiple, so a passive observer
/// cannot read the exact inner-packet length off the encrypted frame — and, just as importantly for
/// this fork, it makes our transport frames length-indistinguishable from real WireGuard/wireguard-go
/// (an unpadded sender is a trivial fingerprint). The receiver recovers the true packet from the
/// inner IP header's total-length field and ignores the trailing pad, so over-padding is harmless.
pub(crate) const PADDING_MULTIPLE: usize = 16;

/// The number of zero bytes to append to a `len`-byte transport payload: up to the next multiple of
/// [`PADDING_MULTIPLE`], but not past `mtu` (wireguard-go `calculatePaddingSize`, `device/send.go`).
/// An `mtu` of 0 means there is no limit. An empty payload (a keepalive) stays empty.
///
/// The limit matters if the MTU is not a multiple of 16, for example 1420. A full packet padded past
/// it gives a datagram larger than the path was sized for.
///
/// A payload larger than `mtu` cannot come from an interface with that MTU. As in Go, only what is
/// left of it after whole MTUs is padded then.
const fn padding_size(len: usize, mtu: usize) -> usize {
    let m = PADDING_MULTIPLE;
    if mtu == 0 {
        return len.next_multiple_of(m) - len;
    }
    let last_unit = if len > mtu { len % mtu } else { len };
    let padded = last_unit.next_multiple_of(m);
    (if padded > mtu { mtu } else { padded }) - last_unit
}

/// A reading of the monotonic and the wall clock, to judge the age of a keypair.
///
/// An [`Instant`] does not count the time the system slept on Linux and Android
/// (`CLOCK_MONOTONIC`) and on Apple systems (`CLOCK_UPTIME_RAW`). On Windows it does
/// (`QueryPerformanceCounter`). On an [`Instant`] alone, a node that slept past
/// [`REJECT_AFTER_TIME`] would keep sending under keys its peer has already dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Clocks {
    pub(crate) mono: Instant,
    wall: SystemTime,
}

impl Clocks {
    pub(crate) fn now() -> Self {
        Self::at(Instant::now())
    }

    /// `mono`, with the wall clock read now.
    pub(crate) fn at(mono: Instant) -> Self {
        let wall = SystemTime::now();
        Self { mono, wall }
    }

    /// The time since `earlier`: the larger of the monotonic and the wall-clock difference
    /// (wireguard-go `Keypair.age`, `device/keypair.go`). A wall clock set forward can expire a
    /// keypair early, which only starts a new handshake. One set back leaves the monotonic age.
    fn since(self, earlier: Self) -> Duration {
        let mono = self.mono.duration_since(earlier.mono);
        let wall = self.wall.duration_since(earlier.wall);
        mono.max(wall.unwrap_or_default())
    }
}

/// Both clocks move on by the same time.
#[cfg(test)]
impl core::ops::Add<Duration> for Clocks {
    type Output = Self;

    fn add(self, by: Duration) -> Self {
        Self {
            mono: self.mono + by,
            wall: self.wall + by,
        }
    }
}

/// A generator of monotonically increasing 64-bit nonces.
#[derive(Default)]
struct NonceGenerator {
    nonce: Mutex<u64>,
}

impl NonceGenerator {
    /// Reserve a batch of consecutive nonces.
    ///
    /// The reserved range is fully consumed even if the returned NonceIter isn't.
    fn batch(&self, num: usize) -> NonceIter {
        // Recover from poisoning rather than propagating the panic: the guarded value is a single u64
        // counter with no cross-field invariant, so a poisoned lock only means a prior holder panicked
        // (e.g. the unreachable exhaustion guard) — the counter itself is always valid to read/advance.
        // Propagating the poison would permanently brick this session's nonce path (and a panic here can
        // become UB across the FFI boundary).
        let mut nonce = self
            .nonce
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Clamp at the u64 ceiling rather than panic. This is doubly unreachable in practice — a
        // session is torn down at REJECT_AFTER_TIME (180s) and `expired()` now also fires at
        // REJECT_AFTER_MESSAGES well before the counter could reach u64::MAX — but a `panic!` on the
        // data/send path can become UB across the FFI boundary, so clamp-and-stop instead: the
        // returned iter yields no more nonces past the ceiling (the caller's packet is dropped, and
        // `expired()` has already forced a rekey). To exhaust a u64 in 180s at 1500-byte packets you
        // would have to push ~230 exabytes/sec; this branch exists only as a non-panicking backstop.
        let end = nonce.checked_add(num as u64).unwrap_or(u64::MAX);
        let ret = NonceIter { cur: *nonce, end };
        *nonce = end;
        ret
    }

    /// The next nonce that would be issued — i.e. the count of nonces already consumed. Used to
    /// drive volume-based rotation ([`REKEY_AFTER_MESSAGES`]) and the hard ceiling
    /// ([`REJECT_AFTER_MESSAGES`]) without consuming a nonce.
    fn count(&self) -> u64 {
        *self
            .nonce
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Use the counter up: no nonce below [`REJECT_AFTER_MESSAGES`] is issued afterwards. Never
    /// moves it backwards.
    fn exhaust(&mut self) {
        // `&mut`: no other reference, so no lock to take.
        let nonce = self
            .nonce
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *nonce = (*nonce).max(REJECT_AFTER_MESSAGES);
    }

    /// Test-only: seed the counter directly so volume-threshold logic (which is otherwise reachable
    /// only after ~2^64 packets) can be exercised without exhausting the generator.
    #[cfg(test)]
    fn set_count(&self, value: u64) {
        *self
            .nonce
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = value;
    }
}
struct NonceIter {
    cur: u64,
    end: u64,
}

impl Iterator for NonceIter {
    type Item = Nonce;

    fn next(&mut self) -> Option<Self::Item> {
        if self.cur == self.end {
            None
        } else {
            let ret = self.cur;
            self.cur += 1;
            Some(Nonce::from(ret))
        }
    }
}

/// A cryptographic nonce for use with ChaCha20Poly1305.
#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct Nonce {
    _zero: U32,
    counter: U64,
}

impl From<U64> for Nonce {
    fn from(v: U64) -> Self {
        Nonce {
            counter: v,
            _zero: Default::default(),
        }
    }
}

impl From<u64> for Nonce {
    fn from(v: u64) -> Self {
        Self::from(U64::from(v))
    }
}

impl AsRef<chacha20poly1305::Nonce> for Nonce {
    fn as_ref(&self) -> &chacha20poly1305::Nonce {
        let array: &[u8] = self.as_bytes();
        array.into()
    }
}

impl Nonce {
    fn bytes(&self) -> [u8; 12] {
        self.as_bytes().try_into().expect("12-byte WireGuard nonce")
    }
}

/// Established session that can only send.
pub struct TransmitSession {
    cipher: TransportCipher,
    nonce: NonceGenerator,
    id: SessionId,
    created: Clocks,
    /// Test seam: extra age added by [`Self::backdate`].
    #[cfg(test)]
    backdated: Duration,
}

impl TransmitSession {
    pub fn new(key: SessionKey, id: SessionId, now: Clocks) -> Self {
        TransmitSession {
            cipher: TransportCipher::new(key),
            nonce: Default::default(),
            id,
            created: now,
            #[cfg(test)]
            backdated: Duration::ZERO,
        }
    }

    /// Encrypt a batch of packets. Their padding does not go past `mtu`, the MTU of the interface they
    /// come from; 0 means there is no limit.
    pub fn encrypt<'a, Into, Iter>(&self, packets: Into, mtu: usize)
    where
        Iter: ExactSizeIterator<Item = &'a mut PacketMut>,
        Into: IntoIterator<Item = &'a mut PacketMut, IntoIter = Iter>,
    {
        let packets = packets.into_iter();
        let nonce = self.nonce.batch(packets.len());
        for (packet, nonce) in packets.zip(nonce) {
            // Zero-pad the plaintext up to a PADDING_MULTIPLE boundary BEFORE sealing, so the pad is
            // inside the AEAD-authenticated region (wireguard-go `device/send.go`: append
            // `paddingZeros` then `Seal`). This hides the exact inner-packet length and keeps our
            // frames length-indistinguishable from real WireGuard. A keepalive (empty payload) pads
            // by 0, staying empty. The receiver recovers the true packet from the inner IP header and
            // ignores the trailing pad.
            let pad = padding_size(packet.len(), mtu);
            if pad != 0 {
                // Appending may reallocate; PacketMut (BytesMut) grows as needed.
                packet.extend_from_slice(&[0u8; PADDING_MULTIPLE][..pad]);
            }
            // Session encryption only fails if the provided packet can't grow, which ours can.
            self.cipher.seal(nonce.bytes(), packet).unwrap();
            let header = TransportDataHeader {
                receiver_id: self.id,
                nonce: nonce.counter,
                ..Default::default()
            };
            packet.grow_front(size_of::<TransportDataHeader>());
            // Write only fails if the packet is too small, and we just extended it to have
            // enough space.
            header.write_to_prefix(packet.as_mut()).unwrap();
        }
    }

    /// Whether a key rotation should be initiated — on whichever of TIME or VOLUME is reached first,
    /// matching wireguard-go (`REKEY_AFTER_TIME` 120s OR `REKEY_AFTER_MESSAGES`). The volume term
    /// makes rotation message-aware so the nonce never approaches the hard ceiling.
    pub fn stale(&self, now: Clocks) -> bool {
        self.age(now) > REKEY_AFTER_TIME || self.nonce.count() >= REKEY_AFTER_MESSAGES
    }

    /// Whether this session must no longer send — TIME past [`REJECT_AFTER_TIME`] (180s) OR the
    /// message count at/over the hard [`REJECT_AFTER_MESSAGES`] ceiling (wireguard-go parity). Past
    /// this the caller drops the send session and triggers a fresh handshake.
    pub fn expired(&self, now: Clocks) -> bool {
        self.age(now) > REJECT_AFTER_TIME || self.nonce.count() >= REJECT_AFTER_MESSAGES
    }

    /// Whether this keypair is old enough to warrant a receive-path rekey
    /// ([`REKEY_AFTER_TIME_RECEIVING`] = 165s; Go `keepKeyFreshReceiving`). The send and receive
    /// sessions of a pair share a `created` instant, so the transmit session's age is the keypair
    /// age the receive-rekey decision needs. The caller additionally gates on being the initiator
    /// and a once-per-keypair guard.
    pub fn needs_receive_rekey(&self, now: Clocks) -> bool {
        self.age(now) > REKEY_AFTER_TIME_RECEIVING
    }

    /// The session's age at `now`. Tests add the [`Self::backdate`] offset.
    fn age(&self, now: Clocks) -> Duration {
        #[cfg(test)]
        let now = now + self.backdated;
        now.since(self.created)
    }

    /// Test seam: make the session `by` older, as if it had been created that much earlier.
    ///
    /// The age is kept as an offset, not by moving `created` back: on Windows an [`Instant`]
    /// cannot be earlier than the host's boot, so `created - by` fails on a host that has been
    /// up for less than `by`.
    ///
    /// # Panics
    ///
    /// Panics if the total offset overflows a [`Duration`]. A later age check panics if `now`
    /// plus the offset overflows an [`Instant`]. Tests age a session by minutes, far inside both.
    #[cfg(test)]
    pub(crate) fn backdate(&mut self, by: Duration) {
        self.backdated += by;
    }

    /// Stop this session from sending while its age is unchanged: wireguard-go
    /// `ExpireCurrentKeypairs` stores `RejectAfterMessages` in the send nonce
    /// (`device/peer.go:403-411`). Afterwards [`Self::expired`] holds.
    pub(crate) fn expire(&mut self) {
        self.nonce.exhaust();
    }
}

/// Established session that can only receive.
pub struct ReceiveSession {
    cipher: TransportCipher,
    id: SessionId,
    created: Clocks,
    /// Test seam: extra age added by [`Self::backdate`].
    #[cfg(test)]
    backdated: Duration,
    window: ReplayWindow,
}

impl Debug for ReceiveSession {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiveSession")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl ReceiveSession {
    pub fn new(key: SessionKey, id: SessionId, now: Clocks) -> Self {
        ReceiveSession {
            cipher: TransportCipher::new(key),
            id,
            created: now,
            #[cfg(test)]
            backdated: Duration::ZERO,
            window: ReplayWindow::default(),
        }
    }

    /// Decrypt wireguard transport data messages in place.
    ///
    /// Returns the packets which successfully decrypted.
    pub fn decrypt(&mut self, mut packets: Vec<PacketMut>) -> Vec<PacketMut> {
        packets.retain_mut(|packet| self.decrypt_one(packet));
        packets
    }

    /// Decrypt a wireguard transport data message in place.
    #[tracing::instrument(level = "trace", skip_all, fields(session_id = ?self.id))]
    #[must_use]
    fn decrypt_one(&mut self, pkt: &mut PacketMut) -> bool {
        let Ok((header, _)) = TransportDataHeader::try_ref_from_prefix(pkt.as_ref()) else {
            tracing::warn!("decode as transport packet failed");
            return false;
        };

        let _guard = tracing::trace_span!("header_parsed", ?header).entered();

        if header.receiver_id != self.id {
            // Technically an unnecessary check, because a bespoke session is created for each
            // session ID, with different AEAD keys. So, if the caller mistakenly hands the wrong
            // packet to a session, it'll always fail to decrypt below. But, comparing one u32
            // is cheaper than getting partway through AEAD decryption before finding that the
            // authenticator is wrong, so might as well take the shortcut.
            //
            // Passing the wrong packet to a session is also a programmer error, so scream a bit
            // more loudly in debug builds.
            tracing::error!(message_session_id = ?header.receiver_id, "wrong receiver id");

            debug_assert!(
                false,
                "decrypt_in_place given packet with wrong receiver ID"
            );

            return false;
        }

        let counter = header.nonce.into();
        // wireguard-go `receive.go` validates with `ValidateCounter(counter, RejectAfterMessages)`:
        // no keypair may carry a counter at or past the send ceiling, so such a frame is dropped
        // even if it authenticates.
        if !self.window.check_below(counter, REJECT_AFTER_MESSAGES) {
            tracing::trace!("reject old/replayed/over-limit packet");
            return false;
        }

        let nonce = Nonce::from(header.nonce);
        pkt.truncate_front(size_of::<TransportDataHeader>());

        match self.cipher.open(nonce.bytes(), pkt) {
            Ok(_) => {
                self.window.set(counter);
                true
            }
            Err(e) => {
                // A forged or corrupted frame for a live receiver id is remote input: wireguard-go
                // drops it without a log line (`device/receive.go`, `RoutineDecryption`).
                tracing::trace!(err = %e, "dropping a transport packet that does not decrypt");
                false
            }
        }
    }

    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Whether this receive session is too old to accept inbound transport data. Uses
    /// [`REJECT_AFTER_TIME_RECV`], which now equals `REJECT_AFTER_TIME` (180s) — matching the
    /// transmit side and the WireGuard spec, once the receive-triggered rekey (#26) made the
    /// previously-lenient 240s bound unnecessary. See [`REJECT_AFTER_TIME_RECV`].
    pub fn expired(&self, now: Clocks) -> bool {
        self.age(now) > REJECT_AFTER_TIME_RECV
    }

    /// The session's age at `now`. Tests add the [`Self::backdate`] offset.
    fn age(&self, now: Clocks) -> Duration {
        #[cfg(test)]
        let now = now + self.backdated;
        now.since(self.created)
    }

    /// Test seam: make the session `by` older, as if it had been created that much earlier.
    ///
    /// The age is kept as an offset, not by moving `created` back: on Windows an [`Instant`]
    /// cannot be earlier than the host's boot, so `created - by` fails on a host that has been
    /// up for less than `by`.
    ///
    /// # Panics
    ///
    /// Panics if the total offset overflows a [`Duration`]. A later age check panics if `now`
    /// plus the offset overflows an [`Instant`]. Tests age a session by minutes, far inside both.
    #[cfg(test)]
    pub(crate) fn backdate(&mut self, by: Duration) {
        self.backdated += by;
    }
}

/// The two directions of one derived session, with what WireGuard keeps beside them (wireguard-go
/// `Keypair`, `device/keypair.go`).
///
/// A keypair is boxed once, when a handshake derives it, and stays in that allocation until it is
/// retired: the endpoint's keypair slots move the box, never the keys, so promotion and retirement
/// do not copy them and dropping the box wipes them where they live (RustCrypto keys; ring's cannot
/// be wiped, see the crate README). The sessions are built before they are boxed, so those first
/// copies are not wiped.
pub(crate) struct Keypair {
    /// Sends to the peer's index (Go `remoteIndex`).
    pub(crate) send: TransmitSession,
    /// Receives on our index (Go `localIndex`).
    pub(crate) recv: ReceiveSession,
    /// Whether we initiated the handshake that derived this keypair (Go `isInitiator`). Only the
    /// initiator rekeys from the receive path.
    pub(crate) is_initiator: bool,
    /// Set once the receive path has asked for a rekey on this keypair (Go
    /// `sentLastMinuteHandshake`, which Go clears when a handshake completes, that is, when
    /// another keypair becomes current).
    pub(crate) last_minute_handshake_sent: bool,
}

impl Keypair {
    /// A freshly derived keypair, boxed once; it stays in this allocation.
    pub(crate) fn new(
        send: TransmitSession,
        recv: ReceiveSession,
        is_initiator: bool,
    ) -> Box<Keypair> {
        Box::new(Keypair {
            send,
            recv,
            is_initiator,
            last_minute_handshake_sent: false,
        })
    }

    /// Test seam: the system slept for `by` since the keypair was made. Only the wall clock
    /// counted that time.
    #[cfg(test)]
    pub(crate) fn sleep(&mut self, by: Duration) {
        self.send.created.wall -= by;
        self.recv.created.wall -= by;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::Message;

    /// The `backdate` seams age a session by an offset instead of moving `created` back, so a
    /// test can ask for an age longer than the host's uptime. The age is exact, so a session
    /// aged to the reject limit is still valid and one nanosecond more expires it.
    #[test]
    fn backdate_does_not_depend_on_the_hosts_uptime() {
        let now = Clocks::now();
        let key: [u8; 32] = rand::random();
        let mut send = TransmitSession::new(key.into(), SessionId::random(), now);
        let mut recv = ReceiveSession::new(key.into(), SessionId::random(), now);

        send.backdate(REJECT_AFTER_TIME);
        recv.backdate(REJECT_AFTER_TIME_RECV);
        assert!(!send.expired(now) && !recv.expired(now), "at the limit");
        send.backdate(Duration::from_nanos(1));
        recv.backdate(Duration::from_nanos(1));
        assert!(send.expired(now) && recv.expired(now), "past the limit");

        // Far longer than any host has been up: `created - by` is not a valid `Instant`.
        let decade = Duration::from_secs(10 * 365 * 24 * 60 * 60);
        let mut send = TransmitSession::new(key.into(), SessionId::random(), now);
        let mut recv = ReceiveSession::new(key.into(), SessionId::random(), now);
        send.backdate(decade);
        recv.backdate(decade);
        assert!(send.expired(now) && recv.expired(now));
        // On Linux and macOS an `Instant` before boot is valid, so only this catches a seam that
        // moves `created` back, which fails on Windows.
        assert!(
            send.created == now && recv.created == now,
            "created stays put"
        );
    }

    /// An age is the larger of the monotonic and the wall-clock age (wireguard-go `Keypair.age`).
    #[test]
    fn age_is_the_larger_of_the_monotonic_and_wall_clock_ages() {
        let (short, long) = (Duration::from_secs(10), Duration::from_secs(200));
        let created = Clocks::now();
        let after = |mono, wall| Clocks {
            mono: created.mono + mono,
            wall,
        };
        // Awake: the clocks agree.
        assert_eq!(after(short, created.wall + short).since(created), short);
        // The system slept, or the wall clock was set forward.
        assert_eq!(after(short, created.wall + long).since(created), long);
        // The wall clock was set back, to before the keypair was made in the second case.
        assert_eq!(after(long, created.wall + short).since(created), long);
        assert_eq!(after(long, created.wall - long).since(created), long);
    }

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex length");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("valid hex"))
            .collect()
    }

    /// Cross-implementation KAT: the WireGuard transport-data frame uses ChaCha20Poly1305 with a
    /// 12-byte nonce of `[0,0,0,0] || counter.to_le_bytes()` (LITTLE-endian — the counterpart of
    /// the control-plane BIG-endian nonce) and empty AAD. These reference ciphertexts come from
    /// Go `golang.org/x/crypto/chacha20poly1305` v0.52.0 (go1.26.4); generator
    /// `tests/vectors/gen/wg`. Proves our zerocopy `Nonce {_zero: U32, counter: U64(LE)}` packing
    /// is byte-identical to wireguard-go's transport nonce, so a peer running Go can decrypt our
    /// transport frames (and vice-versa). A divergence here fails closed (AEAD auth failure) but
    /// silently breaks data-plane interop.
    #[test]
    fn transport_nonce_matches_go_kat() {
        // (key_hex, counter, pt_hex, expected ciphertext||tag hex), empty AAD.
        const VECTORS: &[(&str, u64, &str, &str)] = &[
            (
                "1111111111111111111111111111111111111111111111111111111111111111",
                0,
                "78797a7a79",
                "ddc5edec00deab2e13b1c722647aba8e9bd1d6574e",
            ),
            (
                "1111111111111111111111111111111111111111111111111111111111111111",
                1,
                "706c6f766572",
                "a148eec08017563c51a807ab84fa67a6071a0aaf8a91",
            ),
            (
                "1111111111111111111111111111111111111111111111111111111111111111",
                0x0102030405060708,
                "deadbeef",
                "6adef61326b21fac9641232622ec6e35c845e0e2",
            ),
        ];

        for (i, (key_hex, counter, pt_hex, ct_hex)) in VECTORS.iter().enumerate() {
            let key_bytes: [u8; 32] = unhex(key_hex).try_into().expect("32-byte key");
            let pt = unhex(pt_hex);
            let expected = unhex(ct_hex);

            // Build a TransmitSession whose first emitted nonce equals `counter` by pre-advancing
            // the generator. `batch(n)` consumes n consecutive nonces starting at the current
            // value, so reserving `counter` of them leaves the next packet on `counter`.
            let session = TransmitSession::new(key_bytes.into(), SessionId::from(0), Clocks::now());
            let _ = session.nonce.batch(*counter as usize);

            // This KAT pins the transport nonce PACKING and the raw ChaCha20Poly1305 seal against
            // Go's reference vectors, which seal the EXACT (unpadded) plaintext. The send path
            // (`TransmitSession::encrypt`) additionally zero-pads to PADDING_MULTIPLE before sealing
            // (see `transport_send_path_pads_to_multiple_of_16`), so this test drives the cipher +
            // `Nonce` directly rather than through `encrypt` — keeping the comparison against Go's
            // unpadded ct_hex exact and isolating the nonce-packing primitive from the padding layer.
            let nonce = Nonce::from(U64::from(*counter));

            // (a) The nonce struct packs to Go's 12-byte `[0,0,0,0] || counter_LE` exactly.
            let mut expected_nonce = [0u8; 12];
            expected_nonce[4..].copy_from_slice(&counter.to_le_bytes());
            assert_eq!(
                nonce.as_bytes(),
                expected_nonce,
                "vector {i}: nonce packing diverges from Go"
            );

            // (b) Sealing the raw plaintext under that nonce matches Go's reference ciphertext||tag.
            let mut body = PacketMut::from(pt.as_slice());
            session.cipher.seal(nonce.bytes(), &mut body).unwrap();
            assert_eq!(
                body.as_ref(),
                expected,
                "vector {i}: ciphertext||tag diverges from Go reference"
            );
        }
    }

    /// The send path zero-pads each transport payload up to a [`PADDING_MULTIPLE`] (16-byte) boundary
    /// before sealing, matching wireguard-go `device/send.go` (`calculatePaddingSize` + append then
    /// `Seal`). This hides the exact inner-packet length and keeps our frames length-indistinguishable
    /// from real WireGuard. Verified by comparing the sealed body length against a direct seal of the
    /// explicitly-padded plaintext, for representative lengths incl. the 16-aligned and empty cases.
    #[test]
    fn transport_send_path_pads_to_multiple_of_16() {
        let key: [u8; 32] = rand::random();
        let hdr_len = size_of::<TransportDataHeader>();
        const TAG: usize = 16;

        // (input length, expected padded plaintext length).
        let cases = [
            (0usize, 0usize), // keepalive: empty stays empty (Go pads a 0-len packet by 0)
            (1, 16),          // rounds up to the first multiple
            (5, 16),
            (15, 16),
            (16, 16), // already aligned: no padding
            (17, 32),
            (1440, 1440), // a full-MTU-ish IPv4 payload is already 16-aligned
            (1441, 1456),
        ];

        for (in_len, padded_len) in cases {
            let session = TransmitSession::new(key.into(), SessionId::from(0), Clocks::now());
            let mut pkt = [PacketMut::from(vec![0xABu8; in_len].as_slice())];
            session.encrypt(&mut pkt, 0);

            // Frame = TransportDataHeader(16) || ciphertext(padded_len) || tag(16).
            assert_eq!(
                pkt[0].len(),
                hdr_len + padded_len + TAG,
                "input {in_len}: padded sealed frame length"
            );

            // And it must still decrypt back to the padded plaintext on a matching receive session.
            let mut recv = ReceiveSession::new(key.into(), SessionId::from(0), Clocks::now());
            assert!(
                recv.decrypt_one(&mut pkt[0]),
                "input {in_len}: must decrypt"
            );
            // The decrypted plaintext is exactly the original bytes followed by zero padding.
            let mut expected_plaintext = vec![0xABu8; in_len];
            expected_plaintext.resize(padded_len, 0);
            assert_eq!(
                pkt[0].as_ref(),
                expected_plaintext.as_slice(),
                "input {in_len}: decrypted plaintext is the original bytes + zero pad (receiver trims via inner IP len)"
            );
        }
    }

    /// Byte-level cross-check that the send path seals the *padded* plaintext correctly: it must
    /// produce exactly `header || ChaCha20Poly1305_seal(nonce, payload || zero_pad) ` for a fixed
    /// key and counter. This is the Go-interop guarantee the nonce KAT used to cover before it was
    /// narrowed to the unpadded primitive — a refactor that sealed before padding, used the wrong
    /// nonce, or added AAD would pass the length/round-trip checks but fail here.
    #[test]
    fn transport_send_path_seals_padded_plaintext_byte_exact() {
        let key: [u8; 32] = [0x11; 32];
        let payload = b"deadbeef-payload"; // 16 bytes -> +0 pad
        let short = b"short"; // 5 bytes -> +11 zero pad

        for input in [&payload[..], &short[..]] {
            let session = TransmitSession::new(key.into(), SessionId::from(7), Clocks::now());
            let mut pkt = [PacketMut::from(input)];
            session.encrypt(&mut pkt, 0);

            // The first emitted nonce is counter 0.
            let nonce = Nonce::from(U64::from(0u64));
            let mut padded = input.to_vec();
            padded.resize(input.len().next_multiple_of(16), 0);
            let cipher = ChaCha20Poly1305::new(&key.into());
            let mut expected_body = padded.clone();
            cipher
                .encrypt_in_place(nonce.as_ref(), &[], &mut expected_body)
                .unwrap();

            let hdr_len = size_of::<TransportDataHeader>();
            assert_eq!(
                &pkt[0].as_ref()[hdr_len..],
                expected_body.as_slice(),
                "send-path body must equal a direct seal of the zero-padded plaintext"
            );
        }
    }

    /// The results of wireguard-go's `calculatePaddingSize` (`device/send.go`), also for packets
    /// larger than the MTU.
    #[test]
    fn padding_stops_at_the_mtu() {
        for (len, mtu, want) in [
            // No limit: the plain round-up.
            (0, 0, 0),
            (1, 0, 15),
            (1420, 0, 4),
            // The MTU is a multiple of 16, so it changes nothing.
            (1270, 1280, 10),
            (1280, 1280, 0),
            // It is not: the last step up would go past it.
            (0, 1420, 0),
            (1400, 1420, 8),
            (1408, 1420, 0),
            (1409, 1420, 11),
            (1420, 1420, 0),
            // Larger than the MTU: the rest after whole MTUs counts.
            (1421, 1420, 15),
            (2840, 1420, 0),
            (2839, 1420, 1),
            (5, 7, 2),
        ] {
            assert_eq!(padding_size(len, mtu), want, "{len} bytes, MTU {mtu}");
        }
    }

    #[test]
    fn test_session() {
        let k: [u8; 32] = rand::random();
        let session = SessionId::random();
        let now = Clocks::now();
        let send = TransmitSession::new(k.into(), session, now);
        let mut recv = ReceiveSession::new(k.into(), session, now);

        // "foobar" (6 bytes) is zero-padded up to PADDING_MULTIPLE (16) before sealing, so the frame
        // is TransportDataHeader(16) || ciphertext(16) || tag(16) = 48 bytes, and decrypt yields the
        // 16-byte padded plaintext (the receiver recovers the true packet from the inner IP length).
        const CLEARTEXT: &[u8] = b"foobar";
        let mut padded = CLEARTEXT.to_vec();
        padded.resize(16, 0);
        let mut pkt = [PacketMut::from(CLEARTEXT)];

        send.encrypt(&mut pkt, 0);
        assert_eq!(pkt[0].len(), 48);
        let Ok(Message::TransportDataHeader(msg)) = Message::try_from(pkt[0].as_ref()) else {
            panic!("packet is not a valid TransportData message");
        };
        assert_eq!(msg.receiver_id, session);
        assert_eq!(u64::from(msg.nonce), 0);

        assert!(recv.decrypt_one(&mut pkt[0]));
        assert_eq!(pkt[0].as_ref(), padded.as_slice());

        send.encrypt(&mut pkt, 0);
        assert_eq!(pkt[0].len(), 48);
        let Ok(Message::TransportDataHeader(msg)) = Message::try_from(pkt[0].as_ref()) else {
            panic!("packet is not a valid TransportData message");
        };
        assert_eq!(msg.receiver_id, session);
        assert_eq!(u64::from(msg.nonce), 1);

        assert!(recv.decrypt_one(&mut pkt[0]));
        assert_eq!(pkt[0].as_ref(), padded.as_slice());
    }

    #[test]
    #[cfg(feature = "ring-aead")]
    fn transport_ring_rustcrypto_cross_open() {
        let key = [0x69u8; 32];
        let id = SessionId::from(7);
        let now = Clocks::now();
        for len in [0usize, 1, 15, 16, 17, 64, 1280, 1312, 1500] {
            let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut padded = input.clone();
            padded.resize(len.next_multiple_of(PADDING_MULTIPLE), 0);
            for counter in [0, 1, 0x0102_0304_0506_0708, REJECT_AFTER_MESSAGES - 1] {
                let nonce = Nonce::from(counter);
                let rustcrypto = ChaCha20Poly1305::new(&key.into());
                let mut frame = PacketMut::from(padded.as_slice());
                rustcrypto
                    .encrypt_in_place(nonce.as_ref(), &[], &mut frame)
                    .unwrap();
                let header = TransportDataHeader {
                    receiver_id: id,
                    nonce: counter.into(),
                    ..Default::default()
                };
                frame.extend_front_from_slice(header.as_bytes());
                let expected_frame = frame.as_ref().to_vec();

                let mut recv = ReceiveSession::new(key.into(), id, now);
                assert!(recv.decrypt_one(&mut frame));
                assert_eq!(frame.as_ref(), padded);

                let send = TransmitSession::new(key.into(), id, now);
                send.nonce.set_count(counter);
                let mut frames = [PacketMut::from(input.as_slice())];
                send.encrypt(&mut frames, 0);
                assert_eq!(frames[0].as_ref(), expected_frame);
                frames[0].truncate_front(size_of::<TransportDataHeader>());
                rustcrypto
                    .decrypt_in_place(nonce.as_ref(), &[], &mut frames[0])
                    .unwrap();
                assert_eq!(frames[0].as_ref(), padded);
            }
        }
    }

    #[test]
    fn failed_open_does_not_consume_counter_or_advance_window() {
        let key = [0x42u8; 32];
        let id = SessionId::from(17);
        let now = Clocks::now();
        let send = TransmitSession::new(key.into(), id, now);
        let mut recv = ReceiveSession::new(key.into(), id, now);
        let mut frames = [PacketMut::from(&b"authenticated payload"[..])];
        send.encrypt(&mut frames, 0);
        let wire = frames[0].as_ref().to_vec();

        let mut bad = PacketMut::from(wire.as_slice());
        *bad.as_mut().last_mut().unwrap() ^= 1;
        assert!(!recv.decrypt_one(&mut bad));
        #[cfg(feature = "ring-aead")]
        assert!(bad.as_ref().iter().all(|&b| b == 0));
        #[cfg(not(feature = "ring-aead"))]
        assert_ne!(&bad.as_ref()[..21], b"authenticated payload");

        // A forged huge counter must not evict valid lower counters.
        let mut forged = PacketMut::from(wire.as_slice());
        forged.as_mut()[8..16].copy_from_slice(&(1u64 << 60).to_le_bytes());
        assert!(!recv.decrypt_one(&mut forged));
        // Nor may truncation commit a counter or return unauthenticated bytes.
        for tag_bytes in 0..16 {
            let mut short = PacketMut::from(&wire[..16 + tag_bytes]);
            assert!(!recv.decrypt_one(&mut short));
        }
        assert!(recv.decrypt_one(&mut frames[0]));
        assert_eq!(&frames[0].as_ref()[..21], b"authenticated payload");
        assert!(!recv.decrypt_one(&mut PacketMut::from(wire.as_slice())));
        assert!(
            recv.decrypt(vec![PacketMut::from(wire.as_slice())])
                .is_empty()
        );
    }

    #[test]
    fn session_timers() {
        let k: [u8; 32] = rand::random();
        let session = SessionId::random();
        let now = Clocks::now();
        let send = TransmitSession::new(k.into(), session, now);
        let recv = ReceiveSession::new(k.into(), session, now);

        // stale() is keyed on REKEY_AFTER_TIME (120s): not stale before, stale after.
        assert!(!send.stale(now));
        assert!(!send.stale(now + Duration::from_secs(100)));
        assert!(send.stale(now + Duration::from_secs(130)));
        assert!(send.stale(now + Duration::from_secs(250)));

        // expired() is keyed on REJECT_AFTER_TIME (180s): not expired well below the line,
        // expired well above it. 130s sits below 180s (so still live — rekey, driven by
        // stale() at 120s, has fired by now but the session is not yet dead); 250s is above.
        assert!(!send.expired(now));
        assert!(!send.expired(now + Duration::from_secs(100)));
        assert!(!send.expired(now + Duration::from_secs(130)));
        assert!(send.expired(now + Duration::from_secs(250)));

        // ReceiveSession::expired() now uses REJECT_AFTER_TIME_RECV == REJECT_AFTER_TIME (180s),
        // matching the transmit side and the WireGuard spec. (It was a lenient 240s only while the
        // fork lacked a receive-triggered rekey; now that receive-rekey fires at 165s — see below —
        // a live inbound session rehandshakes before the 180s ceiling, so the spec bound is safe.)
        // The recv and send bounds now agree: both live at 130s, both expired at 200s.
        assert!(!recv.expired(now));
        assert!(!recv.expired(now + Duration::from_secs(100)));
        assert!(!recv.expired(now + Duration::from_secs(130)));
        assert!(send.expired(now + Duration::from_secs(200)));
        assert!(recv.expired(now + Duration::from_secs(200)));
        assert!(recv.expired(now + Duration::from_secs(250)));

        // needs_receive_rekey() is keyed on REKEY_AFTER_TIME_RECEIVING (165s = 180 − 10 − 5, Go's
        // keepKeyFreshReceiving threshold): not yet at 130s (still well inside the keypair's life),
        // true at 170s — ~10s before the 180s receive ceiling, so an initiator-side, mostly-inbound
        // session enqueues a fresh handshake before its receive keys hard-expire.
        assert!(!send.needs_receive_rekey(now + Duration::from_secs(130)));
        assert!(!send.needs_receive_rekey(now + Duration::from_secs(160)));
        assert!(send.needs_receive_rekey(now + Duration::from_secs(170)));
    }

    /// Rotation/expiry are VOLUME-aware, not only time-aware (wireguard-go parity): a session that
    /// has sent past `REKEY_AFTER_MESSAGES` is `stale()` (rekey) even when young, and one past
    /// `REJECT_AFTER_MESSAGES` is `expired()` even at t=0 — so the nonce can never reach the u64
    /// ceiling. Seeded directly because the thresholds are otherwise ~2^64 packets away.
    #[test]
    fn rotation_and_expiry_are_volume_aware() {
        let k: [u8; 32] = rand::random();
        let now = Clocks::now();

        // Just below the rekey-volume threshold: a fresh session is neither stale nor expired.
        let send = TransmitSession::new(k.into(), SessionId::random(), now);
        send.nonce.set_count(REKEY_AFTER_MESSAGES - 1);
        assert!(
            !send.stale(now),
            "below the volume threshold and young: not stale"
        );
        assert!(!send.expired(now));

        // At/over the rekey-volume threshold (but below reject): stale → rekey, not yet expired.
        let send = TransmitSession::new(k.into(), SessionId::random(), now);
        send.nonce.set_count(REKEY_AFTER_MESSAGES);
        assert!(
            send.stale(now),
            "at REKEY_AFTER_MESSAGES: must rotate even when young"
        );
        assert!(
            !send.expired(now),
            "rekey volume is below the reject ceiling"
        );

        // At the hard reject ceiling: expired even at t=0 (the send session must stop).
        let send = TransmitSession::new(k.into(), SessionId::random(), now);
        send.nonce.set_count(REJECT_AFTER_MESSAGES);
        assert!(
            send.expired(now),
            "at REJECT_AFTER_MESSAGES: must stop sending"
        );
    }

    /// Receive side of the message ceiling: wireguard-go `TestReplay` linear cases 25..=34, run on
    /// real sealed frames through [`ReceiveSession::decrypt_one`] rather than on the bare window.
    /// Go's `receive.go` calls `ValidateCounter(counter, RejectAfterMessages)`, so a frame whose
    /// counter is at or past the ceiling is dropped even though it authenticates; below the
    /// ceiling the window decides as usual.
    #[test]
    fn receive_rejects_counters_at_the_message_ceiling() {
        let key = [0x42u8; 32];
        let id = SessionId::from(17);
        let now = Clocks::now();
        let send = TransmitSession::new(key.into(), id, now);
        let mut recv = ReceiveSession::new(key.into(), id, now);
        let mut t = |counter: u64, expected: bool| {
            send.nonce.set_count(counter);
            let mut frames = [PacketMut::from(&b"authenticated"[..])];
            send.encrypt(&mut frames, 0);
            let [mut frame] = frames;
            let header = TransportDataHeader::try_ref_from_prefix(frame.as_ref())
                .unwrap()
                .0;
            assert_eq!(u64::from(header.nonce), counter, "sealed at {counter}");
            assert_eq!(
                recv.decrypt_one(&mut frame),
                expected,
                "frame at counter {counter} should be accepted: {expected}"
            );
        };

        const L: u64 = REJECT_AFTER_MESSAGES;
        t(0, true);
        t(L, false); // 25
        t(L - 1, true); // 26
        t(L, false); // 27
        t(L - 1, false); // 28
        t(L - 2, true); // 29
        t(L + 1, false); // 30
        t(L + 2, false); // 31
        t(L - 2, false); // 32
        t(L - 3, true); // 33
        t(0, false); // 34
    }

    /// The Go-parity ordering invariant: rekey volume is below reject volume, so a session rotates
    /// before it can hit the hard ceiling. A compile-time check (the values are consts).
    const _: () = assert!(REKEY_AFTER_MESSAGES < REJECT_AFTER_MESSAGES);

    /// The nonce generator clamps at the u64 ceiling instead of panicking (defense-in-depth on the
    /// send path — a panic there can become UB across the FFI boundary). Past the ceiling the batch
    /// yields no further nonces, so the caller drops the packet rather than crashing.
    #[test]
    fn nonce_generator_clamps_at_ceiling_without_panic() {
        let ng = NonceGenerator::default();
        ng.set_count(u64::MAX - 2);
        // Reserve more than remain: must not panic; the count clamps to u64::MAX.
        let mut iter = ng.batch(10);
        // Only the two nonces below the ceiling are yielded (u64::MAX-2, u64::MAX-1).
        assert_eq!(
            iter.next().map(|n| u64::from(n.counter)),
            Some(u64::MAX - 2)
        );
        assert_eq!(
            iter.next().map(|n| u64::from(n.counter)),
            Some(u64::MAX - 1)
        );
        assert_eq!(iter.next().map(|n| u64::from(n.counter)), None);
        assert_eq!(ng.count(), u64::MAX, "the counter clamps at the ceiling");
    }

    /// A persistent keepalive is an *empty* authenticated packet. Emitting one must NOT push the
    /// session's rotation/expiry clock forward — those track session age from the handshake
    /// (`created`), not the time of the last send (the boringtun `if !src.is_empty()` invariant).
    /// If a keepalive reset the clock it would mask a genuinely dead peer and starve rekey. The
    /// session's staleness/expiry is keyed on `created`, which encryption never touches, so any
    /// number of keepalive sends leaves the `stale`/`expired` schedule byte-for-byte unchanged.
    #[test]
    fn keepalive_does_not_advance_rotation_timers() {
        let k: [u8; 32] = rand::random();
        let session = SessionId::random();
        let now = Clocks::now();
        let send = TransmitSession::new(k.into(), session, now);

        // Emit several empty keepalives (the `encapsulate(&[])` path the endpoint uses).
        for _ in 0..5 {
            let mut keepalive = [PacketMut::new(0)];
            send.encrypt(&mut keepalive, 0);
            // It really is an (encrypted) empty payload: header(16) + tag(16), no plaintext body.
            assert_eq!(keepalive[0].len(), size_of::<TransportDataHeader>() + 16);
        }

        // Rotation/expiry are still measured from `created`, exactly as in `session_timers`.
        assert!(!send.stale(now));
        assert!(!send.stale(now + Duration::from_secs(100)));
        assert!(send.stale(now + Duration::from_secs(130)));
        assert!(!send.expired(now + Duration::from_secs(130)));
        assert!(send.expired(now + Duration::from_secs(250)));
    }
}

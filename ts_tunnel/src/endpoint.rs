use core::time::Duration;
use std::{
    collections::{HashMap, VecDeque},
    time::{Instant, SystemTime},
};

use itertools::Itertools;
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_packet::PacketMut;
use ts_time::{EventId, Handle, Scheduler, TimeRange};
use zerocopy::IntoBytes;

use crate::{
    config::{PeerConfig, PeerId},
    handshake::{Handshake, ReceivedHandshake, SentHandshake, initiate_handshake},
    macs::{MACSender, Mac},
    messages::{
        CookieReply, Initiation, MIN_MESSAGE_SIZE, Message, Response, SessionId, set_retry,
    },
    session::{Clocks, REJECT_AFTER_TIME},
    time::TAI64NClock,
};

mod key_change;
mod keypairs;
mod path_wanted;
mod ratelimit;
mod session_state;
mod source;
mod stats;

use key_change::Identity;
pub use key_change::KeyChanged;
use keypairs::Keypairs;
pub use path_wanted::PathWanted;
use ratelimit::RateLimiter;
use session_state::SessionState;
pub use session_state::{PeerSessionInfo, PeerWireGuardState};
pub use source::Source;
pub use stats::PeerStats;

/// The most packets that wait for one peer's handshake. wireguard-go keeps 128 batches for each peer
/// (`DefaultQueueStagedSize`, `device/queueconstants_default.go`). This engine has no batches, so it
/// counts packets, and 128 is what Go holds of packets that come one at a time.
const MAX_QUEUED_PER_PEER: usize = 128;

/// The most memory that the staged packets of all peers use together, apart from the newest packet of
/// each peer. wireguard-go has such a limit too (`queueStagedGlobalLimit`, 4096 batches on Android).
/// It keeps traffic to many peers that do not answer from using up the memory: 16 MiB is about 80 full
/// queues of 1500-byte packets.
const MAX_STAGED_BYTES: usize = 16 << 20;

/// If an endpoint hasn't sent any packets to a peer for `KEEPALIVE_TIMEOUT` after receiving a
/// packet from that peer, it must send an empty keepalive message so that the peer can distinguish
/// lack of activity from loss of session.
/// See: WireGuard spec, section 6.5
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// The packets that wait for a peer's handshake. When there are too many, the oldest go first.
///
/// Each method that adds or removes packets takes the total of all queues
/// ([`EndpointState::staged_bytes`]) and keeps it right.
#[derive(Default)]
struct Queue {
    packets: VecDeque<PacketMut>,
    /// What `packets` count for in the total.
    bytes: usize,
}

impl Queue {
    /// The memory that `packet` counts for: its whole buffer, which can be larger than its content,
    /// and its place in the queue.
    fn cost(packet: &PacketMut) -> usize {
        packet.capacity() + size_of::<PacketMut>()
    }

    /// Add `packets`, then drop the oldest while there are too many here or in `total`.
    ///
    /// wireguard-go also drops from the peer that just added packets (`Peer.StagePackets`). Unlike
    /// Go, the newest packet always stays. Otherwise peers that do not answer could fill the total
    /// and keep all other peers from staging the packet that confirms their session.
    fn append(&mut self, packets: Vec<PacketMut>, total: &mut usize) {
        for packet in packets {
            let cost = Self::cost(&packet);
            self.bytes += cost;
            *total += cost;
            self.packets.push_back(packet);
            while self.packets.len() > MAX_QUEUED_PER_PEER
                || (*total > MAX_STAGED_BYTES && self.packets.len() > 1)
            {
                let Some(oldest) = self.packets.pop_front() else {
                    break;
                };
                let cost = Self::cost(&oldest);
                self.bytes -= cost;
                *total -= cost;
            }
        }
    }

    /// Take all packets out, oldest first.
    fn take(&mut self, total: &mut usize) -> Vec<PacketMut> {
        *total -= core::mem::take(&mut self.bytes);
        core::mem::take(&mut self.packets).into()
    }

    /// Whether a packet with content waits, and not only the empty one of a keepalive.
    fn has_data(&self) -> bool {
        self.packets
            .iter()
            .any(|packet| !packet.as_ref().is_empty())
    }

    fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }
}

/// Tracks and allocates session IDs for peer sessions.
#[derive(Default)]
struct IdMap {
    sessions: HashMap<SessionId, PeerId>,
    // TODO: track recently abandoned session IDs, avoid reusing them for
    // one or two session lifetimes to avoid confusion with reordered packets.
    node_keys: HashMap<NodePublicKey, PeerId>,
    /// Test seam: ids `allocate_session` hands out (last first) before drawing random ones, to
    /// make a reuse of a just-freed id deterministic.
    #[cfg(test)]
    forced_ids: Vec<SessionId>,
}

impl IdMap {
    /// Return the peer handle for a node public key, if any.
    fn get_by_nodekey(&self, key: &NodePublicKey) -> Option<PeerId> {
        self.node_keys.get(key).copied()
    }

    /// Return the peer handle for a session, if any.
    fn get_by_session_id(&self, key: &SessionId) -> Option<&PeerId> {
        self.sessions.get(key)
    }

    /// Add a peer handle for communicating with the given peer pubkey.
    ///
    /// Returns `false` if a peer already exists for the key.
    fn add_peer(&mut self, id: PeerId, key: &NodePublicKey) -> bool {
        if self.node_keys.contains_key(key) {
            return false;
        }

        self.node_keys.insert(*key, id);
        true
    }

    /// Allocate a new session ID for communication with the given peer.
    ///
    /// Note that due to key rotation, a peer can have multiple session IDs in use at once.
    fn allocate_session(&mut self, peer: PeerId) -> SessionId {
        #[cfg(test)]
        if let Some(id) = self.forced_ids.pop() {
            assert!(
                self.sessions.insert(id, peer).is_none(),
                "a forced id is free"
            );
            return id;
        }
        loop {
            let ret = SessionId::random();
            if let std::collections::hash_map::Entry::Vacant(e) = self.sessions.entry(ret) {
                e.insert(peer);
                return ret;
            }
        }
    }

    /// Test seam: free the session id of `handshake`'s initiation in flight, if any.
    #[cfg(test)]
    fn remove_handshake_session(&mut self, handshake: &Handshake) {
        if let Some(id) = handshake.initiated_session_id() {
            self.remove_session(id);
        }
    }

    /// Abandon the given session ID.
    ///
    /// Panics if the session ID isn't currently in use.
    fn remove_session(&mut self, id: SessionId) {
        self.sessions.remove(&id).unwrap();
    }

    /// Delete the peer handle for the given key.
    ///
    /// Panics if there is no peer currently using that key.
    fn remove_peer(&mut self, key: &NodePublicKey) {
        self.node_keys.remove(key).unwrap();
    }
}

struct Peer {
    id: PeerId,
    config: PeerConfig,
    /// The peer's derived keypairs. Only their own transitions change which keypair is where.
    keypairs: Keypairs,
    /// Packets waiting for a keypair that may send (wireguard-go `peer.queue.staged`).
    staged: Queue,
    handshake: Handshake,
    /// When the last handshake initiation from this peer was accepted, on the monotonic clock
    /// (wireguard-go `Handshake.lastInitiationConsumption`). See [`HANDSHAKE_INITIATION_RATE`].
    last_initiation_consumption: Option<Instant>,
    /// Whether the initiation in flight was already in flight when we last answered the peer's
    /// initiation. wireguard-go's single handshake state lost it then
    /// (`device/noise-protocol.go:589-601`); this port keeps it in flight (D2) and drops it when
    /// the keypair derived while answering is confirmed. Set by [`Peer::respond_to_handshake`];
    /// cleared by [`Peer::send_initiation`], [`Peer::abandon_initiation`] and the initiation's
    /// completion, so it never refers to an initiation sent after that answer (a retry included,
    /// whatever session id it draws).
    initiation_superseded: bool,
    cookie_sender: MACSender,
    /// The session id and `mac1` of the last response sent to this peer. The peer answers it with a
    /// cookie if it is under load, and the cookie is bound to that `mac1` (wireguard-go keeps the
    /// `mac1` of the last message of either kind, `CookieGenerator.mac2.lastMAC1`).
    last_response: Option<(SessionId, Mac)>,
    /// The peer's armed timers, one slot per [`TimerKind`]. A timer event runs only through
    /// [`PeerTimers::claim`].
    timers: PeerTimers,
    send_another_keepalive: bool,
    /// A key change retired this peer's initiation in flight and no initiation has been sent
    /// since. The retired initiation's retransmit timer stays armed, as in Go, and when it fires
    /// [`Peer::handshake_timeout`] sends a retry under the new key. Cleared when an initiation
    /// goes out ([`Peer::send_initiation`]), when that timer gives up, and when a keypair that may
    /// send is confirmed.
    retry_owed: bool,
    /// Consecutive failed handshake-initiation retransmits for the current attempt (Go wireguard-go
    /// `peer.timers.handshakeAttempts`). Incremented each time `REKEY_TIMEOUT` fires with no
    /// response; reset to 0 when a *fresh* (non-retry) handshake is started or a handshake completes.
    /// Once it exceeds [`MAX_TIMER_HANDSHAKES`] the peer gives up retransmitting (see
    /// [`Peer::handshake_timeout`]) rather than re-initiating every `REKEY_TIMEOUT` forever.
    handshake_attempts: u32,
    /// Bytes each way and the last handshake, from when the peer last became active
    /// ([`Endpoint::peer_stats`]).
    stats: PeerStats,
    /// What the session state hook last heard ([`Endpoint::set_session_state_hook`]).
    session_state: SessionState,
}

impl Peer {
    fn new(id: PeerId, config: PeerConfig) -> Self {
        let macs = MACSender::new(&config.key);
        Self {
            id,
            config,
            keypairs: Keypairs::default(),
            staged: Queue::default(),
            handshake: Handshake::none(),
            last_initiation_consumption: None,
            initiation_superseded: false,
            cookie_sender: macs,
            last_response: None,
            timers: PeerTimers::default(),
            send_another_keepalive: false,
            retry_owed: false,
            handshake_attempts: 0,
            stats: PeerStats::default(),
            session_state: SessionState::default(),
        }
    }

    /// Queue `packets` for the peer and count them.
    fn queue(&mut self, out: &mut impl QueueToPeer, packets: &mut Vec<PacketMut>) {
        self.stats.sent(packets);
        out.queue_to_peer(self.id).append(packets);
    }

    /// Queue one packet for the peer and count it.
    fn queue_one(&mut self, out: &mut impl QueueToPeer, packet: PacketMut) {
        self.stats.sent(core::slice::from_ref(&packet));
        out.queue_to_peer(self.id).push(packet);
    }

    /// Arm the timer that zeroes the peer [`ZERO_KEY_MATERIAL_TIME`] from now. wireguard-go arms
    /// it when it creates a peer and again for every keypair it derives (`device/peer.go:356-357`,
    /// `device/timers.go:215-226`).
    fn arm_zero_key_material(&mut self, scheduler: &mut Scheduler<Event>) {
        let target = Instant::now() + ZERO_KEY_MATERIAL_TIME;
        let tr = TimeRange::new(target, target + Duration::from_secs(1));
        self.timers
            .arm(scheduler, self.id, TimerKind::ZeroKeyMaterial, tr);
    }

    /// No keypair was derived for [`ZERO_KEY_MATERIAL_TIME`] (wireguard-go
    /// `expiredZeroKeyMaterial`, `device/timers.go:134-146`). Under Tailscale that removes the peer
    /// until its next packet, so everything goes: the keypairs, all expired by now, an initiation
    /// in flight, the `mac1` of the last response, the staged packets, the timers and the counts.
    ///
    /// Two things stay. The persistent keepalive is a setting of the caller's and keeps trying,
    /// where Go's stops with the peer. The replay guard stays because it only ever refuses an
    /// initiation older than one already accepted.
    fn zero_key_material(&mut self, endpoint: &mut EndpointState) {
        self.keypairs.clear(&mut endpoint.ids);
        self.abandon_initiation(&mut endpoint.ids);
        self.staged.take(&mut endpoint.staged_bytes);
        for kind in TimerKind::ALL {
            if kind != TimerKind::PersistentKeepalive {
                self.timers.cancel(kind);
            }
        }
        self.send_another_keepalive = false;
        self.retry_owed = false;
        self.handshake_attempts = 0;
        self.last_response = None;
        self.stats = PeerStats::default();
        self.note_keys_zeroed(endpoint);
    }

    /// Arm the "stopped hearing back" timer (wireguard-go `timersDataSent`): after an authenticated
    /// data send, re-initiate a handshake `KEEPALIVE_TIMEOUT + REKEY_TIMEOUT` (+ upward jitter) later
    /// if no authenticated packet has been received in the meantime. Armed only if NOT already
    /// pending (Go's `!peer.timers.newHandshake.IsPending()`), so a burst of sends does not keep
    /// pushing the deadline out. Cancelled by [`Self::cancel_new_handshake`] on any authenticated
    /// receive.
    fn arm_new_handshake(&mut self, scheduler: &mut Scheduler<Event>) {
        if self.timers.is_pending(TimerKind::NewHandshake) {
            return; // already pending — don't re-arm (Go !IsPending guard)
        }
        // Forward-only window like the retransmit timer: never fire before the jittered target.
        let target = Instant::now() + new_handshake_delay();
        let tr = TimeRange::new(target, target + HANDSHAKE_RETRANSMIT_COALESCE);
        self.timers
            .arm(scheduler, self.id, TimerKind::NewHandshake, tr);
    }

    /// Cancel the pending "stopped hearing back" timer (wireguard-go
    /// `timersAnyAuthenticatedPacketReceived` → `newHandshake.Del()`): any authenticated packet
    /// received — data, keepalive, or a completed handshake — proves the peer is still reachable on
    /// this path, so the re-initiate is no longer needed.
    fn cancel_new_handshake(&mut self) {
        self.timers.cancel(TimerKind::NewHandshake);
    }

    fn schedule_keepalive(&mut self, scheduler: &mut Scheduler<Event>) {
        if self.timers.is_pending(TimerKind::Keepalive) {
            self.send_another_keepalive = true;
            return;
        }
        let tr = TimeRange::new_around(Instant::now() + KEEPALIVE_TIMEOUT, Duration::from_secs(1));
        self.timers
            .arm(scheduler, self.id, TimerKind::Keepalive, tr);
    }

    /// Cancel any pending reactive keepalive and its queued repeat (wireguard-go
    /// `timersAnyAuthenticatedPacketSent` → `sendKeepalive.Del()`, `device/timers.go:182-187`,
    /// called from `device/send.go:220,284,776`).
    ///
    /// Any authenticated packet we send — data, priority message, staged packets, persistent
    /// keepalive, or handshake — already proves we are reachable to the peer, so a pending
    /// reactive keepalive is redundant. Clearing `send_another_keepalive` with it matches our rule
    /// in [`Self::handshake_timeout`] and [`Self::send_keepalive`]: Go's `sendKeepalive.Del()`
    /// leaves `needAnotherKeepalive` set, whereas dropping the repeat avoids a stale second
    /// keepalive after a later receive.
    fn cancel_keepalive(&mut self) {
        self.timers.cancel(TimerKind::Keepalive);
        self.send_another_keepalive = false;
    }

    /// (Re)arm the persistent-keepalive timer for this peer's configured interval, cancelling any
    /// previously-scheduled persistent keepalive.
    ///
    /// Count authenticated traffic in either direction, including empty keepalives and
    /// handshakes (wireguard-go a8c4fbf2, device/timers.go:229-233, device/receive.go:354,407,559
    /// and device/send.go:219,283,775). Only received data arms the separate reactive timer.
    fn arm_persistent_keepalive(&mut self, scheduler: &mut Scheduler<Event>) {
        let Some(interval) = self.config.effective_persistent_keepalive() else {
            return;
        };
        // Fire *at* the interval, never after it. The scheduler dispatches at the END of a
        // `TimeRange`, so the window must end at `now + interval`; we give it a small lead so a
        // batched dispatch can coalesce nearby peers' keepalives without ever pushing a keepalive
        // *past* the interval. Pushing it later would risk the NAT/relay mapping (≈30s UDP timeout,
        // for example with a 25s interval) expiring before the refresh — so, unlike the one-shot
        // reactive keepalive (WireGuard §6.5, which jitters ±1s around its deadline), a recurring
        // persistent keepalive must not jitter upward. Each peer's timer is anchored to its own
        // last authenticated packet, so peers are naturally desynchronized without added jitter.
        let now = Instant::now();
        // `effective_persistent_keepalive` caps the interval at wireguard-go's 65535 seconds, so
        // this cannot overflow `Instant`.
        let deadline = now + interval;
        // Lead = min(1s, interval/4), clamped so the window start never precedes `now`.
        let lead = Duration::from_secs(1).min(interval / 4);
        let tr = TimeRange::new(deadline.checked_sub(lead).unwrap_or(now).max(now), deadline);
        self.timers
            .arm(scheduler, self.id, TimerKind::PersistentKeepalive, tr);
    }

    // TODO: consider replacing outparam with plain SendResult that supports merging.
    fn send(
        &mut self,
        endpoint: &mut EndpointState,
        packets: Vec<PacketMut>,
        out: &mut SendResult,
    ) {
        let now = Clocks::now();
        // Also with a session: its path can be lost, and then the packet may reach no transport.
        if packets.iter().any(|packet| !packet.as_ref().is_empty()) {
            self.want_path(endpoint, PathWanted::Data);
        }
        if let Some(current) = self.keypairs.sendable(now) {
            // wireguard-go stages every packet and `SendStagedPackets` sends the whole queue on
            // `current`. Staged packets go first; there are none unless `current` was installed
            // without being able to send.
            let mut packets = if self.staged.is_empty() {
                packets
            } else {
                let mut staged = self.staged.take(&mut endpoint.staged_bytes);
                staged.extend(packets);
                staged
            };
            tracing::trace!("enqueueing packets to peer");
            current.send.encrypt(&mut packets, endpoint.mtu);
            // Outgoing authenticated traffic resets the persistent-keepalive timer: we only need to
            // emit a persistent keepalive once the tunnel has gone silent for a full interval. It
            // also arms the "stopped hearing back" timer (Go `timersDataSent`): if no authenticated
            // packet comes back within ~15s, re-initiate rather than wait out REJECT_AFTER_TIME.
            if !packets.is_empty() {
                self.arm_persistent_keepalive(&mut endpoint.scheduler);
                self.cancel_keepalive();
                self.arm_new_handshake(&mut endpoint.scheduler);
            }
            self.queue(out, &mut packets);
        } else {
            // Send expiry (wireguard-go `SendStagedPackets`, `device/send.go:573-578`): keep the
            // packets staged and start a handshake below. The keypairs stay: only those that can
            // no longer receive are retired.
            self.staged.append(packets, &mut endpoint.staged_bytes);
            self.keypairs.retire_expired(&mut endpoint.ids, now);
        }

        if self.keypairs.needs_rekey(now) {
            // Outbound-traffic-triggered: a fresh handshake, if none is in flight.
            self.start_handshake(endpoint, out);
        }
    }

    /// Send the staged packets on `current` if it may send at `now`, or start a handshake
    /// (wireguard-go `SendStagedPackets`, `device/send.go:549-624`). The caller passes the time it
    /// checked the keypairs at, so a keypair it just installed or promoted is judged on the same
    /// clock reading.
    ///
    /// Returns whether it sent data: a staged packet other than the empty one that confirms a
    /// handshake, which is a keepalive (Go `timersDataSent` skips keepalives).
    fn send_staged(
        &mut self,
        endpoint: &mut EndpointState,
        now: Clocks,
        out: &mut impl QueueToPeer,
    ) -> bool {
        if self.staged.is_empty() {
            return false;
        }
        match self.keypairs.sendable(now) {
            Some(current) => {
                let mut packets = self.staged.take(&mut endpoint.staged_bytes);
                let data_sent = packets.iter().any(|packet| !packet.as_ref().is_empty());
                current.send.encrypt(&mut packets, endpoint.mtu);
                self.cancel_keepalive();
                self.queue(out, &mut packets);
                data_sent
            }
            None => {
                // As in `send`: only keypairs that can no longer receive are retired (D4).
                self.keypairs.retire_expired(&mut endpoint.ids, now);
                self.start_handshake(endpoint, out);
                false
            }
        }
    }

    /// Encrypt an empty keepalive on `current`, if it may send.
    fn encrypt_keepalive(&self, endpoint: &EndpointState) -> Option<PacketMut> {
        let current = self.keypairs.sendable(Clocks::now())?;
        let mut packet = vec![PacketMut::new(0)];
        current.send.encrypt(&mut packet, endpoint.mtu);
        packet.pop()
    }

    /// Send one priority message on this peer's current keypair, if it has one.
    ///
    /// wireguard-go `Peer.SendPriorityMessage` (`device/send.go`), called by the device the moment a
    /// keypair becomes current for forward transmission. Returns whether a packet was queued.
    ///
    /// Go's refusals, all of them silent drops:
    ///
    /// - an empty message (`len(msg) == 0`) — the callback's way of saying "nothing to send";
    /// - a message over [`MAX_PRIORITY_MESSAGE_CONTENT_SIZE`], which wireguard-go logs and discards
    ///   rather than truncating;
    /// - no current keypair, or one too old or too far through its nonces to send on
    ///   ([`crate::session::TransmitSession::expired`], Go's nonce-or-age pair). In particular this **never starts
    ///   a handshake** and never stages, which is what separates it from [`Self::send`]: Go is
    ///   explicit that a priority message "is only intended to flow around symmetric session
    ///   establishment, but it should never trigger a new session".
    ///
    /// A queued priority message is ordinary authenticated outbound traffic once encrypted, so it
    /// arms the same timers a data send does (Go runs it through the same outbound queue, and so
    /// through `timersAnyAuthenticatedPacketTraversal` / `timersDataSent`).
    fn send_priority_message(
        &mut self,
        endpoint: &mut EndpointState,
        msg: &[u8],
        out: &mut impl QueueToPeer,
    ) -> bool {
        if msg.is_empty() {
            return false;
        }
        if msg.len() > MAX_PRIORITY_MESSAGE_CONTENT_SIZE {
            tracing::debug!(
                peer_id = ?self.id,
                len = msg.len(),
                "priority message exceeds the maximum content size; dropping"
            );
            return false;
        }

        let Some(current) = self.keypairs.sendable(Clocks::now()) else {
            tracing::debug!(
                peer_id = ?self.id,
                "no keypair available for a priority message; dropping"
            );
            return false;
        };
        let mut packet = vec![PacketMut::from(msg)];
        current.send.encrypt(&mut packet, endpoint.mtu);
        let Some(packet) = packet.pop() else {
            return false;
        };

        self.arm_persistent_keepalive(&mut endpoint.scheduler);
        self.cancel_keepalive();
        self.arm_new_handshake(&mut endpoint.scheduler);
        self.queue_one(out, packet);
        true
    }

    /// Returns whether a completed handshake or a promotion sent staged data, as
    /// [`Self::recv_handshake_response`] and [`Self::recv_transport_data`] do.
    #[tracing::instrument(level = "trace", skip_all, fields(?session_id, n_packets = packets.len()))]
    fn recv(
        &mut self,
        endpoint: &mut EndpointState,
        session_id: SessionId,
        mut packets: Vec<PacketMut>,
        arrival: Arrival,
        out: &mut RecvResult,
    ) -> bool {
        let pre_len = packets.len();
        let mut data_sent = false;

        packets.retain_mut(|packet| match Message::try_from(packet.as_ref()) {
            Err(()) => {
                tracing::trace!("dropping invalid packet");
                false
            }
            Ok(Message::TransportDataHeader(_)) => true,
            Ok(Message::HandshakeResponse(resp)) => {
                data_sent |= self.recv_handshake_response(endpoint, resp, arrival, out);
                false
            }
            Ok(Message::CookieReply(resp)) => {
                self.recv_cookie_reply(resp);
                false
            }
            Ok(Message::HandshakeInitiation(_)) => {
                debug_assert!(
                    false,
                    "handshake initiations should have been filtered out prior to calling recv"
                );
                tracing::warn!("unexpected handshake init in recv");
                false
            }
        });

        let post_len = packets.len();
        if post_len != pre_len {
            tracing::trace!(n_dropped = pre_len - post_len, "dropped packets");
        }

        let promotion_sent =
            self.recv_transport_data(endpoint, session_id, packets, Clocks::now(), out);
        data_sent || promotion_sent
    }

    fn recv_cookie_reply(&mut self, packet: &CookieReply) {
        // The cookie answers our initiation in flight or our last response: its receiver id is the
        // session id we sent in that message.
        let last_response = self.last_response.as_ref();
        let Some((_, handshake_mac1)) = self
            .handshake
            .initiated_mac1()
            .into_iter()
            .chain(last_response.map(|(id, mac1)| (*id, mac1)))
            .find(|(id, _)| *id == packet.receiver_id)
        else {
            tracing::trace!("dropping cookie reply received outside of handshake");
            return;
        };
        self.cookie_sender.receive_cookie(packet, handshake_mac1);
    }

    /// Complete our initiation with the peer's response and send what is staged.
    ///
    /// A response has to pass the same checks as an initiation before it costs a key exchange
    /// (`mac1`, and under load [`EndpointState::admit_under_load`]). One that is not for our
    /// initiation in flight is dropped before that: it cannot cost a key exchange.
    ///
    /// Returns whether it sent staged data, not just the empty packet that confirms the session.
    /// That data goes out when the caller transmits the result, so [`Endpoint::recv_from_at`] arms
    /// the "stopped hearing back" timer for it after the batch, as for a promotion (wireguard-go
    /// `SendKeepalive` → `SendStagedPackets` → `timersDataSent`, `device/receive.go:427`,
    /// `device/send.go:767-781`).
    fn recv_handshake_response(
        &mut self,
        endpoint: &mut EndpointState,
        packet: Response<'_>,
        arrival: Arrival,
        out: &mut RecvResult,
    ) -> bool {
        let initiated = self.handshake.initiated_mac1();
        if initiated.is_none_or(|(id, _)| id != packet.receiver_id()) {
            tracing::debug!(
                peer_id = ?self.id,
                "dropping a handshake response with no initiation in flight for it"
            );
            return false;
        }
        let msg = packet.as_bytes();
        if !endpoint.identity.my_cookie.verify_macs(msg) {
            tracing::trace!("dropping a handshake response with an invalid mac1");
            return false;
        }
        if endpoint.load.under_load(arrival.at)
            && !endpoint.admit_under_load(msg, packet.sender_id(), arrival, out)
        {
            endpoint.load.record(arrival.at);
            return false;
        }
        let now = Clocks::now();
        let keypair = self.handshake.finish(
            packet,
            &self.config.psk,
            &endpoint.identity.my_cookie,
            self.config.hybrid,
            now,
        );
        let elapsed = endpoint.since(now.mono);
        let Some(keypair) = keypair else {
            // Remote input that does not complete our handshake: a forged or stale response, or
            // one of the other kind. wireguard-go drops it with a verbose-only log line
            // (`device/receive.go`, "Received invalid response message").
            //
            // Of the responses with a valid mac1 only those that complete nothing count as load. A
            // node that starts sends an initiation to each peer and gets a response from each, which
            // is not a flood.
            endpoint.load.record(arrival.at);
            endpoint.load.record_time(arrival.at, elapsed);
            tracing::debug!(
                peer_id = ?self.id,
                "dropping a handshake response that does not complete the handshake"
            );
            return false;
        };
        self.stats.received_handshake(packet.as_bytes().len());
        self.stats.last_handshake = Some(SystemTime::now());
        self.note_session_derived(endpoint, packet.is_hybrid());
        // The initiation's session id is now the keypair's receive id (Go `SwapIndexForKeypair`).
        // `next`, if any, moves to `previous` and can no longer be promoted.
        self.initiation_superseded = false;
        self.keypairs.install_initiator(&mut endpoint.ids, keypair);

        // Handshake completed: stop the retransmit timer and reset the give-up retransmit counter
        // (Go wireguard-go `timersHandshakeComplete` → `retransmitHandshake.Del()`,
        // `handshakeAttempts.Store(0)`), so a future rekey starts a fresh give-up window. The other
        // completion, promotion of a responder keypair, is in `recv_transport_data`.
        self.timers.cancel(TimerKind::Retransmit);
        self.handshake_attempts = 0;

        // A completed handshake is an authenticated packet from the peer — cancel any pending
        // "stopped hearing back" timer (Go `timersAnyAuthenticatedPacketReceived`).
        self.cancel_new_handshake();

        // Upon completing a handshake, the initiator must send at least one packet to confirm the
        // session: the staged packets, or an empty keepalive if there are none (Go `SendKeepalive`).
        if self.staged.is_empty() {
            self.staged
                .append(vec![PacketMut::new(0)], &mut endpoint.staged_bytes);
        }
        let data_sent = self.send_staged(endpoint, now, out);
        // A fresh send session is live: start the persistent-keepalive clock so an idle tunnel keeps
        // the path warm. The confirmation packet just emitted counts as the most recent outbound
        // traffic, so the first persistent keepalive is a full interval away.
        self.arm_persistent_keepalive(&mut endpoint.scheduler);

        // The keypair is now current for forward transmission: this is where wireguard-go calls
        // `peer.SendPriorityMessage()` on the initiator (`device/receive.go`, after
        // `BeginSymmetricSession` / `timersHandshakeComplete` for a received handshake response).
        // The caller turns this into the actual send — see [`Endpoint::send_priority_message`].
        out.note_session_established(self.id);
        data_sent
    }

    /// Decrypt transport packets for `session_id` and act on them, with every keypair check made
    /// at `now`: one clock reading, so a keypair promoted here is not found expired by the staged
    /// send that follows.
    ///
    /// Returns whether a promotion sent staged data. That data goes out when the caller transmits
    /// the result, after the whole batch is read, so [`Endpoint::recv_from_at`] arms the "stopped
    /// hearing back" timer for it once the batch is done.
    fn recv_transport_data(
        &mut self,
        endpoint: &mut EndpointState,
        session_id: SessionId,
        packets: Vec<PacketMut>,
        now: Clocks,
        out: &mut RecvResult,
    ) -> bool {
        let (mut packets, promoted) =
            self.keypairs
                .receive(&mut endpoint.ids, session_id, packets, now);
        if packets.is_empty() {
            return false;
        }
        self.stats.received(&packets);

        // Any authenticated packet (data OR keepalive — both decrypt non-empty here, a keepalive's
        // empty *payload* still arrives as a verified, header-stripped packet) proves the peer is
        // reachable on this path, so cancel the "stopped hearing back" re-initiate timer (Go
        // `timersAnyAuthenticatedPacketReceived`).
        self.cancel_new_handshake();
        self.arm_persistent_keepalive(&mut endpoint.scheduler);
        // A keepalive decrypts to an empty payload but is still retained here (AEAD verified,
        // header+tag stripped). Distinguish *data* packets from keepalives: only a real data packet
        // arms the reactive keepalive, mirroring wireguard-go's `dataPacketReceived` gate
        // (`device/receive.go` skips a `len==0` packet via `continue` before `timersDataReceived`,
        // which is what arms `sendKeepalive`). Without this, a received keepalive would arm a
        // keepalive in reply, and two peers settle into a perpetual ~1-packet-per-`KEEPALIVE_TIMEOUT`
        // idle ping-pong that real WireGuard lets go silent.
        let data_received = packets.iter().any(|p| !p.as_ref().is_empty());

        // CROSS-CRATE INVARIANT: a delivered buffer may carry trailing AEAD zero-padding (the send
        // side rounds each plaintext up to `PADDING_MULTIPLE` before sealing; the receiver does NOT
        // trim it). A consumer of these `to_local` buffers MUST bound the real packet by the inner
        // IP header's total-length field, never by `buf.len()` — reading the buffer length as the
        // packet length would mis-parse padded fork-to-fork traffic. `ts_dataplane` cuts each packet
        // to that length before anything else reads it.
        out.queue_to_local(self.id).append(&mut packets);

        if data_received {
            self.schedule_keepalive(&mut endpoint.scheduler);
        }

        let mut data_sent = false;
        if promoted {
            self.stats.last_handshake = Some(SystemTime::now());
            // The peer's first packet on the keypair we derived as responder confirmed it, and it
            // is now current (wireguard-go `ReceivedWithKeypair`). The handshake is complete, as
            // in Go's `timersHandshakeComplete` (`device/timers.go:205-212`). If the initiation
            // in flight was already in flight when we answered, drop it, its retransmit and its
            // give-up count: Go's handshake state lost it then
            // (`device/noise-protocol.go:589-601`). An initiation sent after we answered (fresh
            // or a retry) stays in flight with its retransmit, which Go cancels here (D3):
            // without it, the one-in-flight guard would refuse every fresh initiation if its
            // response never came. It keeps its retry count so promotion cannot extend the
            // retry window. With no initiation in flight the count is already zero.
            if self.initiation_superseded {
                self.abandon_initiation(&mut endpoint.ids);
                self.timers.cancel(TimerKind::Retransmit);
                self.handshake_attempts = 0;
            }
            // A keypair that may send settles the retry a key change left armed: Go's
            // `timersHandshakeComplete` cancels the kept retransmit here (`device/timers.go:
            // 205-211`). A `next` the key change expired cannot send once promoted, so its
            // confirmation leaves the retry armed, where Go would cancel it and wait for the next
            // send or keepalive.
            if self.retry_owed && self.keypairs.sendable(now).is_some() {
                self.timers.cancel(TimerKind::Retransmit);
                self.handshake_attempts = 0;
                self.retry_owed = false;
            }
            // Report the session (wireguard-go calls `peer.SendPriorityMessage()` here)
            // and send what is staged (`SendStagedPackets`). A `next` the key change expired
            // cannot send, so it is not reported: Go's `SendPriorityMessage` returns before it
            // asks for the message when the current keypair cannot send (`device/send.go:
            // 113-126`).
            if self.keypairs.sendable(now).is_some() {
                out.note_session_established(self.id);
            }
            // Staged data sent here arms the "stopped hearing back" timer, as in `send` (Go
            // `timersDataSent`). With the superseded initiation's retransmit cancelled above, it
            // is what starts a fresh handshake if nothing comes back. The caller arms it after the
            // batch, so an initiation later in the batch does not cancel it.
            data_sent = self.send_staged(endpoint, now, out);
        }

        // Receive-triggered rekey (Go `keepKeyFreshReceiving`): a packet authenticated on this
        // keypair — a keepalive counts, since it proves the peer is live on this keypair — so this
        // is gated on any authenticated packet, NOT on `data_received`. If we initiated the current
        // keypair and it is past the receive rekey threshold, start a fresh handshake so the keys
        // refresh before they hard-expire at REJECT_AFTER_TIME, keeping a mostly-inbound,
        // send-idle session alive. One-shot per keypair and initiator-only. While an initiation
        // is in flight the check is skipped, not spent (D1): if that initiation gives up while
        // this keypair can still receive, a later packet starts the rekey.
        if !self.handshake.is_active() && self.keypairs.keep_key_fresh_receiving(Clocks::now()) {
            self.start_handshake(endpoint, out);
        }
        data_sent
    }

    /// Answer the peer's initiation, a datagram of `len` bytes, unless it is refused.
    fn respond_to_handshake(
        &mut self,
        endpoint: &mut EndpointState,
        handshake: ReceivedHandshake,
        len: usize,
        now: Instant,
        out: &mut RecvResult,
    ) {
        // The initiation must be of the kind this peer is configured for. There is no fallback
        // between kinds: drop it silently, before it can touch the replay state or allocate an
        // id (wireguard-go `ConsumeMessageInitiation` checks this before the timestamp).
        if handshake.is_hybrid() != self.config.hybrid {
            tracing::debug!(
                peer_id = ?self.id,
                hybrid = self.config.hybrid,
                "dropping handshake initiation of the other kind (hybrid vs classic)"
            );
            return;
        }
        if self.handshake.is_replay(handshake.timestamp) {
            // Replayed handshake initiation. Mirror wireguard-go `consumeMessageInitiation`, which
            // accepts only `timestamp.After(lastTimestamp)` (strictly greater): an initiation whose
            // TAI64N timestamp is **equal to or below** the last accepted one is dropped, whatever
            // its other bytes, before it allocates an id, emits a response or replaces `next`. A
            // correct peer re-stamps every retransmit (its TAI64N clock is strictly increasing), so
            // its retransmit passes this check; it is still subject to the separate rate check
            // below.
            // Remote input: wireguard-go logs it verbose-only (`ConsumeMessageInitiation`).
            tracing::debug!(peer_id = ?self.id, "dropping a replayed handshake initiation");
            return;
        }
        // Flood guard (wireguard-go `ConsumeMessageInitiation`): an initiation that arrives within
        // `HANDSHAKE_INITIATION_RATE` of the last one accepted from this peer is dropped, after the
        // replay check and before it can touch any state or allocate a session. `now` is monotonic;
        // a `last` ahead of it saturates to zero and counts as a flood, as Go's negative
        // `time.Since` does.
        if let Some(last) = self.last_initiation_consumption
            && now.saturating_duration_since(last) <= HANDSHAKE_INITIATION_RATE
        {
            tracing::debug!(peer_id = ?self.id, "dropping a handshake initiation flood");
            return;
        }
        self.handshake.record_timestamp(handshake.timestamp);
        // Past the guard `now` is later than `last`, so the time only moves forward.
        self.last_initiation_consumption = Some(now);

        let hybrid = handshake.is_hybrid();
        let session_id = endpoint.ids.allocate_session(self.id);
        let Some((keypair, packet, mac1)) = handshake.respond(
            session_id,
            &self.config.psk,
            &self.cookie_sender,
            Clocks::at(now),
        ) else {
            // A key exchange with one of the peer's keys gives zero. Reading the initiation refuses
            // those keys already, so this is a second line of defence.
            endpoint.ids.remove_session(session_id);
            tracing::debug!(peer_id = ?self.id, "dropping a handshake initiation with an invalid key");
            return;
        };
        self.stats.received_handshake(len);
        self.note_session_derived(endpoint, hybrid);

        // An authenticated handshake INITIATION from the peer is "hearing back" too (Go
        // `timersAnyAuthenticatedPacketReceived` fires on a verified initiation, not only data /
        // keepalive / response): the peer is clearly reachable, so cancel any pending "stopped
        // hearing back" re-initiate. Without this, our timer could fire and start a second
        // (redundant) handshake racing the one this initiation is establishing.
        self.cancel_new_handshake();

        // The keypair waits in `next` for the initiator's first packet. An initiation of ours in
        // flight stays (simultaneous initiation, D2); if it is still the one in flight when that
        // packet confirms the keypair, it is dropped then.
        self.initiation_superseded = self.handshake.is_active();
        self.keypairs.install_responder(&mut endpoint.ids, keypair);
        self.last_response = Some((session_id, mac1));
        // The accepted initiation and our response share one timer reset.
        self.arm_persistent_keepalive(&mut endpoint.scheduler);
        self.cancel_keepalive();
        self.queue_one(out, packet);
        self.want_path(endpoint, PathWanted::HandshakeAnswer);
    }

    /// Expiry of the "stopped hearing back" timer (wireguard-go `expiredNewHandshake`): we sent data
    /// and heard nothing authenticated back within `KEEPALIVE_TIMEOUT + REKEY_TIMEOUT`, so the path
    /// has likely broken silently. Re-initiate a *fresh* handshake (Go's
    /// `SendHandshakeInitiation(false)`), unless one is already in flight: its retransmit timer is
    /// already driving recovery.
    fn new_handshake_timeout(&mut self, endpoint: &mut EndpointState, out: &mut EventResult) {
        self.start_handshake(endpoint, out);
    }

    /// Expiry of the handshake-retransmit timer (wireguard-go `expiredRetransmitHandshake`).
    ///
    /// The dispatch gate only runs this for the retransmit timer the peer currently owns, and
    /// completing the handshake cancels that timer, so no completed or replaced initiation gets
    /// here. Only the unanswered initiation is dropped: the keypairs, including a `next` derived
    /// while it was in flight, stay (Go's retry and give-up leave `keypairs` alone).
    ///
    /// The one timer that runs with no initiation in flight is the one a key change kept
    /// ([`Peer::retry_owed`]): Go's `expiredRetransmitHandshake` does not look for an initiation
    /// either, so it counts the attempt and sends the retry under the new key.
    fn handshake_timeout(&mut self, endpoint: &mut EndpointState, out: &mut EventResult) {
        // Every other path that drops an initiation cancels its retransmit timer, so this should
        // not happen. If it does, the stray timer must not count an attempt or send a retry.
        debug_assert!(
            self.handshake.is_active() || self.retry_owed,
            "a retransmit timer outlived its initiation"
        );
        if !self.handshake.is_active() && !self.retry_owed {
            return;
        }

        // The in-flight initiation went unanswered. Free its session id and drop it, whether we
        // retry (Go's `CreateMessageInitiation` deletes its index) or give up.
        self.abandon_initiation(&mut endpoint.ids);

        // wireguard-go a8c4fbf2 checks for strictly more than MaxTimerHandshakes before
        // incrementing (device/timers.go:87-115). At equality the peer still gets one retry
        // and a full timeout to answer before we flush its staged packets. Like Go, cancel the
        // reactive keepalive and drop the staged packets (a peer with no reachable path shouldn't
        // accumulate a queue indefinitely; Go's `FlushStagedPackets`), and keep the keypairs: one
        // that is still young may still receive, and send. Keypairs that can no longer receive
        // are retired now (D4). The `zeroKeyMaterial` timer is already armed: the first
        // initiation arms it. We do NOT re-arm: the next outbound packet that needs a handshake
        // starts a fresh one, which resets the counter.
        if self.handshake_attempts > MAX_TIMER_HANDSHAKES {
            tracing::debug!(
                peer_id = ?self.id,
                attempts = self.handshake_attempts,
                "handshake did not complete after max attempts; giving up (next outbound packet retries)"
            );
            // The repeat the cancelled keepalive owed goes with it, as when a keepalive finds no
            // session (`send_keepalive`). Go's `sendKeepalive.Del()` leaves `needAnotherKeepalive`
            // set; dropping it is our rule.
            self.cancel_keepalive();
            self.staged.take(&mut endpoint.staged_bytes);
            self.keypairs
                .retire_expired(&mut endpoint.ids, Clocks::now());
            self.handshake_attempts = 0;
            self.retry_owed = false;
            // Clear the "stopped hearing back" timer too: having just decided to STOP retrying this
            // unreachable peer, we must not let a still-pending re-initiate fire and start another
            // handshake to it (which would partially defeat the give-up bound). The next outbound
            // packet re-arms it after a fresh send, as intended.
            self.cancel_new_handshake();
            self.note_handshake_stopped(endpoint);
            return;
        }

        self.handshake_attempts += 1;
        self.send_initiation(endpoint, out, true);
        if self.staged.has_data() {
            self.want_path(endpoint, PathWanted::Data);
        }
    }

    /// Expiry of the reactive keepalive (wireguard-go `expiredSendKeepalive`,
    /// `device/timers.go:118-126`): send a keepalive, then arm again if more data arrived.
    fn send_keepalive(&mut self, endpoint: &mut EndpointState, out: &mut EventResult) {
        if !self.keepalive(endpoint, out) {
            tracing::trace!("send keepalive: no keypair may send; staged it");
            // The repeat this keepalive owed was for the session that can no longer send, so it
            // goes with the timer. wireguard-go's `expiredSendKeepalive` also consumes
            // `needAnotherKeepalive` on every expiry, but re-arms the timer with it; giving both up
            // here is our rule.
            self.send_another_keepalive = false;
            return;
        }
        if self.send_another_keepalive {
            self.schedule_keepalive(&mut endpoint.scheduler);
            self.send_another_keepalive = false;
        }
    }

    /// Both timers use wireguard-go's `SendKeepalive` (device/send.go:85-107,573-578).
    /// Returns true for an immediate transport send. Otherwise stage one empty packet
    /// behind a handshake, unless data is already waiting for the new key.
    fn keepalive(&mut self, endpoint: &mut EndpointState, out: &mut EventResult) -> bool {
        if let Some(packet) = self.encrypt_keepalive(endpoint) {
            self.arm_persistent_keepalive(&mut endpoint.scheduler);
            self.queue_one(out, packet);
            return true;
        }
        if self.staged.is_empty() {
            self.staged
                .append(vec![PacketMut::new(0)], &mut endpoint.staged_bytes);
        }
        // `current` could not send a moment ago, and only a completed handshake makes it send
        // again, so this sends no data: it starts the handshake, or finds one in flight. Nothing
        // here arms the "stopped hearing back" timer.
        self.send_staged(endpoint, Clocks::now(), out);
        false
    }

    /// wireguard-go device/timers.go:158-162,182-187,229-233. A keepalive or a new
    /// initiation resets the persistent timer and supersedes any owed reactive reply.
    fn send_persistent_keepalive(&mut self, endpoint: &mut EndpointState, out: &mut EventResult) {
        if self.keepalive(endpoint, out) {
            self.cancel_keepalive();
        } else if !self.timers.is_pending(TimerKind::PersistentKeepalive) {
            // An initiation already in flight suppressed a duplicate send. Keep the
            // configured interval alive even if that handshake eventually times out.
            self.arm_persistent_keepalive(&mut endpoint.scheduler);
        }
    }

    /// Tear the peer down (wireguard-go `ZeroAndFlushAll` and `timersStop`, from `Peer.Stop`):
    /// retire every keypair and the initiation in flight, drop the staged packets and stop every
    /// timer.
    fn shutdown(&mut self, endpoint: &mut EndpointState) {
        self.keypairs.clear(&mut endpoint.ids);
        self.abandon_initiation(&mut endpoint.ids);
        self.staged.take(&mut endpoint.staged_bytes);
        self.last_response = None;

        // Stop every timer for a removed peer, so its events leave the scheduler. Mirrors Go
        // `timersStop` on peer removal. An event already taken out for dispatch is refused by the
        // gate in any case: no other peer, including one that reuses this id, owns it.
        self.timers.cancel_all();
        self.note_keys_zeroed(endpoint);
    }

    /// Drop the initiation in flight, if any, and free its session id.
    fn abandon_initiation(&mut self, ids: &mut IdMap) {
        drop(self.take_initiation(ids));
    }

    /// Take the initiation in flight out, if any, and free its session id. Its secrets are wiped
    /// where they are stored when the returned box is dropped.
    fn take_initiation(&mut self, ids: &mut IdMap) -> Option<Box<SentHandshake>> {
        self.initiation_superseded = false;
        let (id, sent) = self.handshake.take_initiated()?;
        ids.remove_session(id);
        Some(sent)
    }

    /// The handshake half of a key change (wireguard-go `ExpireCurrentKeypairs`,
    /// `device/peer.go:398-400`): take the initiation in flight out, if any, and free its id.
    ///
    /// As in Go, the retransmit timer and the attempt count stay: when the timer fires,
    /// [`Self::handshake_timeout`] sends a retry under the new key (`device/timers.go:87-116`).
    /// [`Self::retry_owed`] marks that timer as kept.
    fn retire_initiation(&mut self, ids: &mut IdMap) -> Option<Box<SentHandshake>> {
        let sent = self.take_initiation(ids)?;
        self.retry_owed = true;
        Some(sent)
    }

    /// Start a *fresh* handshake (wireguard-go `SendHandshakeInitiation(false)`), unless an
    /// initiation is already in flight.
    ///
    /// This is the admission guard every fresh initiation goes through: an outbound packet that
    /// needs a rekey, the receive-side rekey, the "stopped hearing back" timer, and staged packets
    /// with no keypair to send them on. Go refuses an initiation within `REKEY_TIMEOUT` of the last
    /// one it sent (`device/send.go:173-190`); here the guard is the pending initiation itself,
    /// whose retransmit timer keeps trying. Only the retransmit timer replaces an initiation in
    /// flight, through [`Self::handshake_timeout`].
    ///
    /// A fresh handshake resets the [`handshake_attempts`](Self::handshake_attempts) give-up
    /// counter.
    fn start_handshake(&mut self, endpoint: &mut EndpointState, out: &mut impl QueueToPeer) {
        if self.handshake.is_active() {
            tracing::trace!("handshake is already in-flight, bail");
            return;
        }
        self.handshake_attempts = 0;
        self.send_initiation(endpoint, out, false);
    }

    /// Send an initiation and arm its retransmit timer. The caller ensures none is in flight:
    /// [`Self::start_handshake`] refuses, and [`Self::handshake_timeout`] abandons the unanswered
    /// one first. `is_retry` marks a retransmit (driven by the retransmit timer).
    fn send_initiation(
        &mut self,
        endpoint: &mut EndpointState,
        out: &mut impl QueueToPeer,
        is_retry: bool,
    ) {
        self.retry_owed = false;
        // TODO most of this logic might be better in the `handshake` module.
        let session_id = endpoint.ids.allocate_session(self.id);
        let Some((handshake, mut packet)) = initiate_handshake(
            // `.clone()`: `initiate_handshake` takes the private key by value (it stores it in the
            // returned `SentHandshake`), and the key is no longer `Copy`. The endpoint keeps its
            // own long-lived copy in `endpoint.identity`; this clones it for the new session.
            endpoint.identity.key.private.clone(),
            self.config.key,
            session_id,
            endpoint.timestamps.now(),
            self.config.hybrid,
        ) else {
            // A key exchange with the peer's static key gives zero, so no session with this key can
            // be secret. wireguard-go sends nothing either (`CreateMessageInitiation`). The staged
            // packets could never go out, so they are dropped, and no timer retries.
            endpoint.ids.remove_session(session_id);
            self.staged.take(&mut endpoint.staged_bytes);
            tracing::warn!(peer_id = ?self.id, "the peer's node key is invalid; sending no handshake");
            return;
        };
        // Tailscale marks retried hybrid initiations so they can take a more reliable path
        // (wireguard-go `SendHandshakeInitiation`). Classic ones stay standard WireGuard.
        if is_retry && self.config.hybrid {
            set_retry(packet.as_mut());
        }
        let mac = self.cookie_sender.write_macs(packet.as_mut());

        tracing::debug!(peer_id = ?self.id, ?session_id, "enqueue handshake start");

        self.arm_persistent_keepalive(&mut endpoint.scheduler);
        self.cancel_keepalive();
        // The first initiation makes an idle peer active. Later ones do not extend its time: only
        // a new keypair does.
        if !self.timers.is_pending(TimerKind::ZeroKeyMaterial) {
            self.arm_zero_key_material(&mut endpoint.scheduler);
        }
        self.queue_one(out, packet);
        // Arm the retransmit timer at REKEY_TIMEOUT + upward jitter (wireguard-go
        // `timersHandshakeInitiated`). The range is anchored at the jittered target and only extends
        // *forward* (a small coalescing tail), so the timer never fires before Go's 5s floor — a
        // symmetric `new_around` window would let it fire early and erase the jitter's desync/anti-
        // fingerprint effect.
        let target = Instant::now() + rekey_retransmit_delay();
        let tr = TimeRange::new(target, target + HANDSHAKE_RETRANSMIT_COALESCE);

        self.timers
            .arm(&mut endpoint.scheduler, self.id, TimerKind::Retransmit, tr);
        // Set the initiator role only: a keypair derived as responder from a simultaneous
        // initiation lives in `next` and is not affected. No answer has superseded this one yet.
        self.handshake.set_initiated(handshake, mac);
        self.initiation_superseded = false;
        self.note_handshake_started(endpoint);
    }
}

/// A WireGuard endpoint capable of communicating with multiple remote peers.
pub struct Endpoint {
    state: EndpointState,
    peers: HashMap<PeerId, Peer>,
}

/// Where a datagram came from, if known, and when it arrived on the monotonic clock.
#[derive(Clone, Copy)]
struct Arrival {
    from: Option<Source>,
    at: Instant,
}

struct EndpointState {
    /// Our private key, with its `mac1` receiver and responder-side cookie issuance (consulted
    /// only while [`HandshakeLoad`] says we are under load).
    identity: Identity,
    /// The load of inbound handshake messages: the under-load signal that decides whether
    /// one has to carry a valid `mac2` and pass `limiter`.
    load: HandshakeLoad,
    limiter: RateLimiter,
    ids: IdMap,
    /// The memory all staged packets use ([`MAX_STAGED_BYTES`]).
    staged_bytes: usize,
    /// See [`Endpoint::set_mtu`].
    mtu: usize,
    timestamps: TAI64NClock,
    scheduler: Scheduler<Event>,
    /// Hears each change of a peer's session state, if set.
    session_state_hook: Option<session_state::Hook>,
    /// Hears when a peer needs a path, if set.
    path_wanted_hook: Option<path_wanted::Hook>,
    /// Test seam: how long the key exchanges of each message take, in place of the clock.
    #[cfg(test)]
    handshake_time: Duration,
}

impl EndpointState {
    /// How long the key exchanges that began at `started` took.
    fn since(&self, started: Instant) -> Duration {
        #[cfg(test)]
        let elapsed = {
            let _ = started;
            self.handshake_time
        };
        #[cfg(not(test))]
        let elapsed = started.elapsed();
        elapsed
    }

    /// Whether a handshake message with a valid `mac1` that arrived under load, an initiation or a
    /// response, may cost key exchanges. `sender_id` is the session id its sender put in it.
    ///
    /// The checks and their order are wireguard-go's (`RoutineHandshake`, `device/receive.go`):
    ///
    /// 1. `mac2`: the sender has to prove that it receives what we send to `from`, with a cookie we
    ///    sent there. A message without the proof gets a cookie as its answer. That costs one
    ///    Blake2s and one XChaCha20-Poly1305 seal, not two X25519 operations. A flood from a forged
    ///    source never sees the cookie, so it does not get past this check.
    /// 2. The rate limit of `from`. Only a message with a valid `mac2` reaches it, so a forged
    ///    source neither grows its table nor spends the tokens of an honest peer.
    ///
    /// With no source there is nowhere to send a cookie, so neither check applies: a demand for a
    /// `mac2` that nobody can get would only lock everyone out.
    fn admit_under_load(
        &mut self,
        msg: &[u8],
        sender_id: SessionId,
        Arrival { from, at }: Arrival,
        out: &mut RecvResult,
    ) -> bool {
        let Some(from) = from else {
            return true;
        };
        if !(self.identity.cookies).check_mac2(msg, &from.cookie_binding(), at) {
            self.send_cookie_reply(msg, sender_id, from, at, out);
            return false;
        }
        if !self.limiter.allow(from.limit_key(), at) {
            tracing::debug!(peer_id = ?from.peer, "under load: dropping a handshake message over the rate limit");
            return false;
        }
        true
    }

    /// Queue a cookie reply for `from` in answer to the handshake message `msg` (wireguard-go
    /// `device.SendHandshakeCookie`, `device/send.go`).
    ///
    /// The reply is not itself MAC'd — it carries no `mac1`/`mac2` fields — and is authenticated
    /// only by the AEAD, whose associated data is the message's own `mac1`. That binds it to the
    /// exact message it answers, so it is useless to anyone who did not send that packet.
    fn send_cookie_reply(
        &mut self,
        msg: &[u8],
        sender_id: SessionId,
        from: Source,
        at: Instant,
        out: &mut RecvResult,
    ) {
        let binding = from.cookie_binding();
        let cookies = &mut self.identity.cookies;
        let Some(reply) = cookies.create_reply(msg, sender_id, &binding, at) else {
            tracing::warn!("could not build a cookie reply for a handshake message");
            return;
        };

        let mut pkt = PacketMut::new(size_of::<CookieReply>());
        // Allocated with exactly the message's size directly above.
        reply.write_to(pkt.as_mut()).unwrap();
        tracing::debug!(
            ?from,
            "under load: answering a handshake message with a cookie"
        );
        out.cookie_replies.push((from, pkt));
    }
}

impl Endpoint {
    /// Construct a new endpoint with the given keypair.
    pub fn new(my_key: NodeKeyPair) -> Self {
        Self {
            state: EndpointState {
                identity: Identity::new(my_key),
                load: Default::default(),
                limiter: Default::default(),
                ids: Default::default(),
                staged_bytes: 0,
                mtu: 0,
                timestamps: Default::default(),
                scheduler: Default::default(),
                session_state_hook: None,
                path_wanted_hook: None,
                #[cfg(test)]
                handshake_time: Duration::ZERO,
            },
            peers: HashMap::new(),
        }
    }

    /// Set the MTU of the interface that the packets for [`Endpoint::send`] come from.
    ///
    /// Each packet is padded to a multiple of 16 bytes to hide its length, but not past this MTU, as
    /// in wireguard-go. A new endpoint has no limit, which 0 also stands for.
    pub fn set_mtu(&mut self, mtu: usize) {
        self.state.mtu = mtu;
    }

    /// The MTU from [`Endpoint::set_mtu`], or 0.
    pub fn mtu(&self) -> usize {
        self.state.mtu
    }

    /// Insert a peer if it doesn't exist, otherwise update the peer with the given `id`
    /// with the given config.
    ///
    /// Returns the old [`PeerConfig`] if there was one.
    /// Changing the static key or PSK discards all sessions, pending handshakes, queued packets
    /// and timers. Other configuration updates preserve the peer's cryptographic state.
    ///
    /// # Panics
    ///
    /// If the [`NodePublicKey`] in the new [`PeerConfig`] collides with an existing key
    /// for a different [`PeerId`].
    pub fn upsert_peer(&mut self, id: PeerId, mut cfg: PeerConfig) -> Option<PeerConfig> {
        // Check before touching the old peer so a collision cannot leave its indexes inconsistent.
        assert!(
            self.state
                .ids
                .get_by_nodekey(&cfg.key)
                .is_none_or(|owner| owner == id),
            "nodekey collision"
        );
        match self.peers.get_mut(&id) {
            Some(peer) => {
                if peer.config.key != cfg.key || peer.config.psk.as_ref() != cfg.psk.as_ref() {
                    let mut old = core::mem::replace(peer, Peer::new(id, cfg));
                    old.shutdown(&mut self.state);
                    self.state.ids.remove_peer(&old.config.key);
                    assert!(self.state.ids.add_peer(id, &peer.config.key));
                    #[cfg(test)]
                    self.assert_slot_index_invariant();
                    return Some(old.config);
                }

                // Capture the OLD effective interval BEFORE swapping in the new config.
                let prev_interval = peer.config.effective_persistent_keepalive();
                core::mem::swap(&mut peer.config, &mut cfg);

                // Reconcile the persistent-keepalive timer if the *effective* interval changed (so a
                // `None` ↔ `Some(ZERO)` flip is correctly a no-op — both normalize to "off" — and a
                // zero value cancels rather than arms). Preserve an active clock even while a
                // handshake is in flight. A new peer waits for its first authenticated traffic.
                let new_interval = peer.config.effective_persistent_keepalive();
                if new_interval != prev_interval {
                    match new_interval {
                        Some(_)
                            if peer.keypairs.has_current()
                                || peer.timers.is_pending(TimerKind::PersistentKeepalive) =>
                        {
                            peer.arm_persistent_keepalive(&mut self.state.scheduler);
                        }
                        _ => peer.timers.cancel(TimerKind::PersistentKeepalive),
                    }
                }

                Some(cfg)
            }
            None => {
                if !self.state.ids.add_peer(id, &cfg.key) {
                    panic!("nodekey collision");
                }

                self.peers.insert(id, Peer::new(id, cfg));
                None
            }
        }
    }

    /// Remove the given peer.
    ///
    /// Returns whether the peer in question existed.
    pub fn remove_peer(&mut self, peer: PeerId) -> bool {
        match self.peers.remove(&peer) {
            None => false,
            Some(mut peer) => {
                peer.shutdown(&mut self.state);
                self.state.ids.remove_peer(&peer.config.key);
                #[cfg(test)]
                self.assert_slot_index_invariant();
                true
            }
        }
    }

    /// Send packets to peers.
    pub fn send(
        &mut self,
        packets: impl IntoIterator<Item = (PeerId, Vec<PacketMut>)>,
    ) -> SendResult {
        let mut ret = SendResult::default();
        for (peer_id, packets) in packets {
            let Some(peer) = self.peers.get_mut(&peer_id) else {
                tracing::warn!(?peer_id, "no peer stored for id");
                continue;
            };

            tracing::debug!(
                ?peer_id,
                n_packets = packets.len(),
                "processing send packets"
            );

            peer.send(&mut self.state, packets, &mut ret);
        }
        #[cfg(test)]
        self.assert_slot_index_invariant();
        ret
    }

    /// Send one *priority* message to `peer_id` on its current WireGuard keypair.
    ///
    /// This is the transmit half of wireguard-go's priority-message hook
    /// (`Device.SetPriorityMessageOnEstablishmentFunc` → `Peer.SendPriorityMessage`): the device
    /// invokes the embedder's callback whenever a peer's keypair becomes current for forward
    /// transmission, and sends the returned plaintext ahead of any staged traffic. Here the two
    /// halves are split — [`Endpoint::recv`] reports which peers just established a session in
    /// [`RecvResult::sessions_established`], and the caller feeds the message back through this
    /// method — so the tunnel layer stays free of the netmap state a message's *content* needs.
    ///
    /// `msg` is the plaintext to send. Per wireguard-go it must start with an IPv4 or IPv6 header
    /// (the far side runs it through the same allowed-IPs check as any other transport message) and
    /// must not exceed [`MAX_PRIORITY_MESSAGE_CONTENT_SIZE`].
    ///
    /// Nothing is sent — and no handshake is started — when the peer is unknown, the message is
    /// empty or oversized, or the peer has no keypair that may still send. A priority message
    /// rides an *existing* session or it does not ride at all.
    pub fn send_priority_message(&mut self, peer_id: PeerId, msg: &[u8]) -> SendResult {
        let mut ret = SendResult::default();

        let Some(peer) = self.peers.get_mut(&peer_id) else {
            tracing::warn!(?peer_id, "no peer stored for id");
            return ret;
        };

        peer.send_priority_message(&mut self.state, msg, &mut ret);

        ret
    }

    /// Receive packets from peers, with no information about where they came from.
    ///
    /// Equivalent to [`Endpoint::recv_from`] with no attribution: see there for what the missing
    /// attribution costs (the handshake checks under load, and nothing else).
    pub fn recv(&mut self, packets: impl IntoIterator<Item = PacketMut>) -> RecvResult {
        self.recv_from(None, packets)
    }

    /// Receive packets that came to this node from `from`.
    ///
    /// The source is what makes the WireGuard cookie mechanism (whitepaper §5.4.7) work here.
    /// An endpoint under load answers a handshake message that carries no valid `mac2` with a
    /// cookie reply *instead of* doing the message's X25519 work. The reply has to go back the way
    /// that the message came ([`RecvResult::cookie_replies`]), and the cookie in it is good only for
    /// messages that come that way ([`Path`](ts_transport::Path)), as in wireguard-go, which binds it
    /// to the source address. Under load the messages that do carry a valid `mac2` have a rate limit
    /// for each source.
    ///
    /// Passing `None` (what [`Endpoint::recv`] does) disables both for the batch: with
    /// no return path there is nothing to challenge with, so demanding a `mac2` we can never issue
    /// would only deny service to ourselves. Everything else behaves identically.
    pub fn recv_from(
        &mut self,
        from: Option<Source>,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> RecvResult {
        self.recv_from_at(from, packets, Instant::now())
    }

    /// [`Endpoint::recv_from`] with the batch's arrival time on the monotonic clock, which the
    /// handshake messages in it are judged by: the load signal, the cookie check, the rate limit
    /// under load and the per-peer initiation rate. Tests pass a controlled time.
    fn recv_from_at(
        &mut self,
        from: Option<Source>,
        packets: impl IntoIterator<Item = PacketMut>,
        now: Instant,
    ) -> RecvResult {
        let mut ret = RecvResult::default();
        let arrival = Arrival { from, at: now };

        // Anything shorter than a keepalive cannot be a WireGuard message. wireguard-go skips it
        // silently, before it looks at the type field (`device/receive.go`: `if meta.Size <
        // MinMessageSize { continue }`); so must we. Otherwise it reaches the handshake bucket
        // below (its receiver id reads as 0) or, from 16 bytes up, the session lookup, and logs
        // an error either way. Go peers send such datagrams on purpose: under
        // `NodeAttrNeverGSOEqualTail` (capability version 141) a Linux sender ends a GSO batch
        // whose segments are all the same length with a 1-byte `0x07` (`net/batching`,
        // `neverGSOEqualTailSentinelPayload`).
        let mut packets = packets
            .into_iter()
            .filter(|packet| packet.len() >= MIN_MESSAGE_SIZE)
            .into_group_map_by(|packet| {
                u32::from(
                    Message::try_from(packet.as_ref())
                        .ok()
                        .and_then(|message| message.receiver_id())
                        .unwrap_or_default(),
                )
            });

        // Transport packets go before the batch's initiations. wireguard-go looks up each
        // transport packet's keypair as it reads the batch, and only queues the initiations for
        // its handshake routine (`device/receive.go:121-215`). Answering an initiation retires
        // `previous`, so a packet the peer sealed on `previous` just before it sent that
        // initiation must find its keypair first, even when both arrive in one batch.
        let handshakes = packets.remove(&0).unwrap_or_default();

        tracing::trace!(n = packets.len(), "processing packets");

        // The rest goes in three passes, so that no handshake message in the batch changes a
        // peer's slots before the transport it would strand is read. wireguard-go binds each
        // transport packet to its keypair as it reads the batch (`device/receive.go:136-179`)
        // and completes handshakes later, in its handshake routine (`device/receive.go:187-213`).
        //
        // 1. Transport on `current` or `previous`: a response can retire either (row 2).
        // 2. Every other message: responses, cookie replies and anything malformed. A response
        //    to our initiation completes it before a confirmation on `next` can promote `next`
        //    and drop that initiation (D2), as when the two arrive in separate batches. A stale
        //    response that shares a receiver id with transport on `current` completes nothing.
        // 3. Transport on any other receive id: on `next`, which it may promote (row 4), or on
        //    the keypair a response in pass 2 established.
        //
        // Each transport group's pass is chosen from the slots as the batch arrives.
        let mut passes: [Vec<(PeerId, SessionId, Vec<PacketMut>)>; 3] = Default::default();
        for (session_id, packets) in packets {
            let session_id = SessionId::from(session_id);

            // An unknown receiver id is remote input: wireguard-go drops the packet without a log
            // line (`device/receive.go`, the `indexTable.Lookup` miss).
            let Some(&peer_id) = self.state.ids.get_by_session_id(&session_id) else {
                tracing::trace!(?session_id, "dropping packets for an unknown session");
                continue;
            };
            let Some(peer) = self.peers.get(&peer_id) else {
                tracing::warn!(?peer_id, "no peer found");
                continue;
            };
            let (transport, other): (Vec<_>, Vec<_>) = packets.into_iter().partition(|packet| {
                matches!(
                    Message::try_from(packet.as_ref()),
                    Ok(Message::TransportDataHeader(_))
                )
            });
            if !transport.is_empty() {
                let pass = if peer.keypairs.holds_established(session_id) {
                    0
                } else {
                    2
                };
                passes[pass].push((peer_id, session_id, transport));
            }
            if !other.is_empty() {
                passes[1].push((peer_id, session_id, other));
            }
        }

        let mut data_sent = Vec::new();
        for (peer_id, session_id, packets) in passes.into_iter().flatten() {
            let Some(peer) = self.peers.get_mut(&peer_id) else {
                continue;
            };
            if peer.recv(&mut self.state, session_id, packets, arrival, &mut ret) {
                data_sent.push(peer_id);
            }
        }

        if !handshakes.is_empty() {
            tracing::trace!(n = handshakes.len(), "processing handshakes");
        }

        for packet in handshakes {
            self.process_one_handshake(packet, arrival, &mut ret);
        }

        // Staged data sent at a promotion or a completed initiation goes out when the caller
        // transmits `ret`, after every message in the batch is handled. wireguard-go arms the
        // "stopped hearing back" timer when its send routine sends the data (`timersDataSent`,
        // `device/send.go:767-781`), and a verified initiation cancels it
        // (`device/receive.go:354-355`). Arm it here, after the initiations: one later in the
        // batch arrived before the data went out, so it does not show that the peer heard it.
        for peer_id in data_sent {
            if let Some(peer) = self.peers.get_mut(&peer_id) {
                peer.arm_new_handshake(&mut self.state.scheduler);
            }
        }

        #[cfg(test)]
        self.assert_slot_index_invariant();
        ret
    }

    fn process_one_handshake(&mut self, packet: PacketMut, arrival: Arrival, out: &mut RecvResult) {
        // Everything below until the peer lookup rejects remote input, so it logs at debug at
        // most, as wireguard-go's verbose log does (`device/receive.go`): a datagram here that
        // is not a well-formed initiation (an unknown type, a wrong size, or another message with
        // receiver id 0), an initiation that does not decrypt, or one from a key we do not know.
        let Ok(Message::HandshakeInitiation(init)) = Message::try_from(packet.as_ref()) else {
            tracing::debug!("dropping a datagram that is not a valid handshake initiation");
            return;
        };

        // mac1 is the cheap authenticator and is checked first, in Go's order (`device/receive.go`).
        // `ReceivedHandshake::new` checks it again and keeps that guarantee for its own callers. A
        // second keyed Blake2s is little next to the X25519 it guards.
        if !self.state.identity.my_cookie.verify_macs(init.as_bytes()) {
            tracing::trace!("dropping handshake initiation with an invalid mac1");
            return;
        }

        // Only an initiation with a valid mac1 counts as load: any other costs no key exchange.
        let under_load = self.state.load.record(arrival.at);
        let sender = init.sender_id();
        if under_load && !(self.state).admit_under_load(init.as_bytes(), sender, arrival, out) {
            return;
        }

        let started = Instant::now();
        self.answer_initiation(init, arrival.at, out);
        let elapsed = self.state.since(started);
        self.state.load.record_time(arrival.at, elapsed);
    }

    /// Do the key exchanges of an initiation that passed the checks before them, and queue the
    /// response.
    fn answer_initiation(&mut self, init: Initiation<'_>, now: Instant, out: &mut RecvResult) {
        let identity = &self.state.identity;
        let Some(handshake) = ReceivedHandshake::new(init, &identity.key, &identity.my_cookie)
        else {
            tracing::debug!("dropping a handshake initiation that does not decrypt");
            return;
        };

        let Some(peer_id) = self.state.ids.get_by_nodekey(&handshake.peer_static()) else {
            tracing::debug!(
                peer_key = %handshake.peer_static(),
                "dropping a handshake initiation from an unknown key"
            );
            return;
        };
        let Some(peer) = self.peers.get_mut(&peer_id) else {
            tracing::error!(?peer_id, "no peer entry for peer id");
            return;
        };

        peer.respond_to_handshake(&mut self.state, handshake, init.as_bytes().len(), now, out)
    }

    /// Dispatch time-based events that are due to occur at or before the given instant.
    ///
    /// Use [`Endpoint::next_event`] to know when to call dispatch_events. It is inefficient but
    /// harmless to call it more frequently than specified by [`Endpoint::next_event`].
    pub fn dispatch_events(&mut self, now: Instant) -> EventResult {
        let mut out = EventResult::default();
        let mut due: Vec<_> = self.state.scheduler.dispatch_with_ids(now).collect();
        // The end of a peer comes before its other timers of the batch, so the gate refuses those: a
        // handshake retry must not go out for a handshake that is dropped right after it.
        due.sort_by_key(|(_, event)| event.target().1 != TimerKind::ZeroKeyMaterial);
        for (id, event) in due {
            self.fire(&id, event, &mut out);
        }
        #[cfg(test)]
        self.assert_slot_index_invariant();
        out
    }

    /// The dispatch gate: run `event`'s callback only if `id` is the arm its peer currently owns
    /// for that timer kind, and give up that ownership before the callback runs.
    ///
    /// The scheduler takes a whole due batch out before any callback runs, so an earlier
    /// callback in the batch can cancel or replace a timer whose event is already out. Checking
    /// each event here, immediately before its callback, refuses such an event, and so does an
    /// event of a removed peer whose id has been reused.
    fn fire(&mut self, id: &EventId<Event>, event: Event, out: &mut EventResult) {
        let (peer_id, kind) = event.target();
        let Some(peer) = self.peers.get_mut(&peer_id) else {
            return;
        };
        if !peer.timers.claim(kind, id) {
            tracing::trace!(
                ?peer_id,
                ?kind,
                "dropping a timer event the peer no longer owns"
            );
            return;
        }
        match kind {
            TimerKind::Retransmit => peer.handshake_timeout(&mut self.state, out),
            TimerKind::Keepalive => peer.send_keepalive(&mut self.state, out),
            TimerKind::PersistentKeepalive => peer.send_persistent_keepalive(&mut self.state, out),
            TimerKind::NewHandshake => peer.new_handshake_timeout(&mut self.state, out),
            TimerKind::SessionExpired => peer.session_expired(&self.state),
            TimerKind::ZeroKeyMaterial => peer.zero_key_material(&mut self.state),
        }
    }

    /// Returns the next time range in which [`Endpoint::dispatch_events`] should next be called to
    /// dispatch events.
    ///
    /// [`Endpoint::dispatch_events`] should be called at some point in the returned [`TimeRange`]
    /// to keep the wireguard state machine functioning correctly.
    ///
    /// See [`Scheduler::next_dispatch_range`] for additional details.
    pub fn next_event(&self) -> Option<TimeRange> {
        self.state.scheduler.next_dispatch_range()
    }

    /// Return the node key for the selected peer.
    pub fn peer_key(&self, id: PeerId) -> Option<NodePublicKey> {
        let peer = self.peers.get(&id)?;
        Some(peer.config.key)
    }

    /// Return the peer id that has the selected node key.
    pub fn peer_id(&self, key: NodePublicKey) -> Option<PeerId> {
        self.state.ids.get_by_nodekey(&key)
    }

    /// Test seam: the endpoint's key pair.
    #[cfg(test)]
    fn my_key(&self) -> &NodeKeyPair {
        &self.state.identity.key
    }

    /// Number of session ids currently allocated in the id map. Used by tests to assert there are
    /// no leaked or double-counted session ids after a handshake settles or a peer is torn down.
    #[cfg(test)]
    fn session_id_count(&self) -> usize {
        self.state.ids.sessions.len()
    }

    /// The slot/index invariant (see [`keypairs::Keypairs`]): the session ids mapped to each peer are
    /// exactly its pending initiation's id and the receive ids of its keypair slots, all distinct,
    /// and no peer holds both a `previous` and a `next` keypair. Also, the total of the staged packets
    /// is what the queues hold.
    #[cfg(test)]
    fn assert_slot_index_invariant(&self) {
        let mut owned = HashMap::new();
        for (&peer_id, peer) in &self.peers {
            assert!(
                !peer.keypairs.previous_and_next(),
                "{peer_id:?} holds previous and next"
            );
            let ids = peer.keypairs.recv_ids().into_iter().flatten();
            for id in ids.chain(peer.handshake.initiated_session_id()) {
                assert_eq!(owned.insert(id, peer_id), None, "{id:?} is held twice");
            }
        }
        assert_eq!(
            owned, self.state.ids.sessions,
            "slots and session index differ"
        );
        let queues = self.peers.values().map(|peer| &peer.staged);
        let staged = |queue: &Queue| queue.packets.iter().map(Queue::cost).sum::<usize>();
        assert_eq!(
            queues.clone().map(staged).sum::<usize>(),
            self.state.staged_bytes
        );
        assert!(queues.clone().all(|queue| queue.bytes == staged(queue)));
    }
}

trait QueueToPeer {
    fn queue_to_peer(&mut self, peer: PeerId) -> &mut Vec<PacketMut>;
}

/// The outcome of attempting to send packets to peers.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct SendResult {
    /// Packets to be sent to remote peers.
    pub to_peers: HashMap<PeerId, Vec<PacketMut>>,
}

impl QueueToPeer for SendResult {
    fn queue_to_peer(&mut self, peer: PeerId) -> &mut Vec<PacketMut> {
        self.to_peers.entry(peer).or_default()
    }
}

/// The outcome of processing received packets.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct RecvResult {
    /// Valid packets from peers to be delivered locally.
    pub to_local: HashMap<PeerId, Vec<PacketMut>>,
    /// Packets to be sent to remote peers.
    pub to_peers: HashMap<PeerId, Vec<PacketMut>>,
    /// Cookie replies, each with the source of the message that it answers.
    ///
    /// Send each one back on exactly that way, and drop it if the way is gone. Only a sender that
    /// receives there may learn the cookie, and the best way to the peer can be another one.
    pub cookie_replies: Vec<(Source, PacketMut)>,
    /// Peers whose WireGuard keypair became current for forward transmission while processing this
    /// batch — the moment wireguard-go calls `peer.SendPriorityMessage()` (`device/receive.go`).
    ///
    /// Reported symmetrically: for the **initiator** when the handshake response completes the
    /// handshake, and for the **responder** when the first transport packet authenticates on the
    /// keypair waiting in `next`. A rekey establishes a new keypair and so reports again; a peer can appear
    /// more than once only if one batch establishes more than one keypair for it.
    ///
    /// Empty for the overwhelmingly common batch that establishes nothing. The caller decides what
    /// (if anything) to send on the fresh session — see [`Endpoint::send_priority_message`].
    pub sessions_established: Vec<PeerId>,
}

impl RecvResult {
    fn queue_to_local(&mut self, peer: PeerId) -> &mut Vec<PacketMut> {
        self.to_local.entry(peer).or_default()
    }

    /// Record that `peer`'s keypair just became current for forward transmission.
    fn note_session_established(&mut self, peer: PeerId) {
        self.sessions_established.push(peer);
    }
}

impl QueueToPeer for RecvResult {
    fn queue_to_peer(&mut self, peer: PeerId) -> &mut Vec<PacketMut> {
        self.to_peers.entry(peer).or_default()
    }
}

/// The outcome of processing an Event.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct EventResult {
    /// Packets to be sent to remote peers.
    pub to_peers: HashMap<PeerId, Vec<PacketMut>>,
}

impl QueueToPeer for EventResult {
    fn queue_to_peer(&mut self, peer: PeerId) -> &mut Vec<PacketMut> {
        self.to_peers.entry(peer).or_default()
    }
}

/// An event that Endpoint needs to know about.
#[derive(Debug, Eq, PartialEq, PartialOrd, Ord, Copy, Clone)]
#[non_exhaustive]
pub enum Event {
    /// Didn't receive a response to a handshake initiation.
    HandshakeTimeout(PeerId),
    /// Send a keepalive packet, if there was no recent outgoing traffic.
    MaybeSendKeepalive(PeerId),
    /// Send a *persistent* keepalive and unconditionally re-arm: keeps a fully-idle tunnel's
    /// NAT/relay path warm (WireGuard `PersistentKeepalive`).
    PersistentKeepalive(PeerId),
    /// We sent data but heard nothing authenticated back within `KEEPALIVE_TIMEOUT + REKEY_TIMEOUT`;
    /// re-initiate the handshake (wireguard-go `newHandshake` / `expiredNewHandshake`).
    NewHandshakeTimeout(PeerId),
    /// 180 s passed since the last keypair was derived: the session is expired (wireguard-go
    /// `sessionExpired` / `expiredSession`).
    SessionExpired(PeerId),
    /// No keypair was derived for 540 s: drop everything the peer holds (wireguard-go
    /// `zeroKeyMaterial` / `expiredZeroKeyMaterial`).
    ZeroKeyMaterial(PeerId),
}

impl Event {
    fn new(peer: PeerId, kind: TimerKind) -> Self {
        match kind {
            TimerKind::Retransmit => Event::HandshakeTimeout(peer),
            TimerKind::Keepalive => Event::MaybeSendKeepalive(peer),
            TimerKind::PersistentKeepalive => Event::PersistentKeepalive(peer),
            TimerKind::NewHandshake => Event::NewHandshakeTimeout(peer),
            TimerKind::SessionExpired => Event::SessionExpired(peer),
            TimerKind::ZeroKeyMaterial => Event::ZeroKeyMaterial(peer),
        }
    }

    /// The peer and timer kind this event is for.
    fn target(self) -> (PeerId, TimerKind) {
        match self {
            Event::HandshakeTimeout(peer) => (peer, TimerKind::Retransmit),
            Event::MaybeSendKeepalive(peer) => (peer, TimerKind::Keepalive),
            Event::PersistentKeepalive(peer) => (peer, TimerKind::PersistentKeepalive),
            Event::NewHandshakeTimeout(peer) => (peer, TimerKind::NewHandshake),
            Event::SessionExpired(peer) => (peer, TimerKind::SessionExpired),
            Event::ZeroKeyMaterial(peer) => (peer, TimerKind::ZeroKeyMaterial),
        }
    }
}

/// One of a peer's timers (wireguard-go `peer.timers`, `device/timers.go`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TimerKind {
    /// Handshake-initiation retransmit (`retransmitHandshake`).
    Retransmit,
    /// Reactive keepalive, WireGuard §6.5 (`sendKeepalive`).
    Keepalive,
    /// Persistent keepalive (`persistentKeepalive`); see
    /// [`PeerConfig::persistent_keepalive_interval`].
    PersistentKeepalive,
    /// "Stopped hearing back" re-initiation (`newHandshake`); see [`new_handshake_delay`].
    NewHandshake,
    /// The end of the session of the last keypair derived (`sessionExpired`).
    SessionExpired,
    /// The end of an idle peer (`zeroKeyMaterial`); see [`ZERO_KEY_MATERIAL_TIME`]. Pending exactly
    /// while the peer is active ([`Endpoint::peer_stats`]).
    ZeroKeyMaterial,
}

impl TimerKind {
    const ALL: [TimerKind; 6] = [
        TimerKind::Retransmit,
        TimerKind::Keepalive,
        TimerKind::PersistentKeepalive,
        TimerKind::NewHandshake,
        TimerKind::SessionExpired,
        TimerKind::ZeroKeyMaterial,
    ];
}

/// A peer's timers: at most one armed event per [`TimerKind`], owned by that kind's slot.
///
/// Invariant: a timer callback runs only if its event is the arm its peer currently owns for
/// that kind, and running it gives up that ownership. The slot holds the [`Handle`] of the owned
/// arm, and a dispatched event carries its [`EventId`]; [`Self::claim`] compares the two. Arming
/// replaces the slot with a new event, so the old one (even if already taken out of the
/// scheduler) no longer matches; cancelling empties it. Event identities are never shared, so an
/// event of a removed peer matches nothing its id's next owner arms.
///
/// This mirrors wireguard-go's `Timer` (`device/timers.go`): `Mod`/`Del` set or clear the pending
/// state that `NewTimer`'s wrapper tests and clears before running the expiry function. Go's
/// pending flag is per timer; the identity here is per arm, so an expiry that was already on its
/// way when the timer was re-armed is refused instead of standing in for the new arm.
#[derive(Default)]
struct PeerTimers([Option<Handle<Event>>; TimerKind::ALL.len()]);

impl PeerTimers {
    fn slot(&mut self, kind: TimerKind) -> &mut Option<Handle<Event>> {
        &mut self.0[kind as usize]
    }

    /// Whether an arm of `kind` is owned (Go `IsPending`).
    fn is_pending(&self, kind: TimerKind) -> bool {
        self.0[kind as usize].is_some()
    }

    /// Arm `kind` for `when`, cancelling and disowning any previous arm (Go `Mod`).
    fn arm(
        &mut self,
        scheduler: &mut Scheduler<Event>,
        peer: PeerId,
        kind: TimerKind,
        when: TimeRange,
    ) {
        let handle = scheduler.add(when, Event::new(peer, kind));
        if let Some(previous) = self.slot(kind).replace(handle) {
            previous.cancel();
        }
    }

    /// Cancel and disown the arm of `kind`, if any (Go `Del`).
    fn cancel(&mut self, kind: TimerKind) {
        if let Some(handle) = self.slot(kind).take() {
            handle.cancel();
        }
    }

    /// Cancel and disown every arm (Go `timersStop`).
    fn cancel_all(&mut self) {
        for kind in TimerKind::ALL {
            self.cancel(kind);
        }
    }

    /// The dispatch gate: whether the event identified by `id` is the owned arm of `kind`. If it
    /// is, the slot is emptied before this returns, so the callback the caller then runs may
    /// re-arm it, and the same event is never accepted twice.
    fn claim(&mut self, kind: TimerKind, id: &EventId<Event>) -> bool {
        let slot = self.slot(kind);
        if slot.as_ref().is_some_and(|handle| handle.refers_to(id)) {
            *slot = None;
            true
        } else {
            false
        }
    }
}

/// The largest plaintext a peer will carry as a *priority message* around session establishment
/// (wireguard-go `device.MaxPriorityMessageContentSize`, `device/device.go`). A longer message is
/// silently discarded rather than truncated, on the sending side here and in wireguard-go alike.
///
/// Upstream picked a power of two that "leaves significant space when accounting for all WireGuard
/// overhead and encapsulating network protocol headers"; the one message this fork sends — a TSMP
/// disco-key advertisement — is 53 bytes over IPv4 and 73 over IPv6, comfortably inside it.
pub const MAX_PRIORITY_MESSAGE_CONTENT_SIZE: usize = 512;

/// How long a peer keeps its state after its last keypair was derived, or after it became active if
/// none was: wireguard-go's `RejectAfterTime * 3` (`device/timers.go:134-146,215-226`).
const ZERO_KEY_MATERIAL_TIME: Duration = REJECT_AFTER_TIME.saturating_mul(3);

/// Base interval between handshake-initiation retransmits, `REKEY_TIMEOUT` from wireguard-go
/// `device/constants.go` (`RekeyTimeout = 5s`). The actual scheduled delay adds upward jitter — see
/// [`rekey_retransmit_delay`].
const REKEY_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum random jitter added to each handshake-retransmit interval, in milliseconds —
/// wireguard-go `device/constants.go` `RekeyTimeoutJitterMaxMs = 334`. Go arms the retransmit timer
/// at `RekeyTimeout + fastrandn(RekeyTimeoutJitterMaxMs) ms` (`device/timers.go`
/// `timersHandshakeInitiated`): the jitter is **upward-only** (never fires before `REKEY_TIMEOUT`)
/// and bounds the delay to `[5.000s, 5.334s)`. The jitter desynchronizes peers that lost
/// connectivity simultaneously (so they don't re-initiate in a 5s-periodic thundering herd) and
/// removes the perfectly-periodic 5.000s retransmit cadence that would otherwise fingerprint us
/// against real WireGuard.
const REKEY_TIMEOUT_JITTER_MAX_MS: u64 = 334;

/// The delay until the next handshake-initiation retransmit: `REKEY_TIMEOUT` plus uniform random
/// jitter in `[0, REKEY_TIMEOUT_JITTER_MAX_MS)` milliseconds, matching wireguard-go
/// `timersHandshakeInitiated` (`RekeyTimeout + fastrandn(RekeyTimeoutJitterMaxMs)`). Upward-only:
/// the result is always `>= REKEY_TIMEOUT`, so we never retransmit before Go's 5s floor.
///
/// The `% REKEY_TIMEOUT_JITTER_MAX_MS` introduces modulo bias of at most
/// `REKEY_TIMEOUT_JITTER_MAX_MS / 2^64 ≈ 1.8e-17` — sub-femtosecond skew over a 334 ms span,
/// physically irrelevant for a desync/anti-fingerprint timer. Go's `fastrandn` is itself a biased
/// multiply-shift, so a perfectly-uniform sample here would diverge from the parity target rather
/// than match it; the simple modulo is both faithful and sufficient.
fn rekey_retransmit_delay() -> Duration {
    let jitter_ms = rand::random::<u64>() % REKEY_TIMEOUT_JITTER_MAX_MS;
    REKEY_TIMEOUT + Duration::from_millis(jitter_ms)
}

/// The delay until the "stopped hearing back" re-initiate fires after an authenticated data send:
/// `KEEPALIVE_TIMEOUT + REKEY_TIMEOUT` plus uniform random jitter in
/// `[0, REKEY_TIMEOUT_JITTER_MAX_MS)` ms, byte-faithful to wireguard-go `timersDataSent`
/// (`newHandshake.Mod(KeepaliveTimeout + RekeyTimeout + fastrandn(RekeyTimeoutJitterMaxMs)*ms)`).
/// That is `[15.000s, 15.334s)`. The same upward-only jitter as the retransmit timer desynchronizes
/// peers that lost connectivity together and removes a perfectly-periodic 15s cadence that would
/// fingerprint us against real WireGuard.
fn new_handshake_delay() -> Duration {
    let jitter_ms = rand::random::<u64>() % REKEY_TIMEOUT_JITTER_MAX_MS;
    KEEPALIVE_TIMEOUT + REKEY_TIMEOUT + Duration::from_millis(jitter_ms)
}

/// Forward-only coalescing tail for the handshake-retransmit timer: the scheduler may fire the
/// event anywhere in `[target, target + this]` so it can batch nearby wakeups, but never *before*
/// `target` (which already carries Go's upward jitter). Kept small so the effective retransmit
/// window stays within a few tens of ms of Go's `[5.000s, 5.334s)`.
const HANDSHAKE_RETRANSMIT_COALESCE: Duration = Duration::from_millis(50);

/// How many handshake messages have to wait at the same time before the endpoint is under load and
/// asks for cookies: wireguard-go's `UnderLoadQueueSize`, `QueueHandshakeSize / 8`
/// (`device.IsUnderLoad`, `device/device.go`). [`HandshakeLoad`] says what waits here.
const UNDER_LOAD_INITIATIONS: u32 = 128;

/// The least time that [`HandshakeLoad`] plans for one handshake message. The key exchanges of an
/// initiation and its response take a fast CPU about a tenth of it.
const HANDSHAKE_MESSAGE_TIME: Duration = Duration::from_millis(1);

/// The most time of one handshake that [`HandshakeLoad`] counts twice: a quarter of a full queue. So a
/// pause of the whole process in the middle of one handshake fills half of the queue at most, and is
/// not load by itself.
const MAX_DOUBLED_TIME: Duration =
    HANDSHAKE_MESSAGE_TIME.saturating_mul(UNDER_LOAD_INITIATIONS / 4);

/// How long the endpoint stays under load after the last time too many messages waited
/// (wireguard-go `UnderLoadAfterTime`, `device/constants.go`), so a flood in bursts does not turn the
/// cookies on and off between packets.
const UNDER_LOAD_WINDOW: Duration = Duration::from_secs(1);

/// The minimum time between two accepted handshake initiations from one peer, wireguard-go
/// `HandshakeInitationRate` (`device/constants.go`, `time.Second / 50`). `ConsumeMessageInitiation`
/// drops an initiation that arrives this soon or sooner after the last one it accepted from the
/// same peer, so a flood of fresh initiations costs at most one session per 20 ms per peer.
const HANDSHAKE_INITIATION_RATE: Duration = Duration::from_millis(20);

/// The queue behind [`Endpoint::recv_from`]'s under-load decision.
///
/// wireguard-go compares the length of its handshake queue with a limit. This engine has no such
/// queue: the embedder hands it packets, and it processes them at once. So this works out how much
/// work would wait if each message took twice the time that it really took, and at least
/// [`HANDSHAKE_MESSAGE_TIME`]. The endpoint is under load when [`UNDER_LOAD_INITIATIONS`] of the
/// shortest messages would wait.
///
/// A burst of that many is load, as in Go, and so is a long flood that is faster than one message in
/// [`HANDSHAKE_MESSAGE_TIME`]. On a slow CPU, where a handshake takes longer than that, the messages
/// cannot come in faster than it processes them. There a long flood is load because of the factor of
/// two: as soon as handshakes take more than half of the time.
///
/// Of one handshake only [`MAX_DOUBLED_TIME`] counts twice. The rest of its time passes without a
/// change to what waits. So also the slowest handshakes are load when they follow each other with a
/// shorter break than that, and a single one is not.
///
/// Only messages that would cost a key exchange count. Go's queue also holds messages with a wrong
/// `mac1`, but its workers empty it of those almost at once.
#[derive(Default)]
struct HandshakeLoad {
    /// The time up to which the rest of long handshakes passed. The messages of one batch all have the
    /// same time of arrival, so for the later ones this is ahead of it.
    clock: Option<Instant>,
    /// When the last of the waiting messages would be done.
    busy_until: Option<Instant>,
    /// While set and in the future, the endpoint is under load (Go's `underLoadUntil`).
    under_load_until: Option<Instant>,
}

impl HandshakeLoad {
    /// Record one handshake message whose `mac1` is valid and report whether the endpoint is under
    /// load.
    fn record(&mut self, now: Instant) -> bool {
        self.plan(self.clock_at(now), HANDSHAKE_MESSAGE_TIME);
        self.under_load(now)
    }

    /// The message recorded last at `now` took `elapsed` to process: plan the rest of its time.
    fn record_time(&mut self, now: Instant, elapsed: Duration) {
        let doubled = elapsed.min(MAX_DOUBLED_TIME);
        let rest = elapsed - doubled;
        let now = self.clock_at(now) + rest;
        self.clock = Some(now);
        self.busy_until = self.busy_until.map(|busy| busy + rest);
        self.plan(now, (doubled * 2).saturating_sub(HANDSHAKE_MESSAGE_TIME));
    }

    /// The time for a message that arrived at `now`.
    fn clock_at(&self, now: Instant) -> Instant {
        self.clock.map_or(now, |clock| clock.max(now))
    }

    fn plan(&mut self, now: Instant, time: Duration) {
        let full = now + HANDSHAKE_MESSAGE_TIME * UNDER_LOAD_INITIATIONS;
        let start = self.busy_until.map_or(now, |busy| busy.max(now));
        let busy_until = start + time;
        if busy_until >= full {
            self.under_load_until = Some(now + UNDER_LOAD_WINDOW);
        }
        // No more than a full queue waits, so the load ends soon after the flood.
        self.busy_until = Some(busy_until.min(full));
    }

    /// Whether the endpoint is (still) under load, without recording an arrival.
    fn under_load(&self, now: Instant) -> bool {
        self.under_load_until.is_some_and(|until| until > now)
    }
}

/// wireguard-go a8c4fbf2 `MaxTimerHandshakes` (90s / 5s, `device/constants.go:18-20`).
/// The retry counter starts at zero and the timer retries while it is at or below this
/// threshold (`device/timers.go:87-115`), for one initial send and 19 retransmits.
const MAX_TIMER_HANDSHAKES: u32 = 18;

#[cfg(test)]
mod path_wanted_tests;
#[cfg(test)]
mod timer_tests;

#[cfg(test)]
mod stats_tests;

#[cfg(test)]
mod session_state_tests;

#[cfg(test)]
mod keypair_tests;

#[cfg(test)]
mod key_change_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Path;
    use crate::{config::PeerConfig, time::TAI64N};

    /// The transport send path zero-pads each payload up to a 16-byte boundary before sealing
    /// (wireguard-go parity — see `session::PADDING_MULTIPLE`), and the receiver delivers the
    /// decrypted payload with that padding intact (the real packet length is recovered downstream
    /// from the inner IP header). So a payload sent through a full handshake+transport roundtrip is
    /// delivered as `payload || zeros` up to the next multiple of 16. Test helper to build that
    /// expected delivered form.
    fn pad16(payload: &[u8]) -> PacketMut {
        let mut v = payload.to_vec();
        let padded_len = payload.len().next_multiple_of(16);
        v.resize(padded_len, 0);
        PacketMut::from(v.as_slice())
    }

    /// The handshake-retransmit delay is `REKEY_TIMEOUT` plus upward-only jitter in
    /// `[0, REKEY_TIMEOUT_JITTER_MAX_MS)` ms, matching wireguard-go `timersHandshakeInitiated`. It is
    /// never below the 5s floor (Go never retransmits early) and never reaches `5s + 334ms`. Sampled
    /// many times to exercise the random range; also asserts the jitter is not degenerate (we do see
    /// more than one distinct value), so a future change that drops the randomness would be caught.
    #[test]
    fn rekey_retransmit_delay_is_jittered_upward_within_go_bounds() {
        let lo = REKEY_TIMEOUT;
        let hi = REKEY_TIMEOUT + Duration::from_millis(REKEY_TIMEOUT_JITTER_MAX_MS);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let d = rekey_retransmit_delay();
            assert!(
                d >= lo,
                "retransmit delay {d:?} must be >= the 5s floor {lo:?}"
            );
            assert!(
                d < hi,
                "retransmit delay {d:?} must be < 5s + {REKEY_TIMEOUT_JITTER_MAX_MS}ms ({hi:?})"
            );
            seen.insert(d.as_millis());
        }
        assert!(
            seen.len() > 1,
            "the delay must actually be jittered, not a constant"
        );
    }

    /// A full packet at an MTU that is not a multiple of 16 gets no padding, whether it waited for the
    /// handshake or not, so the datagram is no larger than a full one. Smaller packets are padded.
    #[test]
    fn padding_never_exceeds_the_interface_mtu() {
        const MTU: usize = 1420;
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (a_peer, b_peer) = (PeerId(1), PeerId(2));
        let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);
        a_ep.set_mtu(MTU);
        let packets = || vec![PacketMut::new(MTU), PacketMut::new(1)];
        let lens = |out: &HashMap<PeerId, Vec<PacketMut>>| -> Vec<_> {
            out[&a_peer].iter().map(|packet| packet.len()).collect()
        };
        let want = [MTU, 16].map(|len| len + KEEPALIVE_LEN);

        let mut init = a_ep.send([(a_peer, packets())]);
        let mut response = b_ep.recv(init.to_peers.remove(&a_peer).unwrap());
        let staged = a_ep.recv(response.to_peers.remove(&b_peer).unwrap());
        assert_eq!(lens(&staged.to_peers), want, "after the handshake");
        assert_eq!(lens(&a_ep.send([(a_peer, packets())]).to_peers), want);
    }

    /// wireguard-go holds 128 batches of packets for a peer while its handshake runs. Here 128 packets
    /// wait, the oldest are dropped first, and all that wait arrive in order after the handshake.
    #[test]
    fn a_burst_before_the_handshake_is_delivered_after_it() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (a_peer, b_peer) = (PeerId(1), PeerId(2));
        let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);
        let packet = |i: u32| PacketMut::from(&[i.to_be_bytes(); 4].concat()[..]);

        let mut init = a_ep.send([(a_peer, (0..100).map(packet).collect())]);
        a_ep.send([(a_peer, (100..130).map(packet).collect())]);
        let mut response = b_ep.recv(init.to_peers.remove(&a_peer).unwrap());
        let data = a_ep.recv(response.to_peers.remove(&b_peer).unwrap());
        assert_eq!(a_ep.state.staged_bytes, 0);
        let received = b_ep.recv(data.to_peers[&a_peer].clone());
        let want: Vec<_> = (2..130).map(packet).collect();
        assert_eq!(received.to_local[&b_peer], want);
    }

    /// Traffic to many peers that do not answer stays within the total, and each peer still keeps its
    /// newest packet. Removing the peers gives the memory back.
    #[test]
    fn staged_packets_of_all_peers_are_bounded_together() {
        const PEERS: u32 = 300;
        let mut ep = Endpoint::new(NodeKeyPair::new());
        for id in (0..PEERS).map(PeerId) {
            let config = PeerConfig {
                key: NodeKeyPair::new().public,
                psk: [0; 32].into(),
                persistent_keepalive_interval: None,
                hybrid: false,
            };
            ep.upsert_peer(id, config);
        }
        let last = PacketMut::from(&[7; 1280][..]);
        for id in (0..PEERS).map(PeerId) {
            let mut packets = vec![PacketMut::new(1280); 199];
            packets.push(last.clone());
            ep.send([(id, packets)]);
        }
        let one_each = PEERS as usize * Queue::cost(&last);
        assert!(ep.state.staged_bytes > MAX_STAGED_BYTES / 2);
        assert!(ep.state.staged_bytes <= MAX_STAGED_BYTES + one_each);
        for id in (0..PEERS).map(PeerId) {
            let staged = &ep.peers[&id].staged.packets;
            assert!(staged.len() <= MAX_QUEUED_PER_PEER);
            assert_eq!(staged.back(), Some(&last));
        }
        for id in (0..PEERS).map(PeerId) {
            ep.remove_peer(id);
        }
        assert_eq!(ep.state.staged_bytes, 0);
    }

    /// A peer whose static key is of small order gets no handshake, now or later, and leaves
    /// nothing behind: no session id, no staged packet and no armed timer.
    #[test]
    fn a_peer_with_a_low_order_key_gets_no_handshake() {
        let mut ep = Endpoint::new(NodeKeyPair::new());
        let peer = PeerId(1);
        let config = PeerConfig {
            key: [0; 32].into(),
            psk: [0; 32].into(),
            persistent_keepalive_interval: None,
            hybrid: false,
        };
        ep.upsert_peer(peer, config);
        for _ in 0..2 {
            let sent = ep.send([(peer, vec![PacketMut::from(&b"data"[..])])]);
            assert_eq!(sent, SendResult::default());
        }
        assert_eq!(ep.session_id_count(), 0);
        assert!(ep.peers[&peer].staged.packets.is_empty());
        assert!(ep.next_event().is_none());
    }

    #[test]
    fn test_one_peer() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let psk = rand::random::<crate::config::Psk>();

        let (mut a_ep, mut b_ep) = (
            Endpoint::new(a_static.clone()),
            Endpoint::new(b_static.clone()),
        );

        let a_peer = PeerId(1);
        let b_peer = PeerId(1);

        assert!(
            a_ep.upsert_peer(
                a_peer,
                PeerConfig {
                    key: b_static.public,
                    psk: psk.clone(),
                    persistent_keepalive_interval: None,
                    hybrid: false,
                },
            )
            .is_none()
        );

        assert!(
            b_ep.upsert_peer(
                b_peer,
                PeerConfig {
                    key: a_static.public,
                    psk: psk.clone(),
                    persistent_keepalive_interval: None,
                    hybrid: false,
                },
            )
            .is_none()
        );

        let a_to_b_packets = [
            PacketMut::from(vec![1, 2, 3, 4]),
            PacketMut::from(vec![5, 6, 7, 8]),
        ];

        // A sends to B. Results in a handshake initiation being transmitted, not the
        // requested packet (which gets buffered internally by the endpoint).
        let to_send = HashMap::from([(a_peer, Vec::from([a_to_b_packets[0].clone()]))]);
        let a_acts = a_ep.send(to_send);
        assert_eq!(
            a_acts.to_peers.len(),
            1,
            "communicating with unexpected number of peers"
        );
        let packets = a_acts
            .to_peers
            .get(&a_peer)
            .expect("should have packets for A's peer");
        assert_eq!(packets.len(), 1, "unexpected number of packets for peer");

        // A sends another packet. No further activity, but pkt2 gets queued as well.
        let to_send = HashMap::from([(a_peer, Vec::from([a_to_b_packets[1].clone()]))]);
        let a_acts2 = a_ep.send(to_send);
        assert_eq!(a_acts2, SendResult::default());

        // B processes the handshake and responds. No packets delivered to B.
        let b_acts = b_ep.recv(packets.clone());
        assert_eq!(b_acts.to_local.len(), 0, "unexpected received message");
        assert_eq!(
            b_acts.to_peers.len(),
            1,
            "unexpected number of sent messages"
        );
        let packets = b_acts
            .to_peers
            .get(&b_peer)
            .expect("should have packets for B's peer");
        assert_eq!(packets.len(), 1, "unexpected packet count for B's peer");

        // A processes the response, and sends the two queued packets.
        let a_acts3 = a_ep.recv(packets.clone());
        assert_eq!(a_acts3.to_local.len(), 0, "unexpected received message");
        assert_eq!(
            a_acts3.to_peers.len(),
            1,
            "unexpected number of sent messages"
        );
        let packets = a_acts3
            .to_peers
            .get(&a_peer)
            .expect("should have packets for A's peer");
        assert_eq!(packets.len(), 2, "wrong number of packets for A's peer");

        // B receives transport messages.
        let b_acts = b_ep.recv(packets.clone());
        assert_eq!(b_acts.to_local.len(), 1, "didn't receive message");
        let packets = b_acts
            .to_local
            .get(&b_peer)
            .expect("should have packets from B's peer");
        // Each payload is zero-padded to a 16-byte boundary on the send path (wireguard-go parity).
        assert_eq!(
            packets,
            &[pad16(&[1, 2, 3, 4]), pad16(&[5, 6, 7, 8])],
            "wrong packets received from A",
        );
        assert_eq!(b_acts.to_peers.len(), 0, "unexpected sent message");

        // B sends transport message
        let b_to_a_packet = PacketMut::from(vec![9, 10, 11, 12]);
        let to_send = HashMap::from([(b_peer, vec![b_to_a_packet.clone()])]);
        let b_acts = b_ep.send(to_send);
        assert_eq!(
            b_acts.to_peers.len(),
            1,
            "unexpected number of sent messages"
        );
        let packets = b_acts
            .to_peers
            .get(&b_peer)
            .expect("should have packets for B's peer");
        assert_eq!(packets.len(), 1, "unexpected packet count for B's peer");

        // A receives
        let a_acts = a_ep.recv(packets.clone());
        assert_eq!(a_acts.to_local.len(), 1, "didn't receive message");
        let packets = a_acts
            .to_local
            .get(&a_peer)
            .expect("should have packets from A's peer");
        assert_eq!(
            packets,
            &[pad16(&[9, 10, 11, 12])],
            "wrong packets received from A's peer"
        );
        assert_eq!(a_acts.to_peers.len(), 0, "unexpected sent message");
    }

    /// Establish a live session A→B by driving a full handshake, returning the two endpoints with A
    /// holding an active send session. `a_keepalive` is the persistent-keepalive interval configured
    /// on A's peer (B's is always `None`). A single data packet (`payload`) is sent through to prime
    /// the session. On return, A's persistent-keepalive timer (if configured) has just been armed.
    fn establish_session(
        a_keepalive: Option<Duration>,
        payload: &[u8],
    ) -> (Endpoint, Endpoint, PeerId, PeerId) {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let psk = rand::random::<crate::config::Psk>();
        let (mut a_ep, mut b_ep) = (
            Endpoint::new(a_static.clone()),
            Endpoint::new(b_static.clone()),
        );
        let (a_peer, b_peer) = (PeerId(1), PeerId(1));

        a_ep.upsert_peer(
            a_peer,
            PeerConfig {
                key: b_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: a_keepalive,
                hybrid: false,
            },
        );
        b_ep.upsert_peer(
            b_peer,
            PeerConfig {
                key: a_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );

        // A sends -> handshake init.
        let init = a_ep.send(HashMap::from([(a_peer, vec![PacketMut::from(payload)])]));
        let init = init.to_peers.get(&a_peer).expect("handshake init").clone();
        // B responds.
        let resp = b_ep.recv(init);
        let resp = resp.to_peers.get(&b_peer).expect("handshake resp").clone();
        // A completes the handshake (this arms A's persistent keepalive) and sends the queued data.
        let data = a_ep.recv(resp);
        let data = data.to_peers.get(&a_peer).expect("data to peer").clone();
        // B confirms by receiving the first transport packet (delivers `payload` locally).
        let delivered = b_ep.recv(data);
        assert_eq!(
            delivered.to_local.get(&b_peer).map(|p| p.as_slice()),
            Some([pad16(payload)].as_slice()),
            "payload should be delivered to B after handshake"
        );

        (a_ep, b_ep, a_peer, b_peer)
    }

    fn send_test_data(ep: &mut Endpoint, id: PeerId, payload: &[u8]) -> Vec<PacketMut> {
        ep.send([(id, vec![PacketMut::from(payload)])])
            .to_peers
            .remove(&id)
            .unwrap()
    }

    fn complete_test_handshake(from: &mut Endpoint, to: &mut Endpoint, id: PeerId) {
        let init = send_test_data(from, id, b"new identity");
        let response = to.recv(init).to_peers.remove(&id).unwrap();
        let data = from.recv(response).to_peers.remove(&id).unwrap();
        let delivered = to.recv(data).to_local.remove(&id).unwrap();
        assert_eq!(delivered, vec![pad16(b"new identity")]);
    }

    #[test]
    fn static_key_change_revokes_old_transport_and_accepts_new_peer() {
        let (mut a, mut b, id, _) = establish_session(Some(Duration::from_secs(25)), b"old");
        let c_key = NodeKeyPair::new();
        let psk = a.peers[&id].config.psk.clone();
        let old = a
            .upsert_peer(
                id,
                PeerConfig {
                    key: c_key.public,
                    psk: psk.clone(),
                    persistent_keepalive_interval: Some(Duration::from_secs(25)),
                    hybrid: false,
                },
            )
            .unwrap();
        assert_eq!(old.key, b.my_key().public);
        assert!(a.state.ids.sessions.is_empty());
        assert!(a.next_event().is_none());
        assert!(
            a.recv(send_test_data(&mut b, id, b"old transport"))
                .to_local
                .is_empty()
        );

        // Old static key is no longer registered, even for a fresh initiation.
        let mut old_peer = Endpoint::new(b.my_key().clone());
        old_peer.upsert_peer(
            id,
            PeerConfig {
                key: a.my_key().public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        assert!(
            a.recv(send_test_data(&mut old_peer, id, b"old handshake"))
                .to_peers
                .is_empty()
        );

        let mut c = Endpoint::new(c_key);
        c.upsert_peer(
            id,
            PeerConfig {
                key: a.my_key().public,
                psk,
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        // Also checks MAC1 is generated for C rather than the replaced peer B.
        complete_test_handshake(&mut c, &mut a, id);
    }

    #[test]
    fn psk_change_revokes_old_transport_and_requires_new_handshake() {
        let (mut a, mut b, id, _) = establish_session(None, b"old");
        let key = b.my_key().public;
        a.upsert_peer(
            id,
            PeerConfig {
                key,
                psk: [7; 32].into(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        assert!(a.state.ids.sessions.is_empty());
        assert!(
            a.recv(send_test_data(&mut b, id, b"old PSK"))
                .to_local
                .is_empty()
        );
        b.upsert_peer(
            id,
            PeerConfig {
                key: a.my_key().public,
                psk: [7; 32].into(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        complete_test_handshake(&mut b, &mut a, id);
    }

    #[test]
    fn identity_change_frees_previous_and_pending_ids_and_cancels_all_timers() {
        let (mut a, mut b, id, _) = establish_session(Some(Duration::from_secs(25)), b"old");
        // A real rekey gives A a `previous`; a second initiation leaves one pending.
        let mut out = EventResult::default();
        a.peers
            .get_mut(&id)
            .unwrap()
            .start_handshake(&mut a.state, &mut out);
        // Each initiation reaches B a `REKEY_TIMEOUT` after the last, clear of its per-peer
        // initiation rate.
        let response = b
            .recv_from_at(
                None,
                out.to_peers.remove(&id).unwrap(),
                Instant::now() + REKEY_TIMEOUT,
            )
            .to_peers
            .remove(&id)
            .unwrap();
        a.recv(response);
        let mut out = EventResult::default();
        a.peers
            .get_mut(&id)
            .unwrap()
            .start_handshake(&mut a.state, &mut out);
        let delayed_response = b
            .recv_from_at(
                None,
                out.to_peers.remove(&id).unwrap(),
                Instant::now() + 2 * REKEY_TIMEOUT,
            )
            .to_peers
            .remove(&id)
            .unwrap();
        assert_eq!(a.state.ids.sessions.len(), 3, "current, previous, pending");
        a.upsert_peer(
            id,
            PeerConfig {
                key: b.my_key().public,
                psk: [8; 32].into(),
                persistent_keepalive_interval: Some(Duration::from_secs(25)),
                hybrid: false,
            },
        );
        assert!(a.state.ids.sessions.is_empty());
        assert!(
            a.next_event().is_none(),
            "old retransmit timer must be cancelled too"
        );
        let received = a.recv(delayed_response);
        assert!(received.to_peers.is_empty() && received.to_local.is_empty());
        assert!(
            a.dispatch_events(Instant::now() + Duration::from_secs(60))
                .to_peers
                .is_empty()
        );
        assert!(!a.peers[&id].keypairs.has_current() && a.peers[&id].staged.packets.is_empty());
    }

    #[test]
    fn non_identity_update_preserves_live_session() {
        let (mut a, mut b, id, _) = establish_session(None, b"old");
        let ids = a.state.ids.sessions.clone();
        a.upsert_peer(
            id,
            PeerConfig {
                key: b.my_key().public,
                psk: a.peers[&id].config.psk.clone(),
                persistent_keepalive_interval: Some(Duration::from_secs(25)),
                hybrid: false,
            },
        );
        assert_eq!(a.state.ids.sessions, ids);
        assert!(
            !a.recv(send_test_data(&mut b, id, b"still authorized"))
                .to_local
                .is_empty()
        );
    }

    #[test]
    fn identity_change_discards_staged_payload() {
        let mut ep = Endpoint::new(NodeKeyPair::new());
        let id = PeerId(1);
        let key = NodeKeyPair::new().public;
        ep.upsert_peer(
            id,
            PeerConfig {
                key,
                psk: [0; 32].into(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        send_test_data(&mut ep, id, b"belongs to old identity");
        assert_eq!(ep.peers[&id].staged.packets.len(), 1);
        ep.upsert_peer(
            id,
            PeerConfig {
                key,
                psk: [1; 32].into(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        assert!(ep.peers[&id].staged.packets.is_empty());
        assert!(ep.state.ids.sessions.is_empty());
        assert!(ep.next_event().is_none());
    }

    #[test]
    fn colliding_key_update_panics_before_modifying_existing_peer() {
        let (mut a, mut b, id, _) = establish_session(None, b"old");
        let other = NodeKeyPair::new().public;
        a.upsert_peer(
            PeerId(2),
            PeerConfig {
                key: other,
                psk: [0; 32].into(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            a.upsert_peer(
                id,
                PeerConfig {
                    key: other,
                    psk: [0; 32].into(),
                    persistent_keepalive_interval: None,
                    hybrid: false,
                },
            );
        }));
        assert!(result.is_err());
        assert_eq!(a.peer_key(id), Some(b.my_key().public));
        assert_eq!(a.state.ids.get_by_nodekey(&b.my_key().public), Some(id));
        assert_eq!(a.state.ids.get_by_nodekey(&other), Some(PeerId(2)));
        assert!(
            !a.recv(send_test_data(&mut b, id, b"unchanged after collision"))
                .to_local
                .is_empty()
        );
    }

    /// A marshalled TSMP disco-key advertisement (Go `packet.TSMPDiscoKeyAdvertisement.Marshal`) —
    /// the one message this fork sends as a WireGuard priority message. Built here so the tunnel
    /// tests carry the real payload rather than an arbitrary blob: its exact shape is what has to
    /// survive the encrypt/decrypt round trip.
    fn disco_key_advertisement(key: [u8; 32]) -> Vec<u8> {
        ts_packet::tsmp::DiscoKeyAdvertisement {
            src: std::net::IpAddr::from([100, 64, 0, 2]),
            dst: std::net::IpAddr::from([100, 64, 0, 1]),
            key,
        }
        .marshal()
        .expect("a same-family advertisement marshals")
    }

    /// The priority message rides the keypair the handshake just established, on both sides.
    ///
    /// wireguard-go calls `peer.SendPriorityMessage()` at exactly two points (`device/receive.go`):
    /// on the **initiator** when the handshake response completes the handshake, and on the
    /// **responder** when the first transport packet authenticates on the tentative keypair. This
    /// drives a real handshake and pins both — [`RecvResult::sessions_established`] must name the
    /// peer at those two moments and nowhere else — then sends a real disco-key advertisement on
    /// the fresh session and checks the far side decrypts the exact bytes.
    #[test]
    fn priority_message_rides_the_session_the_handshake_established() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let psk = rand::random::<crate::config::Psk>();
        let (mut a_ep, mut b_ep) = (
            Endpoint::new(a_static.clone()),
            Endpoint::new(b_static.clone()),
        );
        let (a_peer, b_peer) = (PeerId(1), PeerId(2));

        a_ep.upsert_peer(
            a_peer,
            PeerConfig {
                key: b_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        b_ep.upsert_peer(
            b_peer,
            PeerConfig {
                key: a_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );

        // A sends -> handshake initiation.
        let init = a_ep.send(HashMap::from([(
            a_peer,
            vec![PacketMut::from(&b"hello"[..])],
        )]));
        let init = init.to_peers.get(&a_peer).expect("handshake init").clone();

        // B responds. B's keypair is only *tentative* until a transport packet authenticates on it,
        // so nothing is established yet — Go's responder does not call SendPriorityMessage here.
        let out = b_ep.recv(init);
        assert!(
            out.sessions_established.is_empty(),
            "a handshake initiation must not establish a keypair on the responder"
        );
        let resp = out.to_peers.get(&b_peer).expect("handshake resp").clone();

        // A completes the handshake: A's keypair is now current for forward transmission.
        let out = a_ep.recv(resp);
        assert_eq!(
            out.sessions_established,
            vec![a_peer],
            "the initiator establishes on the handshake response"
        );
        let data = out.to_peers.get(&a_peer).expect("queued data").clone();

        // A advertises its disco key on that fresh session.
        let advert = disco_key_advertisement([0x5au8; 32]);
        assert!(
            advert.len() <= MAX_PRIORITY_MESSAGE_CONTENT_SIZE,
            "an advertisement must fit in a priority message (Go asserts the same)"
        );
        let sent = a_ep.send_priority_message(a_peer, &advert);
        let sent = sent
            .to_peers
            .get(&a_peer)
            .expect("the priority message must be encrypted and queued")
            .clone();
        assert_eq!(sent.len(), 1, "exactly one packet per priority message");

        // B receives A's queued data, which promotes B's tentative keypair to current.
        let out = b_ep.recv(data);
        assert_eq!(
            out.sessions_established,
            vec![b_peer],
            "the responder establishes when a transport packet authenticates on the keypair"
        );

        // ...and then A's advertisement, which decrypts to the exact bytes A marshalled. (The
        // transport path zero-pads the plaintext to a 16-byte boundary before sealing and delivers
        // the pad intact — see `pad16`.)
        let out = b_ep.recv(sent);
        assert!(
            out.sessions_established.is_empty(),
            "a data packet on an already-current keypair establishes nothing new"
        );
        assert_eq!(
            out.to_local.get(&b_peer).map(|p| p.as_slice()),
            Some([pad16(&advert)].as_slice()),
            "the peer must receive the advertisement byte for byte"
        );
    }

    /// The priority-message refusals, all silent drops in wireguard-go `Peer.SendPriorityMessage`:
    /// an empty message, one over `MaxPriorityMessageContentSize`, an unknown peer, and — the
    /// load-bearing one — a peer with no keypair, which must NOT be turned into a handshake. Go is
    /// explicit: a priority message "should never trigger a new session".
    #[test]
    fn priority_message_refusals_match_wireguard_go() {
        let advert = disco_key_advertisement([0x5au8; 32]);
        let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(None, b"hello");

        assert!(
            a_ep.send_priority_message(a_peer, &[]).to_peers.is_empty(),
            "an empty priority message sends nothing"
        );
        assert!(
            a_ep.send_priority_message(a_peer, &vec![0u8; MAX_PRIORITY_MESSAGE_CONTENT_SIZE + 1])
                .to_peers
                .is_empty(),
            "a message over the maximum content size is dropped, not truncated"
        );
        assert_eq!(
            a_ep.send_priority_message(a_peer, &vec![0u8; MAX_PRIORITY_MESSAGE_CONTENT_SIZE])
                .to_peers
                .get(&a_peer)
                .map(Vec::len),
            Some(1),
            "a message exactly at the maximum content size is still sent"
        );
        assert!(
            a_ep.send_priority_message(PeerId(0xbad), &advert)
                .to_peers
                .is_empty(),
            "an unknown peer sends nothing"
        );

        // A peer that has never handshaked: no keypair, so no priority message — and, unlike an
        // ordinary `send`, no handshake initiation and no retransmit timer either.
        let peer_static = NodeKeyPair::new();
        let mut fresh = Endpoint::new(NodeKeyPair::new());
        fresh.upsert_peer(
            a_peer,
            PeerConfig {
                key: peer_static.public,
                psk: rand::random::<crate::config::Psk>(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        assert!(
            fresh
                .send_priority_message(a_peer, &advert)
                .to_peers
                .is_empty(),
            "a peer with no keypair sends nothing"
        );
        assert!(
            fresh.next_event().is_none(),
            "a priority message must never trigger a handshake (Go: it should never trigger a new session)"
        );
    }

    /// The persistent keepalive fires on a fully idle tunnel and **re-arms unconditionally** — the
    /// load-bearing fix. After the configured interval of silence, an idle endpoint emits
    /// exactly one empty keepalive to the peer; after another interval it emits another, with no
    /// inbound traffic in between (contrast the reactive §6.5 keepalive, which only re-arms on
    /// inbound traffic). This is what holds an idle DERP-relayed path warm.
    #[test]
    fn persistent_keepalive_fires_on_idle_and_rearms() {
        let interval = Duration::from_millis(100);
        let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(Some(interval), b"hello");

        // A timer is now scheduled (the dataplane would wake on it instead of blocking forever).
        assert!(
            a_ep.next_event().is_some(),
            "an idle endpoint with persistent keepalive must schedule a wakeup"
        );

        // The persistent keepalive has no *upward* jitter: it fires within [deadline-lead, deadline]
        // (lead = min(1s, interval/4)), i.e. at or before `arm+interval`, never after — staying under
        // the NAT/relay floor. So the deadline is within [arm+3/4i, arm+i]. Dispatching at arm+2i is
        // safely past the window; use `now` captured here (>= arm time).
        let now = Instant::now();
        let out = a_ep.dispatch_events(now + interval * 2);
        let pkts = out
            .to_peers
            .get(&a_peer)
            .expect("idle endpoint must emit a persistent keepalive");
        assert_eq!(pkts.len(), 1, "exactly one keepalive per interval");
        // It's an empty (encrypted) data packet: header(16) + tag(16), no plaintext body.
        assert_eq!(
            pkts[0].len(),
            16 + 16,
            "keepalive must be an empty data packet"
        );

        // Re-armed unconditionally: a second interval elapses with zero inbound traffic, and another
        // keepalive fires. (Without unconditional re-arm — the original bug — this would be empty.)
        assert!(
            a_ep.next_event().is_some(),
            "persistent keepalive must re-arm after firing"
        );
        let now = Instant::now();
        let out = a_ep.dispatch_events(now + interval * 2);
        assert_eq!(
            out.to_peers.get(&a_peer).map(|p| p.len()),
            Some(1),
            "persistent keepalive must keep firing on a still-idle tunnel"
        );
    }

    /// Outgoing authenticated traffic resets the persistent-keepalive timer: a keepalive only fires
    /// after a full interval of silence, so a tunnel with steady outbound traffic never
    /// emits a redundant keepalive.
    #[test]
    fn outgoing_data_resets_persistent_keepalive() {
        let interval = Duration::from_millis(200);
        let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(Some(interval), b"hello");

        // Send outbound data partway through the interval — this re-arms the keepalive timer.
        let sent = a_ep.send(HashMap::from([(
            a_peer,
            vec![PacketMut::from(&b"more"[..])],
        )]));
        assert_eq!(
            sent.to_peers.get(&a_peer).map(|p| p.len()),
            Some(1),
            "data should be encrypted and sent to the peer"
        );

        // Just before a full interval *after the data send*: the timer was reset, so no keepalive yet.
        let now = Instant::now();
        let early = a_ep.dispatch_events(now + interval / 2);
        assert!(
            early.to_peers.get(&a_peer).is_none_or(|p| p.is_empty()),
            "keepalive must not fire before a full idle interval after outgoing data"
        );

        // After a full idle interval past the data send, the keepalive fires.
        let now = Instant::now();
        let late = a_ep.dispatch_events(now + interval * 2);
        assert_eq!(
            late.to_peers.get(&a_peer).map(|p| p.len()),
            Some(1),
            "keepalive must fire once the tunnel has been idle for the interval"
        );
    }

    /// The "stopped hearing back" timer (Go `timersDataSent` → `newHandshake` → `expiredNewHandshake`):
    /// after A sends data and hears NOTHING authenticated back within `KEEPALIVE_TIMEOUT +
    /// REKEY_TIMEOUT` (~15s), A re-initiates a handshake — recovering a silently-broken path in ~15s
    /// instead of waiting out `REJECT_AFTER_TIME` (180s). We prove the re-init is a real, valid
    /// handshake initiation by feeding it to B and confirming B produces a handshake response.
    #[test]
    fn stopped_hearing_back_reinitiates_handshake() {
        // No persistent keepalive, so the only timer that can fire here is the new-handshake one.
        let (mut a_ep, mut b_ep, a_peer, b_peer) = establish_session(None, b"hello");

        // A sends more data — this arms the new-handshake timer (Go `timersDataSent`). B receives
        // NOTHING back to A afterward (the silent-path-break scenario).
        let sent = a_ep.send(HashMap::from([(
            a_peer,
            vec![PacketMut::from(&b"more"[..])],
        )]));
        assert_eq!(
            sent.to_peers.get(&a_peer).map(|p| p.len()),
            Some(1),
            "the data send must produce one transport packet (and arm the new-handshake timer)"
        );

        // Before ~15s: nothing fires (the timer hasn't elapsed). Dispatch at +10s.
        let now = Instant::now();
        let early = a_ep.dispatch_events(now + Duration::from_secs(10));
        assert!(
            early.to_peers.get(&a_peer).is_none_or(|p| p.is_empty()),
            "no re-initiation before KEEPALIVE_TIMEOUT + REKEY_TIMEOUT (~15s)"
        );

        // Past ~15s with no authenticated receive: A re-initiates a handshake.
        let now = Instant::now();
        let at = now + Duration::from_secs(16);
        let fired = a_ep.dispatch_events(at);
        let reinit = fired
            .to_peers
            .get(&a_peer)
            .filter(|p| !p.is_empty())
            .expect("A must re-initiate a handshake after hearing nothing back for ~15s")
            .clone();

        // Prove it is a genuine handshake initiation: B accepts it and emits a handshake response.
        // It reaches B when it was sent, past B's per-peer initiation rate.
        let resp = b_ep.recv_from_at(None, reinit, at);
        assert!(
            resp.to_peers.get(&b_peer).is_some_and(|p| !p.is_empty()),
            "B must answer the re-initiated handshake with a response — proving it was a valid init"
        );
    }

    /// Data staged before our initiation completed is sent when the response arrives, and that send
    /// arms the "stopped hearing back" timer, as any data send does (wireguard-go
    /// `SendKeepalive` → `SendStagedPackets` → `timersDataSent`, `device/receive.go:427`,
    /// `device/send.go:767-781`). If the peer then goes quiet and we send nothing more, we
    /// re-initiate instead of waiting for the session to expire.
    #[test]
    fn completed_initiation_sending_staged_data_arms_stopped_hearing_back() {
        // A stages `hello`, initiates, and sends `hello` when B's response completes the handshake.
        // No persistent keepalive, and A received no data, so only the new-handshake timer can fire.
        let (mut a_ep, mut b_ep, a_peer, b_peer) = establish_session(None, b"hello");
        assert!(
            a_ep.peers[&a_peer]
                .timers
                .is_pending(TimerKind::NewHandshake),
            "sending staged data at handshake completion must arm the new-handshake timer"
        );

        let at = Instant::now() + Duration::from_secs(16);
        let reinit = a_ep
            .dispatch_events(at)
            .to_peers
            .remove(&a_peer)
            .filter(|p| !p.is_empty())
            .expect("A must re-initiate after hearing nothing back for ~15s");
        let resp = b_ep
            .recv_from_at(None, reinit, at)
            .to_peers
            .remove(&b_peer)
            .expect("B answers the re-initiation, so it was a valid initiation");

        // This initiation had nothing staged: A confirms it with an empty keepalive only. Go skips
        // keepalives in `timersDataSent`, so the timer stays unarmed.
        let confirm = a_ep.recv(resp).to_peers.remove(&a_peer).unwrap();
        assert_eq!(
            confirm.iter().map(|p| p.len()).collect::<Vec<_>>(),
            vec![KEEPALIVE_LEN],
            "an initiation with nothing staged is confirmed by one empty keepalive"
        );
        assert!(
            !a_ep.peers[&a_peer]
                .timers
                .is_pending(TimerKind::NewHandshake),
            "an empty confirmation keepalive is not data and must not arm the new-handshake timer"
        );
    }

    /// The "stopped hearing back" timer is CANCELLED by an authenticated packet received (Go
    /// `timersAnyAuthenticatedPacketReceived`): if A sends data and then hears something back (here a
    /// keepalive from B), A must NOT re-initiate — the path is proven live.
    #[test]
    fn authenticated_receive_cancels_stopped_hearing_back() {
        let (mut a_ep, mut b_ep, a_peer, b_peer) = establish_session(None, b"hello");

        // A sends data → arms the new-handshake timer.
        drop(a_ep.send(HashMap::from([(
            a_peer,
            vec![PacketMut::from(&b"more"[..])],
        )])));

        // B sends a keepalive-bearing packet back to A (drive B to emit, then deliver to A). The
        // simplest authenticated A-bound packet: have B send data to A over the established session.
        let b_to_a = b_ep.send(HashMap::from([(b_peer, vec![PacketMut::from(&b"hi"[..])])]));
        let b_to_a = b_to_a
            .to_peers
            .get(&b_peer)
            .expect("B sends a transport packet to A")
            .clone();
        // A receives the authenticated DATA packet — this cancels the new-handshake timer (and, as a
        // side effect, arms A's reactive §6.5 keepalive, since it was a data packet).
        drop(a_ep.recv(b_to_a));

        // Dispatch well past ~15s. Because the new-handshake timer was cancelled, A must NOT
        // re-initiate. A reactive keepalive (a 32-byte empty data packet) IS expected from the data
        // recv above — that is fine; what must NOT appear is a (larger) handshake initiation. Assert
        // no emitted packet is a handshake init: every packet is at most keepalive-sized.
        let now = Instant::now();
        let after = a_ep.dispatch_events(now + Duration::from_secs(20));
        if let Some(pkts) = after.to_peers.get(&a_peer) {
            for p in pkts {
                assert!(
                    p.len() <= KEEPALIVE_LEN,
                    "no handshake initiation may fire after the timer was cancelled; got a \
                     {}-byte packet (keepalive is {KEEPALIVE_LEN})",
                    p.len()
                );
            }
        }
    }

    /// Removing a peer cancels its pending "stopped hearing back" timer (and the other per-peer
    /// timers): a `Handle` holds only a `Weak`, so without an explicit cancel the scheduled event
    /// survives the dropped `Peer` and would later dispatch — a no-op for a gone id, but a spurious
    /// handshake if the id is reused. Here we re-add the SAME peer id after removal and confirm no
    /// stale re-initiation fires past the old deadline.
    #[test]
    fn removing_a_peer_cancels_its_pending_new_handshake() {
        let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(None, b"hello");

        // A sends data → arms the new-handshake timer for a_peer.
        drop(a_ep.send(HashMap::from([(
            a_peer,
            vec![PacketMut::from(&b"more"[..])],
        )])));

        // Remove the peer (this must cancel the pending timer), then re-add the SAME id fresh with a
        // brand-new key/config — modeling a remove-then-re-add that reuses the caller-chosen id.
        assert!(a_ep.remove_peer(a_peer), "the peer existed and was removed");
        a_ep.upsert_peer(
            a_peer,
            PeerConfig {
                key: NodeKeyPair::new().public,
                psk: rand::random::<crate::config::Psk>(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );

        // Dispatch past the old ~15s deadline: the freshly re-added peer (which has sent nothing)
        // must NOT see a stale re-initiation from the removed peer's timer.
        let now = Instant::now();
        let after = a_ep.dispatch_events(now + Duration::from_secs(20));
        assert!(
            after.to_peers.get(&a_peer).is_none_or(|p| p.is_empty()),
            "a removed peer's stale new-handshake timer must not fire on the re-added peer id"
        );
    }

    /// With no persistent keepalive configured (`None`), the historical behavior is preserved: once
    /// the reactive §6.5 keepalive lapses, an idle endpoint schedules nothing and emits nothing — no
    /// persistent keepalive is ever sent.
    #[test]
    fn no_persistent_keepalive_when_unconfigured() {
        let (mut a_ep, mut b_ep, a_peer, b_peer) = establish_session(None, b"hello");

        // B answers the `hello` A sent at handshake completion with its reactive keepalive, as a
        // live peer does. That cancels A's "stopped hearing back" timer, which the send armed.
        let b_keepalive = b_ep
            .dispatch_events(Instant::now() + Duration::from_secs(12))
            .to_peers
            .remove(&b_peer)
            .expect("B sends its reactive keepalive");
        drop(a_ep.recv(b_keepalive));

        // Dispatch far into the future: with no persistent keepalive and no inbound data to arm
        // the reactive one, nothing should be emitted to the peer.
        let now = Instant::now();
        let out = a_ep.dispatch_events(now + Duration::from_secs(60));
        assert!(
            out.to_peers.get(&a_peer).is_none_or(|p| p.is_empty()),
            "no keepalive should fire when persistent keepalive is disabled"
        );
    }

    /// Reactive (§6.5) keepalive is armed by inbound DATA, never by an inbound keepalive — mirroring
    /// wireguard-go's `dataPacketReceived` gate. Receiving an empty keepalive must NOT cause this
    /// endpoint to schedule a keepalive in reply; receiving a data packet must. Without the gate, two
    /// peers settle into a perpetual idle keepalive ping-pong real WireGuard lets go silent.
    #[test]
    fn received_keepalive_does_not_arm_reactive_keepalive() {
        // A has no persistent keepalive, so the ONLY thing that could schedule an outbound keepalive
        // on A is the reactive §6.5 arming on inbound traffic.
        let (mut a_ep, mut b_ep, a_peer, b_peer) = establish_session(None, b"hello");

        // Get a genuine keepalive FROM B: send data A->B (which arms B's reactive keepalive), then
        // dispatch B's timer past KEEPALIVE_TIMEOUT so B emits exactly one empty keepalive.
        let a_data = a_ep.send(HashMap::from([(
            a_peer,
            vec![PacketMut::from(&b"ping"[..])],
        )]));
        let to_b = a_data.to_peers.get(&a_peer).expect("data to B").clone();
        drop(b_ep.recv(to_b)); // B receives data -> arms B's reactive keepalive
        let now = Instant::now();
        let b_out = b_ep.dispatch_events(now + KEEPALIVE_TIMEOUT + Duration::from_secs(2));
        let ka = b_out
            .to_peers
            .get(&b_peer)
            .expect("B emits a reactive keepalive after receiving data")
            .clone();
        assert_eq!(ka.len(), 1);
        assert_eq!(
            ka[0].len(),
            KEEPALIVE_LEN,
            "B's packet is an empty keepalive"
        );

        // Receive B's keepalive. This both (a) is the inbound traffic under test, and (b) cancels
        // A's "stopped hearing back" timer (armed by A's earlier data send) — an authenticated
        // receive proves the path live (Go `timersAnyAuthenticatedPacketReceived`). We recv BEFORE
        // any forward dispatch precisely so that timer is cancelled rather than firing a re-init that
        // would muddy the reactive-keepalive assertion below.
        let recv = a_ep.recv(ka);
        // A keepalive carries no usable payload — any packet surfaced to local is empty (the
        // dataplane's IP src-filter drops it; the endpoint layer does not special-case it).
        assert!(
            recv.to_local
                .get(&a_peer)
                .is_none_or(|pkts| pkts.iter().all(|p| p.as_ref().is_empty())),
            "a keepalive delivers no usable (non-empty) local payload"
        );
        // ...and must NOT have armed a reactive keepalive: dispatched far forward, A emits nothing.
        let now = Instant::now();
        let after_ka = a_ep.dispatch_events(now + Duration::from_secs(60));
        assert!(
            after_ka.to_peers.get(&a_peer).is_none_or(|p| p.is_empty()),
            "receiving a keepalive must NOT arm a reactive keepalive (no idle ping-pong)"
        );

        // Contrast: a DATA packet from B DOES arm A's reactive keepalive, which then fires once.
        let b_data = b_ep.send(HashMap::from([(
            b_peer,
            vec![PacketMut::from(&b"data"[..])],
        )]));
        let data = b_data
            .to_peers
            .get(&b_peer)
            .expect("B emits a data packet")
            .clone();
        let recv = a_ep.recv(data);
        assert_eq!(
            recv.to_local.get(&a_peer).map(|p| p.as_slice()),
            Some([pad16(b"data")].as_slice()),
            "the data payload is delivered to A"
        );
        let now = Instant::now();
        let after_data = a_ep.dispatch_events(now + KEEPALIVE_TIMEOUT + Duration::from_secs(2));
        assert_eq!(
            after_data.to_peers.get(&a_peer).map(|p| p.len()),
            Some(1),
            "inbound DATA must arm the reactive keepalive, which then fires exactly once"
        );
        assert_eq!(
            after_data.to_peers.get(&a_peer).unwrap()[0].len(),
            KEEPALIVE_LEN,
            "the reactive keepalive is an empty data packet"
        );
    }

    /// An empty (encrypted) persistent keepalive on the wire: header(16) + auth tag(16), no body.
    const KEEPALIVE_LEN: usize = 16 + 16;

    /// Stand up one local endpoint `A` peered with two *independent* remotes (`B` and `C`), driving a
    /// full handshake with each so `A` holds a live, distinct send session per peer. Each peer can be
    /// given its own persistent-keepalive interval. Returns `A` plus the local [`PeerId`] of each peer
    /// (both timers, if configured, are armed on return).
    ///
    /// Distinct from [`establish_session`] (single peer): this exists specifically to prove the
    /// keepalive timers are *per-peer*, not a single global one.
    fn establish_two_peers(
        b_keepalive: Option<Duration>,
        c_keepalive: Option<Duration>,
    ) -> (Endpoint, PeerId, PeerId) {
        let a_static = NodeKeyPair::new();
        let mut a_ep = Endpoint::new(a_static.clone());
        // A's two peers carry distinct PeerIds *and* distinct node keys (the id map rejects a key
        // collision), so their sessions and timers can never alias.
        let (a_b_peer, a_c_peer) = (PeerId(1), PeerId(2));

        // Drive a full handshake between A and one fresh remote, priming a live A->peer session and
        // arming A's persistent keepalive for that peer (if configured). `payload` distinguishes the
        // two peers' delivered data.
        let bring_up = |a_ep: &mut Endpoint, a_peer: PeerId, keepalive, payload: &[u8]| {
            let remote_static = NodeKeyPair::new();
            let mut remote = Endpoint::new(remote_static.clone());
            let remote_peer = PeerId(1);
            let psk = rand::random::<crate::config::Psk>();

            a_ep.upsert_peer(
                a_peer,
                PeerConfig {
                    key: remote_static.public,
                    psk: psk.clone(),
                    persistent_keepalive_interval: keepalive,
                    hybrid: false,
                },
            );
            remote.upsert_peer(
                remote_peer,
                PeerConfig {
                    key: a_static.public,
                    psk: psk.clone(),
                    persistent_keepalive_interval: None,
                    hybrid: false,
                },
            );

            let init = a_ep.send(HashMap::from([(a_peer, vec![PacketMut::from(payload)])]));
            let init = init.to_peers.get(&a_peer).expect("handshake init").clone();
            let resp = remote.recv(init);
            let resp = resp
                .to_peers
                .get(&remote_peer)
                .expect("handshake resp")
                .clone();
            let data = a_ep.recv(resp);
            let data = data.to_peers.get(&a_peer).expect("data to peer").clone();
            let delivered = remote.recv(data);
            assert_eq!(
                delivered.to_local.get(&remote_peer).map(|p| p.as_slice()),
                Some([pad16(payload)].as_slice()),
                "payload should be delivered after handshake"
            );
        };

        bring_up(&mut a_ep, a_b_peer, b_keepalive, b"to-b");
        bring_up(&mut a_ep, a_c_peer, c_keepalive, b"to-c");

        (a_ep, a_b_peer, a_c_peer)
    }

    /// Persistent-keepalive timers are **per-peer**, not a single global timer: each peer fires on its
    /// own configured cadence, and traffic on (or a firing of) one peer never resets or suppresses
    /// another peer's timer.
    ///
    /// Two peers are deliberately given *different* intervals (B short, C long) so the independence is
    /// observable with a wide, deterministic margin. The timers are armed against the real monotonic
    /// clock (`Instant::now()` inside `arm_persistent_keepalive`) and dispatched by passing a synthetic
    /// future instant to `dispatch_events`; equal intervals would put both deadlines within microseconds
    /// of each other, leaving no robust window to distinguish them. With B=100ms and C=10s we can
    /// dispatch in `[B's deadline, C's deadline)` and see B alone fire while C stays silent — a single
    /// global timer (or a per-peer timer that B's activity wrongly reset) could not produce this.
    #[test]
    fn persistent_keepalive_is_per_peer_independent() {
        let b_interval = Duration::from_millis(100);
        let c_interval = Duration::from_secs(10);
        let (mut a_ep, b_peer, c_peer) = establish_two_peers(Some(b_interval), Some(c_interval));

        // Dispatch past B's interval but far short of C's: only B's keepalive may fire.
        let now = Instant::now();
        let out = a_ep.dispatch_events(now + b_interval * 2);
        assert_eq!(
            out.to_peers.get(&b_peer).map(|p| p.len()),
            Some(1),
            "B (short interval) must fire its own keepalive"
        );
        assert!(
            out.to_peers.get(&c_peer).is_none_or(|p| p.is_empty()),
            "C (long interval) must NOT fire — its timer is independent of B's"
        );

        // Send real data to B only (re-arming *B's* timer). C must be wholly unaffected: it neither
        // fires early nor has its long timer reset by anything happening on B.
        let sent = a_ep.send(HashMap::from([(b_peer, vec![PacketMut::from(&b"x"[..])])]));
        assert_eq!(
            sent.to_peers.get(&b_peer).map(|p| p.len()),
            Some(1),
            "data to B should encrypt and send on B's live session"
        );
        let now = Instant::now();
        let out = a_ep.dispatch_events(now + b_interval * 2);
        assert_eq!(
            out.to_peers.get(&b_peer).map(|p| p.len()),
            Some(1),
            "B fires again on its re-armed timer"
        );
        assert!(
            out.to_peers.get(&c_peer).is_none_or(|p| p.is_empty()),
            "C still silent: repeated activity on B never touched C's timer"
        );

        // Finally advance past C's own interval: C fires on its own schedule, proving its timer was
        // armed and tracked independently the whole time (never reset or starved by B). C's remote
        // never answered the data sent at handshake completion, so C also re-initiates by now;
        // count only the keepalives.
        let now = Instant::now();
        let out = a_ep.dispatch_events(now + c_interval * 2);
        assert_eq!(
            out.to_peers
                .get(&c_peer)
                .map(|p| p.iter().filter(|p| p.len() == KEEPALIVE_LEN).count()),
            Some(1),
            "C must fire on its own long interval, independent of B"
        );
    }

    /// `upsert_peer` reconciles the persistent-keepalive timer on a *live* session when the configured
    /// interval changes: `Some(..) -> None` cancels the timer (no further keepalives), and
    /// `None -> Some(..)` (re)arms it (keepalives resume). This is the runtime reconfiguration path
    /// (e.g. control toggling a peer's `KeepAlive`), and getting it wrong either leaks a stale timer or
    /// lets an idle relayed path go cold.
    #[test]
    fn upsert_peer_reconciles_persistent_keepalive() {
        let interval = Duration::from_millis(100);
        // Start with a live session that has a persistent keepalive armed.
        let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(Some(interval), b"hello");
        let peer_key = a_ep.peer_key(a_peer).expect("peer key");
        // This is an interval-only update; changing the PSK must discard the live session.
        let psk = a_ep.peers[&a_peer].config.psk.clone();

        // Some -> None on the live peer must CANCEL the timer.
        a_ep.upsert_peer(
            a_peer,
            PeerConfig {
                key: peer_key,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        let now = Instant::now();
        let out = a_ep.dispatch_events(now + interval * 2);
        assert!(
            out.to_peers.get(&a_peer).is_none_or(|p| p.is_empty()),
            "disabling the interval (Some->None) must cancel the keepalive timer"
        );
        assert!(
            !a_ep.peers[&a_peer]
                .timers
                .is_pending(TimerKind::PersistentKeepalive),
            "no persistent keepalive should remain scheduled after Some->None"
        );

        // None -> Some on the (still live) peer must ARM the timer again.
        a_ep.upsert_peer(
            a_peer,
            PeerConfig {
                key: peer_key,
                psk: psk.clone(),
                persistent_keepalive_interval: Some(interval),
                hybrid: false,
            },
        );
        assert!(
            a_ep.peers[&a_peer]
                .timers
                .is_pending(TimerKind::PersistentKeepalive),
            "re-enabling the interval (None->Some) on a live session must arm a timer"
        );
        let now = Instant::now();
        let out = a_ep.dispatch_events(now + interval * 2);
        assert_eq!(
            out.to_peers.get(&a_peer).map(|p| p.len()),
            Some(1),
            "re-arming (None->Some) must make keepalives fire again"
        );
    }

    /// A huge persistent-keepalive interval must not panic when a session starts. The timer is
    /// armed at `now + interval`, and `Instant + Duration` panics on overflow; the interval is
    /// capped at wireguard-go's 65535 seconds first.
    #[test]
    fn huge_persistent_keepalive_interval_does_not_panic_at_session_start() {
        // Completing the handshake arms the timer.
        let (a_ep, _b_ep, a_peer, _b_peer) = establish_session(Some(Duration::MAX), b"hello");
        assert!(
            a_ep.peers[&a_peer]
                .timers
                .is_pending(TimerKind::PersistentKeepalive),
            "the capped interval is still armed at session start"
        );
    }

    /// The other arm site of a huge interval: `upsert_peer` turning it on for a live session.
    #[test]
    fn huge_persistent_keepalive_interval_does_not_panic_at_upsert_peer() {
        let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(None, b"hello");
        let key = a_ep.peer_key(a_peer).expect("peer key");
        let psk = a_ep.peers[&a_peer].config.psk.clone();
        a_ep.upsert_peer(
            a_peer,
            PeerConfig {
                key,
                psk,
                persistent_keepalive_interval: Some(Duration::MAX),
                hybrid: false,
            },
        );
        assert!(
            a_ep.peers[&a_peer]
                .timers
                .is_pending(TimerKind::PersistentKeepalive),
            "the capped interval is armed when upsert_peer turns it on"
        );
        // Nothing fires long before the cap.
        let out = a_ep.dispatch_events(Instant::now() + Duration::from_secs(60 * 60));
        assert!(
            out.to_peers
                .get(&a_peer)
                .is_none_or(|p| p.iter().all(|p| p.len() != KEEPALIVE_LEN)),
            "no persistent keepalive fires an hour in"
        );
    }

    /// Safety boundary (the load-bearing direction): persistent keepalives must keep a live session
    /// *usable* without masking it — emitting keepalives must neither tear the session down nor stop
    /// real data from flowing on that same session. After several idle keepalives fire, a real
    /// outbound packet must still encrypt and send as a full (non-empty) data frame on the unchanged
    /// session.
    ///
    /// Note on scope: the complementary "session aged past `REKEY_AFTER_TIME` triggers a rehandshake"
    /// assertion cannot be driven deterministically from the `Endpoint` API, because session staleness
    /// is evaluated against the real monotonic clock read *internally* (`send` and `Keypairs` call
    /// `Instant::now()`; there is no injectable `now`), so forcing a >120s-old session would require a
    /// real ~120s sleep (flaky/slow). That age-based rotation is owned and unit-tested at the
    /// `TransmitSession::stale`/`expired` level (see `session.rs`: `session_timers` and
    /// `keepalive_does_not_advance_rotation_timers`, which together prove the rotation clock is keyed on
    /// `created` and is untouched by keepalive sends). This test covers the part that *is*
    /// deterministic here: keepalives don't disturb the live session.
    #[test]
    fn keepalives_do_not_mask_a_live_session() {
        let interval = Duration::from_millis(100);
        let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(Some(interval), b"hello");

        // Let several idle keepalives fire on the live session.
        for _ in 0..3 {
            let now = Instant::now();
            let out = a_ep.dispatch_events(now + interval * 2);
            assert_eq!(
                out.to_peers.get(&a_peer).map(|p| p.len()),
                Some(1),
                "an idle keepalive must fire each interval"
            );
            assert_eq!(
                out.to_peers.get(&a_peer).map(|p| p[0].len()),
                Some(KEEPALIVE_LEN),
                "each keepalive must be an empty data frame"
            );
        }

        // The session is still fully usable: real data encrypts and sends as a *non-empty* frame on
        // the same session (it was not torn down, expired, or wedged by the keepalives), and no
        // handshake is forced (a fresh handshake would be a handshake-message packet, not data).
        let payload = b"real-data-after-keepalives";
        let sent = a_ep.send(HashMap::from([(
            a_peer,
            vec![PacketMut::from(&payload[..])],
        )]));
        let pkts = sent
            .to_peers
            .get(&a_peer)
            .expect("real data must still be sent on the live session");
        assert_eq!(pkts.len(), 1, "exactly one data frame for the one packet");
        assert!(
            pkts[0].len() > KEEPALIVE_LEN,
            "real data must be a full (non-empty) data frame, not an empty keepalive — \
             proving keepalives didn't tear down or rotate the live session"
        );
    }

    /// Pull the (single peer's) packets out of a result's `to_peers`, asserting exactly one peer
    /// was addressed. Keeps the simultaneous-initiation test below readable.
    fn only_to_peer(
        map: &HashMap<PeerId, Vec<PacketMut>>,
        peer: PeerId,
        what: &str,
    ) -> Vec<PacketMut> {
        assert_eq!(
            map.len(),
            1,
            "expected packets for exactly one peer ({what})"
        );
        map.get(&peer).expect(what).clone()
    }

    /// `peer` over a DERP region.
    pub(super) fn derp(peer: PeerId) -> Option<Source> {
        let path = Path::Authenticated(crate::UnderlayTransportId(1));
        Some(Source { peer, path })
    }

    /// A handshake initiation with a zero `mac1`, which costs no key exchange.
    fn junk_initiation(sender_id: u32) -> PacketMut {
        let init = crate::messages::HandshakeInitiation {
            sender_id: SessionId::from(sender_id),
            ..Default::default()
        };
        PacketMut::from(init.as_bytes())
    }

    /// As many handshake initiations as put an endpoint with the key `to` under load. Their `mac1`
    /// is valid, which takes only the public key, and nothing else in them is.
    pub(super) fn flood(to: &NodePublicKey) -> Vec<PacketMut> {
        let macs = MACSender::new(to);
        let mut flood: Vec<_> = (0..UNDER_LOAD_INITIATIONS).map(junk_initiation).collect();
        for init in &mut flood {
            macs.write_macs(init.as_mut());
        }
        flood
    }

    /// Stand up two endpoints that know each other, with A holding B as `a_peer` and B holding A
    /// as `b_peer`.
    fn peered_endpoints(
        a_static: &NodeKeyPair,
        b_static: &NodeKeyPair,
        a_peer: PeerId,
        b_peer: PeerId,
    ) -> (Endpoint, Endpoint) {
        let psk = rand::random::<crate::config::Psk>();
        let (mut a_ep, mut b_ep) = (
            Endpoint::new(a_static.clone()),
            Endpoint::new(b_static.clone()),
        );
        a_ep.upsert_peer(
            a_peer,
            PeerConfig {
                key: b_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        b_ep.upsert_peer(
            b_peer,
            PeerConfig {
                key: a_static.public,
                psk,
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        (a_ep, b_ep)
    }

    /// A's first outbound packet to B, which comes out as a handshake initiation.
    fn first_initiation(a_ep: &mut Endpoint, a_peer: PeerId) -> Vec<PacketMut> {
        let out = a_ep.send(HashMap::from([(
            a_peer,
            vec![PacketMut::from(&b"hello"[..])],
        )]));
        only_to_peer(&out.to_peers, a_peer, "A's handshake initiation")
    }

    /// GitHub issue #27: responder-side cookie issuance, the WireGuard under-load DoS mitigation
    /// (whitepaper §5.4.7 / wireguard-go `device/cookie.go`).
    ///
    /// Drives the whole exchange through the public API: B is flooded with unauthenticated
    /// initiations until it considers itself under load, then A's genuine initiation is answered
    /// with a cookie reply instead of the two X25519 operations it asks for. A opens the cookie,
    /// its retransmit carries the derived mac2, and B — still under load — does the handshake.
    ///
    /// The last step is the one that matters for a dialing client: the mitigation must not become
    /// a way to refuse service to a peer that answers the challenge correctly.
    #[test]
    fn responder_under_load_issues_a_cookie_and_accepts_the_answered_retransmit() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (a_peer, b_peer) = (PeerId(1), PeerId(2));
        let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);

        let init = first_initiation(&mut a_ep, a_peer);

        // Flood B. None of these decrypts, so B drops them, until the last one puts it under load
        // and gets a cookie.
        let flooded = b_ep.recv_from(derp(b_peer), flood(&b_static.public));
        assert!(flooded.to_local.is_empty());
        assert_eq!(flooded.cookie_replies.len(), 1);

        // A's real initiation now gets challenged rather than answered.
        let challenged = b_ep.recv_from(derp(b_peer), init);
        let reply = challenge(&challenged, derp(b_peer).unwrap())
            .expect("a cookie reply for an initiation with no valid mac2");
        let reply = vec![reply.clone()];

        // A opens the cookie and retransmits when the rekey timer fires.
        a_ep.recv(reply);
        let retransmitted =
            a_ep.dispatch_events(Instant::now() + REKEY_TIMEOUT + Duration::from_secs(1));
        let retransmit = only_to_peer(&retransmitted.to_peers, a_peer, "A's retransmit");
        assert!(
            matches!(
                Message::try_from(retransmit[0].as_ref()),
                Ok(Message::HandshakeInitiation(_))
            ),
            "the retransmit must be a fresh handshake initiation"
        );
        assert_ne!(
            retransmit[0].as_ref()[132..],
            [0u8; 16][..],
            "the retransmit must carry the mac2 derived from the cookie B issued"
        );

        // B accepts the answered retransmit and completes the handshake.
        let responded = b_ep.recv_from(derp(b_peer), retransmit);
        let response = only_to_peer(&responded.to_peers, b_peer, "B's handshake response");
        assert!(
            matches!(
                Message::try_from(response[0].as_ref()),
                Ok(Message::HandshakeResponse(_))
            ),
            "an initiation carrying a valid mac2 must be answered, not challenged again"
        );
        let established = a_ep.recv(response);
        assert_eq!(
            established.sessions_established,
            vec![a_peer],
            "A must complete the handshake it was challenged for"
        );
    }

    /// Put `ep` under load at `now`.
    fn put_under_load(ep: &mut Endpoint, now: Instant) {
        let flood = flood(&ep.my_key().public);
        ep.recv_from_at(None, flood, now);
        assert!(ep.state.load.under_load(now));
    }

    /// The cookie reply in `out`, if it holds one cookie reply for `source` and nothing else.
    fn challenge(out: &RecvResult, source: Source) -> Option<&PacketMut> {
        match out.cookie_replies.as_slice() {
            [(to, reply)] if *to == source && out.to_peers.is_empty() => matches!(
                Message::try_from(reply.as_ref()),
                Ok(Message::CookieReply(_))
            )
            .then_some(reply),
            _ => None,
        }
    }

    /// Someone who sends initiations and uses the cookies that it sees.
    struct Sender {
        key: NodeKeyPair,
        to: NodeKeyPair,
        macs: MACSender,
        clock: SystemTime,
    }

    impl Sender {
        fn new(key: &NodeKeyPair, to: &NodeKeyPair) -> Self {
            Self {
                key: key.clone(),
                to: to.clone(),
                macs: MACSender::new(&to.public),
                clock: SystemTime::now(),
            }
        }

        /// A new initiation, with a `mac2` if there is a cookie, and its `mac1`.
        fn initiation(&mut self) -> (PacketMut, crate::macs::Mac) {
            // The timestamps are coarse, so step by a whole second.
            self.clock += Duration::from_secs(1);
            let stamp = TAI64N::from(self.clock);
            let mut init = signed_initiation(&self.key, &self.to, SessionId::from(1), stamp);
            let mac1 = self.macs.write_macs(init.as_mut());
            (init, mac1)
        }

        /// What `ep` does with a new initiation from `source`. The cookie is not kept.
        fn send(&mut self, ep: &mut Endpoint, source: Source, now: Instant) -> RecvResult {
            ep.recv_from_at(Some(source), [self.initiation().0], now)
        }

        /// Get a cookie for `source` and keep it.
        fn get_cookie(&mut self, ep: &mut Endpoint, source: Source, now: Instant) {
            self.macs = MACSender::new(&self.to.public);
            let (init, mac1) = self.initiation();
            let out = ep.recv_from_at(Some(source), [init], now);
            let reply = challenge(&out, source).expect("a cookie reply");
            let Ok(Message::CookieReply(cookie)) = Message::try_from(reply.as_ref()) else {
                unreachable!()
            };
            self.macs.receive_cookie(cookie, &mac1);
        }
    }

    fn direct(peer: PeerId, addr: &str) -> Source {
        let path = Path::Direct(addr.parse().unwrap());
        Source { peer, path }
    }

    fn relayed(peer: PeerId, relay: &str, vni: u32) -> Source {
        let relay = relay.parse().unwrap();
        let path = Path::PeerRelay { relay, vni };
        Source { peer, path }
    }

    fn over_region(peer: PeerId, region: u32) -> Source {
        let path = Path::Authenticated(crate::UnderlayTransportId(region));
        Source { peer, path }
    }

    /// A cookie is good only for the way to us that it was asked on. On any other one, also of the
    /// same peer, its owner gets a new challenge.
    #[test]
    fn a_cookie_of_one_source_is_refused_from_another() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (_, mut b_ep) = peered_endpoints(&a_static, &b_static, PeerId(1), PeerId(2));
        let now = Instant::now();
        put_under_load(&mut b_ep, now);
        let peer = PeerId(2);
        let sources = [
            direct(peer, "192.0.2.1:1000"),
            direct(peer, "192.0.2.1:1001"),
            direct(peer, "192.0.2.2:1000"),
            direct(peer, "[2001:db8::1]:1000"),
            direct(peer, "[fe80::1%1]:1000"),
            direct(peer, "[fe80::1%2]:1000"),
            relayed(peer, "192.0.2.1:1000", 0),
            relayed(peer, "192.0.2.1:1000", 1),
            relayed(peer, "192.0.2.1:1000", 2),
            relayed(peer, "192.0.2.1:1001", 1),
            over_region(peer, 1),
            over_region(peer, 2),
            over_region(PeerId(3), 1),
        ];
        let mut sender = Sender::new(&NodeKeyPair::new(), &b_static);
        for asked in sources {
            sender.get_cookie(&mut b_ep, asked, now);
            for used in sources {
                let out = sender.send(&mut b_ep, used, now);
                let refused = challenge(&out, used).is_some();
                assert_eq!(refused, asked != used, "from {asked:?} used on {used:?}");
            }
        }
        // An IPv4 address is the same source in its IPv6 form.
        sender.get_cookie(&mut b_ep, sources[0], now);
        let out = sender.send(&mut b_ep, direct(peer, "[::ffff:192.0.2.1]:1000"), now);
        assert!(out.cookie_replies.is_empty());
    }

    /// A peer that changes its way to us while we are under load gets a new cookie there, and then
    /// its session.
    #[test]
    fn a_peer_can_roam_while_the_receiver_is_under_load() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (a_peer, b_peer) = (PeerId(1), PeerId(2));
        let ways = [
            over_region(b_peer, 1),
            direct(b_peer, "192.0.2.1:1000"),
            relayed(b_peer, "192.0.2.9:7777", 4),
            direct(b_peer, "192.0.2.1:2000"),
        ];
        for (old, new) in ways.into_iter().tuple_combinations() {
            let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);
            let now = Instant::now();
            put_under_load(&mut b_ep, now);
            let mut send = first_initiation(&mut a_ep, a_peer);
            for (i, source) in [old, new].into_iter().enumerate() {
                let out = b_ep.recv_from_at(Some(source), send, now);
                let reply = challenge(&out, source).expect("a cookie reply for this source");
                a_ep.recv([reply.clone()]);
                let at = Instant::now() + REKEY_TIMEOUT * 2 * (i as u32 + 1);
                let retry = a_ep.dispatch_events(at);
                send = only_to_peer(&retry.to_peers, a_peer, "A's retry");
            }
            let answer = b_ep.recv_from_at(Some(new), send, now);
            let answer = only_to_peer(&answer.to_peers, b_peer, "B's response");
            assert_eq!(a_ep.recv(answer).sessions_established, [a_peer]);
        }
    }

    /// Under load a source with a valid cookie still gets no more than wireguard-go's rate: a burst
    /// of 5 handshake messages and then 20 a second (`ratelimiter`, `device/receive.go`).
    #[test]
    fn a_source_with_a_valid_cookie_is_rate_limited_under_load() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (a_peer, b_peer) = (PeerId(1), PeerId(2));
        let (_, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);
        let start = Instant::now();
        put_under_load(&mut b_ep, start);
        let source = direct(b_peer, "192.0.2.1:1000");
        let mut sender = Sender::new(&a_static, &b_static);
        sender.get_cookie(&mut b_ep, source, start);

        // One valid initiation each 25 ms, which is slow enough for the peer's own flood guard. The
        // load has to go on for all of them.
        let answered = (0..40)
            .filter(|i| {
                let at = start + Duration::from_millis(25) * *i;
                put_under_load(&mut b_ep, at);
                let out = sender.send(&mut b_ep, source, at);
                assert!(out.cookie_replies.is_empty(), "the cookie is valid");
                !out.to_peers.is_empty()
            })
            .count();
        assert!((20..=25).contains(&answered), "{answered} of 40 answered");
        assert_eq!(b_ep.state.limiter.len(), 1);
    }

    /// Spend the whole limit of `flooded` with a valid cookie that belongs to it. Then the real peer,
    /// which comes from `real`, has to get its session.
    fn connects_beside_a_flood(flooded: Source, real: Source) {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let a_peer = PeerId(1);
        let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, real.peer);
        let now = Instant::now();
        put_under_load(&mut b_ep, now);
        let mut sender = Sender::new(&NodeKeyPair::new(), &b_static);
        sender.get_cookie(&mut b_ep, flooded, now);
        let mut flood = |b_ep: &mut Endpoint| {
            for _ in 0..50 {
                let out = sender.send(b_ep, flooded, now);
                assert!(out.cookie_replies.is_empty(), "the cookie is valid");
            }
            assert!(!b_ep.state.limiter.allow(flooded.limit_key(), now));
        };

        flood(&mut b_ep);
        let out = b_ep.recv_from_at(Some(real), first_initiation(&mut a_ep, a_peer), now);
        a_ep.recv([challenge(&out, real).expect("a cookie reply").clone()]);
        flood(&mut b_ep);
        let retry = a_ep.dispatch_events(Instant::now() + REKEY_TIMEOUT * 2);
        let retry = only_to_peer(&retry.to_peers, a_peer, "A's retry");
        let answer = b_ep.recv_from_at(Some(real), retry, now);
        let answer = answer.to_peers.get(&real.peer).cloned();
        let answer = answer.unwrap_or_else(|| panic!("{real:?} locked out by {flooded:?}"));
        assert_eq!(a_ep.recv(answer).sessions_established, [a_peer]);
    }

    /// A flood on one way of a peer does not stop the peer on another way. The first `real` is the
    /// only way of a peer that has no UDP.
    #[test]
    fn a_flood_on_one_way_leaves_the_other_ways_of_the_peer_open() {
        let peer = PeerId(2);
        let flooded = [
            relayed(peer, "192.0.2.9:7777", 4),
            direct(peer, "192.0.2.1:1000"),
            direct(peer, "[2001:db8::1]:1000"),
        ];
        let real = [
            over_region(peer, 1),
            direct(peer, "192.0.2.2:1000"),
            direct(peer, "[2001:db8:0:1::1]:1000"),
            relayed(peer, "192.0.2.9:7777", 5),
        ];
        for (flooded, real) in flooded.into_iter().cartesian_product(real) {
            connects_beside_a_flood(flooded, real);
        }
        connects_beside_a_flood(over_region(peer, 2), over_region(peer, 1));
    }

    /// Peers that share a relay do not share a limit: neither two sessions of a peer relay, nor two
    /// peers of a DERP region.
    #[test]
    fn peers_behind_one_relay_do_not_share_a_limit() {
        let (peer, other) = (PeerId(2), PeerId(3));
        let relay = "192.0.2.9:7777";
        connects_beside_a_flood(relayed(other, relay, 1), relayed(peer, relay, 2));
        connects_beside_a_flood(over_region(other, 1), over_region(peer, 1));
    }

    /// What one host can change on its own does not give it a new limit: its port, and the part of an
    /// IPv6 address that it can choose.
    #[test]
    fn one_host_has_one_limit() {
        let key = |addr| direct(PeerId(1), addr).limit_key();
        assert_eq!(key("192.0.2.1:1"), key("192.0.2.1:2"));
        assert_eq!(key("192.0.2.1:1"), key("[::ffff:192.0.2.1]:1"));
        assert_ne!(key("192.0.2.1:1"), key("192.0.2.2:1"));
        assert_eq!(key("[2001:db8::1]:1"), key("[2001:db8::ffff:0:0:2]:2"));
        assert_ne!(key("[2001:db8::1]:1"), key("[2001:db8:0:1::1]:1"));
    }

    /// A flood without a valid cookie, from many sources and from the honest peer's own, leaves the
    /// rate limiter's table empty. The honest peer then answers the challenge and gets its session
    /// while the flood goes on.
    #[test]
    fn a_spoofed_flood_neither_fills_the_table_nor_locks_out_an_honest_peer() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (a_peer, b_peer) = (PeerId(1), PeerId(2));
        let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);
        let now = Instant::now();
        put_under_load(&mut b_ep, now);
        let spoofed = signed_initiation(
            &NodeKeyPair::new(),
            &b_static,
            SessionId::from(1),
            TAI64N::now(),
        );
        let flood = |b_ep: &mut Endpoint| {
            for peer in (0..2000).chain([b_peer.0; 100]).map(PeerId) {
                let out = b_ep.recv_from_at(derp(peer), [spoofed.clone()], now);
                assert!(challenge(&out, derp(peer).unwrap()).is_some());
            }
            assert_eq!(b_ep.state.limiter.len(), 0);
        };

        flood(&mut b_ep);
        let init = first_initiation(&mut a_ep, a_peer);
        let challenged = b_ep.recv_from_at(derp(b_peer), init, now);
        let reply = challenge(&challenged, derp(b_peer).unwrap()).expect("a cookie reply");
        a_ep.recv([reply.clone()]);
        flood(&mut b_ep);
        let retry = a_ep.dispatch_events(Instant::now() + REKEY_TIMEOUT * 2);
        let retry = only_to_peer(&retry.to_peers, a_peer, "A's retransmit");
        let answer = b_ep.recv_from_at(derp(b_peer), retry, now);
        let answer = only_to_peer(&answer.to_peers, b_peer, "B's response");
        assert_eq!(a_ep.recv(answer).sessions_established, [a_peer]);
    }

    /// An initiator under load challenges a response too, before its key exchanges, as wireguard-go
    /// does. The responder opens that cookie, so its next response carries the `mac2` and completes
    /// the handshake.
    #[test]
    fn a_response_under_load_is_challenged_and_the_responder_answers() {
        for hybrid in [false, true] {
            let (mut a_ep, mut b_ep, a_peer, b_peer) = hybrid_endpoints(hybrid, hybrid);
            let (from_a, from_b) = (derp(b_peer), derp(a_peer));
            let now = Instant::now();
            let init = first_initiation(&mut a_ep, a_peer);
            let response = to(&mut b_ep.recv_from_at(from_a, init, now).to_peers, b_peer);
            put_under_load(&mut a_ep, now);
            let challenged = a_ep.recv_from_at(from_b, response, now);
            assert!(challenged.sessions_established.is_empty());
            let reply = challenge(&challenged, from_b.unwrap()).expect("a cookie reply");
            b_ep.recv_from_at(from_a, [reply.clone()], now);

            let retry = to(
                &mut a_ep.dispatch_events(now + REKEY_TIMEOUT * 2).to_peers,
                a_peer,
            );
            let later = now + REKEY_TIMEOUT;
            let response = to(
                &mut b_ep.recv_from_at(from_a, retry, later).to_peers,
                b_peer,
            );
            let mac2 = &response[0].as_ref()[response[0].len() - 16..];
            assert_ne!(mac2, [0; 16], "mac2 from the cookie");
            let done = a_ep.recv_from_at(from_b, response, now);
            assert_eq!(done.sessions_established, [a_peer]);
        }
    }

    /// Forged responses to an initiation in flight put the initiator under load, if their `mac1` is
    /// valid. Real responses do not, however many peers answer at once.
    #[test]
    fn only_responses_that_complete_nothing_count_as_load() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (a_peer, b_peer) = (PeerId(1), PeerId(2));
        let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);
        let now = Instant::now();
        let init = first_initiation(&mut a_ep, a_peer);
        let sent = a_ep.peers[&a_peer].handshake.initiated_session_id();
        let forged = |mac1_for: &NodePublicKey| {
            let mut pkt = PacketMut::from(
                crate::messages::HandshakeResponse {
                    sender_id: SessionId::from(1),
                    receiver_id: sent.unwrap(),
                    ephemeral_pub: NodeKeyPair::new().public.to_bytes(),
                    ..Default::default()
                }
                .as_bytes(),
            );
            MACSender::new(mac1_for).write_macs(pkt.as_mut());
            pkt
        };
        for _ in 0..UNDER_LOAD_INITIATIONS * 4 {
            a_ep.recv_from_at(derp(a_peer), [forged(&b_static.public)], now);
        }
        assert_eq!(a_ep.state.load.busy_until, None, "a wrong mac1 is no load");
        for i in 1..=UNDER_LOAD_INITIATIONS {
            assert!(!a_ep.state.load.under_load(now), "{i}");
            let out = a_ep.recv_from_at(derp(a_peer), [forged(&a_static.public)], now);
            assert!(out.to_peers.is_empty() && out.cookie_replies.is_empty());
        }
        assert!(a_ep.state.load.under_load(now));
        let out = a_ep.recv_from_at(derp(a_peer), [forged(&a_static.public)], now);
        let challenged = challenge(&out, derp(a_peer).unwrap()).is_some();
        assert!(challenged, "now it costs a cookie at most");

        // The time that such a response takes counts too.
        a_ep.state.load = HandshakeLoad::default();
        a_ep.state.handshake_time = HANDSHAKE_MESSAGE_TIME * 3;
        a_ep.recv_from_at(derp(a_peer), [forged(&a_static.public)], now);
        let busy = a_ep.state.load.busy_until;
        assert_eq!(busy, Some(now + HANDSHAKE_MESSAGE_TIME * 6));

        a_ep.state.load = HandshakeLoad::default();
        let mut response = b_ep.recv_from_at(derp(b_peer), init, now).to_peers;
        let done = a_ep.recv_from_at(derp(a_peer), to(&mut response, b_peer), now);
        assert_eq!(done.sessions_established, [a_peer]);
        assert_eq!(a_ep.state.load.busy_until, None);
    }

    /// The `mac1` of the last response goes with the other handshake state of the peer, when its keys
    /// are zeroed and when it is removed.
    #[test]
    fn the_last_response_is_forgotten_with_the_keys() {
        let clear: [fn(&mut Peer, &mut EndpointState); 2] =
            [Peer::zero_key_material, Peer::shutdown];
        for clear in clear {
            let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
            let (a_peer, b_peer) = (PeerId(1), PeerId(2));
            let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);
            b_ep.recv(first_initiation(&mut a_ep, a_peer));
            let peer = b_ep.peers.get_mut(&b_peer).unwrap();
            assert!(peer.last_response.is_some());
            clear(peer, &mut b_ep.state);
            assert!(peer.last_response.is_none());
        }
    }

    /// The mitigation is inert on a normally-loaded node: no cookie is issued, no extra round trip
    /// is imposed, and a peer's very first initiation is answered directly. This is the ordinary
    /// path against real Tailscale / wireguard-go peers, so it must stay byte-for-byte what it was.
    #[test]
    fn a_responder_that_is_not_under_load_never_issues_a_cookie() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (a_peer, b_peer) = (PeerId(1), PeerId(2));
        let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);

        let init = first_initiation(&mut a_ep, a_peer);
        let responded = b_ep.recv_from(derp(b_peer), init);
        let response = only_to_peer(&responded.to_peers, b_peer, "B's handshake response");
        assert_eq!(response.len(), 1, "exactly one reply");
        assert!(
            matches!(
                Message::try_from(response[0].as_ref()),
                Ok(Message::HandshakeResponse(_))
            ),
            "a responder that is not under load answers the first initiation directly"
        );
    }

    /// With no attribution (`Endpoint::recv`), cookie issuance is off even under load: there is no
    /// return path for a challenge, so demanding a mac2 nobody can obtain would only deny service
    /// to ourselves. The handshake must go through as it always did.
    #[test]
    fn without_attribution_an_under_load_responder_still_completes_the_handshake() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (a_peer, b_peer) = (PeerId(1), PeerId(2));
        let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);

        let init = first_initiation(&mut a_ep, a_peer);
        b_ep.recv(flood(&b_static.public));
        assert!(b_ep.state.load.under_load(Instant::now()));

        let responded = b_ep.recv(init);
        assert!(responded.cookie_replies.is_empty());
        let response = only_to_peer(&responded.to_peers, b_peer, "B's handshake response");
        assert!(
            matches!(
                Message::try_from(response[0].as_ref()),
                Ok(Message::HandshakeResponse(_))
            ),
            "an unattributed batch must be handled exactly as before this existed"
        );
    }

    /// The under-load signal itself: a burst trips it at the threshold, it lapses a window later,
    /// and it ends soon after a flood of any length. Handshakes that the endpoint has the time for
    /// never trip it, however many arrive in total.
    #[test]
    fn under_load_trips_at_the_threshold_and_expires_after_the_window() {
        let now = Instant::now();

        let mut load = HandshakeLoad::default();
        for i in 1..UNDER_LOAD_INITIATIONS {
            assert!(!load.record(now), "{i} at once is not yet load");
        }
        assert!(load.record(now));
        assert!(load.under_load(now + UNDER_LOAD_WINDOW - Duration::from_millis(1)));
        assert!(!load.under_load(now + UNDER_LOAD_WINDOW));

        for _ in 0..100_000 {
            load.record(now);
        }
        assert!(!load.under_load(now + UNDER_LOAD_WINDOW), "after a flood");
        for i in 1..=UNDER_LOAD_INITIATIONS {
            let tripped = load.record(now + UNDER_LOAD_WINDOW * 2);
            assert_eq!(tripped, i == UNDER_LOAD_INITIATIONS, "{i} after a pause");
        }

        let mut steady = HandshakeLoad::default();
        for i in 1..=UNDER_LOAD_INITIATIONS * 10 {
            assert!(!steady.record(now + HANDSHAKE_MESSAGE_TIME * i), "{i}");
        }
        let mut fast = HandshakeLoad::default();
        let trips = |i| fast.record(now + HANDSHAKE_MESSAGE_TIME / 2 * i);
        assert!((1..=UNDER_LOAD_INITIATIONS * 2).any(trips), "twice as fast");
    }

    /// The load of `n` handshakes that take `each` and come `every`: when it first shows, and the
    /// time after the last one.
    fn load_of(n: u32, each: Duration, every: Duration) -> (Option<u32>, HandshakeLoad, Instant) {
        let mut load = HandshakeLoad::default();
        let mut now = Instant::now();
        let mut first = None;
        for i in 1..=n {
            load.record(now);
            load.record_time(now, each);
            if load.under_load(now) {
                first.get_or_insert(i);
            }
            now += every;
        }
        (first, load, now)
    }

    /// On a slow CPU the messages of a flood come in no faster than the endpoint processes them.
    /// That is load too, but a few slow handshakes, or one very long pause, are not.
    #[test]
    fn a_slow_cpu_gets_under_load_and_out_of_it() {
        let ms = Duration::from_millis;
        for each in [1, 3, 20, 60, 65, 100, 500].map(ms) {
            let (first, load, end) = load_of(1000, each, each);
            assert!(first.is_some_and(|i| i <= 130), "{each:?}: {first:?}");
            assert!(load.under_load(end), "{each:?}");
            assert!(!load.under_load(end + UNDER_LOAD_WINDOW), "{each:?}");
            // Nothing of the flood is left for the next handshakes.
            let mut load = load;
            let later = end + UNDER_LOAD_WINDOW;
            assert!(!load.record(later), "{each:?}");
            load.record_time(later, each);
            assert!(!load.under_load(later), "{each:?}");

            // Less than half of the time, for as long as it takes.
            let (first, ..) = load_of(1000, each, each * 2 + ms(1));
            assert_eq!(first, None, "{each:?}");
        }
        assert_eq!(load_of(10, ms(3), ms(0)).0, None, "a few at once");
        assert_eq!(load_of(1, ms(60_000), ms(0)).0, None, "one pause");
        // The rest of the batch comes with the same time of arrival as the message with the pause.
        let (_, mut load, now) = load_of(1, ms(60_000), ms(0));
        for i in 1..=10 {
            assert!(!load.record(now), "{i} after the pause");
            load.record_time(now, ms(3));
            assert!(!load.under_load(now), "{i} after the pause");
        }
        // The endpoint is idle for a while after each of them.
        for each in [65, 100, 500].map(ms) {
            assert_eq!(load_of(1000, each, each + ms(40)).0, None, "{each:?}");
        }
        // A fast CPU: the time that a handshake takes changes nothing.
        let fast = Duration::from_micros(300);
        assert_eq!(load_of(200, fast, ms(0)).0, Some(UNDER_LOAD_INITIATIONS));
        assert_eq!(load_of(5000, fast, ms(1)).0, None);
    }

    /// The endpoint takes the time of each handshake into account: also one that it cannot decrypt.
    #[test]
    fn the_time_of_each_handshake_counts_as_load() {
        let b_static = NodeKeyPair::new();
        let (_, mut b_ep) = peered_endpoints(&NodeKeyPair::new(), &b_static, PeerId(1), PeerId(2));
        b_ep.state.handshake_time = Duration::from_millis(3);
        let flood = flood(&b_static.public);
        let mut now = Instant::now();
        let tripped = flood.into_iter().position(|packet| {
            b_ep.recv_from_at(None, [packet], now);
            now += Duration::from_millis(3);
            b_ep.state.load.under_load(now)
        });
        assert!(tripped.is_some_and(|i| i < 60), "{tripped:?}");
    }

    /// Initiations with a wrong `mac1` cost no key exchange. However many arrive, they do not put the
    /// endpoint under load, and a peer's first initiation is still answered at once.
    #[test]
    fn a_wrong_mac1_is_no_load() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (a_peer, b_peer) = (PeerId(1), PeerId(2));
        let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);
        let junk = (0..UNDER_LOAD_INITIATIONS * 20).map(junk_initiation);
        assert!(b_ep.recv_from(derp(b_peer), junk).to_peers.is_empty());
        assert!(!b_ep.state.load.under_load(Instant::now()));

        let answer = b_ep.recv_from(derp(b_peer), first_initiation(&mut a_ep, a_peer));
        let answer = only_to_peer(&answer.to_peers, b_peer, "B's handshake response");
        assert_eq!(a_ep.recv(answer).sessions_established, [a_peer]);
    }

    /// Regression test for issue #20: WireGuard *simultaneous initiation*.
    ///
    /// Both peers initiate a handshake before either has seen the other's initiation. With the old
    /// single-slot `Handshake`, each peer's `respond()` clobbered its own in-flight `Initiated`
    /// state, so its later `finish()` failed ("handshake failed to complete") and every transport
    /// packet thereafter hit "session not found" — a permanent wedge. The two-slot `Handshake`
    /// retains BOTH roles (initiator + responder) simultaneously; both handshakes complete and the
    /// keypair transitions converge them (the responder keypair waiting in `next` becomes
    /// `previous` when the initiator keypair is installed, wireguard-go `noise-protocol.go:929-938`). This drives two real `Endpoint`s through that race
    /// and asserts: (a) data flows BOTH ways afterwards, (b) no wedge, and (c) no session ids leak
    /// (the id map returns to its baseline after both peers are torn down).
    #[test]
    fn simultaneous_initiation_converges_without_wedge() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let psk = rand::random::<crate::config::Psk>();
        let (mut a_ep, mut b_ep) = (
            Endpoint::new(a_static.clone()),
            Endpoint::new(b_static.clone()),
        );
        let (a_peer, b_peer) = (PeerId(1), PeerId(1));

        a_ep.upsert_peer(
            a_peer,
            PeerConfig {
                key: b_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        b_ep.upsert_peer(
            b_peer,
            PeerConfig {
                key: a_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );

        // Baseline: no sessions allocated on either endpoint before any handshake.
        assert_eq!(a_ep.session_id_count(), 0);
        assert_eq!(b_ep.session_id_count(), 0);

        // (1) BOTH peers send first — each produces its own initiation while still ignorant of the
        // other's. Each endpoint now holds an in-flight initiator (and one allocated session id).
        let init_a = a_ep.send(HashMap::from([(
            a_peer,
            vec![PacketMut::from(&b"a-first"[..])],
        )]));
        let init_a = only_to_peer(&init_a.to_peers, a_peer, "A's handshake init");
        let init_b = b_ep.send(HashMap::from([(
            b_peer,
            vec![PacketMut::from(&b"b-first"[..])],
        )]));
        let init_b = only_to_peer(&init_b.to_peers, b_peer, "B's handshake init");
        assert_eq!(a_ep.session_id_count(), 1, "A allocated its initiator id");
        assert_eq!(b_ep.session_id_count(), 1, "B allocated its initiator id");

        // (2) Each initiation is delivered to the OPPOSITE endpoint. Each peer responds to the
        // peer's msg1 (the interop-mandatory behavior) WITHOUT discarding its own in-flight
        // initiation: it now holds both roles, and a second (responder) session id.
        let resp_to_a = b_ep.recv(init_a);
        assert!(resp_to_a.to_local.is_empty(), "no payload delivered yet");
        let resp_to_a = only_to_peer(&resp_to_a.to_peers, b_peer, "B's response to A");
        let resp_to_b = a_ep.recv(init_b);
        assert!(resp_to_b.to_local.is_empty(), "no payload delivered yet");
        let resp_to_b = only_to_peer(&resp_to_b.to_peers, a_peer, "A's response to B");
        assert_eq!(
            a_ep.session_id_count(),
            2,
            "A holds both an initiator and a responder session id"
        );
        assert_eq!(
            b_ep.session_id_count(),
            2,
            "B holds both an initiator and a responder session id"
        );

        // (3) Each peer receives the response to ITS OWN initiation. Under the old code this
        // `finish()` would fail (the initiation was clobbered by step 2); here it completes,
        // activates the initiator session, and flushes the queued first-packet to confirm.
        let data_from_a = a_ep.recv(resp_to_a);
        let data_from_a = only_to_peer(&data_from_a.to_peers, a_peer, "A's first transport packet");
        let data_from_b = b_ep.recv(resp_to_b);
        let data_from_b = only_to_peer(&data_from_b.to_peers, b_peer, "B's first transport packet");

        // (4) The confirming transport packets cross. Each side decrypts the peer's first packet,
        // delivering the primed payload locally — proving the session converged (no wedge).
        let delivered_to_b = b_ep.recv(data_from_a);
        assert_eq!(
            delivered_to_b.to_local.get(&b_peer).map(|p| p.as_slice()),
            Some([pad16(b"a-first")].as_slice()),
            "A's primed payload must reach B (no 'session not found' wedge)"
        );
        let delivered_to_a = a_ep.recv(data_from_b);
        assert_eq!(
            delivered_to_a.to_local.get(&a_peer).map(|p| p.as_slice()),
            Some([pad16(b"b-first")].as_slice()),
            "B's primed payload must reach A (no 'session not found' wedge)"
        );

        // (5) The tunnel is fully bidirectional on fresh data, not just the handshake-priming
        // packets: send new data each way and confirm it decrypts on the other end.
        let a_payload = b"a->b-after-converge";
        let to_b = a_ep.send(HashMap::from([(
            a_peer,
            vec![PacketMut::from(&a_payload[..])],
        )]));
        let to_b = only_to_peer(&to_b.to_peers, a_peer, "A's post-converge data");
        let got_b = b_ep.recv(to_b);
        assert_eq!(
            got_b.to_local.get(&b_peer).map(|p| p.as_slice()),
            Some([pad16(a_payload)].as_slice()),
            "fresh A->B data must flow on the converged session"
        );

        let b_payload = b"b->a-after-converge";
        let to_a = b_ep.send(HashMap::from([(
            b_peer,
            vec![PacketMut::from(&b_payload[..])],
        )]));
        let to_a = only_to_peer(&to_a.to_peers, b_peer, "B's post-converge data");
        let got_a = a_ep.recv(to_a);
        assert_eq!(
            got_a.to_local.get(&a_peer).map(|p| p.as_slice()),
            Some([pad16(b_payload)].as_slice()),
            "fresh B->A data must flow on the converged session"
        );

        // (6) No leaked session ids: tearing each peer down must free everything it holds (`current`
        // and the responder keypair the initiator install moved to `previous`). A leak or a
        // double-free (the id map `remove_session` unwraps) would surface right here.
        a_ep.assert_slot_index_invariant();
        b_ep.assert_slot_index_invariant();
        assert!(a_ep.remove_peer(a_peer), "A's peer should exist");
        assert!(b_ep.remove_peer(b_peer), "B's peer should exist");
        assert_eq!(
            a_ep.session_id_count(),
            0,
            "A must free every session id on teardown — no leak"
        );
        assert_eq!(
            b_ep.session_id_count(),
            0,
            "B must free every session id on teardown — no leak"
        );
    }

    /// Build a raw, MAC'd [`HandshakeInitiation`] as if sent by `from` to `to`, using `session_id`
    /// as the sender's receive id and `timestamp` as the (replay-guarding) handshake timestamp.
    /// Returns a synthetic-peer [`Handshake`] in the initiator role (so it can later `finish()` the
    /// responder's reply and converge) alongside the wire packet to feed into the responder's
    /// `recv`. Each call uses a *fresh random ephemeral* (it's a distinct handshake), so two calls
    /// produce two genuinely different initiations.
    fn build_initiation(
        from: &NodeKeyPair,
        to: &NodeKeyPair,
        session_id: SessionId,
        timestamp: TAI64N,
    ) -> (Handshake, PacketMut) {
        let (sent, mut pkt) = initiate_handshake(
            from.private.clone(),
            to.public,
            session_id,
            timestamp,
            false,
        )
        .unwrap();
        // The initiation's mac1 must verify against the *recipient's* key (responder); the returned
        // mac1 is what an initiator keeps to authenticate a cookie reply.
        let mac1 = MACSender::new(&to.public).write_macs(pkt.as_mut());
        let mut handshake = Handshake::none();
        handshake.set_initiated(sent, mac1);
        (handshake, pkt)
    }

    /// Two TAI64N timestamps with a guaranteed strict ordering (`earlier < later`), built from fixed
    /// offsets past the Unix epoch so the ordering is independent of the wall clock — the second
    /// initiation must out-rank the first to pass the responder's replay guard deterministically.
    fn ordered_timestamps() -> (TAI64N, TAI64N) {
        use std::time::{Duration, UNIX_EPOCH};
        let earlier = TAI64N::from(UNIX_EPOCH + Duration::from_secs(1_000_000));
        let later = TAI64N::from(UNIX_EPOCH + Duration::from_secs(1_000_100));
        assert!(later > earlier, "fixed timestamps must be strictly ordered");
        (earlier, later)
    }

    /// Regression test for issue #20 (displaced-responder id free path — reviewer R2).
    ///
    /// When a responder already holds a keypair waiting in `next` and a *fresh* initiation arrives
    /// from the same peer (newer timestamp, so it passes the replay guard),
    /// `Keypairs::install_responder` retires the old `next` and frees its id (wireguard-go
    /// `noise-protocol.go:939-944`). A leaked id would show in the count; freeing the wrong id (or
    /// a double free) would panic in `remove_session`'s `unwrap`.
    ///
    /// `A` is the responder. A synthetic peer `C` sends two initiations. We assert:
    /// (a) the old responder recv-id is freed — A's `session_id_count` is UNCHANGED across the
    ///     replacement (one id in, one id out), proving no leak and no accumulation;
    /// (b) NO panic — the displaced id was the right one and was still present (no double-free);
    /// (c) A still converges afterward — C finishes A's reply to the *second* initiation, sends a
    ///     confirming transport packet, and A delivers C's payload locally.
    ///
    /// Deterministic: pure message passing plus fixed-offset timestamps (no real sleeps, no
    /// wall-clock-dependent ordering).
    #[test]
    fn fresh_initiation_frees_displaced_responder_id() {
        let (a_static, c_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let psk = rand::random::<crate::config::Psk>();
        let mut a_ep = Endpoint::new(a_static.clone());
        let a_peer = PeerId(1);

        // A knows C as a peer (so A will respond to C's initiations rather than dropping them).
        a_ep.upsert_peer(
            a_peer,
            PeerConfig {
                key: c_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        assert_eq!(a_ep.session_id_count(), 0, "no ids before any handshake");

        let (t_first, t_second) = ordered_timestamps();

        // (1) C's FIRST initiation. A responds and installs the keypair in `next`, allocating
        // exactly one receive id. Nothing is displaced on the first response.
        let (_c_first, init_first) =
            build_initiation(&c_static, &a_static, SessionId::from(0x1111), t_first);
        let resp_first = a_ep.recv([init_first]);
        assert!(
            resp_first.to_local.is_empty(),
            "a bare initiation delivers no local payload"
        );
        only_to_peer(
            &resp_first.to_peers,
            a_peer,
            "A's response to C's first init",
        );
        assert_eq!(
            a_ep.session_id_count(),
            1,
            "A allocated one responder receive id for the first initiation"
        );

        // (2) C's SECOND, fresh initiation (new ephemeral, strictly-newer timestamp → passes the
        // replay guard). A's responder install retires the old `next` and frees its id. If this path were buggy (freed the wrong id, or the
        // id was already gone) the IdMap unwrap would PANIC here — reaching the assert proves it did
        // not (assertion b).
        let (mut c_second, init_second) =
            build_initiation(&c_static, &a_static, SessionId::from(0x2222), t_second);
        // It reaches A a `REKEY_TIMEOUT` later, clear of A's per-peer initiation rate.
        let resp_second = a_ep.recv_from_at(None, [init_second], Instant::now() + REKEY_TIMEOUT);
        let resp_second = only_to_peer(
            &resp_second.to_peers,
            a_peer,
            "A's response to C's second init",
        );

        // (a) The displaced id was freed: the count is UNCHANGED across the replacement (one fresh
        // id allocated, one stale id removed) — no leak, no accumulation.
        assert_eq!(
            a_ep.session_id_count(),
            1,
            "displacing the waiting `next` must free the old id (count unchanged, not 2)"
        );

        // (c) A still converges on the SECOND handshake: C finishes A's reply, sends a confirming
        // transport packet under the new keys, and A confirms its (replacement) responder session
        // and delivers C's payload locally — the tunnel works after the displacement.
        let response_ref =
            crate::handshake::tests::as_resp(resp_second.first().expect("a response packet"));
        let c_mac_recv = crate::macs::MACReceiver::new(&c_static.public);
        let c_session = c_second
            .finish(response_ref, &psk, &c_mac_recv, false, Clocks::now())
            .expect("C finishes A's reply to the second initiation");

        let payload = b"c-confirms-after-displacement";
        let mut confirm = vec![PacketMut::from(&payload[..])];
        c_session.send.encrypt(confirm.iter_mut(), 0);
        let delivered = a_ep.recv(confirm);
        assert_eq!(
            delivered.to_local.get(&a_peer).map(|p| p.as_slice()),
            Some([pad16(payload)].as_slice()),
            "A must converge on the replacement responder session and deliver C's payload"
        );

        // Teardown frees the converged id — back to baseline, no residual leak.
        assert!(a_ep.remove_peer(a_peer), "A's peer should exist");
        assert_eq!(
            a_ep.session_id_count(),
            0,
            "every id is freed on teardown — no leak from the displacement path"
        );
    }

    /// Count the handshake-initiation packets in a per-peer emission map (a fired retransmit or a
    /// fresh initiation both emit exactly one msg1 to the peer).
    fn count_initiations(map: &HashMap<PeerId, Vec<PacketMut>>, peer: PeerId) -> usize {
        map.get(&peer)
            .map(|pkts| {
                pkts.iter()
                    .filter(|p| {
                        matches!(
                            Message::try_from(p.as_ref()),
                            Ok(Message::HandshakeInitiation(_))
                        )
                    })
                    .count()
            })
            .unwrap_or(0)
    }

    /// wireguard-go a8c4fbf2 sends 20 initiations in all before giving up
    /// (`device/timers.go:87-115`). The next outbound packet starts a fresh handshake.
    ///
    /// A is the initiator; its peer B never answers (no `recv` is fed back). We `send` once to kick
    /// off the first initiation, then fire `HandshakeTimeout` past the cap and assert: (i) once at
    /// the cap a fired timeout emits NO further initiation (give-up), (ii) the give-up freed the
    /// in-flight id (no leak / no accumulation), and (iii) a subsequent `send` re-triggers exactly
    /// one fresh initiation. Deterministic: pure event dispatch, no real sleeps.
    #[test]
    fn handshake_retransmit_gives_up_after_max_attempts_then_retriggers() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let mut a_ep = Endpoint::new(a_static);
        let b_peer = PeerId(1);
        a_ep.upsert_peer(
            b_peer,
            PeerConfig {
                key: b_static.public,
                psk: rand::random(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );

        // Kick off the first handshake by sending an outbound packet (no live session → initiation).
        let first = a_ep.send([(b_peer, vec![PacketMut::new(32)])]);
        let mut total_initiations = count_initiations(&first.to_peers, b_peer);
        assert_eq!(
            total_initiations, 1,
            "the first outbound packet triggers exactly one handshake initiation"
        );
        assert_eq!(a_ep.session_id_count(), 1, "one in-flight handshake id");

        // Fire HandshakeTimeout well past the cap. Each fire below the cap re-initiates (one new
        // msg1); once attempts reach the cap the give-up fires and NO further initiation is emitted.
        // Sum every initiation so the EXACT give-up count is pinned (catches an off-by-one in either
        // direction — a regression that gave up too early or too late would change this total).
        let mut now = Instant::now();
        for _ in 0..(MAX_TIMER_HANDSHAKES + 5) {
            now += REKEY_TIMEOUT * 2; // well past the (jittered) timeout window
            total_initiations += count_initiations(&a_ep.dispatch_events(now).to_peers, b_peer);
        }
        assert_eq!(
            total_initiations, 20,
            "one initial send and 19 retries, then give-up"
        );
        assert_eq!(
            a_ep.session_id_count(),
            0,
            "give-up frees the in-flight handshake id (no leak / no accumulation)"
        );

        // A subsequent outbound packet re-triggers exactly one fresh handshake (the counter reset).
        let again = a_ep.send([(b_peer, vec![PacketMut::new(32)])]);
        assert_eq!(
            count_initiations(&again.to_peers, b_peer),
            1,
            "a new outbound packet after give-up re-triggers exactly one fresh initiation"
        );
        assert_eq!(
            a_ep.session_id_count(),
            1,
            "exactly one fresh in-flight id after re-trigger"
        );
    }

    /// Giving up on a rekey while the keypair is still live frees the abandoned initiation's id
    /// and keeps the keypair (wireguard-go `expiredRetransmitHandshake` flushes staged packets but
    /// leaves the keypairs to the `zeroKeyMaterial` timer, `device/timers.go:87-116`). A's id
    /// count returns to the post-handshake baseline: the keypair's receive id, nothing leaked.
    #[test]
    fn giveup_on_rekey_of_live_session_frees_the_rekey_id_and_keeps_the_keypair() {
        let (mut a_ep, _b_ep, a_peer, _b_peer) = establish_session(None, b"hello");
        let baseline = a_ep.session_id_count();
        assert_eq!(
            baseline, 1,
            "A holds exactly its established keypair's recv id"
        );

        // Start a rekey while the keypair is live, as `keep_key_fresh_receiving` does. This
        // allocates the rekey's id.
        let peer = a_ep.peers.get_mut(&a_peer).expect("A's peer");
        peer.start_handshake(&mut a_ep.state, &mut EventResult::default());
        assert_eq!(
            a_ep.session_id_count(),
            baseline + 1,
            "rekey-while-active allocates a second (handshake) id atop the live keypair"
        );

        // B is unreachable: drive the rekey's HandshakeTimeout past the cap so it gives up.
        let mut now = Instant::now();
        for _ in 0..(MAX_TIMER_HANDSHAKES + 5) {
            now += REKEY_TIMEOUT * 2;
            a_ep.dispatch_events(now);
        }

        // The abandoned rekey's id is freed; the live keypair (and its receive id) stays.
        assert_eq!(
            a_ep.session_id_count(),
            baseline,
            "give-up frees the rekey id and keeps the live keypair"
        );
        assert!(a_ep.peers[&a_peer].keypairs.has_current());
        a_ep.assert_slot_index_invariant();
    }

    /// Regression for the handshake-timestamp replay guard (`tsr-k5j`): an initiation whose TAI64N
    /// timestamp is **equal** to the last accepted one must be rejected as a replay, mirroring
    /// wireguard-go `consumeMessageInitiation` (`timestamp.After(lastTimestamp)`, strictly greater).
    ///
    /// The guard in `respond_to_handshake` used `<` (strict less-than), so an equal-timestamp msg1
    /// slipped through: A re-processed it, allocating a *fresh* receive id and emitting a *second*
    /// response. The fix is `<=` (reject equal). A correct peer re-stamps every retransmit (its
    /// local TAI64N clock is strictly increasing), so a byte-identical-timestamp initiation only
    /// arises from a captured-and-duplicated packet.
    ///
    /// `A` is the responder. Synthetic peer `C` sends two initiations carrying the **same**
    /// timestamp (distinct ephemerals/session-ids — a genuine byte-replay re-sends identical bytes,
    /// but using a fresh ephemeral here is strictly *more* permissive and still must be rejected on
    /// the timestamp alone). We assert the second produces **no response packet** and allocates **no
    /// new id** — proving the equal-timestamp initiation was dropped before `respond()`.
    ///
    /// Deterministic: pure message passing plus a single fixed-offset timestamp (no real sleeps).
    #[test]
    fn equal_timestamp_initiation_is_rejected_as_replay() {
        let (a_static, c_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let psk = rand::random::<crate::config::Psk>();
        let mut a_ep = Endpoint::new(a_static.clone());
        let a_peer = PeerId(1);

        a_ep.upsert_peer(
            a_peer,
            PeerConfig {
                key: c_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );

        // Both initiations carry the SAME timestamp — only the first may be accepted.
        let (t_replay, _t_unused) = ordered_timestamps();

        // (1) C's first initiation. A accepts it, allocates one responder receive id, and responds.
        let (_c_first, init_first) =
            build_initiation(&c_static, &a_static, SessionId::from(0x1111), t_replay);
        let resp_first = a_ep.recv([init_first]);
        only_to_peer(
            &resp_first.to_peers,
            a_peer,
            "A's response to C's first init",
        );
        assert_eq!(
            a_ep.session_id_count(),
            1,
            "A allocated one responder receive id for the first initiation"
        );

        // (2) C's second initiation with the SAME timestamp. The replay guard (`<=`) must drop it
        // BEFORE `respond()`: no response packet, and the id count is unchanged (no fresh id). Under
        // the old `<` guard this re-processed the initiation — emitting a second response and
        // allocating/displacing an id.
        let (_c_second, init_second) =
            build_initiation(&c_static, &a_static, SessionId::from(0x2222), t_replay);
        let resp_second = a_ep.recv([init_second]);
        assert!(
            resp_second.to_peers.is_empty(),
            "an equal-timestamp initiation is a replay and must produce no response"
        );
        assert!(
            resp_second.to_local.is_empty(),
            "a replayed initiation delivers no local payload"
        );
        assert_eq!(
            a_ep.session_id_count(),
            1,
            "a replayed initiation must not allocate a new receive id (still exactly one)"
        );
    }

    /// Regression test for issue #20 (asymmetric convergence / orphaned-responder path — reviewer
    /// R1).
    ///
    /// A simultaneous initiation can resolve *asymmetrically*: one peer's INITIATOR side completes
    /// and carries the live session, while that same peer's RESPONDER keypair (derived because it
    /// still had to answer the other peer's msg1) never receives a confirming transport packet —
    /// the peer's own initiator keypair won the race instead. Installing the initiator keypair
    /// moves that responder keypair from `next` to `previous` (wireguard-go
    /// `noise-protocol.go:929-938`), where it can still receive but is never promoted. This test reproduces exactly that, deterministically, by driving the simultaneous
    /// race and then *withholding* A's handshake response to B (so B's initiator never finishes and
    /// A's responder session is never confirmed). We assert:
    /// (a) the tunnel still works — data flows BOTH ways on the converged (A-initiator ↔
    ///     B-responder) pair, i.e. no wedge despite A's orphaned responder;
    /// (b) the orphan is BOUNDED — A holds exactly two ids (`current` + the orphan in `previous`)
    ///     and that count does NOT grow as more data flows (three slots, and each transition
    ///     retires what it displaces);
    /// (c) on teardown A's `session_id_count` returns to baseline — `Keypairs::clear` retires
    ///     every slot, so the orphan is not a leak.
    ///
    /// Deterministic: pure message passing, no timers dispatched, no real sleeps.
    #[test]
    fn asymmetric_simultaneous_initiation_orphans_responder_without_wedge() {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let psk = rand::random::<crate::config::Psk>();
        let (mut a_ep, mut b_ep) = (
            Endpoint::new(a_static.clone()),
            Endpoint::new(b_static.clone()),
        );
        let (a_peer, b_peer) = (PeerId(1), PeerId(1));

        a_ep.upsert_peer(
            a_peer,
            PeerConfig {
                key: b_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        b_ep.upsert_peer(
            b_peer,
            PeerConfig {
                key: a_static.public,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );

        // (1) Simultaneous initiation: both peers send before seeing the other's msg1.
        let init_a = a_ep.send(HashMap::from([(
            a_peer,
            vec![PacketMut::from(&b"a-first"[..])],
        )]));
        let init_a = only_to_peer(&init_a.to_peers, a_peer, "A's handshake init");
        let init_b = b_ep.send(HashMap::from([(
            b_peer,
            vec![PacketMut::from(&b"b-first"[..])],
        )]));
        let init_b = only_to_peer(&init_b.to_peers, b_peer, "B's handshake init");

        // (2) Each delivers its initiation to the other. Both now hold BOTH roles (initiator +
        // responder) and two ids each. We keep B's response to A but DROP A's response to B.
        let resp_to_a = b_ep.recv(init_a);
        let resp_to_a = only_to_peer(&resp_to_a.to_peers, b_peer, "B's response to A");
        let resp_to_b = a_ep.recv(init_b);
        only_to_peer(&resp_to_b.to_peers, a_peer, "A's response to B");
        // ^ Deliberately NOT delivered to B: this is what orphans A's responder session.
        assert_eq!(
            a_ep.session_id_count(),
            2,
            "A holds an initiator id and a (soon-to-be-orphaned) responder id"
        );

        // (3) Only A's initiator completes (A receives B's response). A activates its initiator
        // keypair and flushes its primed first packet. A's responder keypair moves to `previous` —
        // it is now the orphan, since B will never confirm it.
        let data_from_a = a_ep.recv(resp_to_a);
        let data_from_a = only_to_peer(&data_from_a.to_peers, a_peer, "A's first transport packet");

        // (4) B confirms its RESPONDER session with A's first transport packet → the (A-initiator ↔
        // B-responder) session converges and A's primed payload reaches B.
        let delivered_to_b = b_ep.recv(data_from_a);
        assert_eq!(
            delivered_to_b.to_local.get(&b_peer).map(|p| p.as_slice()),
            Some([pad16(b"a-first")].as_slice()),
            "A's primed payload must reach B on the converged session"
        );

        // (a) The tunnel works BOTH ways on the converged pair, despite A's orphaned responder.
        let a_payload = b"a->b-live";
        let to_b = a_ep.send(HashMap::from([(
            a_peer,
            vec![PacketMut::from(&a_payload[..])],
        )]));
        let to_b = only_to_peer(&to_b.to_peers, a_peer, "A->B live data");
        assert_eq!(
            b_ep.recv(to_b).to_local.get(&b_peer).map(|p| p.as_slice()),
            Some([pad16(a_payload)].as_slice()),
            "fresh A->B data must flow even though A holds an orphaned responder session"
        );
        let b_payload = b"b->a-live";
        let to_a = b_ep.send(HashMap::from([(
            b_peer,
            vec![PacketMut::from(&b_payload[..])],
        )]));
        let to_a = only_to_peer(&to_a.to_peers, b_peer, "B->A live data");
        assert_eq!(
            a_ep.recv(to_a).to_local.get(&a_peer).map(|p| p.as_slice()),
            Some([pad16(b_payload)].as_slice()),
            "fresh B->A data must flow on the converged session (no wedge)"
        );

        // (b) The orphan is BOUNDED: A still holds exactly two ids (one live recv + one orphaned
        // responder) — and crucially it did NOT grow while real data flowed above. A single
        // `Option` responder slot means an orphan can only ever be replaced, never accumulated.
        assert_eq!(
            a_ep.session_id_count(),
            2,
            "A's orphaned responder id must be bounded (one live + one orphan), not accumulating"
        );

        // (c) Teardown reclaims everything, including the orphaned responder id — no leak. (A
        // double-free of the orphan would panic in the id map's `remove_session` unwrap right here.)
        assert!(a_ep.remove_peer(a_peer), "A's peer should exist");
        assert_eq!(
            a_ep.session_id_count(),
            0,
            "teardown must reclaim A's orphaned responder id — back to baseline, no leak"
        );
        // B, whose own initiator is still in flight (its response was dropped), likewise reclaims
        // both its converged responder id and its in-flight initiator id on teardown.
        assert!(b_ep.remove_peer(b_peer), "B's peer should exist");
        assert_eq!(
            b_ep.session_id_count(),
            0,
            "teardown must reclaim B's live and in-flight ids — no leak"
        );
    }

    /// Peered endpoints with each side's hybrid setting applied through `upsert_peer`.
    fn hybrid_endpoints(a_hybrid: bool, b_hybrid: bool) -> (Endpoint, Endpoint, PeerId, PeerId) {
        let (a_static, b_static) = (NodeKeyPair::new(), NodeKeyPair::new());
        let (a_peer, b_peer) = (PeerId(1), PeerId(2));
        let (mut a_ep, mut b_ep) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);
        set_hybrid(&mut a_ep, a_peer, a_hybrid);
        set_hybrid(&mut b_ep, b_peer, b_hybrid);
        (a_ep, b_ep, a_peer, b_peer)
    }

    fn set_hybrid(ep: &mut Endpoint, id: PeerId, hybrid: bool) {
        let old = &ep.peers[&id].config;
        let cfg = PeerConfig {
            key: old.key,
            psk: old.psk.clone(),
            persistent_keepalive_interval: None,
            hybrid,
        };
        ep.upsert_peer(id, cfg);
    }

    /// (length, retry bit) of each packet.
    fn wire(packets: &[PacketMut]) -> Vec<(usize, bool)> {
        packets
            .iter()
            .map(|p| (p.as_ref().len(), crate::messages::is_retry(p.as_ref())))
            .collect()
    }

    fn to(map: &mut HashMap<PeerId, Vec<PacketMut>>, peer: PeerId) -> Vec<PacketMut> {
        map.remove(&peer).unwrap_or_default()
    }

    /// Hybrid on both sides: 1348/1196-byte handshakes, and data flows both ways whichever side
    /// initiates.
    #[test]
    fn hybrid_endpoints_handshake_and_pass_data() {
        for b_initiates in [false, true] {
            let (a_ep, b_ep, a_peer, b_peer) = hybrid_endpoints(true, true);
            let (mut i_ep, mut r_ep, i_peer, r_peer) = if b_initiates {
                (b_ep, a_ep, b_peer, a_peer)
            } else {
                (a_ep, b_ep, a_peer, b_peer)
            };
            let init = send_test_data(&mut i_ep, i_peer, b"ping");
            assert_eq!(wire(&init), [(1348, false)]);
            let resp = to(&mut r_ep.recv(init).to_peers, r_peer);
            assert_eq!(wire(&resp), [(1196, false)]);
            let data = to(&mut i_ep.recv(resp).to_peers, i_peer);
            assert_eq!(to(&mut r_ep.recv(data).to_local, r_peer), [pad16(b"ping")]);
            let back = send_test_data(&mut r_ep, r_peer, b"pong");
            assert_eq!(to(&mut i_ep.recv(back).to_local, i_peer), [pad16(b"pong")]);
        }
    }

    /// Both sides initiate at once: each answers the other's hybrid initiation and both converge.
    #[test]
    fn hybrid_simultaneous_initiation_converges() {
        let (mut a_ep, mut b_ep, a_peer, b_peer) = hybrid_endpoints(true, true);
        let a_init = send_test_data(&mut a_ep, a_peer, b"from a");
        let b_init = send_test_data(&mut b_ep, b_peer, b"from b");
        let b_resp = to(&mut b_ep.recv(a_init).to_peers, b_peer);
        let a_resp = to(&mut a_ep.recv(b_init).to_peers, a_peer);
        assert_eq!(wire(&a_resp), [(1196, false)]);
        assert_eq!(wire(&b_resp), [(1196, false)]);
        let a_data = to(&mut a_ep.recv(b_resp).to_peers, a_peer);
        let b_data = to(&mut b_ep.recv(a_resp).to_peers, b_peer);
        assert_eq!(
            to(&mut b_ep.recv(a_data).to_local, b_peer),
            [pad16(b"from a")]
        );
        assert_eq!(
            to(&mut a_ep.recv(b_data).to_local, a_peer),
            [pad16(b"from b")]
        );
    }

    /// A hybrid/classic mismatch is dropped silently in both orientations: no response, no
    /// session, and the initiator keeps retrying in its own mode (no fallback).
    #[test]
    fn hybrid_mode_mismatch_is_dropped_without_fallback() {
        for a_hybrid in [true, false] {
            let (mut a_ep, mut b_ep, a_peer, b_peer) = hybrid_endpoints(a_hybrid, !a_hybrid);
            let len = if a_hybrid { 1348 } else { 148 };
            let init = send_test_data(&mut a_ep, a_peer, b"x");
            assert_eq!(wire(&init), [(len, false)]);
            let ids = b_ep.session_id_count();
            let out = b_ep.recv(init);
            assert!(out.to_peers.is_empty() && out.to_local.is_empty());
            assert_eq!(b_ep.session_id_count(), ids, "no id allocated");
            assert!(
                b_ep.peers[&b_peer].handshake.last_timestamp().is_none(),
                "replay state untouched"
            );

            let mut now = Instant::now();
            for _ in 0..3 {
                now += REKEY_TIMEOUT * 2;
                let retry = to(&mut a_ep.dispatch_events(now).to_peers, a_peer);
                assert_eq!(wire(&retry), [(len, a_hybrid)], "a_hybrid {a_hybrid}");
                assert!(b_ep.recv(retry).to_peers.is_empty());
            }
        }
    }

    /// The retry bit is set on retried hybrid initiations only and echoed on the response; a
    /// classic handshake never carries it.
    #[test]
    fn retry_bit_only_on_hybrid_retries() {
        for hybrid in [true, false] {
            let (mut a_ep, mut b_ep, a_peer, b_peer) = hybrid_endpoints(hybrid, hybrid);
            let (init_len, resp_len) = if hybrid { (1348, 1196) } else { (148, 92) };
            let first = send_test_data(&mut a_ep, a_peer, b"x");
            assert_eq!(wire(&first), [(init_len, false)]);
            // The first initiation is lost; the retransmit carries the bit, and so does the answer.
            let retry = to(
                &mut a_ep
                    .dispatch_events(Instant::now() + REKEY_TIMEOUT * 2)
                    .to_peers,
                a_peer,
            );
            assert_eq!(wire(&retry), [(init_len, hybrid)]);
            let resp = to(&mut b_ep.recv(retry).to_peers, b_peer);
            assert_eq!(wire(&resp), [(resp_len, hybrid)]);
            assert_eq!(a_ep.recv(resp).sessions_established, [a_peer]);
        }
    }

    /// Switching a peer's mode keeps its live session, drops a response to an initiation of the
    /// old kind, and uses the new kind from the next handshake.
    #[test]
    fn hybrid_switch_applies_at_the_next_handshake() {
        let (mut a_ep, mut b_ep, a_peer, b_peer) = hybrid_endpoints(true, true);
        let init = send_test_data(&mut a_ep, a_peer, b"up");
        let resp = to(&mut b_ep.recv(init).to_peers, b_peer);
        let data = to(&mut a_ep.recv(resp).to_peers, a_peer);
        assert_eq!(to(&mut b_ep.recv(data).to_local, b_peer), [pad16(b"up")]);

        // A starts a hybrid rekey, and B answers it.
        let mut out = EventResult::default();
        let Endpoint { state, peers } = &mut a_ep;
        peers
            .get_mut(&a_peer)
            .unwrap()
            .start_handshake(state, &mut out);
        let init = to(&mut out.to_peers, a_peer);
        assert_eq!(wire(&init), [(1348, false)]);
        // The rekey reaches B a `REKEY_TIMEOUT` after the first initiation, clear of its
        // per-peer initiation rate.
        let resp = to(
            &mut b_ep
                .recv_from_at(None, init, Instant::now() + REKEY_TIMEOUT)
                .to_peers,
            b_peer,
        );
        assert_eq!(wire(&resp), [(1196, false)]);

        // Both sides switch to classic before the response arrives: A drops it.
        set_hybrid(&mut a_ep, a_peer, false);
        set_hybrid(&mut b_ep, b_peer, false);
        assert!(a_ep.recv(resp).sessions_established.is_empty());

        // The live hybrid session still carries data.
        let data = send_test_data(&mut a_ep, a_peer, b"still up");
        assert_eq!(
            to(&mut b_ep.recv(data).to_local, b_peer),
            [pad16(b"still up")]
        );

        // A's next attempt is classic, and completes.
        let retry_at = Instant::now() + REKEY_TIMEOUT * 2;
        let retry = to(&mut a_ep.dispatch_events(retry_at).to_peers, a_peer);
        assert_eq!(wire(&retry), [(148, false)]);
        let resp = to(
            &mut b_ep.recv_from_at(None, retry, retry_at).to_peers,
            b_peer,
        );
        assert_eq!(wire(&resp), [(92, false)]);
        assert_eq!(a_ep.recv(resp).sessions_established, [a_peer]);
    }

    /// Under load a 1348-byte initiation gets a cookie reply bound to its mac1, and the
    /// retransmit carrying the matching mac2 is answered.
    #[test]
    fn hybrid_initiation_under_load_gets_a_cookie() {
        let (mut a_ep, mut b_ep, a_peer, b_peer) = hybrid_endpoints(true, true);
        let init = first_initiation(&mut a_ep, a_peer);
        let flood = flood(&b_ep.my_key().public);
        b_ep.recv_from(derp(b_peer), flood);
        let out = b_ep.recv_from(derp(b_peer), init);
        a_ep.recv([challenge(&out, derp(b_peer).unwrap())
            .expect("a cookie reply")
            .clone()]);
        let retry = to(
            &mut a_ep
                .dispatch_events(Instant::now() + REKEY_TIMEOUT * 2)
                .to_peers,
            a_peer,
        );
        assert_eq!(wire(&retry), [(1348, true)]);
        assert_ne!(retry[0].as_ref()[1332..], [0; 16], "mac2 from the cookie");
        let resp = to(&mut b_ep.recv_from(derp(b_peer), retry).to_peers, b_peer);
        assert_eq!(wire(&resp), [(1196, true)]);
        assert_eq!(a_ep.recv(resp).sessions_established, [a_peer]);
    }

    /// Port of wireguard-go `TestDuplicateHandshakeInitiation`: the same initiation delivered many
    /// times (Go hands it to 64 concurrent consumers, as when it arrives over DERP and direct UDP
    /// at once) is answered exactly once, and a later copy is dropped too. Like Go's loop, each
    /// round sends a fresh initiation (A's first send, then its retransmits, as no answer is
    /// delivered), which must still be answered once: the duplicates of the previous one must not
    /// block it. Go repeats 100 times to catch a data race; `recv` takes `&mut self`, so a few
    /// rounds cover the same sequence. Go also sleeps between rounds to clear its 20 ms
    /// per-peer initiation flood gate (`HandshakeInitationRate`); here each round reaches B a
    /// `REKEY_TIMEOUT` after the last on a controlled clock.
    #[test]
    fn duplicate_initiation_is_answered_once() {
        for hybrid in [false, true] {
            let (mut a_ep, mut b_ep, a_peer, b_peer) = hybrid_endpoints(hybrid, hybrid);
            let mut resp = Vec::new();
            let start = Instant::now();
            for round in 0..5 {
                let arrive = start + REKEY_TIMEOUT * round;
                let init = if round == 0 {
                    send_test_data(&mut a_ep, a_peer, b"x")
                } else {
                    // Fire A's retransmit timer at its own deadline: the timer is armed from the
                    // real clock, so a fixed offset from a reading taken earlier could miss it.
                    let at = a_ep
                        .next_event()
                        .expect("A's retransmit timer is armed")
                        .end();
                    to(&mut a_ep.dispatch_events(at).to_peers, a_peer)
                };
                assert_eq!(init.len(), 1, "hybrid {hybrid} round {round}");
                resp = to(
                    &mut b_ep
                        .recv_from_at(None, vec![init[0].clone(); 64], arrive)
                        .to_peers,
                    b_peer,
                );
                assert_eq!(
                    resp.len(),
                    1,
                    "hybrid {hybrid} round {round}: one response for 64 copies"
                );
                assert_eq!(
                    b_ep.session_id_count(),
                    1,
                    "hybrid {hybrid} round {round}: one responder id"
                );
                let late = b_ep.recv_from_at(None, init, arrive);
                assert!(late.to_peers.is_empty() && late.to_local.is_empty());
                assert_eq!(b_ep.session_id_count(), 1);
            }
            // The answer to the last initiation completes the handshake.
            assert_eq!(a_ep.recv(resp).sessions_established, [a_peer]);
        }
    }

    /// Issue #718: wireguard-go's `ConsumeMessageInitiation` drops an initiation that arrives 20 ms
    /// (`HandshakeInitationRate`) or sooner after the last one it accepted from the same peer,
    /// even a fresh one that passes the replay check, before it allocates a session. A dropped one
    /// does not move the window, and the limit is per peer. Classic and hybrid alike, on a
    /// controlled clock.
    #[test]
    fn initiation_within_20ms_of_the_last_accepted_is_dropped() {
        // wireguard-go's `HandshakeInitationRate`, written out so that the test does not follow
        // the constant under test.
        const GO_RATE: Duration = Duration::from_millis(20);
        for hybrid in [false, true] {
            let (mut a_ep, mut b_ep, a_peer, b_peer) = hybrid_endpoints(hybrid, hybrid);
            let t0 = Instant::now();

            let first = send_test_data(&mut a_ep, a_peer, b"x");
            let resp = to(&mut b_ep.recv_from_at(None, first, t0).to_peers, b_peer);
            assert_eq!(
                resp.len(),
                1,
                "hybrid {hybrid}: the first initiation is answered"
            );
            let responded = b_ep.peers[&b_peer].keypairs.recv_ids()[2];
            let timestamp = b_ep.peers[&b_peer].handshake.last_timestamp();

            // A fresh initiation: A's retransmit, with a newer timestamp.
            let at = a_ep
                .next_event()
                .expect("A's retransmit timer is armed")
                .end();
            let retry = to(&mut a_ep.dispatch_events(at).to_peers, a_peer);
            assert_eq!(retry.len(), 1);

            for after in [Duration::ZERO, GO_RATE / 2, GO_RATE] {
                let out = b_ep.recv_from_at(None, retry.clone(), t0 + after);
                assert!(
                    out.to_peers.is_empty()
                        && out.to_local.is_empty()
                        && out.sessions_established.is_empty(),
                    "hybrid {hybrid}: an initiation {after:?} after the last accepted one was \
                     answered"
                );
                assert_eq!(b_ep.session_id_count(), 1, "hybrid {hybrid}: ids changed");
                let peer = &b_ep.peers[&b_peer];
                assert_eq!(peer.keypairs.recv_ids()[2], responded);
                assert!(
                    peer.handshake.last_timestamp() == timestamp,
                    "hybrid {hybrid}: a dropped initiation moved the replay state"
                );
                assert_eq!(peer.last_initiation_consumption, Some(t0));
            }

            // Just past the window, measured from the last accepted initiation and not from the
            // dropped ones, the same initiation is answered, and its answer completes A's
            // handshake.
            let accepted_at = t0 + GO_RATE + Duration::from_nanos(1);
            let resp = to(
                &mut b_ep.recv_from_at(None, retry, accepted_at).to_peers,
                b_peer,
            );
            assert_eq!(resp.len(), 1, "hybrid {hybrid}: answered past the window");
            assert_eq!(b_ep.session_id_count(), 1, "the displaced id is freed");
            assert_eq!(
                b_ep.peers[&b_peer].last_initiation_consumption,
                Some(accepted_at)
            );
            assert_eq!(a_ep.recv(resp).sessions_established, [a_peer]);
        }

        // The limit is per peer: two peers' initiations at the same instant are both answered.
        let (b_static, a_static, c_static) =
            (NodeKeyPair::new(), NodeKeyPair::new(), NodeKeyPair::new());
        let mut b_ep = Endpoint::new(b_static.clone());
        for (id, key) in [(PeerId(1), &a_static), (PeerId(2), &c_static)] {
            b_ep.upsert_peer(
                id,
                PeerConfig {
                    key: key.public,
                    psk: rand::random::<crate::config::Psk>(),
                    persistent_keepalive_interval: None,
                    hybrid: false,
                },
            );
        }
        let (timestamp, _) = ordered_timestamps();
        let from_a = signed_initiation(&a_static, &b_static, 1.into(), timestamp);
        let from_c = signed_initiation(&c_static, &b_static, 2.into(), timestamp);
        let mut out = b_ep.recv_from_at(None, [from_a, from_c], Instant::now());
        assert_eq!(to(&mut out.to_peers, PeerId(1)).len(), 1);
        assert_eq!(to(&mut out.to_peers, PeerId(2)).len(), 1);
    }

    /// Port of wireguard-go `TestDuplicateHandshakeResponse` (tailscale/tailscale#21884): a
    /// duplicated response is accepted once, over five handshakes, and the second copy does not
    /// evict the keypair being retired, on which the responder keeps sending until it sees traffic
    /// on the new one.
    #[test]
    fn duplicate_response_is_accepted_once_and_keeps_the_retiring_session() {
        for hybrid in [false, true] {
            let (mut a_ep, mut b_ep, a_peer, b_peer) = hybrid_endpoints(hybrid, hybrid);
            // Each round's initiation reaches B a `REKEY_TIMEOUT` after the last, clear of its
            // per-peer initiation rate.
            let start = Instant::now();
            for round in 0..5 {
                let mut out = EventResult::default();
                let Endpoint { state, peers } = &mut a_ep;
                peers
                    .get_mut(&a_peer)
                    .unwrap()
                    .start_handshake(state, &mut out);
                let init = to(&mut out.to_peers, a_peer);
                let resp = to(
                    &mut b_ep
                        .recv_from_at(None, init, start + REKEY_TIMEOUT * round)
                        .to_peers,
                    b_peer,
                );
                assert_eq!(resp.len(), 1);
                // B has not seen traffic on the new keypair yet, so it still sends on the old one.
                let on_retiring =
                    (round > 0).then(|| send_test_data(&mut b_ep, b_peer, b"retiring"));

                let mut first = a_ep.recv(resp.clone());
                assert_eq!(first.sessions_established, [a_peer], "round {round}");
                let ids = a_ep.session_id_count();
                let dup = a_ep.recv(resp);
                assert!(
                    dup.sessions_established.is_empty() && dup.to_peers.is_empty(),
                    "hybrid {hybrid} round {round}: duplicate response accepted"
                );
                assert_eq!(a_ep.session_id_count(), ids, "round {round}: ids changed");

                if let Some(pkts) = on_retiring {
                    assert_eq!(
                        to(&mut a_ep.recv(pkts).to_local, a_peer),
                        [pad16(b"retiring")],
                        "hybrid {hybrid} round {round}: retiring keypair evicted"
                    );
                }
                b_ep.recv(to(&mut first.to_peers, a_peer));
                let data = send_test_data(&mut a_ep, a_peer, b"new");
                assert_eq!(to(&mut b_ep.recv(data).to_local, b_peer), [pad16(b"new")]);
            }
        }
    }

    /// Every span and event `tracing` emits on this thread while it is installed, as
    /// `"<level> <name or message> <field=value>..."` lines.
    #[derive(Clone, Default)]
    struct CaptureTrace(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    impl CaptureTrace {
        fn take(&self) -> Vec<String> {
            core::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    /// Renders an event's or span's fields, with the `message` field (if any) first.
    #[derive(Default)]
    struct RenderFields {
        message: String,
        fields: Vec<String>,
    }

    impl tracing::field::Visit for RenderFields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn core::fmt::Debug) {
            if field.name() == "message" {
                self.message = format!("{value:?}");
            } else {
                self.fields.push(format!("{}={value:?}", field.name()));
            }
        }
    }

    impl tracing::Subscriber for CaptureTrace {
        fn register_callsite(
            &self,
            _: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::always()
        }

        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
            Some(tracing::level_filters::LevelFilter::TRACE)
        }

        fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            let mut fields = RenderFields::default();
            span.record(&mut fields);
            let mut lines = self.0.lock().unwrap();
            lines.push(format!(
                "{} span {} {}",
                span.metadata().level(),
                span.metadata().name(),
                fields.fields.join(" ")
            ));
            tracing::span::Id::from_u64(lines.len() as u64)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut fields = RenderFields::default();
            event.record(&mut fields);
            self.0.lock().unwrap().push(format!(
                "{} {} {}",
                event.metadata().level(),
                fields.message,
                fields.fields.join(" ")
            ));
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// wireguard-go skips a received datagram shorter than `MinMessageSize` (32 bytes, a keepalive)
    /// before it reads the type field, without a log line, and goes on with the rest of the batch
    /// (`device/receive.go`). Go peers send one on purpose: under `NodeAttrNeverGSOEqualTail`
    /// (capability version 141) Linux ends an equal-length GSO batch with the 1-byte `0x07` of
    /// `net/batching`'s `neverGSOEqualTailSentinelPayload` (shape: `conn_linux_test.go`,
    /// `Test_linuxBatchingConn_coalesceMessages`, `wantLens` `{3, 3, 1}`).
    ///
    /// Before this was ported, such a datagram handed to the tunnel (magicsock already dropped one
    /// from an unknown UDP source) read as receiver id 0, went to the handshake bucket and logged
    /// `error!("message parsing failed")`; a 16-31 byte prefix of a real transport
    /// packet went on to the session lookup and logged `error!("decryption failed")`. Now every
    /// datagram shorter than 32 bytes, empty included, is dropped with no handshake work, no
    /// session lookup and no log line: where trace is compiled in, the only thing the tunnel emits
    /// is its "processing packets" trace with nothing to process. A valid datagram
    /// in the same batch is still delivered, and an authenticated 32-byte keepalive is still
    /// received.
    #[test]
    fn sub_min_message_size_datagrams_are_dropped_silently() {
        // wireguard-go's `MinMessageSize`, written out so that the test does not follow the
        // constant under test.
        const GO_MIN_MESSAGE_SIZE: usize = 32;
        // A release-style build with `tracing/release_max_level_*` compiles trace out; the log
        // assertions then expect nothing at all. Without the drop the old path logs an `ERROR`,
        // and that event is this test's signal for a removed drop: a build that compiles out
        // `ERROR` too (`tracing/max_level_off`) still runs the test but cannot catch that.
        let trace_compiled =
            tracing::level_filters::STATIC_MAX_LEVEL == tracing::level_filters::LevelFilter::TRACE;

        let (mut a, mut b, a_peer, b_peer) = establish_session(None, b"prime");
        // A real transport packet A sends, whose header carries B's live receiver id and a fresh
        // counter: its 16-31 byte prefixes are what reach B's session lookup without the drop.
        let real = send_test_data(&mut a, a_peer, b"0123456789abcdef");
        assert_eq!(real.len(), 1);
        let real = real[0].as_ref().to_vec();
        assert!(real.len() >= GO_MIN_MESSAGE_SIZE + 16);
        let live_id: [u8; 4] = real[4..8].try_into().unwrap();

        let mut runts: Vec<(String, Vec<u8>)> = vec![
            ("GSO sentinel [0x07]".into(), vec![0x07]),
            ("empty datagram".into(), vec![]),
        ];
        for len in 1..GO_MIN_MESSAGE_SIZE {
            runts.push((format!("{len}-byte transport prefix"), real[..len].to_vec()));
            // Type-byte fixtures, otherwise zero. Where it fits, B's live id sits in the field the
            // full message would read as its receiver id (bytes 4-8 of a cookie reply, 8-12 of a
            // handshake response); an initiation's bytes 4-8 are a sender id, and 0 and 7 are no
            // WireGuard type at all. From 4 bytes up, a handshake initiation and response also
            // come with the hybrid retry mark (`0x80` in byte 3, `messages::set_retry`).
            for (msg_type, id_at, retry) in [
                (0u8, 4, false),
                (1, 4, false),
                (2, 8, false),
                (3, 4, false),
                (7, 4, false),
                (1, 4, true),
                (2, 8, true),
            ] {
                if retry && len < 4 {
                    continue;
                }
                let mut runt = vec![0u8; len];
                runt[0] = msg_type;
                if retry {
                    runt[3] = 0x80;
                }
                if len >= id_at + 4 {
                    runt[id_at..id_at + 4].copy_from_slice(&live_id);
                }
                let mark = if retry { " retry-marked" } else { "" };
                runts.push((format!("{len}-byte{mark} type {msg_type}"), runt));
            }
        }
        assert_eq!(runts.len(), 2 + 31 * 6 + 28 * 2);

        // Checks what the tunnel logged for input that must be dropped silently.
        let assert_silent = |lines: Vec<String>, what: &str| {
            assert!(
                !lines
                    .iter()
                    .any(|l| l.starts_with("WARN") || l.starts_with("ERROR")),
                "{what} was not dropped silently: {lines:?}"
            );
            let expected: &[&str] = if trace_compiled {
                &["TRACE processing packets n=0"]
            } else {
                &[]
            };
            assert_eq!(
                lines, expected,
                "{what} was not dropped before the handshake bucket and the session lookup"
            );
        };

        // The handshake that set up the session counted once toward the load signal.
        let load_before = b.state.load.busy_until;
        let trace = CaptureTrace::default();
        // A second, inert dispatcher stays registered for the whole capture. With more than one
        // live dispatcher, tracing computes a callsite's interest from all of them, so a test on
        // another thread that registers one of the tunnel's callsites first (with no subscriber)
        // cannot cache `Interest::never` for it while this capture runs. The rebuild covers any
        // callsite cached before the capture was installed.
        let _inert = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        tracing::subscriber::with_default(trace.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            for (what, runt) in &runts {
                for from in [derp(b_peer), None] {
                    let out = b.recv_from(from, [PacketMut::from(runt.as_slice())]);
                    assert!(
                        out.to_local.is_empty()
                            && out.to_peers.is_empty()
                            && out.sessions_established.is_empty(),
                        "{what} (from {from:?}) produced output"
                    );
                    assert_silent(trace.take(), &format!("{what} (from {from:?})"));
                }
            }
            // The whole set in one batch, as a GSO-coalesced read delivers it.
            let out = b.recv_from(
                derp(b_peer),
                runts
                    .iter()
                    .map(|(_, runt)| PacketMut::from(runt.as_slice())),
            );
            assert!(
                out.to_local.is_empty()
                    && out.to_peers.is_empty()
                    && out.sessions_established.is_empty()
            );
            assert_silent(trace.take(), "the whole set in one batch");

            // A sentinel and other runts interleaved with valid packets in one batch: the drop
            // skips the short ones and keeps going, as Go's `continue` does.
            let first = send_test_data(&mut a, a_peer, b"first");
            let second = send_test_data(&mut a, a_peer, b"second");
            let mixed = [
                vec![PacketMut::from(&[0x07u8][..])],
                first,
                vec![PacketMut::from(&[][..]), PacketMut::from(&real[..31])],
                second,
                vec![PacketMut::from(&[0x07u8][..])],
            ]
            .concat();
            let mut out = b.recv_from(derp(b_peer), mixed);
            assert_eq!(
                out.to_local.remove(&b_peer),
                Some(vec![pad16(b"first"), pad16(b"second")]),
                "a valid datagram in the same batch as a sentinel must still be delivered"
            );
            let lines = trace.take();
            assert!(
                !lines
                    .iter()
                    .any(|l| l.starts_with("WARN") || l.starts_with("ERROR")),
                "{lines:?}"
            );

            // The boundary: a 32-byte datagram is a WireGuard message. A real keepalive (an empty
            // payload: header plus tag) is received and delivered as an empty packet.
            let keepalive = send_test_data(&mut a, a_peer, b"");
            assert_eq!(keepalive.len(), 1);
            assert_eq!(keepalive[0].len(), GO_MIN_MESSAGE_SIZE);
            assert_eq!(
                b.recv_from(derp(b_peer), keepalive)
                    .to_local
                    .remove(&b_peer),
                Some(vec![PacketMut::from(&[][..])]),
                "a 32-byte keepalive must be received"
            );
            trace.take();
        });
        assert_eq!(
            b.state.load.busy_until, load_before,
            "no datagram may count toward the handshake load signal"
        );

        // The session is untouched: the real packet, and later traffic, still arrive.
        assert_eq!(
            b.recv([PacketMut::from(real.as_slice())])
                .to_local
                .remove(&b_peer),
            Some(vec![pad16(b"0123456789abcdef")])
        );
        let more = send_test_data(&mut a, a_peer, b"after");
        assert_eq!(
            b.recv(more).to_local.remove(&b_peer),
            Some(vec![pad16(b"after")])
        );
    }

    /// A classic initiation from `from` with a mac1 valid for `to`: the wire packet alone, without
    /// the initiator state `build_initiation` keeps.
    fn signed_initiation(
        from: &NodeKeyPair,
        to: &NodeKeyPair,
        session_id: SessionId,
        timestamp: TAI64N,
    ) -> PacketMut {
        let (_, mut pkt) = initiate_handshake(
            from.private.clone(),
            to.public,
            session_id,
            timestamp,
            false,
        )
        .unwrap();
        MACSender::new(&to.public).write_macs(pkt.as_mut());
        pkt
    }

    /// Issue #717: what a remote sends is no reason for a warning or an error. wireguard-go drops
    /// each of these without a log line or with a verbose-only one (`device/receive.go`,
    /// `ConsumeMessageInitiation`, `ConsumeMessageResponse`), so here each is dropped at debug
    /// level or below, and the tunnel state it reaches is unchanged: no output, no receive id
    /// allocated or freed, no replay state or handshake consumed, and the real traffic that
    /// follows still completes the handshake and is delivered.
    #[test]
    fn rejected_remote_datagrams_stay_below_warn_and_leave_state_unchanged() {
        let (a_static, b_static, c_static) =
            (NodeKeyPair::new(), NodeKeyPair::new(), NodeKeyPair::new());
        let (a_peer, b_peer) = (PeerId(1), PeerId(2));
        let (mut a, mut b) = peered_endpoints(&a_static, &b_static, a_peer, b_peer);

        let trace = CaptureTrace::default();
        // See `sub_min_message_size_datagrams_are_dropped_silently` for why a second, inert
        // dispatcher stays registered and the interest cache is rebuilt.
        let _inert = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        tracing::subscriber::with_default(trace.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            let assert_quiet = |what: &str| {
                let lines = trace.take();
                assert!(
                    !lines
                        .iter()
                        .any(|l| l.starts_with("WARN") || l.starts_with("ERROR")),
                    "{what} was logged as a warning or error: {lines:?}"
                );
            };
            let assert_no_output = |out: &RecvResult, what: &str| {
                assert!(
                    out.to_local.is_empty()
                        && out.to_peers.is_empty()
                        && out.sessions_established.is_empty(),
                    "{what} produced output"
                );
            };

            // A's initiation, and B's response, which A has not seen yet.
            let init = first_initiation(&mut a, a_peer);
            let resp = to(&mut b.recv(init.clone()).to_peers, b_peer);
            assert_eq!(resp.len(), 1);
            trace.take();

            // A forged response to A's in-flight initiation: right receiver id and a valid mac1,
            // but a broken AEAD tag (classic response: the tag starts at byte 44).
            let mut forged_resp = resp[0].as_ref().to_vec();
            forged_resp[44] ^= 1;
            MACSender::new(&a_static.public).write_macs(&mut forged_resp);
            let a_ids = a.session_id_count();
            let out = a.recv([PacketMut::from(forged_resp.as_slice())]);
            assert_no_output(&out, "a forged handshake response");
            assert_quiet("a forged handshake response");
            assert_eq!(a.session_id_count(), a_ids);
            assert!(
                a.peers[&a_peer].handshake.is_active(),
                "a forged response must not consume the initiation in flight"
            );

            // The real response still completes the handshake, and the data confirms it at B.
            let mut out = a.recv(resp.clone());
            assert_eq!(out.sessions_established, [a_peer]);
            let data = to(&mut out.to_peers, a_peer);
            assert_eq!(
                b.recv(data).to_local.remove(&b_peer),
                Some(vec![pad16(b"hello")])
            );
            trace.take();

            let b_ids = b.session_id_count();
            let b_timestamp = b.peers[&b_peer].handshake.last_timestamp();

            // A replayed initiation.
            let out = b.recv(init.clone());
            assert_no_output(&out, "a replayed initiation");
            assert_quiet("a replayed initiation");

            // An initiation with a valid mac1 whose sealed static key does not open (the sealed
            // static starts at byte 40).
            let (earlier, _) = ordered_timestamps();
            let undecryptable =
                signed_initiation(&a_static, &b_static, SessionId::from(0x5151), earlier);
            let mut undecryptable = undecryptable.as_ref().to_vec();
            undecryptable[40] ^= 1;
            MACSender::new(&b_static.public).write_macs(&mut undecryptable);
            let out = b.recv([PacketMut::from(undecryptable.as_slice())]);
            assert_no_output(&out, "an initiation that does not decrypt");
            assert_quiet("an initiation that does not decrypt");

            // A valid initiation from a key B does not know.
            let stranger =
                signed_initiation(&c_static, &b_static, SessionId::from(0x5252), earlier);
            let out = b.recv([stranger]);
            assert_no_output(&out, "an initiation from an unknown key");
            assert_quiet("an initiation from an unknown key");

            // Datagrams that land in the receiver-id-0 bucket without being an initiation: a
            // response and a transport header addressed to id 0, and a message of unknown type.
            let mut resp_to_zero = resp[0].as_ref().to_vec();
            resp_to_zero[8..12].fill(0);
            let mut transport_to_zero = vec![0u8; 32];
            transport_to_zero[0] = 4;
            let mut unknown_type = vec![0u8; 148];
            unknown_type[0] = 9;
            for (what, junk) in [
                ("a response to receiver id 0", resp_to_zero),
                ("a transport packet to receiver id 0", transport_to_zero),
                ("a message of unknown type", unknown_type),
            ] {
                let out = b.recv([PacketMut::from(junk.as_slice())]);
                assert_no_output(&out, what);
                assert_quiet(what);
            }

            // A real transport packet from A, sent to an id B never allocated, and with its tag
            // broken. The forged copy carries the real packet's counter.
            let real = send_test_data(&mut a, a_peer, b"0123456789abcdef");
            assert_eq!(real.len(), 1);
            let real = real[0].as_ref().to_vec();
            let mut unknown_id = real.clone();
            let mut id = u32::from_le_bytes(real[4..8].try_into().unwrap());
            while b
                .state
                .ids
                .get_by_session_id(&SessionId::from(id))
                .is_some()
                || id == 0
            {
                id = id.wrapping_add(1);
            }
            unknown_id[4..8].copy_from_slice(&id.to_le_bytes());
            let mut forged = real.clone();
            *forged.last_mut().unwrap() ^= 1;
            for (what, junk) in [
                ("a transport packet for an unknown session", unknown_id),
                ("a transport packet that does not decrypt", forged),
            ] {
                let out = b.recv([PacketMut::from(junk.as_slice())]);
                assert_no_output(&out, what);
                assert_quiet(what);
            }

            assert_eq!(b.session_id_count(), b_ids, "a rejection changed B's ids");
            assert!(
                b.peers[&b_peer].handshake.last_timestamp() == b_timestamp,
                "a rejection changed B's replay state"
            );
            // The forged copy did not advance B's replay window: the real packet with the same
            // counter is still delivered.
            assert_eq!(
                b.recv([PacketMut::from(real.as_slice())])
                    .to_local
                    .remove(&b_peer),
                Some(vec![pad16(b"0123456789abcdef")])
            );
            trace.take();
        });
    }
}

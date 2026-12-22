//! Timer ownership: a timer callback runs only if its event is the arm its peer currently owns for
//! that timer kind, and running it gives up that ownership.
//!
//! `Scheduler::dispatch_with_ids` takes a whole due batch out before any callback runs, so these
//! tests take due events out the same way and run them one at a time through the dispatch gate,
//! with other endpoint operations in between, as an earlier callback in the batch could.

use super::*;

pub(super) const ID: PeerId = PeerId(7);
/// Far enough ahead that every timer armed so far is due.
const ALL_DUE: Duration = Duration::from_secs(60);
const INITIATION_LEN: usize = 148;
const KEEPALIVE_LEN: usize = 32;

// Test seams: take due events out as `dispatch_events` does, and run one through its gate.
type Due = (EventId<Event>, Event);

fn detach(ep: &mut Endpoint, now: Instant) -> Vec<Due> {
    ep.state.scheduler.dispatch_with_ids(now).collect()
}

/// Whether nothing but the end of the idle peer, minutes away, is armed.
fn quiet(ep: &mut Endpoint) -> bool {
    detach(ep, Instant::now() + ALL_DUE).is_empty()
}

fn fire(ep: &mut Endpoint, due: &Due) -> EventResult {
    let mut out = EventResult::default();
    ep.fire(&due.0, due.1, &mut out);
    out
}

fn target(due: &Due) -> (PeerId, TimerKind) {
    due.1.target()
}

fn pending(ep: &Endpoint, kind: TimerKind) -> bool {
    ep.peers[&ID].timers.is_pending(kind)
}

pub(super) fn packets(mut to_peers: HashMap<PeerId, Vec<PacketMut>>) -> Vec<PacketMut> {
    to_peers.remove(&ID).unwrap_or_default()
}

fn lens(out: &EventResult) -> Vec<usize> {
    out.to_peers
        .get(&ID)
        .map(|p| p.iter().map(|p| p.len()).collect())
        .unwrap_or_default()
}

/// Two endpoints that know each other as [`ID`]; A may have a persistent keepalive.
pub(super) struct Pair {
    pub(super) a: Endpoint,
    pub(super) b: Endpoint,
    pub(super) keys: [NodePublicKey; 2],
    psk: crate::config::Psk,
    a_keepalive: Option<Duration>,
    /// Handshakes delivered to B so far; each initiation reaches B a `REKEY_TIMEOUT` after the
    /// last, clear of its per-peer initiation rate.
    handshakes: u32,
}

impl Pair {
    pub(super) fn new(a_keepalive: Option<Duration>) -> Self {
        let (a_key, b_key) = (NodeKeyPair::new(), NodeKeyPair::new());
        let mut pair = Self {
            keys: [a_key.public, b_key.public],
            a: Endpoint::new(a_key),
            b: Endpoint::new(b_key),
            psk: rand::random(),
            a_keepalive,
            handshakes: 0,
        };
        pair.add_peers();
        pair
    }

    fn add_peers(&mut self) {
        let config = |key, persistent_keepalive_interval| PeerConfig {
            key,
            psk: self.psk.clone(),
            persistent_keepalive_interval,
            hybrid: false,
        };
        self.a
            .upsert_peer(ID, config(self.keys[1], self.a_keepalive));
        self.b.upsert_peer(ID, config(self.keys[0], None));
    }

    pub(super) fn a_sends(&mut self) -> Vec<PacketMut> {
        packets(
            self.a
                .send([(ID, vec![PacketMut::from(&b"from a"[..])])])
                .to_peers,
        )
    }

    pub(super) fn b_sends(&mut self) -> Vec<PacketMut> {
        packets(
            self.b
                .send([(ID, vec![PacketMut::from(&b"from b"[..])])])
                .to_peers,
        )
    }

    /// A initiates, B responds and A's first transport packet confirms the session at B.
    pub(super) fn handshake(&mut self) {
        let init = self.a_sends();
        let at = Instant::now() + REKEY_TIMEOUT * self.handshakes;
        self.handshakes += 1;
        let response = packets(self.b.recv_from_at(None, init, at).to_peers);
        let data = packets(self.a.recv(response).to_peers);
        assert!(!self.b.recv(data).to_local.is_empty());
    }

    /// Remove the peer on both sides and add it back under the same id.
    pub(super) fn replace_peers(&mut self) {
        assert!(self.a.remove_peer(ID) && self.b.remove_peer(ID));
        self.add_peers();
    }

    /// Make A own an arm of `kind` that sends something when it runs. Needs an active session.
    fn arm(&mut self, kind: TimerKind) {
        match kind {
            TimerKind::Retransmit => {
                let a = &mut self.a;
                let peer = a.peers.get_mut(&ID).unwrap();
                peer.start_handshake(&mut a.state, &mut SendResult::default());
            }
            TimerKind::Keepalive => {
                let data = self.b_sends();
                assert!(!self.a.recv(data).to_local.is_empty());
            }
            // Armed when the session became active.
            TimerKind::PersistentKeepalive
            | TimerKind::SessionExpired
            | TimerKind::ZeroKeyMaterial => {}
            TimerKind::NewHandshake => {
                assert!(!self.a_sends().is_empty());
            }
        }
        assert!(pending(&self.a, kind), "{kind:?} is not armed");
    }

    /// Take A's due events out and return the one for `kind`.
    fn detach_one(&mut self, kind: TimerKind) -> Due {
        detach(&mut self.a, Instant::now() + ALL_DUE)
            .into_iter()
            .find(|due| target(due) == (ID, kind))
            .unwrap_or_else(|| panic!("no {kind:?} event is due"))
    }
}

fn keepalive_for(kind: TimerKind) -> Option<Duration> {
    (kind == TimerKind::PersistentKeepalive).then_some(Duration::from_secs(20))
}

/// Give-up cancels the new-handshake timer (`Peer::handshake_timeout`). When that timer is due in
/// the same batch, after the retransmit that gives up, it must not start a handshake anyway.
#[test]
fn give_up_disowns_a_new_handshake_due_in_the_same_batch() {
    let mut p = Pair::new(None);
    p.handshake();
    // Unanswered data arms the new-handshake timer, ~15 s out.
    p.arm(TimerKind::NewHandshake);
    // A rekey that has already used its retries; its retransmit is due ~5 s out.
    p.arm(TimerKind::Retransmit);
    p.a.peers.get_mut(&ID).unwrap().handshake_attempts = MAX_TIMER_HANDSHAKES + 1;

    let out =
        p.a.dispatch_events(Instant::now() + Duration::from_secs(20));
    assert!(
        out.to_peers.is_empty(),
        "give-up must not be followed by an initiation: {out:?}"
    );
    assert!(!p.a.peers[&ID].handshake.is_active());
    assert!(quiet(&mut p.a), "no timer may be left armed");
}

/// A reactive keepalive that finds no session to send on still gives up its slot, so the next
/// session's received data arms a new one. Here give-up tears the session down earlier in the same
/// batch.
#[test]
fn a_keepalive_that_cannot_send_still_gives_up_its_slot() {
    let mut p = Pair::new(None);
    p.handshake();
    // A rekey that will give up at its next retransmit, ~5 s out. Arm it before B's data because
    // sending the initiation itself cancels any reactive keepalive already pending.
    p.arm(TimerKind::Retransmit);
    // B's data arrives while the rekey is in flight and arms A's reactive keepalive, ~10 s out.
    p.arm(TimerKind::Keepalive);
    p.a.peers.get_mut(&ID).unwrap().handshake_attempts = MAX_TIMER_HANDSHAKES + 1;
    let out =
        p.a.dispatch_events(Instant::now() + Duration::from_secs(12));
    assert!(out.to_peers.is_empty(), "{out:?}");
    assert!(!pending(&p.a, TimerKind::Keepalive));

    // The young keypair survives the give-up; B's data must arm a reactive keepalive again, and
    // it must fire.
    p.arm(TimerKind::Keepalive);
    let out =
        p.a.dispatch_events(Instant::now() + Duration::from_secs(12));
    assert_eq!(lens(&out), vec![KEEPALIVE_LEN], "{out:?}");
}

/// A reactive keepalive that finds no session to send on drops the repeat it owed that session
/// (wireguard-go `expiredSendKeepalive` consumes `needAnotherKeepalive` on every expiry). Otherwise
/// the next session's first keepalive arms one more that nothing asked for.
#[test]
fn a_keepalive_that_cannot_send_drops_its_pending_repeat() {
    let mut p = Pair::new(None);
    p.handshake();
    // B's data arms A's reactive keepalive, and more data while it is armed asks for a repeat.
    p.arm(TimerKind::Keepalive);
    p.arm(TimerKind::Keepalive);
    // The session can no longer send (a give-up keeps a young keypair, so spend its nonces).
    let peer = p.a.peers.get_mut(&ID).unwrap();
    peer.keypairs.current_mut().unwrap().send.expire();
    // No keepalive goes out on the spent session; it is staged and starts a handshake (wireguard-go
    // `SendKeepalive`).
    let out =
        p.a.dispatch_events(Instant::now() + Duration::from_secs(12));
    assert_eq!(lens(&out), vec![INITIATION_LEN], "{out:?}");

    // A new session from that handshake: one data packet from B earns one keepalive, and nothing
    // is armed after it.
    let at = Instant::now() + REKEY_TIMEOUT * p.handshakes;
    p.handshakes += 1;
    let response = packets(p.b.recv_from_at(None, packets(out.to_peers), at).to_peers);
    let confirm = packets(p.a.recv(response).to_peers);
    assert_eq!(
        confirm.len(),
        1,
        "the staged keepalive confirms the session"
    );
    p.b.recv(confirm);
    p.arm(TimerKind::Keepalive);
    let out =
        p.a.dispatch_events(Instant::now() + Duration::from_secs(12));
    assert_eq!(lens(&out), vec![KEEPALIVE_LEN], "{out:?}");
    assert!(
        !pending(&p.a, TimerKind::Keepalive),
        "a stale repeat re-armed it"
    );
}

/// A give-up cancels the reactive keepalive and drops the repeat it owed (our rule, as above;
/// wireguard-go's `sendKeepalive.Del()` leaves `needAnotherKeepalive` set). The young keypair
/// survives, so the next data from B earns exactly one keepalive.
#[test]
fn giving_up_drops_the_keepalive_repeat() {
    let mut p = Pair::new(None);
    p.handshake();
    // Arm the rekey before B's data: sending the initiation cancels any pending keepalive, and we
    // want the give-up itself to cancel the keepalive and drop its owed repeat.
    p.arm(TimerKind::Retransmit);
    p.arm(TimerKind::Keepalive);
    p.arm(TimerKind::Keepalive);
    p.a.peers.get_mut(&ID).unwrap().handshake_attempts = MAX_TIMER_HANDSHAKES + 1;
    let out =
        p.a.dispatch_events(Instant::now() + Duration::from_secs(12));
    assert!(out.to_peers.is_empty(), "{out:?}");

    p.arm(TimerKind::Keepalive);
    let out =
        p.a.dispatch_events(Instant::now() + Duration::from_secs(12));
    assert_eq!(lens(&out), vec![KEEPALIVE_LEN], "{out:?}");
    assert!(
        !pending(&p.a, TimerKind::Keepalive),
        "a stale repeat re-armed it"
    );
}

/// A new-handshake timer that runs while an initiation is in flight declines to start another,
/// and still gives up its slot, so the next unanswered send arms it again.
#[test]
fn a_new_handshake_that_declines_still_gives_up_its_slot() {
    let mut p = Pair::new(None);
    p.handshake();
    // Unanswered data arms the new-handshake timer, ~15 s out.
    p.arm(TimerKind::NewHandshake);
    // A rekey is in flight; its retransmit (~5 s out) retries and keeps it in flight.
    p.arm(TimerKind::Retransmit);

    let out =
        p.a.dispatch_events(Instant::now() + Duration::from_secs(20));
    assert_eq!(lens(&out), vec![INITIATION_LEN], "only the retry: {out:?}");
    assert!(p.a.peers[&ID].handshake.is_active());
    assert!(pending(&p.a, TimerKind::Retransmit));
    assert!(!pending(&p.a, TimerKind::NewHandshake));
}

/// Removing a peer removes its queued timer events of every kind, not only their ownership.
///
/// `Keepalive` and `NewHandshake` are mutually exclusive on live traffic (an authenticated send
/// cancels `Keepalive` and arms `NewHandshake`; an authenticated receive cancels `NewHandshake`
/// and arms `Keepalive`), so we cover `TimerKind::ALL` across two compatible combinations.
#[test]
fn removing_a_peer_unqueues_its_timers() {
    let sets: [&[TimerKind]; 2] = [
        &[
            TimerKind::PersistentKeepalive,
            TimerKind::NewHandshake,
            TimerKind::Retransmit,
            TimerKind::SessionExpired,
            TimerKind::ZeroKeyMaterial,
        ],
        &[
            TimerKind::PersistentKeepalive,
            TimerKind::Retransmit,
            TimerKind::Keepalive,
        ],
    ];
    for kind in TimerKind::ALL {
        assert!(
            sets.iter().any(|set| set.contains(&kind)),
            "{kind:?} not covered"
        );
    }
    for set in sets {
        let mut p = Pair::new(keepalive_for(TimerKind::PersistentKeepalive));
        p.handshake();
        for &kind in set {
            p.arm(kind);
        }
        assert!(set.iter().all(|&k| pending(&p.a, k)), "{set:?}");
        assert!(p.a.remove_peer(ID));
        assert_eq!(p.a.next_event(), None);
    }
}

/// A retransmit whose initiation completed, and was then replaced by a new initiation while the
/// old retransmit was already out, must leave the new initiation, its id and its retry budget
/// alone. The new initiation's own retransmit still runs.
#[test]
fn a_superseded_retransmit_leaves_the_new_initiation_alone() {
    let mut p = Pair::new(None);
    let init = p.a_sends();
    let old_retransmit = p.detach_one(TimerKind::Retransmit);

    // The handshake completes, which cancels the retransmit (already out) ...
    let response = packets(p.b.recv(init).to_peers);
    let data = packets(p.a.recv(response).to_peers);
    assert!(!p.b.recv(data).to_local.is_empty());
    assert!(!pending(&p.a, TimerKind::Retransmit));
    // ... and unanswered data makes the new-handshake timer start a new initiation.
    p.arm(TimerKind::NewHandshake);
    let reinit = p.detach_one(TimerKind::NewHandshake);
    assert_eq!(lens(&fire(&mut p.a, &reinit)), vec![INITIATION_LEN]);
    assert!(pending(&p.a, TimerKind::Retransmit));
    let ids = p.a.session_id_count();

    let out = fire(&mut p.a, &old_retransmit);
    assert!(
        out.to_peers.is_empty(),
        "a superseded retransmit acted: {out:?}"
    );
    let peer = &p.a.peers[&ID];
    assert!(peer.handshake.is_active());
    assert_eq!(peer.handshake_attempts, 0);
    assert_eq!(p.a.session_id_count(), ids);
    assert!(pending(&p.a, TimerKind::Retransmit));

    let retransmit = p.detach_one(TimerKind::Retransmit);
    assert_eq!(lens(&fire(&mut p.a, &retransmit)), vec![INITIATION_LEN]);
    assert_eq!(p.a.peers[&ID].handshake_attempts, 1);
}

/// A retransmit whose handshake completed after its event was taken out does not run.
#[test]
fn a_retransmit_cancelled_by_a_completed_handshake_does_not_run() {
    let mut p = Pair::new(None);
    let init = p.a_sends();
    let due = p.detach_one(TimerKind::Retransmit);
    let response = packets(p.b.recv(init).to_peers);
    p.a.recv(response);
    assert!(!pending(&p.a, TimerKind::Retransmit));
    let out = fire(&mut p.a, &due);
    assert!(out.to_peers.is_empty(), "{out:?}");
}

/// A retransmit timer that outlives its initiation breaks an invariant: a debug build panics, and a
/// release build neither counts an attempt nor sends a retry.
#[test]
#[cfg_attr(
    debug_assertions,
    should_panic(expected = "a retransmit timer outlived its initiation")
)]
fn a_retransmit_that_outlives_its_initiation_does_nothing() {
    let mut p = Pair::new(None);
    p.a_sends();
    // Drop the initiation without cancelling its retransmit timer, which no code path does.
    let peer = p.a.peers.get_mut(&ID).unwrap();
    p.a.state.ids.remove_handshake_session(&peer.handshake);
    peer.handshake = Handshake::none();
    // The retransmit is due ~5 s out; the new-handshake timer is not due yet.
    let out = p.a.dispatch_events(Instant::now() + Duration::from_secs(6));
    assert!(out.to_peers.is_empty(), "{out:?}");
    assert_eq!(p.a.peers[&ID].handshake_attempts, 0);
}

/// A verified transport packet resets the persistent timer even when it carries no data
/// (wireguard-go a8c4fbf2, device/receive.go:478-505,557-564). Detach the old event to
/// distinguish a replacement from the original without sleeping or comparing clock ticks.
#[test]
fn persistent_keepalive_moves_on_received_keepalive_but_not_replay() {
    let interval = Duration::from_secs(20);
    let mut p = Pair::new(Some(interval));
    p.handshake();
    let old = p.detach_one(TimerKind::PersistentKeepalive);
    let reply = p.b.dispatch_events(Instant::now() + ALL_DUE);
    assert_eq!(lens(&reply), [KEEPALIVE_LEN]);
    let keepalive = packets(reply.to_peers);

    let before = Instant::now();
    p.a.recv(keepalive.clone());
    assert!(fire(&mut p.a, &old).to_peers.is_empty());
    assert!(!pending(&p.a, TimerKind::Keepalive));
    let deadline = p.a.next_event().unwrap().end();
    assert!((before + interval..=Instant::now() + interval).contains(&deadline));

    let fresh = p.detach_one(TimerKind::PersistentKeepalive);
    p.a.recv(keepalive);
    let mut invalid = p.b_sends();
    *invalid[0].as_mut().last_mut().unwrap() ^= 1;
    p.a.recv(invalid);
    assert_eq!(lens(&fire(&mut p.a, &fresh)), [KEEPALIVE_LEN]);
}

#[test]
fn persistent_keepalive_moves_on_received_data() {
    let mut p = Pair::new(keepalive_for(TimerKind::PersistentKeepalive));
    p.handshake();
    let old = p.detach_one(TimerKind::PersistentKeepalive);
    p.arm(TimerKind::Keepalive); // Receive data from B.
    assert!(fire(&mut p.a, &old).to_peers.is_empty());
    assert!(pending(&p.a, TimerKind::PersistentKeepalive));
    assert!(pending(&p.a, TimerKind::Keepalive));
}

/// The reactive reply is itself authenticated outbound traffic (device/send.go:775).
#[test]
fn persistent_keepalive_moves_on_sending_a_reactive_keepalive() {
    let mut p = Pair::new(keepalive_for(TimerKind::PersistentKeepalive));
    p.handshake();
    p.arm(TimerKind::Keepalive);
    let due = detach(&mut p.a, Instant::now() + ALL_DUE);
    let event = |kind| due.iter().find(|d| target(d) == (ID, kind)).unwrap();
    let reply = fire(&mut p.a, event(TimerKind::Keepalive));
    assert_eq!(lens(&reply), [KEEPALIVE_LEN]);
    assert!(!pending(&p.a, TimerKind::Keepalive));
    let old = event(TimerKind::PersistentKeepalive);
    assert!(fire(&mut p.a, old).to_peers.is_empty());
    assert!(pending(&p.a, TimerKind::PersistentKeepalive));
}

#[test]
fn persistent_keepalive_stays_off_on_received_data_and_reactive_reply() {
    for disabled in [None, Some(Duration::ZERO)] {
        let mut p = Pair::new(disabled);
        p.handshake();
        p.arm(TimerKind::Keepalive);
        assert!(!pending(&p.a, TimerKind::PersistentKeepalive));
        let reply = p.a.dispatch_events(Instant::now() + ALL_DUE);
        assert_eq!(lens(&reply), [KEEPALIVE_LEN]);
        assert!(quiet(&mut p.a));
    }
}

/// Handshake packets count too (wireguard-go device/timers.go:229-233).
#[test]
fn persistent_keepalive_arms_on_initial_handshake() {
    let mut p = Pair::new(keepalive_for(TimerKind::PersistentKeepalive));
    let init = p.b_sends();
    let response = packets(p.a.recv(init).to_peers);
    assert!(pending(&p.a, TimerKind::PersistentKeepalive));
    let data = packets(p.b.recv(response).to_peers);
    assert!(!p.a.recv(data).to_local.is_empty());
    assert!(pending(&p.a, TimerKind::PersistentKeepalive));
}

/// An in-flight initiation owns its retries. Firing the persistent timer must
/// neither start a second handshake nor lose the next tick or the queued data.
#[test]
fn persistent_keepalive_during_handshake_preserves_staged_data() {
    let mut p = Pair::new(Some(Duration::from_secs(1)));
    let init = p.a_sends();
    let out = p.a.dispatch_events(Instant::now() + Duration::from_secs(2));
    assert!(out.to_peers.is_empty());
    assert!(pending(&p.a, TimerKind::PersistentKeepalive));
    assert!(pending(&p.a, TimerKind::Retransmit));
    let response = packets(p.b.recv(init).to_peers);
    let data = packets(p.a.recv(response).to_peers);
    assert_eq!(data.len(), 1);
    assert_eq!(data[0].len(), KEEPALIVE_LEN + 16);
    assert!(!p.b.recv(data).to_local.is_empty());
}

/// A rekey counts before it completes, on either side of the exchange
/// (device/send.go:219,283 and device/receive.go:354).
#[test]
fn persistent_keepalive_moves_on_initiating_and_answering_a_rekey() {
    let mut p = Pair::new(keepalive_for(TimerKind::PersistentKeepalive));
    p.handshake();
    let old = p.detach_one(TimerKind::PersistentKeepalive);
    p.arm(TimerKind::Retransmit);
    assert!(fire(&mut p.a, &old).to_peers.is_empty());

    let next = p.detach_one(TimerKind::PersistentKeepalive);
    let mut out = SendResult::default();
    let b = &mut p.b;
    b.peers
        .get_mut(&ID)
        .unwrap()
        .start_handshake(&mut b.state, &mut out);
    assert!(!p.a.recv(packets(out.to_peers)).to_peers.is_empty());
    assert!(fire(&mut p.a, &next).to_peers.is_empty());
    assert!(pending(&p.a, TimerKind::PersistentKeepalive));
}

/// Outbound authenticated data cancels a pending reactive keepalive and drops its queued repeat
/// (wireguard-go a8c4fbf2, `timersAnyAuthenticatedPacketSent`, `device/timers.go:182-187`,
/// `device/send.go:776`).
#[test]
fn reactive_keepalive_cancelled_by_outbound_data() {
    let mut p = Pair::new(None);
    p.handshake();
    // Two data packets from B arm the reactive keepalive and request a repeat.
    p.arm(TimerKind::Keepalive);
    p.arm(TimerKind::Keepalive);
    let old = p.detach_one(TimerKind::Keepalive);

    assert!(!p.a_sends().is_empty());
    assert!(!pending(&p.a, TimerKind::Keepalive));
    assert!(fire(&mut p.a, &old).to_peers.is_empty());

    // A later single data packet from B earns exactly one keepalive (no stale repeat).
    p.arm(TimerKind::Keepalive);
    let out =
        p.a.dispatch_events(Instant::now() + Duration::from_secs(12));
    assert_eq!(lens(&out), vec![KEEPALIVE_LEN], "{out:?}");
    assert!(
        !pending(&p.a, TimerKind::Keepalive),
        "a stale repeat re-armed it"
    );
}

/// Sending a priority message cancels a pending reactive keepalive (`device/send.go:776`),
/// while a rejected (empty) priority message leaves it armed.
#[test]
fn reactive_keepalive_cancelled_by_priority_message() {
    let mut p = Pair::new(None);
    p.handshake();
    p.arm(TimerKind::Keepalive);
    let old = p.detach_one(TimerKind::Keepalive);

    // Rejected empty priority message sends nothing and must not cancel the timer.
    assert!(p.a.send_priority_message(ID, &[]).to_peers.is_empty());
    assert!(pending(&p.a, TimerKind::Keepalive));

    // A valid priority message sends an authenticated transport packet and cancels it.
    assert!(
        !p.a.send_priority_message(ID, b"priority")
            .to_peers
            .is_empty()
    );
    assert!(!pending(&p.a, TimerKind::Keepalive));
    assert!(fire(&mut p.a, &old).to_peers.is_empty());
}

/// A persistent keepalive that fires while a reactive keepalive is pending cancels the reactive
/// keepalive (`device/timers.go:158-162` -> `SendKeepalive` -> `device/send.go:776`).
#[test]
fn reactive_keepalive_cancelled_by_persistent_keepalive() {
    let mut p = Pair::new(keepalive_for(TimerKind::PersistentKeepalive));
    p.handshake();
    p.arm(TimerKind::Keepalive);
    let due = detach(&mut p.a, Instant::now() + ALL_DUE);
    let event = |kind| due.iter().find(|d| target(d) == (ID, kind)).unwrap();

    let out = fire(&mut p.a, event(TimerKind::PersistentKeepalive));
    assert_eq!(lens(&out), vec![KEEPALIVE_LEN]);
    assert!(pending(&p.a, TimerKind::PersistentKeepalive));
    assert!(!pending(&p.a, TimerKind::Keepalive));
    assert!(
        fire(&mut p.a, event(TimerKind::Keepalive))
            .to_peers
            .is_empty()
    );
}

/// Initiating or answering a rekey sends an authenticated handshake message and cancels any
/// pending reactive keepalive (`device/send.go:220,284`).
#[test]
fn reactive_keepalive_cancelled_by_initiating_and_answering_a_rekey() {
    let mut p = Pair::new(None);
    p.handshake();
    p.arm(TimerKind::Keepalive);
    let old = p.detach_one(TimerKind::Keepalive);

    p.arm(TimerKind::Retransmit);
    assert!(!pending(&p.a, TimerKind::Keepalive));
    assert!(fire(&mut p.a, &old).to_peers.is_empty());

    p.arm(TimerKind::Keepalive);
    let next = p.detach_one(TimerKind::Keepalive);
    let mut out = SendResult::default();
    let b = &mut p.b;
    b.peers
        .get_mut(&ID)
        .unwrap()
        .start_handshake(&mut b.state, &mut out);
    assert!(!p.a.recv(packets(out.to_peers)).to_peers.is_empty());
    assert!(!pending(&p.a, TimerKind::Keepalive));
    assert!(fire(&mut p.a, &next).to_peers.is_empty());
}

/// Completing a handshake (sending the confirmation packet via `send_staged`) or promoting a
/// responder keypair that flushes staged data cancels any pending reactive keepalive
/// (`device/receive.go:427,565` -> `device/send.go:776`).
#[test]
fn reactive_keepalive_cancelled_by_staged_send_on_handshake_completion_and_promotion() {
    // 1. Handshake completion sends the confirmation packet via `send_staged`.
    let mut p = Pair::new(None);
    p.handshake();
    let mut init_out = SendResult::default();
    {
        let a = &mut p.a;
        a.peers
            .get_mut(&ID)
            .unwrap()
            .start_handshake(&mut a.state, &mut init_out);
    }
    let init = packets(init_out.to_peers);
    // B sends data on the existing session while A's rekey is in flight, arming A's Keepalive.
    p.arm(TimerKind::Keepalive);
    let old = p.detach_one(TimerKind::Keepalive);
    let at = Instant::now() + REKEY_TIMEOUT * p.handshakes;
    p.handshakes += 1;
    let response = packets(p.b.recv_from_at(None, init, at).to_peers);
    let confirm = packets(p.a.recv(response).to_peers);
    assert_eq!(confirm.len(), 1, "staged confirmation keepalive sent");
    assert!(!pending(&p.a, TimerKind::Keepalive));
    assert!(fire(&mut p.a, &old).to_peers.is_empty());

    // 2. Responder promotion flushes staged data in the same receive that brought B's data.
    let mut p = Pair::new(None);
    p.handshake();
    let mut init_out = SendResult::default();
    {
        let b = &mut p.b;
        b.peers
            .get_mut(&ID)
            .unwrap()
            .start_handshake(&mut b.state, &mut init_out);
    }
    let at = Instant::now() + REKEY_TIMEOUT * p.handshakes;
    p.handshakes += 1;
    let response = packets(
        p.a.recv_from_at(None, packets(init_out.to_peers), at)
            .to_peers,
    );
    let confirm = packets(p.b.recv(response).to_peers);
    assert_eq!(confirm.len(), 1);
    // Expire A's current keypair so A's outbound packet is staged rather than sent immediately,
    // and B's data packet on the new keypair promotes `next` and flushes it.
    p.a.peers
        .get_mut(&ID)
        .unwrap()
        .keypairs
        .current_mut()
        .unwrap()
        .send
        .expire();
    let staged_out = p.a.send([(ID, vec![PacketMut::from(&b"staged"[..])])]);
    assert!(
        !staged_out.to_peers.is_empty(),
        "staging triggers a fresh initiation"
    );
    let data = p.b_sends();
    let recv_out = p.a.recv(data);
    assert!(!recv_out.to_local.is_empty());
    assert!(
        !packets(recv_out.to_peers).is_empty(),
        "promotion flushed A's staged data"
    );
    assert!(
        !pending(&p.a, TimerKind::Keepalive),
        "flushing staged data in the same receive cancels the reactive keepalive"
    );
}

/// Calls that emit no authenticated packet — an empty send slice, or staging while an initiation
/// is already in flight — leave a pending reactive keepalive armed.
#[test]
fn reactive_keepalive_survives_empty_or_staged_only_send() {
    let mut p = Pair::new(None);
    p.handshake();
    p.arm(TimerKind::Keepalive);

    // Empty send slice emits nothing.
    assert!(packets(p.a.send([(ID, vec![])]).to_peers).is_empty());
    assert!(pending(&p.a, TimerKind::Keepalive));

    // Start a rekey, then receive data from B while it is in flight, then expire `current` and
    // send data: the packet is only staged because the initiation is already in flight, so
    // nothing is emitted and the reactive keepalive stays armed.
    p.arm(TimerKind::Retransmit);
    p.arm(TimerKind::Keepalive);
    p.a.peers
        .get_mut(&ID)
        .unwrap()
        .keypairs
        .current_mut()
        .unwrap()
        .send
        .expire();
    assert!(p.a_sends().is_empty());
    assert!(pending(&p.a, TimerKind::Keepalive));
}

/// A persistent keepalive turned off after its event was taken out does not run or re-arm.
#[test]
fn a_persistent_keepalive_turned_off_does_not_run() {
    let mut p = Pair::new(keepalive_for(TimerKind::PersistentKeepalive));
    p.handshake();
    let due = p.detach_one(TimerKind::PersistentKeepalive);
    p.a_keepalive = None;
    p.add_peers();
    assert!(!pending(&p.a, TimerKind::PersistentKeepalive));
    let out = fire(&mut p.a, &due);
    assert!(out.to_peers.is_empty(), "{out:?}");
    assert!(quiet(&mut p.a));
}

/// A new-handshake timer cancelled by an authenticated packet after its event was taken out
/// does not start a handshake.
#[test]
fn a_new_handshake_cancelled_by_an_authenticated_packet_does_not_run() {
    let mut p = Pair::new(None);
    p.handshake();
    p.arm(TimerKind::NewHandshake);
    let due = p.detach_one(TimerKind::NewHandshake);
    let data = p.b_sends();
    p.a.recv(data);
    assert!(!pending(&p.a, TimerKind::NewHandshake));
    let out = fire(&mut p.a, &due);
    assert!(out.to_peers.is_empty(), "{out:?}");
    assert!(!p.a.peers[&ID].handshake.is_active());
}

/// Run the older and the owned event of a kind in the given order, check that only the owned one
/// sent anything, and return what it sent.
fn fire_both(p: &mut Pair, older: &Due, owned: &Due, old_first: bool) -> Vec<usize> {
    let older_sent = |p: &mut Pair| lens(&fire(&mut p.a, older));
    let (older_sent, owned_sent) = if old_first {
        let o = older_sent(p);
        (o, lens(&fire(&mut p.a, owned)))
    } else {
        let n = lens(&fire(&mut p.a, owned));
        (older_sent(p), n)
    };
    assert_eq!(older_sent, Vec::<usize>::new(), "the older event ran");
    owned_sent
}

/// Two persistent-keepalive arms whose events are both out (A's outbound data re-armed the
/// timer, which cannot cancel an event already out): only the owned one runs, once, and when it
/// runs first its re-arm does not make the older event current.
fn two_persistent_keepalive_arms(old_first: bool) {
    let mut p = Pair::new(keepalive_for(TimerKind::PersistentKeepalive));
    p.handshake();
    let first = p.detach_one(TimerKind::PersistentKeepalive);
    assert!(!p.a_sends().is_empty());
    let second = p.detach_one(TimerKind::PersistentKeepalive);
    let sent = fire_both(&mut p, &first, &second, old_first);
    assert_eq!(sent, vec![KEEPALIVE_LEN]);
    // The callback re-armed the timer for the next interval.
    assert!(pending(&p.a, TimerKind::PersistentKeepalive));
}

#[test]
fn of_two_persistent_keepalive_arms_out_the_older_runs_first_and_is_refused() {
    two_persistent_keepalive_arms(true);
}

#[test]
fn of_two_persistent_keepalive_arms_out_the_owned_runs_first_and_rearms() {
    two_persistent_keepalive_arms(false);
}

/// Two new-handshake arms whose events are both out (cancelled by B's packet, re-armed by A's
/// next send): exactly one initiation.
fn two_new_handshake_arms(old_first: bool) {
    let mut p = Pair::new(None);
    p.handshake();
    p.arm(TimerKind::NewHandshake);
    let first = p.detach_one(TimerKind::NewHandshake);
    let data = p.b_sends();
    p.a.recv(data);
    p.arm(TimerKind::NewHandshake);
    let second = p.detach_one(TimerKind::NewHandshake);
    let sent = fire_both(&mut p, &first, &second, old_first);
    assert_eq!(sent, vec![INITIATION_LEN]);
}

#[test]
fn of_two_new_handshake_arms_out_the_older_runs_first_and_is_refused() {
    two_new_handshake_arms(true);
}

#[test]
fn of_two_new_handshake_arms_out_the_owned_runs_first() {
    two_new_handshake_arms(false);
}

/// An event of a removed peer that was already out does nothing to the peer that reuses its id,
/// and the new peer's own arm of that kind still runs.
fn removed_peer_event_does_not_reach_its_successor(kind: TimerKind) {
    let mut p = Pair::new(keepalive_for(kind));
    p.handshake();
    p.arm(kind);
    let old = p.detach_one(kind);

    p.replace_peers();
    p.handshake();
    p.arm(kind);
    let attempts = p.a.peers[&ID].handshake_attempts;
    let out = fire(&mut p.a, &old);
    assert!(
        out.to_peers.is_empty(),
        "an event of the removed peer acted on its successor: {out:?}"
    );
    assert!(pending(&p.a, kind), "the successor lost its arm");
    assert_eq!(p.a.peers[&ID].handshake_attempts, attempts);

    let own = p.detach_one(kind);
    assert!(
        !fire(&mut p.a, &own).to_peers.is_empty(),
        "the successor's own arm must run"
    );
}

#[test]
fn a_removed_peers_retransmit_does_not_reach_its_successor() {
    removed_peer_event_does_not_reach_its_successor(TimerKind::Retransmit);
}

#[test]
fn a_removed_peers_keepalive_does_not_reach_its_successor() {
    removed_peer_event_does_not_reach_its_successor(TimerKind::Keepalive);
}

#[test]
fn a_removed_peers_persistent_keepalive_does_not_reach_its_successor() {
    removed_peer_event_does_not_reach_its_successor(TimerKind::PersistentKeepalive);
}

#[test]
fn a_removed_peers_new_handshake_does_not_reach_its_successor() {
    removed_peer_event_does_not_reach_its_successor(TimerKind::NewHandshake);
}

mod peer_timers {
    use super::*;

    fn armed(kinds: &[TimerKind]) -> (Scheduler<Event>, PeerTimers, Vec<Due>) {
        let mut scheduler = Scheduler::default();
        let mut timers = PeerTimers::default();
        let now = Instant::now();
        for &kind in kinds {
            timers.arm(&mut scheduler, ID, kind, TimeRange::new(now, now));
        }
        let due = scheduler.dispatch_with_ids(now).collect();
        (scheduler, timers, due)
    }

    #[test]
    fn claim_accepts_the_owned_arm_once() {
        for kind in TimerKind::ALL {
            let (_scheduler, mut timers, due) = armed(&[kind]);
            assert_eq!(due.len(), 1);
            assert!(timers.claim(kind, &due[0].0));
            assert!(!timers.is_pending(kind));
            assert!(!timers.claim(kind, &due[0].0), "{kind:?} claimed twice");
        }
    }

    #[test]
    fn claims_are_per_kind() {
        let (_scheduler, mut timers, due) = armed(&TimerKind::ALL);
        for (id, event) in &due {
            let (_, kind) = event.target();
            for other in TimerKind::ALL.into_iter().filter(|&k| k != kind) {
                assert!(
                    !timers.claim(other, id),
                    "{other:?} claimed {kind:?}'s event"
                );
            }
        }
        for (id, event) in &due {
            assert!(timers.claim(event.target().1, id));
        }
    }

    #[test]
    fn rearming_disowns_an_event_already_taken_out() {
        for kind in TimerKind::ALL {
            let (mut scheduler, mut timers, old) = armed(&[kind]);
            let now = Instant::now();
            timers.arm(&mut scheduler, ID, kind, TimeRange::new(now, now));
            assert!(!timers.claim(kind, &old[0].0));
            assert!(timers.is_pending(kind));
            let new: Vec<_> = scheduler.dispatch_with_ids(now).collect();
            assert!(timers.claim(kind, &new[0].0));
        }
    }

    #[test]
    fn cancel_disowns_an_event_already_taken_out() {
        for kind in TimerKind::ALL {
            let (_scheduler, mut timers, old) = armed(&[kind]);
            timers.cancel(kind);
            assert!(!timers.claim(kind, &old[0].0));
        }
        let (_scheduler, mut timers, old) = armed(&TimerKind::ALL);
        timers.cancel_all();
        for (id, event) in &old {
            assert!(!timers.claim(event.target().1, id));
        }
    }

    #[test]
    fn a_new_owner_owns_none_of_its_predecessors_events() {
        let (mut scheduler, mut old_timers, old) = armed(&TimerKind::ALL);
        old_timers.cancel_all();
        drop(old_timers);
        let mut timers = PeerTimers::default();
        let now = Instant::now();
        for kind in TimerKind::ALL {
            timers.arm(&mut scheduler, ID, kind, TimeRange::new(now, now));
        }
        for (id, event) in &old {
            assert!(!timers.claim(event.target().1, id));
        }
        assert!(TimerKind::ALL.into_iter().all(|k| timers.is_pending(k)));
    }
}

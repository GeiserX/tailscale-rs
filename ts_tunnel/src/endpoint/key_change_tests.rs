//! The key change, [`Endpoint::set_private_key`], driven through the packet interface. Each test
//! names the Go test it adapts or the Go lines it checks (wireguard-go a8c4fbf), and asserts what
//! must not happen as well as what must. wireguard-go has no unit test of `SetPrivateKey` or
//! `ExpireCurrentKeypairs` semantics, so most of these check the Go lines directly.

use super::{
    keypair_tests::{
        ID, established, fire, initiations, is_initiation, is_transport, local, only, pad16, pair,
        peer_out, seam, send,
    },
    *,
};
use crate::{NodePrivateKey, Psk, messages::HandshakeInitiation};

/// Install `key`'s private half on `ep`.
fn rekey(ep: &mut Endpoint, key: NodeKeyPair) -> KeyChanged {
    ep.set_private_key(key.private)
}

fn cfg(key: NodePublicKey, psk: &Psk, hybrid: bool) -> PeerConfig {
    PeerConfig {
        key,
        psk: psk.clone(),
        persistent_keepalive_interval: None,
        hybrid,
    }
}

/// A copy of `ep`'s configuration of peer [`ID`].
fn config(ep: &Endpoint) -> PeerConfig {
    let c = &ep.peers[&ID].config;
    PeerConfig {
        psk: c.psk.clone(),
        ..*c
    }
}

/// `ep`'s peer [`ID`] learns `key` as the other end's key (an identity change on `ep`'s side).
fn learn(ep: &mut Endpoint, key: NodePublicKey) {
    let c = PeerConfig { key, ..config(ep) };
    ep.upsert_peer(ID, c);
}

/// [`pair`] with both ends in `hybrid` mode and A's persistent keepalive set to `keepalive`.
fn pair_with(hybrid: bool, keepalive: Option<Duration>) -> (Endpoint, Endpoint) {
    let (mut a, mut b) = pair();
    for ep in [&mut a, &mut b] {
        let c = PeerConfig {
            hybrid,
            ..config(ep)
        };
        ep.upsert_peer(ID, c);
    }
    let c = PeerConfig {
        persistent_keepalive_interval: keepalive,
        ..config(&a)
    };
    a.upsert_peer(ID, c);
    (a, b)
}

/// Deliver an initiation to a responder that may already have accepted one from the same peer.
/// Each delivery is a `REKEY_TIMEOUT` later than the last on this thread, clear of the per-peer
/// initiation rate (wireguard-go `HandshakeInitationRate`).
fn recv_initiation(ep: &mut Endpoint, packets: Vec<PacketMut>) -> RecvResult {
    thread_local!(static DELIVERED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) });
    let n = DELIVERED.with(|d| {
        d.set(d.get() + 1);
        d.get()
    });
    ep.recv_from_at(None, packets, Instant::now() + REKEY_TIMEOUT * n)
}

/// A completes a handshake it initiated with `init`, B answering, and B receives `payload`.
fn complete(a: &mut Endpoint, b: &mut Endpoint, init: Vec<PacketMut>, payload: &[u8]) {
    assert!(init.iter().all(is_initiation) && init.len() == 1);
    let resp = peer_out(recv_initiation(b, init));
    let data = peer_out(a.recv(resp));
    assert_eq!(local(&b.recv(data)), [pad16(payload)]);
}

/// A initiates with `payload` and [`complete`]s the handshake.
fn connect(a: &mut Endpoint, b: &mut Endpoint, payload: &[u8]) {
    let init = send(a, payload);
    complete(a, b, init, payload);
}

fn nothing(out: &RecvResult) -> bool {
    out.to_peers.is_empty() && out.to_local.is_empty() && out.sessions_established.is_empty()
}

/// B answers A's data with its reactive keepalive, so A has heard back and its "stopped hearing
/// back" timer (Go `newHandshake`) is cancelled. A is then idle with only its persistent
/// keepalive armed.
fn hear_back(a: &mut Endpoint, b: &mut Endpoint) {
    let keepalive = only(fire(b, 11));
    assert!(is_transport(&keepalive));
    assert_eq!(local(&a.recv([keepalive])), [PacketMut::new(0)]);
}

/// wireguard-go `TestConcurrencySafety`, `privateKey` subtest (`device/device_test.go:400-416`),
/// adapted: the key is set to `77…77` and back while the tunnel is up, and it still carries
/// traffic both ways. There is no concurrency in a sans-io endpoint, so "while pinging" becomes
/// "with live sessions on both sides". The key changes expire A's send keypair, so A's next ping
/// starts a handshake under the restored key.
#[test]
fn key_flip_under_traffic_keeps_the_tunnel_working() {
    let (mut a, mut b) = established(b"warm-up");
    let good = a.my_key().clone();
    let bad = NodeKeyPair::from(NodePrivateKey::from([0x77; 32]));
    drop(rekey(&mut a, bad.clone()));
    assert_eq!(a.public_key(), bad.public);
    drop(rekey(&mut a, good.clone()));
    assert_eq!(a.public_key(), good.public);

    let ping = send(&mut a, b"ping");
    assert!(!ping.iter().any(is_transport), "nothing on the expired key");
    complete(&mut a, &mut b, ping, b"ping");
    assert_eq!(local(&a.recv(send(&mut b, b"pong"))), [pad16(b"pong")]);
}

/// Serial revocation (Rust-only; Go's `TestSetPrivateKeyConsumeInitiationDeadlock`,
/// `device/deadlock_test.go:32`, is a lock-order test with no sans-io counterpart): an initiation
/// addressed to the old key is not answered and allocates nothing, because `mac1` for the old key
/// no longer verifies (Go re-checks `precomputedStaticStatic`, `device/noise-protocol.go:580-586`).
/// One addressed to the new key completes.
#[test]
fn an_initiation_for_the_old_key_is_not_answered() {
    let (mut a, mut b) = pair();
    let init = send(&mut b, b"to the old key");
    let new = NodeKeyPair::new();
    drop(rekey(&mut a, new.clone()));
    assert!(nothing(&a.recv(init)));
    assert_eq!(a.session_id_count(), 0, "no responder keypair allocated");

    learn(&mut b, new.public);
    let init = send(&mut b, b"to the new key");
    let resp = peer_out(a.recv(init));
    assert_eq!(
        local(&a.recv(peer_out(b.recv(resp)))),
        [pad16(b"to the new key")]
    );
}

/// Go `ExpireCurrentKeypairs` → `indexTable.Delete(localIndex)` and `handshake.Clear()`
/// (`device/peer.go:398-399`), classic and hybrid: the initiation in flight leaves the endpoint in
/// `KeyChanged` (the same allocation; dropping it wipes the secrets, including the hybrid
/// decapsulation key) and its id is freed. Its response completes nothing, also once its id has
/// been drawn again for the next initiation. As in Go, its retransmit timer and attempt count stay
/// (`ExpireCurrentKeypairs` touches neither): at that timer's deadline, and not before, a retry
/// goes out under the new key (`expiredRetransmitHandshake`, `device/timers.go:87-116`), hybrid
/// ones with the retry bit (`device/send.go:198-206`), and it delivers the staged payload.
#[test]
fn a_key_change_retries_the_retired_initiation_at_its_own_deadline() {
    for hybrid in [false, true] {
        let (mut a, mut b) = pair_with(hybrid, None);
        let init = send(&mut a, b"queued");
        let old_id = sender_of_initiation(&init);
        let stored = a.peers[&ID].handshake.initiated_addr();
        let resp = peer_out(b.recv(init));
        a.peers.get_mut(&ID).unwrap().handshake_attempts = 3;

        let new = NodeKeyPair::new();
        let changed = rekey(&mut a, new.clone());
        assert_eq!(changed.retired_initiations(), 1, "hybrid={hybrid}");
        assert_eq!(
            changed.retired_addrs(),
            [stored.unwrap()],
            "moved, not copied"
        );
        assert_eq!(changed.removed_peer(), None);
        let peer = &a.peers[&ID];
        assert!(!peer.handshake.is_active());
        assert!(
            peer.timers.is_pending(TimerKind::Retransmit),
            "hybrid={hybrid}: the retransmit timer is kept"
        );
        assert!(peer.retry_owed);
        assert_eq!(peer.handshake_attempts, 3, "the attempt count is kept");
        assert_eq!(a.session_id_count(), 0, "its id is freed");
        drop(changed);

        assert!(
            nothing(&a.recv(resp.clone())),
            "hybrid={hybrid}: old response"
        );
        assert!(
            fire(&mut a, 4).is_empty(),
            "nothing before the retransmit deadline"
        );
        assert_eq!(seam::staged(&a), 1);

        // The retry draws the retired initiation's id; the old response still completes nothing.
        a.state.ids.forced_ids.push(old_id);
        let retry = fire(&mut a, 6);
        assert_eq!(initiations(&retry).len(), 1, "hybrid={hybrid}");
        assert_eq!(
            crate::messages::is_retry(retry[0].as_ref()),
            hybrid,
            "a retry, marked as one when hybrid"
        );
        let peer = &a.peers[&ID];
        assert_eq!(peer.handshake.initiated_session_id(), Some(old_id));
        assert_eq!(peer.handshake_attempts, 4, "the retry counts on");
        assert!(!peer.retry_owed);
        assert!(peer.timers.is_pending(TimerKind::Retransmit));
        assert!(
            nothing(&a.recv(resp)),
            "hybrid={hybrid}: old response, reused id"
        );

        learn(&mut b, new.public);
        complete(&mut a, &mut b, retry, b"queued");
        assert_eq!(a.peers[&ID].handshake_attempts, 0, "completed");
    }
}

/// Go's give-up bound covers the kept timer too (`expiredRetransmitHandshake`,
/// `device/timers.go:87-104`): a peer that never answers under the new key gets the retries the
/// retired initiation had left, then nothing, and its staged packets are dropped.
#[test]
fn a_kept_retransmit_gives_up_after_the_usual_attempts() {
    let (mut a, _b) = pair();
    assert_eq!(initiations(&send(&mut a, b"queued")).len(), 1);
    a.peers.get_mut(&ID).unwrap().handshake_attempts = MAX_TIMER_HANDSHAKES - 1;
    drop(rekey(&mut a, NodeKeyPair::new()));

    assert_eq!(initiations(&fire(&mut a, 6)).len(), 1, "the last retry");
    assert!(fire(&mut a, 12).is_empty(), "then the give-up");
    let peer = &a.peers[&ID];
    assert!(!peer.handshake.is_active() && !peer.retry_owed);
    assert!(!peer.timers.is_pending(TimerKind::Retransmit));
    assert_eq!(seam::staged(&a), 0);
    assert!(fire(&mut a, 600).is_empty());
}

/// The same bound when the retired initiation had no retries left: its kept timer gives up at its
/// deadline without sending (`expiredRetransmitHandshake`, `device/timers.go:88-106`), drops the
/// staged packets, and the retry is no longer owed.
#[test]
fn a_kept_retransmit_with_no_retries_left_gives_up_at_its_deadline() {
    let (mut a, _b) = pair();
    assert_eq!(initiations(&send(&mut a, b"queued")).len(), 1);
    a.peers.get_mut(&ID).unwrap().handshake_attempts = MAX_TIMER_HANDSHAKES;
    drop(rekey(&mut a, NodeKeyPair::new()));
    assert!(a.peers[&ID].retry_owed);

    assert!(fire(&mut a, 6).is_empty(), "the give-up, no retry");
    let peer = &a.peers[&ID];
    assert!(!peer.retry_owed, "the give-up settles the owed retry");
    assert!(!peer.handshake.is_active());
    assert!(!peer.timers.is_pending(TimerKind::Retransmit));
    assert_eq!((peer.handshake_attempts, seam::staged(&a)), (0, 0));
    assert!(fire(&mut a, 600).is_empty());
}

/// The retry intent a key change carries for a retired initiation survives packets the peer still
/// seals on an old keypair, as Go's kept retransmit timer does (`timers.go:87-116`; an
/// authenticated receive cancels only `newHandshake`, `timersAnyAuthenticatedPacketReceived`): a
/// peer whose only trigger was that initiation initiates again under the new key.
#[test]
fn a_packet_on_an_old_keypair_does_not_strand_the_retry() {
    let (mut a, mut b) = established(b"warm-up");
    drop(rekey(&mut a, NodeKeyPair::new()));
    // An initiation under the first new key, which B does not know: it goes unanswered.
    assert_eq!(initiations(&send(&mut a, b"queued")).len(), 1);
    drop(rekey(&mut a, NodeKeyPair::new()));
    // B still seals on the session it has; A delivers it on `current`.
    assert_eq!(
        local(&a.recv(send(&mut b, b"still here"))),
        [pad16(b"still here")]
    );
    let out = fire(&mut a, 6);
    assert_eq!(initiations(&out).len(), 1, "{out:?}");
    assert!(a.peers[&ID].handshake.is_active());
}

/// Go `timersHandshakeComplete` (`device/timers.go:205-211`, called on a confirming packet,
/// `device/receive.go:490-499`) cancels the kept retransmit: the peer's own handshake under the new
/// key settles the retry a retired initiation left armed. Nothing more goes out, also after a
/// second key change expires that session, for a peer with nothing staged. (A confirmation of a
/// `next` the key change expired settles nothing: `a_confirmation_on_an_expired_next_keeps_the_retry`.)
#[test]
fn the_peers_own_handshake_settles_the_owed_one() {
    for rotate_again in [false, true] {
        let (mut a, mut b) = pair();
        assert_eq!(initiations(&send(&mut a, b"queued")).len(), 1);
        let new = NodeKeyPair::new();
        drop(rekey(&mut a, new.clone()));
        assert!(a.peers[&ID].retry_owed);

        learn(&mut b, new.public);
        let resp = peer_out(recv_initiation(&mut a, send(&mut b, b"hello")));
        let got = a.recv(peer_out(b.recv(resp)));
        assert_eq!(local(&got), [pad16(b"hello")]);
        assert_eq!(local(&b.recv(peer_out(got))), [pad16(b"queued")]);
        let peer = &a.peers[&ID];
        assert!(!peer.retry_owed, "settled by the peer's handshake");
        assert!(
            !peer.timers.is_pending(TimerKind::Retransmit),
            "its timer goes"
        );

        if rotate_again {
            drop(rekey(&mut a, NodeKeyPair::new()));
        }
        let out = fire(&mut a, 6);
        assert!(initiations(&out).is_empty(), "rotate again: {rotate_again}");
        assert!(!a.peers[&ID].handshake.is_active());
    }
}

/// A key change leaves an armed reactive keepalive, its deadline and its owed repeat alone (Go's
/// `SetPrivateKey` touches no timer of a peer it keeps, `device/device.go:471-524`). Due before the
/// kept retransmit, its expiry starts a fresh handshake (Go `SendKeepalive`), which takes over the
/// retransmit timer; due after it, it finds the retry in flight and starts no other. Either way
/// only one initiation is in flight at a time.
#[test]
fn a_key_change_leaves_the_reactive_keepalive_alone() {
    for (due, first, attempts) in [(1, 2, 1), (8, 6, 2)] {
        let (mut a, _b) = established(b"warm-up");
        drop(rekey(&mut a, NodeKeyPair::new()));
        assert_eq!(initiations(&send(&mut a, b"queued")).len(), 1);
        let at = Instant::now() + Duration::from_secs(due);
        let Endpoint { state, peers } = &mut a;
        peers.get_mut(&ID).unwrap().timers.arm(
            &mut state.scheduler,
            ID,
            TimerKind::Keepalive,
            TimeRange::new(at, at),
        );
        a.peers.get_mut(&ID).unwrap().send_another_keepalive = true;
        drop(rekey(&mut a, NodeKeyPair::new()));
        let peer = &a.peers[&ID];
        assert!(peer.timers.is_pending(TimerKind::Keepalive) && peer.send_another_keepalive);
        let out = fire(&mut a, first);
        assert_eq!(initiations(&out).len(), 1, "keepalive due at {due} s");
        // Only that initiation's own retry follows.
        assert_eq!(initiations(&fire(&mut a, 9)).len(), 1);
        assert_eq!(
            a.peers[&ID].handshake_attempts, attempts,
            "keepalive due at {due} s"
        );
    }
}

/// K10 (Go `Handshake.Clear` leaves `lastTimestamp` and `lastInitiationConsumption`,
/// `noise-protocol.go:322-331`): a key change keeps the replay floor and the initiation rate.
/// With the same key back, a replayed initiation is refused, and so is a new one inside 20 ms of
/// the last accepted; just past it, that one is answered.
#[test]
fn a_key_change_keeps_the_replay_floor_and_the_initiation_rate() {
    let (mut a, mut b) = pair();
    let t0 = Instant::now() + REKEY_TIMEOUT * 100;
    let init = send(&mut b, b"x");
    assert_eq!(peer_out(a.recv_from_at(None, init.clone(), t0)).len(), 1);
    let key = a.my_key().clone();
    drop(rekey(&mut a, NodeKeyPair::new()));
    drop(rekey(&mut a, key));

    let replay = a.recv_from_at(None, init.clone(), t0 + Duration::from_secs(1));
    assert!(nothing(&replay), "the replay floor survives");
    let retry = fire(&mut b, 6);
    assert_eq!(initiations(&retry).len(), 1);
    let at = t0 + Duration::from_millis(10);
    assert!(
        nothing(&a.recv_from_at(None, retry.clone(), at)),
        "the rate survives"
    );
    let at = t0 + HANDSHAKE_INITIATION_RATE + Duration::from_millis(5);
    assert_eq!(peer_out(a.recv_from_at(None, retry, at)).len(), 1);
}

/// The retransmit invariant from #739, with the one exception Go makes: a peer owns a retransmit
/// timer exactly while it has an initiation active, or while a key change kept the timer of the
/// initiation it retired. Checked after a key change with and without an initiation in flight,
/// the same key, and the removal of the peer holding the new key; then every timer runs, an hour
/// of them, without tripping `handshake_timeout`'s assertion.
#[test]
fn no_retransmit_timer_outlives_its_initiation_across_a_key_change() {
    fn check(ep: &Endpoint, what: &str) {
        for (id, peer) in &ep.peers {
            assert_eq!(
                peer.timers.is_pending(TimerKind::Retransmit),
                peer.handshake.is_active() || peer.retry_owed,
                "{what}: {id:?}"
            );
            assert!(!(peer.handshake.is_active() && peer.retry_owed), "{what}");
        }
    }
    fn run_timers(ep: &mut Endpoint, what: &str) {
        for secs in (0..3600).step_by(5) {
            drop(ep.dispatch_events(Instant::now() + Duration::from_secs(secs)));
            check(ep, what);
        }
    }
    let psk: Psk = [2; 32].into();
    let fresh = || {
        let (mut a, _b) = pair();
        let holder = NodeKeyPair::new();
        // ID and the holder of the next key each have an initiation in flight, PeerId(3) none.
        a.upsert_peer(PeerId(2), cfg(holder.public, &psk, false));
        a.upsert_peer(PeerId(3), cfg(NodeKeyPair::new().public, &psk, true));
        for id in [ID, PeerId(2)] {
            assert!(
                !a.send([(id, vec![PacketMut::from(&b"x"[..])])])
                    .to_peers
                    .is_empty()
            );
        }
        check(&a, "before");
        (a, holder)
    };

    let (mut a, _) = fresh();
    drop(rekey(&mut a, NodeKeyPair::new()));
    check(&a, "new key");
    assert!(a.peers[&ID].retry_owed);
    assert!(
        !a.peers[&PeerId(3)].retry_owed,
        "no retry where no initiation was in flight"
    );
    run_timers(&mut a, "new key");

    let (mut a, holder) = fresh();
    assert_eq!(rekey(&mut a, holder).removed_peer(), Some(PeerId(2)));
    check(&a, "holder removed");
    run_timers(&mut a, "holder removed");

    let (mut a, _) = fresh();
    let same = a.my_key().clone();
    assert_eq!(rekey(&mut a, same).retired_initiations(), 0);
    check(&a, "same key");
    run_timers(&mut a, "same key");
}

/// The session id a handshake initiation was sent from.
fn sender_of_initiation(init: &[PacketMut]) -> SessionId {
    let init = only(init.to_vec());
    let Ok(Message::HandshakeInitiation(init)) = Message::try_from(init.as_ref()) else {
        panic!("an initiation");
    };
    init.sender_id()
}

/// Receive continuity, Go `ExpireCurrentKeypairs` (`device/peer.go:403-411`) and
/// `SendStagedPackets` (`device/send.go:573-578`): after a key change the next send stages and
/// initiates, and data the peer sealed on `current` and on `previous` is still delivered. The next
/// handshake retires `previous` as usual (`BeginSymmetricSession`, `noise-protocol.go:929-938`),
/// and a packet on it is then refused.
#[test]
fn a_key_change_keeps_current_and_previous_receivable() {
    let (mut a, mut b) = established(b"warm-up");
    let on_first = [send(&mut b, b"first 1"), send(&mut b, b"first 2")];
    let k1 = NodeKeyPair::new();
    drop(rekey(&mut a, k1.clone()));
    learn(&mut b, k1.public);
    let init = send(&mut a, b"k1");
    complete(&mut a, &mut b, init, b"k1");
    let on_second = send(&mut b, b"second");
    assert_eq!(a.session_id_count(), 2, "current and previous");

    let k2 = NodeKeyPair::new();
    drop(rekey(&mut a, k2.clone()));
    assert_eq!(a.session_id_count(), 2, "receive ids kept");
    let init = send(&mut a, b"after");
    assert!(init.iter().all(is_initiation), "nothing on the expired key");
    assert_eq!(seam::staged(&a), 1);
    let [first_1, first_2] = on_first;
    assert_eq!(local(&a.recv(on_second)), [pad16(b"second")]);
    assert_eq!(local(&a.recv(first_1)), [pad16(b"first 1")]);

    learn(&mut b, k2.public);
    complete(&mut a, &mut b, init, b"after");
    assert_eq!(a.session_id_count(), 2, "the oldest keypair is retired");
    assert!(nothing(&a.recv(first_2)), "and no longer receives");
}

/// Go `ExpireCurrentKeypairs` also spends `next`'s send nonce (`device/peer.go:408-410`) and keeps
/// `next` receivable. With a responder keypair waiting and an initiation sent under the new key,
/// the peer's confirming packet is delivered and promotes `next` (`ReceivedWithKeypair`), but
/// nothing is sealed on its expired send half: no staged data, no priority message. The staged
/// payload goes out once the handshake under the new key completes.
#[test]
fn a_responder_keypair_waiting_in_next_is_receivable_but_not_sendable() {
    for hybrid in [false, true] {
        let (mut a, mut b) = pair_with(hybrid, None);
        let resp = peer_out(a.recv(send(&mut b, b"confirming")));
        let new = NodeKeyPair::new();
        drop(rekey(&mut a, new.clone()));
        assert_eq!(a.session_id_count(), 1, "next kept");
        let init = send(&mut a, b"reply");
        assert!(init.iter().all(is_initiation));

        let mut out = a.recv(peer_out(b.recv(resp)));
        assert_eq!(local(&out), [pad16(b"confirming")], "hybrid={hybrid}");
        assert!(
            out.sessions_established.is_empty(),
            "a keypair that cannot send is no established session"
        );
        assert!(
            peer_out(core::mem::take(&mut out)).is_empty(),
            "nothing sealed"
        );
        assert_eq!(seam::staged(&a), 1);
        assert!(a.send_priority_message(ID, b"advert").to_peers.is_empty());

        learn(&mut b, new.public);
        complete(&mut a, &mut b, init, b"reply");
    }
}

/// The peer confirms, with no data staged on either side, the `next` a key change expired. The
/// confirmation is delivered, seals nothing and starts nothing. Go cancels its kept retransmit
/// there (`timers.go:205-211`) and waits for the next send or keepalive; here the promoted keypair
/// cannot send, so the retry stays armed and goes out at its deadline, and its handshake then
/// settles it.
#[test]
fn a_confirmation_on_an_expired_next_keeps_the_retry() {
    let (mut a, mut b) = pair();
    let resp = peer_out(a.recv(send(&mut b, b"confirming")));
    a.peers
        .get_mut(&ID)
        .unwrap()
        .start_handshake(&mut a.state, &mut SendResult::default());
    let new = NodeKeyPair::new();
    assert_eq!(rekey(&mut a, new.clone()).retired_initiations(), 1);

    let got = a.recv(peer_out(b.recv(resp)));
    assert_eq!(local(&got), [pad16(b"confirming")]);
    assert!(got.sessions_established.is_empty(), "no session to report");
    assert!(peer_out(got).is_empty(), "nothing sealed or started");
    let peer = &a.peers[&ID];
    assert!(peer.retry_owed && peer.timers.is_pending(TimerKind::Retransmit));

    let init = fire(&mut a, 6);
    assert_eq!(initiations(&init).len(), 1);
    learn(&mut b, new.public);
    drop(a.recv(peer_out(recv_initiation(&mut b, init))));
    let peer = &a.peers[&ID];
    assert!(peer.keypairs.sendable(Instant::now()).is_some() && !peer.retry_owed);
}

/// Simultaneous handshakes across a key change. Both ends initiate and each answers the other.
/// A's own initiation leaves with the key change, so B's response to it completes nothing; B's
/// first packet confirms the keypair A derived as responder and is delivered, A seals nothing on
/// it, and A's staged payload starts a handshake under the new key, which then completes.
#[test]
fn simultaneous_handshakes_across_a_key_change() {
    let (mut a, mut b) = pair();
    let init_a = send(&mut a, b"from a");
    let init_b = send(&mut b, b"from b");
    let resp_to_b = peer_out(a.recv(init_b));
    let resp_to_a = peer_out(b.recv(init_a));
    let new = NodeKeyPair::new();
    assert_eq!(rekey(&mut a, new.clone()).retired_initiations(), 1);

    let data_b = peer_out(b.recv(resp_to_b));
    assert!(
        nothing(&a.recv(resp_to_a)),
        "the retired initiation completes nothing"
    );
    let mut out = a.recv(data_b);
    assert_eq!(local(&out), [pad16(b"from b")]);
    let fresh = peer_out(core::mem::take(&mut out));
    assert!(
        fresh.iter().all(is_initiation) && fresh.len() == 1,
        "no transport"
    );

    learn(&mut b, new.public);
    complete(&mut a, &mut b, fresh, b"from a");
}

/// Go's reactive keepalive goes through `SendKeepalive` → `SendStagedPackets`
/// (`expiredSendKeepalive`, `device/timers.go:118-126`; `device/send.go:85-107`, `:573-578`): a
/// keepalive due while `current` may not send stages an empty packet and starts a handshake. After
/// a key change, B's data on the old keypair arms it and A has nothing to send back; the
/// keepalive brings the session back under the new key.
#[test]
fn a_due_reactive_keepalive_after_a_key_change_starts_a_handshake() {
    let (mut a, mut b) = established(b"warm-up");
    let new = NodeKeyPair::new();
    drop(rekey(&mut a, new.clone()));
    assert_eq!(local(&a.recv(send(&mut b, b"data"))), [pad16(b"data")]);
    let init = fire(&mut a, 11);
    assert!(init.iter().all(is_initiation) && init.len() == 1);
    learn(&mut b, new.public);
    let data = peer_out(a.recv(peer_out(b.recv(init))));
    assert_eq!(local(&b.recv(data)), [PacketMut::new(0)]);
}

/// The persistent keepalive never starts a handshake, here unlike wireguard-go's
/// `expiredPersistentKeepalive` (`device/timers.go:158-162`): a completed handshake arms it again,
/// so it would rekey an idle tunnel forever, which Go Tailscale (no persistent keepalive) never
/// does. Due after a key change, it sends nothing and lapses; the next packet starts the
/// handshake under the new key, and that handshake arms the keepalive again.
#[test]
fn a_persistent_keepalive_after_a_key_change_lapses() {
    let (mut a, mut b) = pair_with(false, Some(Duration::from_secs(25)));
    connect(&mut a, &mut b, b"warm-up");
    hear_back(&mut a, &mut b);
    let new = NodeKeyPair::new();
    drop(rekey(&mut a, new.clone()));
    assert!(fire(&mut a, 26).is_empty(), "nothing sent or started");
    let peer = &a.peers[&ID];
    assert!(!peer.handshake.is_active() && !peer.timers.is_pending(TimerKind::PersistentKeepalive));

    learn(&mut b, new.public);
    let init = send(&mut a, b"after");
    complete(&mut a, &mut b, init, b"after");
    assert!(
        a.peers[&ID]
            .timers
            .is_pending(TimerKind::PersistentKeepalive),
        "armed again"
    );
}

/// An idle tunnel kept up only by the persistent keepalive does not rekey on its own
/// (`docs/IDLE-WEDGE-RESEARCH.md`): each time the session ages past `REJECT_AFTER_TIME`, the
/// keepalive finds nothing that may send, sends nothing, starts no handshake and lapses. Had it
/// started a handshake, as wireguard-go's does, each round would start one whose completion arms
/// the keepalive again.
#[test]
fn an_idle_tunnel_with_a_persistent_keepalive_does_not_rekey() {
    let (mut a, mut b) = pair_with(false, Some(Duration::from_secs(25)));
    for round in 0..3 {
        connect(&mut a, &mut b, b"warm-up");
        hear_back(&mut a, &mut b);
        assert!(
            is_transport(&only(fire(&mut a, 26))),
            "a keepalive on the live session"
        );
        seam::backdate_current(&mut a, crate::session::REJECT_AFTER_TIME);
        assert!(
            fire(&mut a, 52).is_empty(),
            "round {round}: nothing sent or started"
        );
        let peer = &a.peers[&ID];
        assert!(!peer.handshake.is_active(), "round {round}");
        assert!(a.next_event().is_none(), "round {round}: nothing armed");
    }
}

/// Go `SetPrivateKey` returns early for the same key (`device/device.go:477-479`): nothing is
/// expired, retired or removed (not even a peer holding the key, since Go returns before its
/// removal loop).
#[test]
fn the_same_key_changes_nothing() {
    let (mut a, mut b) = established(b"warm-up");
    let same = a.my_key().clone();
    a.upsert_peer(PeerId(2), cfg(same.public, &[2; 32].into(), false));
    a.send([(PeerId(2), vec![PacketMut::from(&b"x"[..])])]);
    let (ids, timers) = (a.session_id_count(), a.next_event());

    let changed = rekey(&mut a, same.clone());
    assert_eq!(
        (changed.removed_peer(), changed.retired_initiations()),
        (None, 0)
    );
    assert_eq!(a.peer_key(PeerId(2)), Some(same.public));
    assert!(a.peers[&PeerId(2)].handshake.is_active());
    assert!(!a.peers[&PeerId(2)].retry_owed);
    assert_eq!((a.session_id_count(), a.next_event()), (ids, timers));
    let out = send(&mut a, b"same keypair");
    assert!(out.iter().all(is_transport));
    assert_eq!(local(&b.recv(out)), [pad16(b"same keypair")]);
}

/// Go compares the private bytes (`NoisePrivateKey.Equals`, `device/noise-types.go:47-49`), not
/// the public halves: a key that differs only in bits X25519 clamping ignores is installed, and
/// the keypairs are expired.
#[test]
fn a_key_with_the_same_public_half_but_other_bytes_is_installed() {
    let (mut a, _b) = established(b"warm-up");
    let mut raw = a.my_key().private.to_bytes();
    raw[0] ^= 1; // cleared by clamping
    let other = NodeKeyPair::from(NodePrivateKey::from(raw));
    assert_eq!(other.public, a.my_key().public);
    drop(rekey(&mut a, other.clone()));
    assert!(a.my_key().private == other.private, "installed");
    assert!(send(&mut a, b"x").iter().all(is_initiation), "send expired");
}

/// A key with the same public half but other private bytes (bits X25519 clamping ignores) keeps
/// the `mac1` key, as in Go (`device/cookie.go:44-66` derives it from the public key), so a
/// response to the retired initiation still passes `mac1`. It still completes nothing, also once
/// its receiver id has been drawn again for the fresh initiation: the Noise transcript is not that
/// initiation's. The retry completes and delivers the staged payload.
#[test]
fn a_response_to_a_retired_initiation_fails_under_the_same_public_half() {
    for hybrid in [false, true] {
        let (mut a, mut b) = pair_with(hybrid, None);
        let init = send(&mut a, b"queued");
        let old_id = sender_of_initiation(&init);
        let resp = peer_out(recv_initiation(&mut b, init));
        let mut raw = a.my_key().private.to_bytes();
        raw[0] ^= 1; // cleared by clamping
        let other = NodeKeyPair::from(NodePrivateKey::from(raw));
        assert_eq!(other.public, a.my_key().public);
        assert_eq!(rekey(&mut a, other).retired_initiations(), 1);

        a.state.ids.forced_ids.push(old_id);
        let fresh = fire(&mut a, 6);
        assert_eq!(initiations(&fresh).len(), 1, "hybrid={hybrid}");
        assert_eq!(a.peers[&ID].handshake.initiated_session_id(), Some(old_id));
        assert!(nothing(&a.recv(resp)), "hybrid={hybrid}: old response");
        complete(&mut a, &mut b, fresh, b"queued");
    }
}

/// Go `device/device.go:490-499`: the peer whose node key is the
/// new public key is removed with its keypairs, ids and timers, and reported. Other peers stay,
/// and the key can come back under another id without the `nodekey collision` panic.
#[test]
fn a_key_change_removes_the_peer_holding_the_new_key() {
    let (mut a, mut b) = pair_with(false, Some(Duration::from_secs(25)));
    connect(&mut a, &mut b, b"warm-up");
    let b_key = b.my_key().clone();
    let other = NodeKeyPair::new().public;
    a.upsert_peer(PeerId(2), cfg(other, &[2; 32].into(), false));
    assert!(a.session_id_count() > 0 && a.next_event().is_some());

    assert_eq!(rekey(&mut a, b_key.clone()).removed_peer(), Some(ID));
    assert_eq!(a.public_key(), b_key.public);
    assert_eq!((a.peer_key(ID), a.peer_id(b_key.public)), (None, None));
    assert_eq!(a.session_id_count(), 0, "its ids are freed");
    assert!(a.next_event().is_none(), "its timers are cancelled");
    assert_eq!(a.peer_key(PeerId(2)), Some(other));
    a.upsert_peer(PeerId(3), cfg(b_key.public, &[3; 32].into(), false));
    assert_eq!(a.peer_id(b_key.public), Some(PeerId(3)));
}

/// Go `cookieChecker.Init(publicKey)` in `SetPrivateKey` (`device/device.go:505`): `mac1` and the
/// responder-side cookie state follow the key. A cookie secret drawn under the old key does not
/// survive; `mac1` for the old key no longer verifies, `mac1` for the new key does.
#[test]
fn mac1_and_cookie_state_follow_the_key() {
    let (mut a, mut b) = pair();
    let junk = (0..UNDER_LOAD_INITIATIONS).map(|id| {
        let init = HandshakeInitiation {
            sender_id: SessionId::from(id),
            ..Default::default()
        };
        PacketMut::from(init.as_bytes())
    });
    a.recv_from(Some(ID), junk.collect::<Vec<_>>());
    let init = send(&mut b, b"x");
    let reply = only(peer_out(a.recv_from(Some(ID), init.clone())));
    assert!(matches!(
        Message::try_from(reply.as_ref()),
        Ok(Message::CookieReply(_))
    ));
    let identity = &a.state.identity;
    assert!(identity.cookies.has_secret() && identity.my_cookie.verify_macs(init[0].as_ref()));

    let new = NodeKeyPair::new();
    drop(rekey(&mut a, new.clone()));
    let identity = &a.state.identity;
    assert!(!identity.cookies.has_secret(), "fresh cookie state");
    assert!(
        !identity.my_cookie.verify_macs(init[0].as_ref()),
        "old mac1"
    );
    let mut probe = init[0].clone();
    crate::macs::MACSender::new(&new.public).write_macs(probe.as_mut());
    assert!(identity.my_cookie.verify_macs(probe.as_ref()), "new mac1");
}

/// The value a caller drops after its lock can leave the thread.
#[test]
fn the_retired_initiations_can_move_to_another_thread() {
    fn assert_send<T: Send + 'static>() {}
    assert_send::<KeyChanged>();
}

//! The key-change primitives (`docs/S4A2-SCOPE.md`): `Endpoint::set_private_key` and
//! `Endpoint::take_peers`, driven through the packet interface. Each test names the Go test it
//! adapts or the Go lines it checks (wireguard-go a8c4fbf), and asserts what must not happen as
//! well as what must. wireguard-go has no unit test of `SetPrivateKey`, `ExpireCurrentKeypairs` or
//! `RemoveAllPeers` semantics; `docs/s4a2-go-tests.md` maps the Go tests that exercise them.

use std::collections::HashSet;

use super::{
    keypair_tests::{
        ID, established, fire, initiations, is_initiation, is_transport, local, only, pad16, pair,
        peer_out, seam, send,
    },
    *,
};
use crate::{NodePrivateKey, Psk, messages::HandshakeInitiation};

/// Install `key`, prepared against the endpoint's current version.
fn rekey(ep: &mut Endpoint, key: Option<NodeKeyPair>) -> KeyChanged {
    let change = PreparedKeyChange::new(key, ep.peer_set_version());
    ep.set_private_key(change)
        .expect("prepared against the current version")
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
    drop(rekey(&mut a, Some(bad.clone())));
    assert_eq!(a.public_key(), Some(bad.public));
    drop(rekey(&mut a, Some(good.clone())));
    assert_eq!(a.public_key(), Some(good.public));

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
    drop(rekey(&mut a, Some(new.clone())));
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
/// been drawn again for the next initiation. Its retransmit timer goes with it (TL2's retransmit
/// invariant; with the timer kept, its expiry trips `handshake_timeout`'s assertion). Go retries at
/// that timer's deadline (`timers.go:87-116`); here the key-change recovery, one retransmit period
/// after the key change, starts a fresh handshake under the new key, without the hybrid retry bit,
/// and it delivers the staged payload.
#[test]
fn a_key_change_retires_the_initiation_with_its_retransmit_timer() {
    for hybrid in [false, true] {
        let (mut a, mut b) = pair_with(hybrid, None);
        let init = send(&mut a, b"queued");
        let old_id = sender_of_initiation(&init);
        let stored = a.peers[&ID].handshake.initiated_addr();
        let resp = peer_out(b.recv(init));
        a.peers.get_mut(&ID).unwrap().handshake_attempts = 3;

        let new = NodeKeyPair::new();
        let changed = rekey(&mut a, Some(new.clone()));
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
            !peer.timers.is_pending(TimerKind::Retransmit),
            "no retransmit timer without its initiation"
        );
        assert!(peer.retry_owed && a.recovery.is_some());
        assert_eq!(
            peer.handshake_attempts, 0,
            "the count goes with the initiation (K10)"
        );
        assert_eq!(a.session_id_count(), 0, "its id is freed");
        drop(changed);

        assert!(
            nothing(&a.recv(resp.clone())),
            "hybrid={hybrid}: old response"
        );
        assert!(
            fire(&mut a, 4).is_empty(),
            "nothing before a retransmit period"
        );
        assert_eq!(seam::staged(&a), 1);

        // The new initiation draws the retired one's id; the old response still completes nothing.
        a.state.ids.forced_ids.push(old_id);
        let fresh = fire(&mut a, 6);
        assert_eq!(initiations(&fresh).len(), 1, "hybrid={hybrid}");
        assert!(
            !crate::messages::is_retry(fresh[0].as_ref()),
            "a fresh handshake"
        );
        let peer = &a.peers[&ID];
        assert_eq!(peer.handshake.initiated_session_id(), Some(old_id));
        assert_eq!(peer.handshake_attempts, 0, "a fresh handshake, not a retry");
        assert!(peer.timers.is_pending(TimerKind::Retransmit));
        assert!(
            nothing(&a.recv(resp)),
            "hybrid={hybrid}: old response, reused id"
        );

        learn(&mut b, new.public);
        complete(&mut a, &mut b, fresh, b"queued");
    }
}

/// The retry intent a key change carries for a retired initiation survives packets the peer still
/// seals on an old keypair, as Go's kept retransmit timer does (`timers.go:87-116`; an
/// authenticated receive cancels only `newHandshake`, `timersAnyAuthenticatedPacketReceived`): a
/// peer whose only trigger was that initiation initiates again under the new key.
#[test]
fn a_packet_on_an_old_keypair_does_not_strand_the_retry() {
    let (mut a, mut b) = established(b"warm-up");
    drop(rekey(&mut a, Some(NodeKeyPair::new())));
    // An initiation under the first new key, which B does not know: it goes unanswered.
    assert_eq!(initiations(&send(&mut a, b"queued")).len(), 1);
    drop(rekey(&mut a, Some(NodeKeyPair::new())));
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
/// key settles the handshake a retired initiation was owed (review 96 R2-B1). The recovery then
/// starts nothing, and neither does it after a second key change expires that session, for a
/// peer with nothing staged. (A confirmation of a `next` the key change expired settles nothing:
/// `a_responder_keypair_waiting_in_next_is_receivable_but_not_sendable`.)
#[test]
fn the_peers_own_handshake_settles_the_owed_one() {
    for rotate_again in [false, true] {
        let (mut a, mut b) = pair();
        assert_eq!(initiations(&send(&mut a, b"queued")).len(), 1);
        let new = NodeKeyPair::new();
        drop(rekey(&mut a, Some(new.clone())));
        assert!(a.peers[&ID].retry_owed);

        learn(&mut b, new.public);
        let resp = peer_out(recv_initiation(&mut a, send(&mut b, b"hello")));
        let got = a.recv(peer_out(b.recv(resp)));
        assert_eq!(local(&got), [pad16(b"hello")]);
        assert_eq!(local(&b.recv(peer_out(got))), [pad16(b"queued")]);
        assert!(!a.peers[&ID].retry_owed, "settled by the peer's handshake");

        if rotate_again {
            drop(rekey(&mut a, Some(NodeKeyPair::new())));
        }
        let out = fire(&mut a, 6);
        assert!(initiations(&out).is_empty(), "rotate again: {rotate_again}");
        assert!(!a.peers[&ID].handshake.is_active());
    }
}

/// A withdrawal (`None`) spanning the recovery keeps the handshake a peer was owed: nothing can
/// start without a key, and the next change to a key starts it, delivering what was staged without
/// another send (review 96 R1-B1). Owed by a retired initiation with packets staged behind it, by
/// one with nothing staged (as a persistent keepalive or a receive-side rekey starts one), and by
/// packets sent while there was no key; and when a change to a key scheduled the recovery and
/// the withdrawal came before it was due, so it runs without a key and must keep the intent.
#[test]
fn a_withdrawal_keeps_the_owed_handshake_until_a_key_returns() {
    for case in [
        "staged",
        "nothing staged",
        "sent without a key",
        "recovery due without a key",
    ] {
        let (mut a, mut b) = pair();
        match case {
            "staged" => assert_eq!(initiations(&send(&mut a, b"queued")).len(), 1),
            "nothing staged" => {
                let peer = a.peers.get_mut(&ID).unwrap();
                peer.start_handshake(&mut a.state, &mut SendResult::default());
            }
            "recovery due without a key" => {
                let peer = a.peers.get_mut(&ID).unwrap();
                peer.start_handshake(&mut a.state, &mut SendResult::default());
                let retired = rekey(&mut a, Some(NodeKeyPair::new())).retired_initiations();
                assert_eq!(retired, 1);
                assert!(a.recovery.is_some(), "{case}");
            }
            _ => {}
        }
        let retired = rekey(&mut a, None).retired_initiations();
        let in_flight = matches!(case, "staged" | "nothing staged");
        assert_eq!(retired, usize::from(in_flight), "{case}");
        if case == "sent without a key" {
            assert!(send(&mut a, b"queued").is_empty());
        }
        assert!(
            a.dispatch_events(Instant::now() + Duration::from_secs(600))
                .to_peers
                .is_empty()
        );
        assert!(a.next_event().is_none(), "{case}");

        let new = NodeKeyPair::new();
        drop(rekey(&mut a, Some(new.clone())));
        assert!(a.next_event().is_some(), "{case}: the recovery is due");
        let init = fire(&mut a, 6);
        assert_eq!(initiations(&init).len(), 1, "{case}");
        learn(&mut b, new.public);
        let resp = peer_out(recv_initiation(&mut b, init));
        let data = peer_out(a.recv(resp));
        let delivered = local(&b.recv(data));
        if matches!(case, "staged" | "sent without a key") {
            assert_eq!(delivered, [pad16(b"queued")], "{case}");
        }
    }
}

/// Go `keepKeyFreshReceiving` is one-shot per keypair; a packet received while there is no key,
/// when no initiation can go out, does not use it up, so a packet after a key returns still asks
/// for the rekey (review 96 R1-B1).
#[test]
fn a_receive_without_a_key_keeps_the_receive_rekey_for_later() {
    let (mut a, mut b) = established(b"warm-up");
    seam::backdate_current(
        &mut a,
        crate::session::REKEY_AFTER_TIME_RECEIVING + Duration::from_secs(1),
    );
    drop(rekey(&mut a, None));
    let got = a.recv(send(&mut b, b"keyless"));
    assert_eq!(local(&got), [pad16(b"keyless")]);
    assert!(got.to_peers.is_empty());

    drop(rekey(&mut a, Some(NodeKeyPair::new())));
    let got = a.recv(send(&mut b, b"keyed"));
    assert_eq!(local(&got), [pad16(b"keyed")]);
    assert_eq!(initiations(&peer_out(got)).len(), 1);
}

/// A key change leaves an armed reactive keepalive, its deadline and its owed repeat alone (Go's
/// `SetPrivateKey` touches no timer of a peer it keeps, `device/device.go:471-524`). Due before the recovery, its expiry starts the
/// handshake (Go `SendKeepalive`); due after it, it finds that handshake in flight and starts no
/// other: only that handshake's retry follows (review 96 R1-B2).
#[test]
fn a_key_change_leaves_the_reactive_keepalive_alone() {
    for (due, first) in [(1, 2), (8, 6)] {
        let (mut a, _b) = established(b"warm-up");
        drop(rekey(&mut a, Some(NodeKeyPair::new())));
        assert_eq!(initiations(&send(&mut a, b"queued")).len(), 1);
        let at = Instant::now() + Duration::from_secs(due);
        let Endpoint { state, peers, .. } = &mut a;
        peers.get_mut(&ID).unwrap().timers.arm(
            &mut state.scheduler,
            ID,
            TimerKind::Keepalive,
            TimeRange::new(at, at),
        );
        a.peers.get_mut(&ID).unwrap().send_another_keepalive = true;
        drop(rekey(&mut a, Some(NodeKeyPair::new())));
        let peer = &a.peers[&ID];
        assert!(peer.timers.is_pending(TimerKind::Keepalive) && peer.send_another_keepalive);
        let out = fire(&mut a, first);
        assert_eq!(initiations(&out).len(), 1, "keepalive due at {due} s");
        // Only that initiation's own retry follows.
        assert_eq!(initiations(&fire(&mut a, 9)).len(), 1);
        assert_eq!(
            a.peers[&ID].handshake_attempts, 1,
            "keepalive due at {due} s"
        );
    }
}

/// K10 (Go `Handshake.Clear` leaves `lastTimestamp` and `lastInitiationConsumption`,
/// `noise-protocol.go:322-331`): a key change keeps the replay floor and the initiation rate.
/// With the same key back, a replayed initiation is refused, and so is a new one inside 20 ms of
/// the last accepted; just past it, that one is answered. T1: a peer taken and added again starts
/// without either, as a new Go `Peer` does, while the endpoint's TAI64N clock and its handshake
/// load go on.
#[test]
fn a_key_change_keeps_the_replay_floor_and_the_initiation_rate() {
    let (mut a, mut b) = pair();
    let t0 = Instant::now() + REKEY_TIMEOUT * 100;
    let init = send(&mut b, b"x");
    assert_eq!(peer_out(a.recv_from_at(None, init.clone(), t0)).len(), 1);
    let key = a.my_key().clone();
    drop(rekey(&mut a, Some(NodeKeyPair::new())));
    drop(rekey(&mut a, Some(key)));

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

    // T1: the taken peer's records go with it.
    let (key_b, psk) = (b.my_key().public, a.peers[&ID].config.psk.clone());
    drop(a.take_peers());
    a.upsert_peer(ID, cfg(key_b, &psk, false));
    assert_eq!(
        peer_out(a.recv_from_at(None, init, t0)).len(),
        1,
        "a fresh replay floor"
    );
    // The endpoint's clock goes on: D, which accepted C's earlier initiation, stamped an hour
    // ahead of the wall clock, accepts the next, which a fresh clock would stamp below it.
    let (mut c, mut d) = pair();
    let ahead = std::time::SystemTime::now() + Duration::from_secs(3600);
    c.state.timestamps.now_from_systemtime(ahead);
    let first = send(&mut c, b"first");
    complete(&mut c, &mut d, first, b"first");
    let psk = c.peers[&ID].config.psk.clone();
    let now = Instant::now();
    c.state.load.under_load_until = Some(now + Duration::from_secs(60));
    drop(c.take_peers());
    assert!(c.state.load.under_load(now), "the load goes on");
    c.upsert_peer(ID, cfg(d.my_key().public, &psk, false));
    let again = send(&mut c, b"again");
    assert_eq!(
        peer_out(recv_initiation(&mut d, again)).len(),
        1,
        "a later timestamp"
    );
}

/// The maintainer's guard in `handshake_timeout` (`debug_assert!(self.handshake.is_active(), "a
/// retransmit timer outlived its initiation")`) is not reached through a key change. Withdrawn
/// (`None`), nothing replaces the retired initiation's retransmit timer, so its old event is the
/// only one due: had the key change kept that timer, its expiry would trip the assertion here
/// (M32, M35). To a key, the recovery in the same batch arms a new timer before the old event
/// runs, and the dispatch gate refuses the old one: exactly one initiation goes out.
#[test]
fn a_key_change_does_not_trip_the_retransmit_assertion() {
    for key in [None, Some(NodeKeyPair::new())] {
        let keyed = key.is_some();
        let (mut a, _b) = pair();
        assert_eq!(initiations(&send(&mut a, b"queued")).len(), 1);
        drop(rekey(&mut a, key));
        let out = fire(&mut a, 6);
        assert_eq!(
            initiations(&out).len(),
            usize::from(keyed),
            "keyed={keyed}: {out:?}"
        );
    }
}

/// TL2's retransmit invariant (`docs/TL2-SCOPE.md`, "Retransmit timer invariant") on every path of
/// `set_private_key` and `take_peers`: a peer owns a retransmit timer exactly while it has an
/// initiation active. Checked after a key change with and without an initiation in flight, to a
/// key and to `None`, the same key, the removal of the peer holding the new key, and
/// `take_peers`; then every timer runs, an hour of them, without tripping `handshake_timeout`'s
/// assertion.
#[test]
fn no_retransmit_timer_outlives_its_initiation_across_a_key_change() {
    fn check(ep: &Endpoint, what: &str) {
        for (id, peer) in &ep.peers {
            assert_eq!(
                peer.timers.is_pending(TimerKind::Retransmit),
                peer.handshake.is_active(),
                "{what}: {id:?}"
            );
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
    drop(rekey(&mut a, Some(NodeKeyPair::new())));
    check(&a, "new key");
    assert!(
        !a.peers[&PeerId(3)].retry_owed,
        "no retry intent where no initiation was in flight"
    );
    run_timers(&mut a, "new key");

    let (mut a, holder) = fresh();
    assert_eq!(rekey(&mut a, Some(holder)).removed_peer(), Some(PeerId(2)));
    check(&a, "holder removed");
    run_timers(&mut a, "holder removed");

    let (mut a, _) = fresh();
    let same = a.my_key().clone();
    assert_eq!(rekey(&mut a, Some(same)).retired_initiations(), 0);
    check(&a, "same key");
    run_timers(&mut a, "same key");

    let (mut a, _) = fresh();
    drop(rekey(&mut a, None));
    check(&a, "no key");
    run_timers(&mut a, "no key");

    let (mut a, _) = fresh();
    let retired = a.take_peers();
    assert_eq!(retired.len(), 3);
    assert!(a.next_event().is_none(), "the timers left with the peers");
    a.upsert_peer(ID, cfg(NodeKeyPair::new().public, &psk, false));
    check(&a, "take_peers");
    run_timers(&mut a, "take_peers");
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
    drop(rekey(&mut a, Some(k1.clone())));
    learn(&mut b, k1.public);
    let init = send(&mut a, b"k1");
    complete(&mut a, &mut b, init, b"k1");
    let on_second = send(&mut b, b"second");
    assert_eq!(a.session_id_count(), 2, "current and previous");

    let k2 = NodeKeyPair::new();
    drop(rekey(&mut a, Some(k2.clone())));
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
        drop(rekey(&mut a, Some(new.clone())));
        assert_eq!(a.session_id_count(), 1, "next kept");
        let init = send(&mut a, b"reply");
        assert!(init.iter().all(is_initiation));

        let mut out = a.recv(peer_out(b.recv(resp)));
        assert_eq!(local(&out), [pad16(b"confirming")], "hybrid={hybrid}");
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

/// The peer confirms, with no data staged on either side, the `next` a key change expired: Go
/// cancels its kept retransmit there and, with nothing staged, starts nothing (`timers.go:205-211`,
/// `send.go:568-578`). Here the confirmation is delivered, seals nothing and starts nothing, and
/// the handshake the retired initiation was owed stays owed: the recovery starts it, also when
/// the key was withdrawn and restored meanwhile (review 96 R3-N1).
#[test]
fn a_confirmation_on_an_expired_next_keeps_the_owed_handshake() {
    for withdraw in [false, true] {
        let (mut a, mut b) = pair();
        let resp = peer_out(a.recv(send(&mut b, b"confirming")));
        a.peers
            .get_mut(&ID)
            .unwrap()
            .start_handshake(&mut a.state, &mut SendResult::default());
        let new = NodeKeyPair::new();
        assert_eq!(rekey(&mut a, Some(new.clone())).retired_initiations(), 1);
        if withdraw {
            drop(rekey(&mut a, None));
        }

        let got = a.recv(peer_out(b.recv(resp)));
        assert_eq!(local(&got), [pad16(b"confirming")], "withdraw={withdraw}");
        assert!(peer_out(got).is_empty(), "nothing sealed or started");
        assert!(a.peers[&ID].retry_owed, "withdraw={withdraw}: still owed");

        if withdraw {
            drop(rekey(&mut a, Some(new.clone())));
        }
        let init = fire(&mut a, 6);
        assert_eq!(initiations(&init).len(), 1, "withdraw={withdraw}");
        learn(&mut b, new.public);
        drop(a.recv(peer_out(recv_initiation(&mut b, init))));
        let peer = &a.peers[&ID];
        assert!(peer.keypairs.sendable(Instant::now()).is_some() && !peer.retry_owed);
    }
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
    assert_eq!(rekey(&mut a, Some(new.clone())).retired_initiations(), 1);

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

/// Go keepalives go through `SendKeepalive` → `SendStagedPackets` (`device/send.go:85-107`,
/// `:573-578`; `expiredPersistentKeepalive`, `expiredSendKeepalive`, `device/timers.go:118-126`,
/// `:158-162`): a keepalive due while `current` may not send stages an empty packet and starts a
/// handshake. After a key change this brings an idle peer back, for the persistent and the
/// reactive keepalive. Without a key neither sends anything.
#[test]
fn a_due_keepalive_after_a_key_change_starts_a_handshake() {
    // Persistent keepalive.
    let (mut a, mut b) = pair_with(false, Some(Duration::from_secs(25)));
    connect(&mut a, &mut b, b"warm-up");
    let new = NodeKeyPair::new();
    drop(rekey(&mut a, Some(new.clone())));
    learn(&mut b, new.public);
    let init = fire(&mut a, 26);
    assert!(init.iter().all(is_initiation) && init.len() == 1);
    let data = peer_out(a.recv(peer_out(b.recv(init))));
    assert_eq!(
        local(&b.recv(data)),
        [PacketMut::new(0)],
        "the staged keepalive"
    );
    assert!(is_transport(&only(fire(&mut a, 52))), "armed again");

    // Reactive keepalive: B's data on the old keypair arms it, A has nothing to send back.
    let (mut a, mut b) = established(b"warm-up");
    drop(rekey(&mut a, Some(new.clone())));
    assert_eq!(local(&a.recv(send(&mut b, b"data"))), [pad16(b"data")]);
    let init = fire(&mut a, 11);
    assert!(init.iter().all(is_initiation) && init.len() == 1);
    learn(&mut b, new.public);
    let data = peer_out(a.recv(peer_out(b.recv(init))));
    assert_eq!(local(&b.recv(data)), [PacketMut::new(0)]);

    // No key: nothing at all.
    let (mut a, mut b) = pair_with(false, Some(Duration::from_secs(25)));
    connect(&mut a, &mut b, b"warm-up");
    drop(rekey(&mut a, None));
    assert_eq!(local(&a.recv(send(&mut b, b"data"))), [pad16(b"data")]);
    assert!(fire(&mut a, 600).is_empty());
    assert_eq!(a.session_id_count(), 1, "no initiation id");
}

/// Go `SetPrivateKey` returns early for the same key (`device/device.go:477-479`): nothing is
/// expired, retired or removed (not even a peer holding the key, since Go returns before its
/// removal loop), and the version stays. `None` → `None` too.
#[test]
fn the_same_key_changes_nothing() {
    let (mut a, mut b) = established(b"warm-up");
    let same = a.my_key().clone();
    a.upsert_peer(PeerId(2), cfg(same.public, &[2; 32].into(), false));
    a.send([(PeerId(2), vec![PacketMut::from(&b"x"[..])])]);
    let (version, ids, timers) = (a.peer_set_version(), a.session_id_count(), a.next_event());

    let changed = rekey(&mut a, Some(same.clone()));
    assert_eq!(
        (changed.removed_peer(), changed.retired_initiations()),
        (None, 0)
    );
    assert_eq!(a.peer_set_version(), version);
    assert_eq!(a.peer_key(PeerId(2)), Some(same.public));
    assert!(a.peers[&PeerId(2)].handshake.is_active());
    assert_eq!((a.session_id_count(), a.next_event()), (ids, timers));
    let out = send(&mut a, b"same keypair");
    assert!(out.iter().all(is_transport));
    assert_eq!(local(&b.recv(out)), [pad16(b"same keypair")]);

    drop(rekey(&mut a, None));
    let version = a.peer_set_version();
    drop(rekey(&mut a, None));
    assert_eq!(a.peer_set_version(), version);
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
    let version = a.peer_set_version();
    drop(rekey(&mut a, Some(other.clone())));
    assert_ne!(a.peer_set_version(), version);
    assert!(a.my_key().private == other.private, "installed");
    assert!(send(&mut a, b"x").iter().all(is_initiation), "send expired");
}

/// A key with the same public half but other private bytes (bits X25519 clamping ignores) keeps
/// the `mac1` key, as in Go (`device/cookie.go:44-66` derives it from the public key), so a
/// response to the retired initiation still passes `mac1`. It still completes nothing, also once
/// its receiver id has been drawn again for the fresh initiation: the Noise transcript is not that
/// initiation's. The fresh one completes and delivers the staged payload.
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
        assert_eq!(rekey(&mut a, Some(other)).retired_initiations(), 1);

        a.state.ids.forced_ids.push(old_id);
        let fresh = fire(&mut a, 6);
        assert_eq!(initiations(&fresh).len(), 1, "hybrid={hybrid}");
        assert_eq!(a.peers[&ID].handshake.initiated_session_id(), Some(old_id));
        assert!(nothing(&a.recv(resp)), "hybrid={hybrid}: old response");
        complete(&mut a, &mut b, fresh, b"queued");
    }
}

/// Design §4.1 self-key collision; Go `device/device.go:490-499`: the peer whose node key is the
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

    assert_eq!(rekey(&mut a, Some(b_key.clone())).removed_peer(), Some(ID));
    assert_eq!(a.public_key(), Some(b_key.public));
    assert_eq!((a.peer_key(ID), a.peer_id(b_key.public)), (None, None));
    assert_eq!(a.session_id_count(), 0, "its ids are freed");
    assert!(a.next_event().is_none(), "its timers are cancelled");
    assert_eq!(a.peer_key(PeerId(2)), Some(other));
    a.upsert_peer(PeerId(3), cfg(b_key.public, &[3; 32].into(), false));
    assert_eq!(a.peer_id(b_key.public), Some(PeerId(3)));
}

/// Design §4.1 `StalePrepared`: a change prepared before any peer-set edit is refused and changes
/// nothing (key, peers, ids, timers, keypairs); it comes back whole and, prepared again, applies.
/// A configuration-only update does not make it stale.
#[test]
fn a_stale_prepared_change_is_refused_and_changes_nothing() {
    type Edit = fn(&mut Endpoint, NodePublicKey);
    let edits: [(&str, Edit); 4] = [
        ("new peer", |ep, key| {
            ep.upsert_peer(PeerId(2), cfg(key, &[2; 32].into(), false));
        }),
        ("peer key change", |ep, _| {
            learn(ep, NodeKeyPair::new().public)
        }),
        ("removal", |ep, _| assert!(ep.remove_peer(ID))),
        ("take_peers", |ep, _| drop(ep.take_peers())),
    ];
    for (what, edit) in edits {
        let (mut a, _b) = established(b"warm-up");
        let new = NodeKeyPair::new();
        let base = a.peer_set_version();
        let change = PreparedKeyChange::new(Some(new.clone()), base);
        edit(&mut a, new.public);
        let (key, ids, timers) = (a.public_key(), a.session_id_count(), a.next_event());
        let peers: Vec<_> = a.peers.keys().copied().collect();

        let refused = a.set_private_key(change).expect_err(what);
        assert_eq!(refused.current(), a.peer_set_version());
        assert_ne!(refused.current(), base, "{what}");
        assert!(refused.to_string().contains("prepared against"));
        assert_eq!(
            (a.public_key(), a.session_id_count(), a.next_event()),
            (key, ids, timers)
        );
        assert_eq!(a.peers.keys().copied().collect::<Vec<_>>(), peers, "{what}");
        if a.peers.get(&ID).is_some_and(|p| p.keypairs.has_current()) {
            let sent = send(&mut a, b"x");
            assert!(
                sent.len() == 1 && is_transport(&sent[0]),
                "{what}: not expired"
            );
        }
        let change = refused.into_inner();
        assert_eq!(
            (change.base(), change.public_key()),
            (base, Some(new.public))
        );
        let again = PreparedKeyChange::new(Some(new.clone()), a.peer_set_version());
        drop(a.set_private_key(again).expect(what));
        assert_eq!(a.public_key(), Some(new.public));
    }

    let (mut a, _b) = established(b"warm-up");
    let change = PreparedKeyChange::new(Some(NodeKeyPair::new()), a.peer_set_version());
    let c = PeerConfig {
        persistent_keepalive_interval: Some(Duration::from_secs(25)),
        hybrid: true,
        ..config(&a)
    };
    a.upsert_peer(ID, c);
    assert!(a.set_private_key(change).is_ok(), "configuration only");
}

/// K1 with an initiation in flight: a refused change leaves it, its retransmit timer and the
/// packet staged behind it; that handshake then completes and delivers the packet.
#[test]
fn a_stale_change_leaves_the_initiation_in_flight() {
    let (mut a, mut b) = pair();
    let init = send(&mut a, b"queued");
    let change = PreparedKeyChange::new(Some(NodeKeyPair::new()), a.peer_set_version());
    a.upsert_peer(
        PeerId(2),
        cfg(NodeKeyPair::new().public, &[2; 32].into(), false),
    );
    assert!(a.set_private_key(change).is_err());
    let peer = &a.peers[&ID];
    assert!(peer.handshake.is_active() && peer.timers.is_pending(TimerKind::Retransmit));
    assert!(!peer.retry_owed && a.recovery.is_none());
    assert_eq!(seam::staged(&a), 1);
    complete(&mut a, &mut b, init, b"queued");
}

/// Which operations move the version, and that versions are unique across endpoints: a change
/// prepared on another endpoint is refused.
#[test]
fn every_peer_set_change_moves_the_version() {
    let mut ep = Endpoint::new(NodeKeyPair::new());
    let mut seen = HashSet::from([ep.peer_set_version()]);
    let (k1, k2, psk) = (
        NodeKeyPair::new().public,
        NodeKeyPair::new().public,
        Psk::from([1; 32]),
    );
    type Step = fn(&mut Endpoint, NodePublicKey, NodePublicKey, &Psk);
    let steps: [(&str, bool, Step); 8] = [
        ("new peer", true, |ep, k1, _, psk| {
            drop(ep.upsert_peer(ID, cfg(k1, psk, false)))
        }),
        ("configuration only", false, |ep, k1, _, psk| {
            drop(ep.upsert_peer(ID, cfg(k1, psk, true)))
        }),
        ("peer key", true, |ep, _, k2, psk| {
            drop(ep.upsert_peer(ID, cfg(k2, psk, true)))
        }),
        ("pre-shared key", true, |ep, _, k2, _| {
            drop(ep.upsert_peer(ID, cfg(k2, &[9; 32].into(), true)))
        }),
        ("removal", true, |ep, _, _, _| assert!(ep.remove_peer(ID))),
        ("unknown removal", false, |ep, _, _, _| {
            assert!(!ep.remove_peer(ID))
        }),
        ("new key", true, |ep, _, _, _| {
            drop(rekey(ep, Some(NodeKeyPair::new())))
        }),
        ("take_peers", true, |ep, _, _, _| drop(ep.take_peers())),
    ];
    for (what, moves, step) in steps {
        let before = ep.peer_set_version();
        step(&mut ep, k1, k2, &psk);
        let after = ep.peer_set_version();
        if moves {
            assert!(seen.insert(after), "{what}: a new version");
        } else {
            assert_eq!(after, before, "{what}: unchanged");
        }
    }
    let other = Endpoint::new(NodeKeyPair::new());
    assert!(
        seen.insert(other.peer_set_version()),
        "unique across endpoints"
    );
    let foreign = PreparedKeyChange::new(None, other.peer_set_version());
    assert!(ep.set_private_key(foreign).is_err());
}

/// wireguard-go `RemoveAllPeers` (`device/device.go:670-679`), as `genConfigs`' `replace_peers=true`
/// uses it before configuring the same peers again (`device/device_test.go:71`, `:85`), adapted to
/// populated state: peers, indexes and timers leave together and the key stays. The same node key
/// comes back under a fresh `PeerId` and handshakes. A peer re-added under a reused `PeerId`, while
/// the taken peers' timers (persistent keepalive, retransmit) would be due, sees none of them.
#[test]
fn take_peers_then_re_add() {
    let (mut a, mut b) = pair_with(false, Some(Duration::from_secs(25)));
    connect(&mut a, &mut b, b"warm-up");
    let psk = a.peers[&ID].config.psk.clone();
    let b_public = b.my_key().public;
    a.upsert_peer(PeerId(2), cfg(NodeKeyPair::new().public, &psk, false));
    a.send([(PeerId(2), vec![PacketMut::from(&b"pending"[..])])]);
    let (key, version) = (a.public_key(), a.peer_set_version());

    let retired = a.take_peers();
    assert_eq!((retired.len(), retired.is_empty()), (2, false));
    assert!(a.peers.is_empty() && a.next_event().is_none());
    assert_eq!((a.session_id_count(), a.peer_id(b_public)), (0, None));
    assert_eq!(a.public_key(), key, "the key is kept");
    assert_ne!(a.peer_set_version(), version);
    assert!(nothing(&a.recv(send(&mut b, b"old keypair"))));

    // Reused ids, with the old timers long due.
    a.upsert_peer(ID, cfg(NodeKeyPair::new().public, &psk, false));
    a.upsert_peer(PeerId(2), cfg(NodeKeyPair::new().public, &psk, false));
    assert!(
        a.dispatch_events(Instant::now() + Duration::from_secs(600))
            .to_peers
            .is_empty()
    );

    // B's key again, under a fresh id.
    let fresh = PeerId(9);
    a.upsert_peer(fresh, cfg(b_public, &psk, false));
    let init = a
        .send([(fresh, vec![PacketMut::from(&b"again"[..])])])
        .to_peers
        .remove(&fresh);
    let resp = peer_out(recv_initiation(&mut b, init.unwrap()));
    let data = a.recv(resp).to_peers.remove(&fresh).unwrap();
    assert_eq!(local(&b.recv(data)), [pad16(b"again")]);
    drop(retired);
    assert_eq!(a.peer_id(b_public), Some(fresh));
}

/// T1 with a key-change recovery scheduled: it leaves with the peers. Nothing is due on the
/// endpoint, a send to a taken `PeerId` reaches nothing, and a peer added under that id is not
/// started by it.
#[test]
fn take_peers_clears_a_scheduled_recovery() {
    let (mut a, _b) = pair();
    assert_eq!(initiations(&send(&mut a, b"queued")).len(), 1);
    drop(rekey(&mut a, Some(NodeKeyPair::new())));
    assert!(a.recovery.is_some());
    let psk = a.peers[&ID].config.psk.clone();

    drop(a.take_peers());
    assert!(a.next_event().is_none(), "no recovery left");
    assert!(send(&mut a, b"to a taken id").is_empty());
    a.upsert_peer(ID, cfg(NodeKeyPair::new().public, &psk, false));
    assert!(a.next_event().is_none());
    assert!(fire(&mut a, 600).is_empty());
    assert!(!a.peers[&ID].handshake.is_active());
}

/// `None` withdraws the key (the design's inert key, §4.1; not a Go state, whose zero private key
/// is still a key): no initiation is created (by a send or a timer) or answered, and no response
/// is completed, while the receive keypairs still decrypt.
/// One negative assertion per handshake entry point. Then the withdrawal order of S3b-1a (key
/// cleared, peers taken), and recovery with a key and the peer again.
#[test]
fn with_no_key_the_endpoint_neither_creates_nor_answers_handshakes() {
    let (mut a, mut b) = pair();
    // B's initiation to A's key, which A would answer with a key.
    let init_old = send(&mut b, b"to nobody");
    connect(&mut a, &mut b, b"warm-up");
    let (a_key, psk) = (a.my_key().clone(), a.peers[&ID].config.psk.clone());
    // A response that will arrive after the key is cleared.
    let (mut c, mut d) = pair();
    let resp_to_c = peer_out(d.recv(send(&mut c, b"pending")));

    assert_eq!(rekey(&mut a, None).retired_initiations(), 0);
    assert_eq!(a.public_key(), None);
    assert_eq!(
        local(&a.recv(send(&mut b, b"still"))),
        [pad16(b"still")],
        "receive"
    );
    let ids = a.session_id_count();
    assert!(send(&mut a, b"staged").is_empty(), "create: send");
    assert_eq!(seam::staged(&a), 1);
    assert!(
        a.dispatch_events(Instant::now() + Duration::from_secs(600))
            .to_peers
            .is_empty()
    );
    assert!(!a.peers[&ID].handshake.is_active(), "create: timers");
    assert_eq!(
        seam::staged(&a),
        1,
        "the due keepalive found something staged"
    );
    assert!(nothing(&a.recv_from(Some(ID), init_old)), "answer");
    assert_eq!(a.session_id_count(), ids);

    // The response entry point: unreachable through `set_private_key`, which takes initiations out.
    c.state.identity = None;
    assert!(nothing(&c.recv(resp_to_c)), "complete");
    assert!(c.peers[&ID].handshake.is_active());

    assert_eq!(a.take_peers().len(), 1);
    drop(rekey(&mut a, Some(a_key)));
    a.upsert_peer(ID, cfg(b.my_key().public, &psk, false));
    connect(&mut a, &mut b, b"back");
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
    let identity = a.state.identity.as_deref().unwrap();
    assert!(identity.cookies.has_secret() && identity.my_cookie.verify_macs(init[0].as_ref()));

    let new = NodeKeyPair::new();
    drop(rekey(&mut a, Some(new.clone())));
    let identity = a.state.identity.as_deref().unwrap();
    assert!(!identity.cookies.has_secret(), "fresh cookie state");
    assert!(
        !identity.my_cookie.verify_macs(init[0].as_ref()),
        "old mac1"
    );
    let mut probe = init[0].clone();
    crate::macs::MACSender::new(&new.public).write_macs(probe.as_mut());
    assert!(identity.my_cookie.verify_macs(probe.as_ref()), "new mac1");
}

/// The values a caller drops after its lock can leave the thread.
#[test]
fn the_retired_values_can_move_to_another_thread() {
    fn assert_send<T: Send + 'static>() {}
    assert_send::<RetiredPeers>();
    assert_send::<KeyChanged>();
    assert_send::<PreparedKeyChange>();
    assert_send::<StalePrepared>();
}

/// An endpoint with peers `0..n`, each owing a key-change recovery handshake under a new key:
/// with `retired`, its initiation in flight was retired by the key change; otherwise a packet was
/// staged while the key was withdrawn (no initiation to set up, so large `n` stays cheap).
fn owing(n: u32, retired: bool) -> Endpoint {
    let mut ep = Endpoint::new(NodeKeyPair::new());
    let psk = rand::random::<Psk>();
    for i in 0..n {
        ep.upsert_peer(PeerId(i), cfg(NodeKeyPair::new().public, &psk, false));
    }
    if !retired {
        drop(rekey(&mut ep, None));
    }
    let pings = (0..n).map(|i| (PeerId(i), vec![PacketMut::from(&b"ping"[..])]));
    let out = ep.send(pings);
    assert_eq!(out.to_peers.len(), if retired { n as usize } else { 0 });
    let changed = rekey(&mut ep, Some(NodeKeyPair::new()));
    assert_eq!(
        changed.retired_initiations(),
        if retired { n as usize } else { 0 }
    );
    assert!(ep.recovery.is_some());
    ep
}

/// Seam: make the scheduled recovery due now, so the retransmit timers the recovery arms (5 s
/// on) cannot come due in the same calls. Returns that instant.
fn recovery_due(ep: &mut Endpoint) -> Instant {
    assert!(ep.recovery.is_some(), "a recovery is scheduled");
    let now = Instant::now();
    ep.recovery = Some(TimeRange::new(now, now));
    now
}

/// One `dispatch_events` call at `now`: the peers it sent a handshake initiation to, each one.
fn recovery_call(ep: &mut Endpoint, now: Instant) -> Vec<PeerId> {
    let out = ep.dispatch_events(now);
    out.to_peers
        .into_iter()
        .map(|(id, packets)| {
            assert!(packets.len() == 1 && is_initiation(&packets[0]), "{id:?}");
            id
        })
        .collect()
}

/// Call `dispatch_events` at `now` while `next_event` says a call is due then, as a host does,
/// at most `limit` times: the peers each call started.
fn drain(ep: &mut Endpoint, now: Instant, limit: usize) -> Vec<Vec<PeerId>> {
    let mut calls = Vec::new();
    while ep.next_event().is_some_and(|due| due.start() <= now) {
        assert!(calls.len() < limit, "the recovery makes no progress");
        calls.push(recovery_call(ep, now));
        if ep.recovery.is_some() {
            assert_eq!(
                ep.next_event().map(|due| due.end()),
                Some(now),
                "the next call is due at once, with no coalescing tail"
            );
        }
    }
    calls
}

/// Every peer in `calls` once, and their number.
fn started_once(calls: &[Vec<PeerId>]) -> HashSet<PeerId> {
    let all: Vec<_> = calls.iter().flatten().copied().collect();
    let set: HashSet<_> = all.iter().copied().collect();
    assert_eq!(set.len(), all.len(), "a peer started twice");
    set
}

/// D-K2's recovery pass, bounded: with no other timer due, one `dispatch_events` call starts at
/// most [`RECOVERY_BATCH`] owed handshakes and reports the next call as due at once while a peer
/// still waits; the call that leaves none waiting asks for nothing more, also when it ends
/// exactly at the cap. Each peer is started once, with a fresh initiation. (Go: one timer per
/// peer, `device/timers.go:31-49`.)
#[test]
fn the_recovery_starts_at_most_a_batch_per_call() {
    let batch = RECOVERY_BATCH as u32;
    for (n, expected) in [(2 * batch, vec![8, 8]), (3 * batch + 3, vec![8, 8, 8, 3])] {
        assert_eq!(RECOVERY_BATCH, 8);
        let mut a = owing(n, true);
        let now = recovery_due(&mut a);
        let calls = drain(&mut a, now, expected.len());
        assert_eq!(
            calls.iter().map(Vec::len).collect::<Vec<_>>(),
            expected,
            "n={n}"
        );
        assert_eq!(started_once(&calls), (0..n).map(PeerId).collect());
        assert!(a.recovery.is_none(), "n={n}: nothing left to recover");
        assert!(a.next_event().is_some_and(|due| due.start() > now));
        for peer in a.peers.values() {
            assert!(peer.handshake.is_active() && !peer.retry_owed);
            assert_eq!(peer.handshake_attempts, 0);
            assert!(peer.timers.is_pending(TimerKind::Retransmit));
        }
    }
}

/// With a fixed set of waiting peers under one key and nothing else running, the recovery starts
/// every one of them, in `n / RECOVERY_BATCH` passes.
fn the_recovery_reaches_every_peer(n: u32) {
    let mut a = owing(n, false);
    let now = recovery_due(&mut a);
    let calls = drain(&mut a, now, n as usize);
    assert_eq!(calls.len(), n as usize / RECOVERY_BATCH);
    assert!(calls.iter().all(|call| call.len() == RECOVERY_BATCH));
    assert_eq!(started_once(&calls).len(), n as usize);
    assert!(a.recovery.is_none());
}

#[test]
fn the_recovery_reaches_every_peer_of_200() {
    the_recovery_reaches_every_peer(200);
}

/// At the size the cap was measured for (`benches/key_change.rs`, `recovery-*`).
#[test]
#[ignore = "5,000 initiations take about 40 s in a debug build; run with --ignored"]
fn the_recovery_reaches_every_peer_of_5000() {
    the_recovery_reaches_every_peer(5_000);
}

/// Between recovery calls the endpoint carries traffic as usual: data both ways with a peer that
/// has a session under the new key, and a send to a peer still waiting starts its handshake,
/// which the later calls then leave alone.
#[test]
fn packets_flow_between_recovery_calls() {
    let (mut a, mut b) = pair();
    let psk = rand::random::<Psk>();
    let waiting: Vec<_> = (100..120).map(PeerId).collect();
    for &id in &waiting {
        a.upsert_peer(id, cfg(NodeKeyPair::new().public, &psk, false));
    }
    let pings = waiting
        .iter()
        .map(|&id| (id, vec![PacketMut::from(&b"ping"[..])]));
    assert_eq!(a.send(pings).to_peers.len(), waiting.len());
    let key = NodeKeyPair::new();
    drop(rekey(&mut a, Some(key.clone())));
    learn(&mut b, key.public);
    connect(&mut a, &mut b, b"under the new key");

    let now = recovery_due(&mut a);
    let mut calls = vec![recovery_call(&mut a, now)];
    assert_eq!(calls[0].len(), RECOVERY_BATCH);
    assert!(!calls[0].contains(&ID));

    let data = send(&mut a, b"between calls");
    assert!(data.iter().all(is_transport));
    assert_eq!(local(&b.recv(data)), [pad16(b"between calls")]);
    let back = send(&mut b, b"and back");
    assert_eq!(local(&a.recv(back)), [pad16(b"and back")]);
    let next = *waiting.iter().find(|id| !calls[0].contains(id)).unwrap();
    let out = a.send([(next, vec![PacketMut::from(&b"now"[..])])]);
    assert!(out.to_peers[&next].iter().all(is_initiation));

    calls.extend(drain(&mut a, now, 3));
    let started = started_once(&calls);
    assert_eq!(started.len(), waiting.len() - 1);
    assert!(!started.contains(&next) && !started.contains(&ID));
    assert!(a.recovery.is_none());
}

/// Peers that started their handshakes themselves leave the recovery nothing to do: its call
/// sends nothing and schedules no other.
#[test]
fn no_recovery_call_is_scheduled_once_no_peer_waits() {
    let mut a = owing(10, true);
    let pings = (0..10).map(|i| (PeerId(i), vec![PacketMut::from(&b"ping"[..])]));
    assert_eq!(a.send(pings).to_peers.len(), 10);
    let now = recovery_due(&mut a);
    assert!(a.dispatch_events(now).to_peers.is_empty());
    assert!(a.recovery.is_none());
    assert!(a.next_event().is_some_and(|due| due.start() > now));
}

/// A withdrawal in the middle of the recovery: the peers already started lose their initiations
/// and owe again, the call after it starts nothing and schedules nothing (no key, no loop), and
/// the next key schedules the recovery for all of them.
#[test]
fn a_withdrawal_mid_recovery_keeps_the_rest_owed() {
    let n = 20;
    let mut a = owing(n, true);
    let now = recovery_due(&mut a);
    assert_eq!(recovery_call(&mut a, now).len(), RECOVERY_BATCH);

    assert_eq!(rekey(&mut a, None).retired_initiations(), RECOVERY_BATCH);
    assert!(a.dispatch_events(now).to_peers.is_empty());
    assert!(a.recovery.is_none(), "without a key nothing is scheduled");
    assert!(
        a.peers
            .values()
            .all(|peer| peer.retry_owed && !peer.handshake.is_active())
    );

    drop(rekey(&mut a, Some(NodeKeyPair::new())));
    assert!(a.recovery.is_some_and(|due| due.start() > now));
    let now = recovery_due(&mut a);
    let calls = drain(&mut a, now, 3);
    assert_eq!(calls.iter().map(Vec::len).collect::<Vec<_>>(), [8, 8, 4]);
    assert_eq!(started_once(&calls).len(), n as usize);
}

/// `take_peers` in the middle of the recovery takes the rest of it with the peers.
#[test]
fn take_peers_mid_recovery_ends_it() {
    let mut a = owing(20, true);
    let now = recovery_due(&mut a);
    assert_eq!(recovery_call(&mut a, now).len(), RECOVERY_BATCH);
    assert_eq!(a.take_peers().len(), 20);
    assert!(a.recovery.is_none());
    assert!(a.next_event().is_none());
    assert!(a.dispatch_events(now).to_peers.is_empty());
}

/// D-K2's schedule across two changes to a key: an earlier pending range is kept. A second change
/// whose start comes before the pending range's replaces it; one whose start comes after keeps it.
/// The delays differ by 55 s, so the order of the starts does not depend on how far apart the two
/// calls run (review 96 R10-N1).
#[test]
fn a_second_key_change_keeps_the_earlier_recovery() {
    for (first_ms, second_ms) in [(60_000, 5_000), (5_000, 60_000)] {
        let (mut a, _b) = pair();
        assert_eq!(initiations(&send(&mut a, b"queued")).len(), 1);
        let prepare = |ep: &Endpoint, ms| {
            PreparedKeyChange::new(Some(NodeKeyPair::new()), ep.peer_set_version())
                .with_recovery_delay(Duration::from_millis(ms))
        };
        drop(a.set_private_key(prepare(&a, first_ms)).expect("current"));
        let first = a.recovery.expect("the first change schedules the recovery");
        drop(a.set_private_key(prepare(&a, second_ms)).expect("current"));
        let second = a.recovery.expect("still scheduled");
        if second_ms < first_ms {
            assert!(
                second.start() < first.start(),
                "the earlier range replaces it"
            );
            assert_eq!(second.end() - second.start(), HANDSHAKE_RETRANSMIT_COALESCE);
        } else {
            assert_eq!(second, first, "the earlier pending range is kept");
        }
    }
}

//! The byte counts, the handshake time and the end of an idle peer, against wireguard-go's
//! counting points (see [`super::stats`]).

use super::{
    timer_tests::{ID, Pair, packets},
    *,
};

const INITIATION: u64 = 148;
const RESPONSE: u64 = 92;
const KEEPALIVE: u64 = 32;
/// The 6-byte payload of [`Pair::a_sends`] and [`Pair::b_sends`], padded to 16 bytes and sealed.
const DATA: u64 = KEEPALIVE + 16;
/// What wireguard-go adds to each message it sends (`device/peer.go:268-275`).
const HEADROOM: u64 = 8;

/// The one active peer's stats, if it is active.
fn stats(ep: &Endpoint) -> Option<PeerStats> {
    let all: Vec<_> = ep.peer_stats().collect();
    assert!(all.len() <= 1);
    all.first().map(|&(.., stats)| stats)
}

fn bytes(ep: &Endpoint) -> (u64, u64) {
    let stats = stats(ep).expect("an active peer");
    (stats.rx_bytes, stats.tx_bytes)
}

/// Each message counts once, where wireguard-go counts it, and the handshake completes at the
/// response for the initiator and at the first packet for the responder.
#[test]
fn messages_count_as_wireguard_go_counts_them() {
    let mut pair = Pair::new(None);
    assert!(stats(&pair.a).is_none(), "no packet yet: not active");

    let init = pair.a_sends();
    assert_eq!(bytes(&pair.a), (0, INITIATION + HEADROOM));
    assert!(stats(&pair.b).is_none());

    let response = packets(pair.b.recv(init).to_peers);
    assert_eq!(bytes(&pair.b), (INITIATION, RESPONSE + HEADROOM));
    assert_eq!(stats(&pair.b).unwrap().last_handshake, None);

    let before = SystemTime::now();
    let data = packets(pair.a.recv(response).to_peers);
    let a_tx = INITIATION + DATA + 2 * HEADROOM;
    assert_eq!(bytes(&pair.a), (RESPONSE, a_tx));
    assert!(stats(&pair.a).unwrap().last_handshake >= Some(before));

    let replay: Vec<_> = data.iter().map(|p| PacketMut::from(p.as_ref())).collect();
    pair.b.recv(data);
    assert_eq!(bytes(&pair.b).0, INITIATION + DATA);
    let b_handshake = stats(&pair.b).unwrap().last_handshake;
    assert!(b_handshake >= Some(before));
    pair.b.recv(replay);
    assert_eq!(
        bytes(&pair.b).0,
        INITIATION + DATA,
        "a replay is not counted"
    );
    assert_eq!(stats(&pair.b).unwrap().last_handshake, b_handshake);

    let data = pair.b_sends();
    pair.a.recv(data);
    assert_eq!(bytes(&pair.a), (RESPONSE + DATA, a_tx));
    assert_eq!(bytes(&pair.b).1, RESPONSE + DATA + 2 * HEADROOM);

    // A priority message, and the keepalive A owes for B's data.
    let sent = pair.a.send_priority_message(ID, b"from a");
    assert_eq!(packets(sent.to_peers).len(), 1);
    let a_tx = a_tx + DATA + HEADROOM;
    assert_eq!(bytes(&pair.a).1, a_tx);
    let data = pair.b_sends();
    pair.a.recv(data);
    let due = Instant::now() + KEEPALIVE_TIMEOUT + Duration::from_secs(2);
    let keepalive = packets(pair.a.dispatch_events(due).to_peers);
    assert_eq!(bytes(&pair.a).1, a_tx + KEEPALIVE + HEADROOM);
    let b_rx = bytes(&pair.b).0;
    pair.b.recv(keepalive);
    assert_eq!(bytes(&pair.b).0, b_rx + KEEPALIVE);
}

/// Go adds a rekey to the counts and moves the handshake time; a removed peer that comes back and
/// a new node key start again at zero, since each is a new wireguard-go peer.
#[test]
fn a_rekey_keeps_the_counts_and_a_new_peer_starts_at_zero() {
    let mut pair = Pair::new(None);
    pair.handshake();
    let first = stats(&pair.a).unwrap();
    let peer = pair.a.peers.get_mut(&ID).unwrap();
    let mut out = SendResult::default();
    peer.start_handshake(&mut pair.a.state, &mut out);
    let at = Instant::now() + REKEY_TIMEOUT;
    let response = packets(
        pair.b
            .recv_from_at(None, packets(out.to_peers), at)
            .to_peers,
    );
    pair.a.recv(response);
    let second = stats(&pair.a).unwrap();
    assert_eq!(second.rx_bytes, first.rx_bytes + RESPONSE);
    assert_eq!(
        second.tx_bytes,
        first.tx_bytes + INITIATION + KEEPALIVE + 2 * HEADROOM
    );
    assert!(second.last_handshake > first.last_handshake);

    pair.replace_peers();
    assert!(stats(&pair.a).is_none(), "removed and added: not active");
    pair.a_sends();
    assert_eq!(bytes(&pair.a), (0, INITIATION + HEADROOM));

    let new = NodeKeyPair::new().public;
    let config = PeerConfig {
        key: new,
        psk: pair.a.peers[&ID].config.psk.clone(),
        persistent_keepalive_interval: None,
        hybrid: false,
    };
    pair.a.upsert_peer(ID, config);
    assert!(stats(&pair.a).is_none(), "a new node key is a new peer");
    pair.a_sends();
    let all: Vec<_> = pair.a.peer_stats().collect();
    assert_eq!(all.len(), 1);
    let (id, key, stats) = all[0];
    assert_eq!((id, key), (ID, new));
    assert_eq!(stats.tx_bytes, INITIATION + HEADROOM);
}

/// 540 s after its last keypair a peer is dropped, as wireguard-go drops a lazy peer: no counts, no
/// keypair and no timer, except the persistent keepalive. It works again on its next packet.
#[test]
fn an_idle_peer_ends_540_s_after_its_last_keypair() {
    for keepalive in [None, Some(Duration::from_secs(5000))] {
        let mut pair = Pair::new(keepalive);
        let start = Instant::now();
        pair.handshake();
        pair.a.dispatch_events(start + Duration::from_secs(539));
        assert!(stats(&pair.a).is_some(), "still active at 539 s");

        pair.a.dispatch_events(start + Duration::from_secs(545));
        assert!(stats(&pair.a).is_none());
        assert_eq!(pair.a.session_id_count(), 0);
        let timers = &pair.a.peers[&ID].timers;
        for kind in TimerKind::ALL {
            let kept = kind == TimerKind::PersistentKeepalive && keepalive.is_some();
            assert_eq!(timers.is_pending(kind), kept, "{kind:?}");
        }

        pair.handshake();
        let after = stats(&pair.a).unwrap();
        assert_eq!(after.rx_bytes, RESPONSE);
        assert_eq!(after.tx_bytes, INITIATION + DATA + 2 * HEADROOM);
    }
}

/// A peer that never answers ends 540 s after its first packet, however often it is tried: only a
/// new keypair extends the time (`device/peer.go:356-357`, `device/timers.go:215-226`).
#[test]
fn an_unanswered_peer_ends_540_s_after_its_first_packet() {
    let mut pair = Pair::new(None);
    let start = Instant::now();
    pair.a_sends();
    // Retries and new packets until just before the end.
    for at in (5..539).step_by(6) {
        pair.a.dispatch_events(start + Duration::from_secs(at));
        pair.a_sends();
    }
    assert!(bytes(&pair.a).1 > 2 * (INITIATION + HEADROOM));
    let timers = &pair.a.peers[&ID].timers;
    assert!(
        timers.is_pending(TimerKind::Retransmit),
        "a retry is due too"
    );
    let last = pair.a.dispatch_events(start + Duration::from_secs(545));
    assert!(last.to_peers.is_empty(), "no retry of a dropped handshake");
    assert!(stats(&pair.a).is_none());
    assert!(pair.a.peers[&ID].staged.packets.is_empty());
}

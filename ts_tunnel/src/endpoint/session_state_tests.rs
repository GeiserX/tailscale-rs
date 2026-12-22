//! The session state transitions, against wireguard-go's (see [`super::session_state`]).

use std::sync::{Arc, Mutex};

use PeerWireGuardState::{Established, Expired, Handshake};

use super::{
    timer_tests::{ID, Pair, packets},
    *,
};

const NONE: PeerWireGuardState = PeerWireGuardState::None;

/// What an endpoint's hook heard.
struct Heard(Arc<Mutex<Vec<PeerWireGuardState>>>);

impl Heard {
    fn by(ep: &mut Endpoint) -> Self {
        let heard = Arc::new(Mutex::new(Vec::new()));
        let log = heard.clone();
        ep.set_session_state_hook(move |peer, state| {
            assert_eq!(peer, ID);
            log.lock().unwrap().push(state);
        });
        Self(heard)
    }

    /// The states since the last call.
    fn take(&self) -> Vec<PeerWireGuardState> {
        core::mem::take(&mut self.0.lock().unwrap())
    }
}

fn initiate(ep: &mut Endpoint) -> Vec<PacketMut> {
    let mut out = SendResult::default();
    let peer = ep.peers.get_mut(&ID).unwrap();
    peer.start_handshake(&mut ep.state, &mut out);
    packets(out.to_peers)
}

/// Both ends of a session, from the first packet to the end of the idle peer.
#[test]
fn a_session_is_established_expires_after_180_s_and_ends_after_540_s() {
    let mut pair = Pair::new(None);
    let (a, b) = (Heard::by(&mut pair.a), Heard::by(&mut pair.b));
    let start = Instant::now();
    let after = |secs| start + Duration::from_secs(secs);

    let init = pair.a_sends();
    assert_eq!(a.take(), [Handshake]);
    let response = packets(pair.b.recv(init).to_peers);
    // The responder derives its keypair as it answers (`device/send.go:282`).
    assert_eq!(b.take(), [Established]);
    let data = packets(pair.a.recv(response).to_peers);
    assert_eq!(a.take(), [Established]);
    pair.b.recv(data);
    assert_eq!(b.take(), [], "the confirmation is no transition");

    // A rekey, also one that is answered, leaves the state alone.
    let init = initiate(&mut pair.a);
    let answer = pair.b.recv_from_at(None, init, start + REKEY_TIMEOUT);
    pair.a.recv(packets(answer.to_peers));
    assert_eq!((a.take(), b.take()), (vec![], vec![]));

    // B hears from A last, so nothing makes it start a handshake of its own.
    pair.b.dispatch_events(after(179));
    assert_eq!(b.take(), []);
    pair.b.dispatch_events(after(182));
    assert_eq!(b.take(), [Expired]);
    initiate(&mut pair.b);
    assert_eq!(b.take(), [Handshake], "a new handshake after the expiry");
    pair.b.dispatch_events(after(545));
    assert_eq!(b.take().last(), Some(&NONE));
}

/// A handshake that is given up ends in `Expired` if the peer had keys, and in `None` if it never
/// had (`device/peer.go:572-582`).
#[test]
fn giving_up_depends_on_whether_there_were_keys() {
    for (keys, end) in [(true, Expired), (false, NONE)] {
        let mut pair = Pair::new(None);
        if keys {
            pair.handshake();
        }
        let a = Heard::by(&mut pair.a);
        initiate(&mut pair.a);
        pair.a.peers.get_mut(&ID).unwrap().handshake_attempts = MAX_TIMER_HANDSHAKES + 1;
        a.take();
        // Keys too old to receive are dropped at the give-up. Go still has them then.
        for keypair in pair.a.peers.get_mut(&ID).unwrap().keypairs.all_mut() {
            keypair.recv.backdate(Duration::from_secs(300));
        }
        pair.a
            .dispatch_events(Instant::now() + Duration::from_secs(7));
        assert_eq!(a.take(), [end], "had keys: {keys}");
    }
}

/// A new private key expires the session of an active peer (`device/peer.go:395-417`) and does
/// nothing to an idle one. The timer of the old session is gone with it.
#[test]
fn a_new_private_key_expires_active_sessions() {
    let mut pair = Pair::new(None);
    let a = Heard::by(&mut pair.a);
    drop(pair.a.set_private_key(NodeKeyPair::new().private));
    assert_eq!(a.take(), [], "idle");

    pair.a_sends();
    drop(pair.a.set_private_key(NodeKeyPair::new().private));
    assert_eq!(a.take(), [Handshake, Expired]);

    let mut pair = Pair::new(None);
    pair.handshake();
    let a = Heard::by(&mut pair.a);
    drop(pair.a.set_private_key(NodeKeyPair::new().private));
    assert_eq!(a.take(), [Expired]);
    let timers = &pair.a.peers[&ID].timers;
    assert!(!timers.is_pending(TimerKind::SessionExpired));
}

/// A peer that is removed, or that changes its node key, ends in `None`: in Go it is another peer
/// (`device/device.go:655-666`).
#[test]
fn a_removed_or_replaced_peer_has_no_session() {
    let mut pair = Pair::new(None);
    let a = Heard::by(&mut pair.a);
    pair.a.remove_peer(ID);
    assert_eq!(a.take(), [], "it had none");

    let mut pair = Pair::new(None);
    pair.handshake();
    let a = Heard::by(&mut pair.a);
    let config = PeerConfig {
        key: NodeKeyPair::new().public,
        psk: pair.a.peers[&ID].config.psk.clone(),
        persistent_keepalive_interval: None,
        hybrid: false,
    };
    pair.a.upsert_peer(ID, config);
    assert_eq!(a.take(), [NONE]);
    pair.a_sends();
    pair.a.remove_peer(ID);
    assert_eq!(a.take(), [Handshake, NONE]);
}

/// The names Go writes in JSON (`ipn/backend.go:548-560`).
#[test]
fn a_state_is_written_as_go_writes_it() {
    let names = [NONE, Handshake, Established, Expired].map(|state| state.to_string());
    assert_eq!(names, ["none", "handshake", "established", "expired"]);
}

/// The stored hook must not take an auto trait away from the endpoint. This is a check of the
/// compiler's.
#[test]
fn the_endpoint_keeps_its_auto_traits() {
    fn check<T: Send + Sync + Unpin + std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
    check::<Endpoint>();
}

//! When an endpoint says that a peer needs a path (see [`super::path_wanted`]).

use std::sync::{Arc, Mutex};

use PathWanted::{Data, HandshakeAnswer};

use super::{
    timer_tests::{ID, Pair, packets},
    *,
};

/// What the hook of an endpoint heard since the last call.
fn listen(ep: &mut Endpoint) -> impl Fn() -> Vec<PathWanted> + use<> {
    let heard = Arc::new(Mutex::new(Vec::new()));
    let log = heard.clone();
    ep.set_path_wanted_hook(move |peer, why| {
        assert_eq!(peer, ID);
        log.lock().unwrap().push(why);
    });
    move || core::mem::take(&mut *heard.lock().unwrap())
}

/// Data asks for a path, with a session and without one, and also at each retry of the handshake that it
/// waits for. So does the answer to a valid initiation.
#[test]
fn data_and_answers_want_a_path() {
    let mut pair = Pair::new(None);
    let (a, b) = (listen(&mut pair.a), listen(&mut pair.b));

    let lost = pair.a_sends();
    assert_eq!((lost.len(), a()), (1, vec![Data]));
    assert!(pair.a_sends().is_empty(), "the handshake is under way");
    assert_eq!(a(), [Data]);
    let retry = (pair.a).dispatch_events(Instant::now() + REKEY_TIMEOUT * 2);
    let retry = packets(retry.to_peers);
    assert_eq!((retry.len(), a()), (1, vec![Data]));

    let mut forged = PacketMut::from(retry[0].as_ref());
    let middle = forged.as_ref().len() / 2;
    forged.as_mut()[middle] ^= 1;
    assert!(pair.b.recv([forged]).to_peers.is_empty());
    assert_eq!(b(), [], "no answer to a stranger");
    let again = PacketMut::from(retry[0].as_ref());
    let answer = packets(pair.b.recv(retry).to_peers);
    assert_eq!((answer.len(), b()), (1, vec![HandshakeAnswer]));
    assert!(pair.b.recv([again]).to_peers.is_empty());
    assert_eq!(b(), [], "no answer to a replay");

    let data = packets(pair.a.recv(answer).to_peers);
    assert!(!pair.b.recv(data).to_local.is_empty());
    assert_eq!((a(), b()), (vec![], vec![]));
    // The path of a live session can be lost while nothing was sent.
    assert!(!pair.a_sends().is_empty() && !pair.b_sends().is_empty());
    assert_eq!((a(), b()), (vec![Data], vec![Data]));
}

/// A peer that is away, and that only persistent keepalives talk to, never asks for a path, although
/// its handshakes go on.
#[test]
fn keepalives_to_a_peer_that_is_away_want_no_path() {
    let mut pair = Pair::new(Some(Duration::from_secs(25)));
    let heard = listen(&mut pair.a);
    pair.handshake();
    heard();
    // The keys end, and then the handshakes go on. Timers count from the real clock, so each round
    // is long enough for a retry and for a keepalive, and too short for the end of the session state.
    pair.a
        .peers
        .get_mut(&ID)
        .unwrap()
        .keypairs
        .all_mut()
        .for_each(|k| k.sleep(REJECT_AFTER_TIME));
    let initiations: usize = (0..60)
        .map(|_| {
            pair.a
                .dispatch_events(Instant::now() + Duration::from_secs(30))
        })
        .map(|out| {
            packets(out.to_peers)
                .iter()
                .filter(|p| p.as_ref()[0] == 1)
                .count()
        })
        .sum();
    assert!(initiations > 40, "only {initiations}");
    assert_eq!(heard(), []);
}

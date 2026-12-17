//! Time a complete initiation, response and initiator finish on two fresh endpoints.
//! Run with `cargo bench -p geiserx_ts_tunnel --bench handshake`. Static key generation,
//! peer configuration and confirmation at the responder are outside the timed interval.

use std::time::{Duration, Instant};

use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, NodeKeyPair, PeerConfig, PeerId};

const PEER: PeerId = PeerId(1);
const SAMPLES: usize = 20;
const ITERATIONS: u32 = 200;

fn endpoint(ours: NodeKeyPair, theirs: &NodeKeyPair, hybrid: bool) -> Endpoint {
    let mut ep = Endpoint::new(ours);
    ep.upsert_peer(
        PEER,
        PeerConfig {
            key: theirs.public,
            psk: [0; 32].into(),
            persistent_keepalive_interval: None,
            hybrid,
        },
    );
    ep
}

fn handshake(hybrid: bool) -> Duration {
    let a = NodeKeyPair::new();
    let b = NodeKeyPair::new();
    let mut initiator = endpoint(a.clone(), &b, hybrid);
    let mut responder = endpoint(b, &a, hybrid);
    let payload = vec![PacketMut::from(&b"probe"[..])];

    let start = Instant::now();
    let mut sent = initiator.send([(PEER, payload)]);
    let init = sent.to_peers.remove(&PEER).expect("initiation");
    let init_len = init[0].as_ref().len();
    let mut reply = responder.recv(init);
    let response = reply.to_peers.remove(&PEER).expect("response");
    let response_len = response[0].as_ref().len();
    let mut result = initiator.recv(response);
    let elapsed = start.elapsed();

    assert_eq!(
        (init_len, response_len),
        if hybrid { (1348, 1196) } else { (148, 92) }
    );
    assert_eq!(result.sessions_established, [PEER]);
    let data = result.to_peers.remove(&PEER).expect("encrypted payload");
    let confirmed = responder.recv(data);
    assert!(confirmed.to_local[&PEER][0].as_ref().starts_with(b"probe"));
    elapsed
}

fn main() {
    // Cargo also invokes harness-free benchmarks under test --all-targets.
    // Check both wire formats there without running the full timing loop.
    if !std::env::args_os().any(|arg| arg == "--bench") {
        handshake(false);
        handshake(true);
        return;
    }

    for _ in 0..10 {
        handshake(false);
        handshake(true);
    }
    for sample in 0..SAMPLES {
        // Alternate the order to share any change in clock speed across both modes.
        for hybrid in [sample % 2 == 0, sample % 2 != 0] {
            let total: Duration = (0..ITERATIONS).map(|_| handshake(hybrid)).sum();
            let ns = total.as_nanos() / u128::from(ITERATIONS);
            println!("hybrid={hybrid} sample={sample} iterations={ITERATIONS} ns={ns}");
        }
    }
}

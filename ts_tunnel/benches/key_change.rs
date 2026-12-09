//! Cost of the key-change primitives at 100, 1k and 5k peers: the work a caller does under a lock
//! shared with the packet path (`Endpoint::set_private_key` for a retained-peer key rotation,
//! `Endpoint::take_peers` for a remove-all) and the work it can do outside it
//! (`PreparedKeyChange::new`, dropping the `KeyChanged` and the `RetiredPeers`).
//!
//! Two shapes of endpoint: `established`, every peer with an established classic session; and
//! `pending-hybrid`, the worst case for a key change, every hybrid peer with an established
//! keypair whose send a first key change expired, a hybrid initiation in flight (retired by the key
//! change and wiped when the `KeyChanged` is dropped) and a responder keypair waiting in `next`.
//!
//! Run with `cargo bench -p geiserx_ts_tunnel --bench key_change`; set `BENCH_SAMPLES` to change
//! the number of samples per size (default 5) and `BENCH_PEERS` to a comma-separated list of sizes.

use std::{collections::HashMap, time::Instant};

use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, NodeKeyPair, PeerConfig, PeerId, PreparedKeyChange};

/// An endpoint with `n` peers, each with an established session (a full handshake and one data
/// packet each way).
fn endpoint_with_sessions(n: u32, hybrid: bool) -> Endpoint {
    endpoint_and_remotes(n, hybrid).0
}

/// [`endpoint_with_sessions`], with each peer's key pair and pre-shared key.
fn endpoint_and_remotes(n: u32, hybrid: bool) -> (Endpoint, Vec<(NodeKeyPair, ts_tunnel::Psk)>) {
    let me = NodeKeyPair::new();
    let mut ep = Endpoint::new(me.clone());
    let mut remotes = Vec::new();
    for i in 0..n {
        let id = PeerId(i);
        let them = NodeKeyPair::new();
        let psk: ts_tunnel::Psk = rand::random();
        let mut peer = Endpoint::new(them.clone());
        let cfg = |key| PeerConfig {
            key,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
            hybrid,
        };
        ep.upsert_peer(id, cfg(them.public));
        peer.upsert_peer(PeerId(0), cfg(me.public));

        let init = ep.send([(id, vec![PacketMut::from(&b"ping"[..])])]);
        let resp = peer.recv(init.to_peers.into_values().flatten());
        let data = ep.recv(resp.to_peers.into_values().flatten());
        let confirmed = peer.recv(data.to_peers.into_values().flatten());
        assert_eq!(confirmed.to_local.len(), 1, "session {i} established");
        let back = peer.send([(PeerId(0), vec![PacketMut::from(&b"pong"[..])])]);
        let got = ep.recv(back.to_peers.into_values().flatten());
        assert_eq!(got.to_local.len(), 1, "session {i} carries data both ways");
        remotes.push((them, psk));
    }
    (ep, remotes)
}

/// The worst case for a key change: `n` hybrid peers, each with an established keypair whose send
/// a first key change expired, a hybrid initiation in flight under the new key, and a responder
/// keypair in `next` from the peer's own initiation to the new key.
fn endpoint_with_pending_hybrid(n: u32) -> Endpoint {
    let (mut ep, remotes) = endpoint_and_remotes(n, true);
    let key = NodeKeyPair::new();
    let change = PreparedKeyChange::new(Some(key.clone()), ep.peer_set_version());
    drop(ep.set_private_key(change).expect("current"));
    for (i, (them, psk)) in remotes.into_iter().enumerate() {
        let id = PeerId(i as u32);
        let init = ep.send([(id, vec![PacketMut::from(&b"ping"[..])])]);
        assert_eq!(init.to_peers[&id].len(), 1, "initiation {i} in flight");

        let mut fresh = Endpoint::new(them);
        fresh.upsert_peer(
            PeerId(0),
            PeerConfig {
                key: key.public,
                psk,
                persistent_keepalive_interval: None,
                hybrid: true,
            },
        );
        let theirs = fresh.send([(PeerId(0), vec![PacketMut::from(&b"pong"[..])])]);
        let resp = ep.recv(theirs.to_peers.into_values().flatten());
        assert_eq!(
            resp.to_peers[&id].len(),
            1,
            "responder keypair {i} waiting in next"
        );
    }
    ep
}

fn us(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1e6
}

fn main() {
    let samples = std::env::var("BENCH_SAMPLES")
        .ok()
        .map(|v| v.parse::<usize>().unwrap())
        .unwrap_or(5);
    let sizes: Vec<u32> = std::env::var("BENCH_PEERS")
        .ok()
        .map(|v| v.split(',').map(|n| n.parse().unwrap()).collect())
        .unwrap_or_else(|| vec![100, 1_000, 5_000]);
    type Build = fn(u32) -> Endpoint;
    let shapes: [(&str, Build); 2] = [
        ("established", |n| endpoint_with_sessions(n, false)),
        ("pending-hybrid", endpoint_with_pending_hybrid),
    ];
    for (shape, build) in shapes {
        for &n in &sizes {
            let mut rows: HashMap<&str, Vec<f64>> = HashMap::new();
            for _ in 0..samples {
                let mut ep = build(n);

                let key = NodeKeyPair::new();
                let start = Instant::now();
                let change = PreparedKeyChange::new(Some(key), ep.peer_set_version());
                rows.entry("prepare_us").or_default().push(us(start));

                let start = Instant::now();
                let changed = ep
                    .set_private_key(change)
                    .expect("prepared against the current version");
                rows.entry("set_private_key_us")
                    .or_default()
                    .push(us(start));
                assert_eq!(changed.removed_peer(), None);
                let pending = if shape == "pending-hybrid" {
                    n as usize
                } else {
                    0
                };
                assert_eq!(changed.retired_initiations(), pending);

                // Outside the lock: wiping the retired initiations.
                let start = Instant::now();
                drop(changed);
                rows.entry("drop_key_changed_us")
                    .or_default()
                    .push(us(start));

                let start = Instant::now();
                let retired = ep.take_peers();
                rows.entry("take_peers_us").or_default().push(us(start));
                assert_eq!(retired.len(), n as usize);

                let start = Instant::now();
                drop(retired);
                rows.entry("drop_retired_us").or_default().push(us(start));
            }
            let mut names: Vec<_> = rows.keys().copied().collect();
            names.sort();
            for name in names {
                let mut v = rows.remove(name).unwrap();
                v.sort_by(f64::total_cmp);
                // Nearest-rank percentiles.
                let rank = |p: f64| v[((p * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1];
                println!(
                    "shape={shape} peers={n} {name} p50={:.1} p99={:.1} max={:.1} samples={}",
                    rank(0.50),
                    rank(0.99),
                    v[v.len() - 1],
                    v.len()
                );
            }
        }
    }
}

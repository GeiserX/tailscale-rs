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
//! Then the recovery a key change schedules (`recovery-classic`, `recovery-hybrid`): every peer
//! with an initiation in flight and a packet staged behind it, so after the key change every peer
//! owes a fresh handshake. The `dispatch_events` calls that start them are driven as a host does,
//! at the recovery's due time, with a data round trip to an unrelated peer between calls and no
//! other timer due: `pass_us` is one `dispatch_events` call, `drain_ms` all of them, `passes` their
//! number, `scan_us` the cost of walking the peers that no longer wait (a least-squares fit of
//! `pass_us` against the call index, times the number of calls), and `other_send_us` /
//! `other_recv_us` the round trip in between. `recovery-scan` times the one call that walks `n`
//! peers with nothing owed and starts one handshake; against `peers=0`, the walk alone.
//!
//! Run with `cargo bench -p geiserx_ts_tunnel --bench key_change`; set `BENCH_SAMPLES` to change
//! the number of samples per size (default 5) and `BENCH_PEERS` to a comma-separated list of sizes.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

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

/// Measurements of one key-change recovery drain: `n` peers each with an initiation in flight and
/// a packet staged, a key change, then `dispatch_events` at `next_event` until no call is due,
/// with a data round trip to a peer outside the drain between calls.
fn recovery_drain(n: u32, hybrid: bool, rows: &mut HashMap<&'static str, Vec<f64>>) {
    let cfg = |key, psk: &ts_tunnel::Psk| PeerConfig {
        key,
        psk: psk.clone(),
        persistent_keepalive_interval: None,
        hybrid,
    };
    let mut ep = Endpoint::new(NodeKeyPair::new());
    let psk: ts_tunnel::Psk = rand::random();
    for i in 0..n {
        ep.upsert_peer(PeerId(i), cfg(NodeKeyPair::new().public, &psk));
    }
    let pings = (0..n).map(|i| (PeerId(i), vec![PacketMut::from(&b"ping"[..])]));
    assert_eq!(ep.send(pings).to_peers.len(), n as usize);
    let key = NodeKeyPair::new();
    let change = PreparedKeyChange::new(Some(key.clone()), ep.peer_set_version());
    let changed = ep.set_private_key(change).expect("current");
    assert_eq!(changed.retired_initiations(), n as usize);
    drop(changed);

    // A peer outside the drain, with a session under the new key.
    let other = PeerId(n);
    let them = NodeKeyPair::new();
    ep.upsert_peer(other, cfg(them.public, &psk));
    let mut remote = Endpoint::new(them);
    remote.upsert_peer(PeerId(0), cfg(key.public, &psk));
    let init = ep.send([(other, vec![PacketMut::from(&b"ping"[..])])]);
    let resp = remote.recv(init.to_peers.into_values().flatten());
    let data = ep.recv(resp.to_peers.into_values().flatten());
    assert_eq!(
        remote
            .recv(data.to_peers.into_values().flatten())
            .to_local
            .len(),
        1
    );

    // The retired initiations' retransmit events are still queued (disowned) and may come due
    // before the recovery: dispatch them as a host would, until the recovery's first call starts
    // handshakes. The drain then runs at that time. The pause keeps the retransmit timers the
    // drain arms (5 s or more after it starts) after that time, which is at most 5.334 s after
    // the key change.
    std::thread::sleep(Duration::from_millis(400));
    let initiations =
        |out: ts_tunnel::EventResult| out.to_peers.values().map(Vec::len).sum::<usize>();
    let mut passes = Vec::new();
    let (at, mut started) = loop {
        let at = ep.next_event().expect("the recovery is scheduled").start();
        let start = Instant::now();
        let out = ep.dispatch_events(at);
        let pass = us(start);
        let started = initiations(out);
        if started > 0 {
            passes.push(pass);
            break (at, started);
        }
    };
    loop {
        let start = Instant::now();
        let sent = ep.send([(other, vec![PacketMut::from(&b"ping"[..])])]);
        rows.entry("other_send_us").or_default().push(us(start));
        assert_eq!(
            remote
                .recv(sent.to_peers.into_values().flatten())
                .to_local
                .len(),
            1
        );
        let back = remote.send([(PeerId(0), vec![PacketMut::from(&b"pong"[..])])]);
        let start = Instant::now();
        let got = ep.recv(back.to_peers.into_values().flatten());
        rows.entry("other_recv_us").or_default().push(us(start));
        assert_eq!(got.to_local.len(), 1);

        if ep.next_event().is_none_or(|due| due.start() > at) {
            break;
        }
        let start = Instant::now();
        let out = ep.dispatch_events(at);
        passes.push(us(start));
        started += initiations(out);
    }
    assert_eq!(started, n as usize, "one fresh initiation per peer");
    let k = passes.len() as f64;
    let mean_i = (k - 1.0) / 2.0;
    let mean_t = passes.iter().sum::<f64>() / k;
    let (mut cov, mut var) = (0.0, 0.0);
    for (i, t) in passes.iter().enumerate() {
        cov += (i as f64 - mean_i) * (t - mean_t);
        var += (i as f64 - mean_i).powi(2);
    }
    let slope = if var > 0.0 { cov / var } else { 0.0 };
    rows.entry("scan_us").or_default().push(slope * k);
    rows.entry("passes").or_default().push(k);
    rows.entry("drain_ms")
        .or_default()
        .push(passes.iter().sum::<f64>() / 1e3);
    rows.entry("pass_us").or_default().extend(passes);
}

/// The recovery call's walk over peers that do not wait for it: `idle` peers with nothing owed
/// and one peer whose initiation each sample's key change retires, so every recovery call walks
/// all of them and starts one handshake. Compare `pass_us` with `idle` = 0 for the walk alone.
fn recovery_scan(idle: u32, samples: usize, rows: &mut HashMap<&'static str, Vec<f64>>) {
    let mut ep = Endpoint::new(NodeKeyPair::new());
    let psk: ts_tunnel::Psk = rand::random();
    for i in 0..=idle {
        let config = PeerConfig {
            key: NodeKeyPair::new().public,
            psk: psk.clone(),
            persistent_keepalive_interval: None,
            hybrid: false,
        };
        ep.upsert_peer(PeerId(i), config);
    }
    let owed = PeerId(idle);
    ep.send([(owed, vec![PacketMut::from(&b"ping"[..])])]);
    for _ in 0..samples {
        let change = PreparedKeyChange::new(Some(NodeKeyPair::new()), ep.peer_set_version());
        let changed = ep.set_private_key(change).expect("current");
        assert_eq!(changed.retired_initiations(), 1);
        loop {
            let at = ep.next_event().expect("the recovery is scheduled").start();
            let start = Instant::now();
            let out = ep.dispatch_events(at);
            let pass = us(start);
            if !out.to_peers.is_empty() {
                assert_eq!(out.to_peers[&owed].len(), 1);
                rows.entry("pass_us").or_default().push(pass);
                break;
            }
        }
    }
}

fn print_rows(shape: &str, n: u32, mut rows: HashMap<&str, Vec<f64>>) {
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
            print_rows(shape, n, rows);
        }
    }
    for &n in [0].iter().chain(&sizes) {
        let mut rows = HashMap::new();
        recovery_scan(n, samples * 10, &mut rows);
        print_rows("recovery-scan", n, rows);
    }
    for (shape, hybrid) in [("recovery-classic", false), ("recovery-hybrid", true)] {
        // With no peers there is nothing to recover.
        for &n in sizes.iter().filter(|&&n| n > 0) {
            let mut rows = HashMap::new();
            for _ in 0..samples {
                recovery_drain(n, hybrid, &mut rows);
            }
            print_rows(shape, n, rows);
        }
    }
}

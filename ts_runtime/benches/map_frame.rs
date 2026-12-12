//! CPU per applied map frame: what one map-poll frame costs from the client's fold to the peer
//! tracker's install, with Tailnet Lock off and on.
//!
//! Each frame takes the path a live map frame takes today:
//!
//! 1. `FoldedMap::with_response` decodes the frame's JSON and folds it into the session's map, the
//!    fold the control client's run loop does (timed as `fold`);
//! 2. the control runner's projection turns the folded map into a `StateUpdate` (a `Rebuild` with
//!    the whole peer set);
//! 3. the spawned `PeerTracker` actor installs it, then publishes the peer state (2 and 3 are timed
//!    as `install`). Each of the three frames below only patches one known peer, so after the
//!    first map the tracker installs it in place: it rewrites that row and runs no whole-set
//!    admission and no signature check. Only the first map, and a frame the in-place path declines
//!    (it then falls back to expiry and the Tailnet-Lock admission over the whole set), verifies
//!    signatures. So `direct` and `rot10` per-frame times are not repeated signature checks; the
//!    lock's admission cost shows in `first map`.
//!
//! Steps 2 and 3 go through `ts_runtime::bench_hooks::PeerTrackerRig` (feature `bench-hooks`, which
//! this crate's own dev-dependency turns on in this repository; from a published package, add
//! `--features bench-hooks`). Not part of it: the client's frame read and decompression, its
//! run-loop session checks and its netmap-cache aggregate; the control runner's other per-map work
//! (self-node expiry, SSH policy, lock status, DNS); and the other bus subscribers (dataplane,
//! MagicDNS, route updater, ...).
//!
//! Three frames, each changing one peer, the peer picked by a fixed stride:
//!
//! - `endpoint`: a `PeersChangedPatch` with new `Endpoints`;
//! - `online`: an `OnlineChange` that flips the peer's online state;
//! - `seen`: a `PeerSeenChange` that sets or clears the peer's last-seen time.
//!
//! A fourth frame, `cap`, is not run by default: a `PeersChangedPatch` that gives the peer a new
//! `Cap` every frame (the other of two values than the peer's current one). A
//! changed `Cap` is not a patch the tracker can apply in place, so each such frame is admitted as
//! a whole peer set. `BENCH_FRAMES` picks the frames (default `endpoint,online,seen`).
//!
//! Three lock settings: `none` (no authority), `direct` (every peer carries a direct signature by
//! the trusted key) and `rot10` (as `direct`, but every 10th peer carries a one-level rotation chain,
//! two signature checks). The signatures are set on the folded rows after the first frame, in the
//! form the tracker verifies, so the bench does not depend on how the frame decoder spells
//! `KeySignature`. Before the frames run, a two-peer map with one peer signed by an untrusted key
//! checks that the lock is enforced on this path, and every rig checks that all its peers were
//! admitted.
//!
//! **What is timed.** Thread CPU time (wall time where there is no thread clock: the output names
//! the clock) of steps 1-3 for one frame. Everything runs on one current-thread runtime, so the
//! tracker runs on the timed thread. Building the fixtures, the first map, the frame bytes and
//! the check that each frame was installed (the changed peer is read back from the tracker after
//! every frame) are not timed. The first map's install, which verifies every signature, is timed
//! once per rig and shown as `first map`.
//!
//! **What is printed.** One `sample` line per run and point (the mean of that run's frames: 200
//! frames at 100 peers, 20 at 1k, 10 at 5k), then a table: the median and min-max of those means in
//! ms, the medians of the `fold` and `install` halves, and the number of runs. Runs are interleaved
//! across all points, so drift in machine load spreads over every point rather than landing on one.
//!
//! Fixtures: peers with node and disco keys from a fixed-seed PRNG, one `2001:db8::/32` address
//! each (RFC 3849), endpoints in `192.0.2.0/24` and `198.51.100.0/24` (RFC 5737); the lock keys
//! come from the same PRNG.
//!
//! ```text
//! cargo bench -p geiserx_ts_runtime --bench map_frame
//! BENCH_RUNS=20 BENCH_PEERS=1000,5000 cargo bench -p geiserx_ts_runtime --bench map_frame
//! ```
//!
//! `BENCH_RUNS` (default 10) sets the runs per point, `BENCH_PEERS` (default `100,1000,5000`) the
//! peer counts and `BENCH_FRAMES` (default `endpoint,online,seen`; also `cap`) the frames. Run
//! `cap` as a separate process: its first frames are admitted whole, which leaves the other frames'
//! stride where they would not otherwise start. Run it un-niced on a quiet machine. To compare two commits, build the bench on each
//! (`cargo bench --bench map_frame --no-run` prints the binary), then run the two binaries in turn
//! several times (A, B, A, B, ...) with a few runs each and compare the pooled `sample` lines, so
//! both see the same load.
//!
//! `cargo test` runs it too (the target sets `test = true`): without cargo bench's `--bench`
//! argument it makes one short run at 10 peers, so the checks above run in CI. Asked for its test
//! list (`--list`, as cargo-nextest asks every test binary), it names that run as one test, `smoke`.

use std::{net::SocketAddr, sync::Arc, time::Instant};

use ed25519_dalek::SigningKey;
use ts_control::{FoldedMap, Node, SessionOpen, StableNodeId};
use ts_runtime::{
    bench_hooks::PeerTrackerRig,
    peer_tracker::{AllPeers, PeerByStableId},
};
use ts_tka::{AumHash, Authority, Key, KeyKind, NodeKeySignature, State};

/// Fixture seed.
const SEED: u64 = 0x6d61_705f_6672_616d;

/// SplitMix64: small, fixed-seed, deterministic across platforms.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0; 32];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        out
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The clock the samples are taken with, in ns from an arbitrary origin.
#[cfg(unix)]
fn clock_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable `timespec`.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime(CLOCK_THREAD_CPUTIME_ID)");
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

#[cfg(unix)]
const CLOCK: &str = "thread-cpu";

#[cfg(not(unix))]
fn clock_ns() -> u64 {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

#[cfg(not(unix))]
const CLOCK: &str = "wall";

#[derive(Clone, Copy, PartialEq)]
enum Lock {
    None,
    Direct,
    Rot10,
}

impl Lock {
    fn name(self) -> &'static str {
        match self {
            Lock::None => "none",
            Lock::Direct => "direct",
            Lock::Rot10 => "rot10",
        }
    }
}

#[derive(Clone, Copy)]
enum Frame {
    Endpoint,
    Online,
    Seen,
    Cap,
}

impl Frame {
    fn name(self) -> &'static str {
        match self {
            Frame::Endpoint => "endpoint",
            Frame::Online => "online",
            Frame::Seen => "seen",
            Frame::Cap => "cap",
        }
    }

    fn parse(name: &str) -> Result<Frame, String> {
        [Frame::Endpoint, Frame::Online, Frame::Seen, Frame::Cap]
            .into_iter()
            .find(|f| f.name() == name.trim())
            .ok_or_else(|| {
                format!("BENCH_FRAMES: unknown frame {name:?}; the frames are endpoint, online, seen, cap")
            })
    }
}

/// The peers of one size: their keys and the first frame that brings them in.
struct Fixture {
    node_keys: Vec<[u8; 32]>,
    /// The pivot key of each peer's rotation chain under `rot10`.
    pivots: Vec<SigningKey>,
    trusted: SigningKey,
    first_frame: String,
}

/// Control node id of peer `i` (the self node is 1).
fn node_id(i: usize) -> i64 {
    i as i64 + 2
}

fn stable_id(i: usize) -> String {
    format!("peer-{i}")
}

fn fixture(n: usize) -> Fixture {
    let mut rng = Rng(SEED ^ n as u64);
    let trusted = SigningKey::from_bytes(&rng.bytes32());
    let mut node_keys = Vec::with_capacity(n);
    let mut pivots = Vec::with_capacity(n);
    let mut peers = Vec::with_capacity(n);
    for i in 0..n {
        let node_key = rng.bytes32();
        let disco_key = rng.bytes32();
        pivots.push(SigningKey::from_bytes(&rng.bytes32()));
        let addr = format!("2001:db8:1::{:x}:{:x}/128", i >> 16, i & 0xffff);
        peers.push(format!(
            r#"{{"ID": {id}, "StableID": "{stable}", "Name": "{stable}.tailnet.example.", "User": 1,
            "Key": "nodekey:{key}", "DiscoKey": "discokey:{disco}",
            "Addresses": ["{addr}"], "AllowedIPs": ["{addr}"],
            "Endpoints": ["192.0.2.{host}:41641"], "HomeDERP": 1, "Online": true}}"#,
            id = node_id(i),
            stable = stable_id(i),
            key = hex(&node_key),
            disco = hex(&disco_key),
            host = i % 254 + 1,
        ));
        node_keys.push(node_key);
    }
    let first_frame = format!(
        r#"{{"Node": {{"ID": 1, "StableID": "self", "Name": "self.tailnet.example.",
        "Key": "nodekey:{key}", "Addresses": ["2001:db8:ffff::1/128"]}},
        "Peers": [{peers}]}}"#,
        key = hex(&rng.bytes32()),
        peers = peers.join(","),
    );
    Fixture {
        node_keys,
        pivots,
        trusted,
        first_frame,
    }
}

fn authority(trusted: &SigningKey) -> Authority {
    Authority::from_state(
        AumHash([0; 32]),
        State {
            keys: vec![Key {
                kind: KeyKind::Ed25519,
                votes: 1,
                public: trusted.verifying_key().to_bytes().to_vec(),
            }],
        },
    )
}

/// The first frame folded, with each peer's signature for `lock` set on its row.
fn first_map(fx: &Fixture, lock: Lock) -> FoldedMap {
    let mut map = FoldedMap::default()
        .with_response(fx.first_frame.as_bytes())
        .expect("the first frame is a MapResponse");
    assert_eq!(map.peers.len(), fx.node_keys.len());
    if lock != Lock::None {
        let mut peers = (*map.peers).clone();
        for (i, key) in fx.node_keys.iter().enumerate() {
            let row = peers.get_mut(&node_id(i)).expect("every peer folded");
            let sig = if lock == Lock::Rot10 && i % 10 == 0 {
                NodeKeySignature::sign_rotation(key, &fx.trusted, &fx.pivots[i])
            } else {
                NodeKeySignature::sign_direct(key, &fx.trusted)
            };
            Arc::make_mut(row).key_signature = sig.serialize();
        }
        map.peers = Arc::new(peers);
    }
    map
}

/// One size and lock setting: a tracker holding the folded map it last installed.
struct Rig {
    n: usize,
    lock: Lock,
    tracker: PeerTrackerRig,
    map: FoldedMap,
    online: Vec<bool>,
    seen: Vec<bool>,
    step: usize,
    first_map_ns: u64,
}

impl Rig {
    async fn new(fx: &Fixture, lock: Lock) -> Rig {
        let n = fx.node_keys.len();
        let map = first_map(fx, lock);
        let mut tracker =
            PeerTrackerRig::spawn((lock != Lock::None).then(|| authority(&fx.trusted))).await;
        let t0 = clock_ns();
        tracker.install_map(SessionOpen::Fresh, &map).await;
        let first_map_ns = clock_ns() - t0;
        let admitted = tracker.tracker().ask(AllPeers).await.expect("tracker");
        assert_eq!(admitted.len(), n, "{}: every peer admitted", lock.name());
        Rig {
            n,
            lock,
            tracker,
            map,
            online: vec![true; n],
            seen: vec![false; n],
            step: 0,
            first_map_ns,
        }
    }

    /// Fold and install one frame; returns the timed ns of the fold and of the install. Checks,
    /// untimed, that the tracker installed the change.
    async fn frame(&mut self, kind: Frame) -> (u64, u64) {
        self.step += 1;
        let i = (self.step * 7919) % self.n;
        let id = node_id(i);
        let endpoint: SocketAddr = format!(
            "198.51.100.{}:{}",
            self.step % 254 + 1,
            40_000 + self.step % 20_000
        )
        .parse()
        .expect("an endpoint");
        let online = !self.online[i];
        let seen = !self.seen[i];
        // The other of two values than the row has now, so the patch always changes the row,
        // however often the stride returns to a peer.
        let cap = match kind {
            Frame::Cap => match u16::from(self.installed(i).await.cap) {
                101 => 100,
                _ => 101,
            },
            _ => 0,
        };
        let bytes = match kind {
            Frame::Endpoint => {
                format!(
                    r#"{{"PeersChangedPatch": [{{"NodeID": {id}, "Endpoints": ["{endpoint}"]}}]}}"#
                )
            }
            Frame::Online => format!(r#"{{"OnlineChange": {{"{id}": {online}}}}}"#),
            Frame::Seen => format!(r#"{{"PeerSeenChange": {{"{id}": {seen}}}}}"#),
            Frame::Cap => format!(r#"{{"PeersChangedPatch": [{{"NodeID": {id}, "Cap": {cap}}}]}}"#),
        };

        // The fold replaces the held map before the install, as the client's run loop does, so the
        // old map's release lands in this frame's sample.
        let t0 = clock_ns();
        self.map = self
            .map
            .with_response(bytes.as_bytes())
            .expect("a MapResponse");
        let t1 = clock_ns();
        self.tracker
            .install_map(SessionOpen::Continuing, &self.map)
            .await;
        let t2 = clock_ns();

        let row = self.installed(i).await;
        match kind {
            Frame::Endpoint => assert_eq!(row.underlay_addresses, [endpoint], "endpoint installed"),
            Frame::Online => {
                assert_eq!(row.online, Some(online), "online state installed");
                self.online[i] = online;
            }
            Frame::Seen => {
                assert_eq!(row.last_seen.is_some(), seen, "last-seen time installed");
                self.seen[i] = seen;
            }
            Frame::Cap => assert_eq!(u16::from(row.cap), cap, "capability version installed"),
        }
        (t1 - t0, t2 - t1)
    }

    async fn installed(&self, i: usize) -> Node {
        self.tracker
            .tracker()
            .ask(PeerByStableId {
                stable_id: StableNodeId(stable_id(i)),
            })
            .await
            .expect("tracker")
            .expect("the peer is installed")
    }
}

/// The lock is enforced on this path: of two peers, the one signed by an untrusted key is kept out.
async fn check_lock_enforced() {
    let fx = fixture(2);
    let mut map = first_map(&fx, Lock::Direct);
    let untrusted = SigningKey::from_bytes(&[7; 32]);
    let mut peers = (*map.peers).clone();
    Arc::make_mut(peers.get_mut(&node_id(1)).expect("peer 1")).key_signature =
        NodeKeySignature::sign_direct(&fx.node_keys[1], &untrusted).serialize();
    map.peers = Arc::new(peers);

    let mut rig = PeerTrackerRig::spawn(Some(authority(&fx.trusted))).await;
    rig.install_map(SessionOpen::Fresh, &map).await;
    let admitted = rig.tracker().ask(AllPeers).await.expect("tracker");
    assert_eq!(
        admitted.iter().map(|p| p.id).collect::<Vec<_>>(),
        [node_id(0)],
        "the lock keeps out the peer the trusted key did not sign"
    );
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .map(|v| {
            v.parse()
                .unwrap_or_else(|_| panic!("{name}: cannot parse {v:?}"))
        })
        .unwrap_or(default)
}

fn median_min_max(mut v: Vec<u64>) -> (u64, u64, u64) {
    v.sort_unstable();
    let mid = v.len() / 2;
    let median = if v.len().is_multiple_of(2) {
        (v[mid - 1] + v[mid]) / 2
    } else {
        v[mid]
    };
    (median, v[0], v[v.len() - 1])
}

fn ms(ns: u64) -> f64 {
    ns as f64 / 1e6
}

/// How long a run is: cargo bench's full settings, or `cargo test`'s one short run.
#[derive(Clone, Copy)]
enum Mode {
    Bench,
    Smoke,
}

async fn run(mode: Mode) {
    let (runs, sizes, frames_per_run): (usize, Vec<usize>, fn(usize) -> usize) = match mode {
        Mode::Bench => {
            let runs = env_or("BENCH_RUNS", 10);
            let sizes: Vec<usize> = std::env::var("BENCH_PEERS")
                .unwrap_or_else(|_| "100,1000,5000".into())
                .split(',')
                .map(|s| s.trim().parse().expect("BENCH_PEERS: peer counts"))
                .collect();
            assert!(runs > 0, "BENCH_RUNS must be at least 1");
            assert!(
                sizes.iter().all(|&n| n > 0),
                "BENCH_PEERS: peer counts must be at least 1"
            );
            (runs, sizes, |n| (20_000 / n).clamp(10, 200))
        }
        Mode::Smoke => (1, vec![10], |_| 2),
    };
    let kinds: Vec<Frame> = match mode {
        Mode::Bench => std::env::var("BENCH_FRAMES")
            .unwrap_or_else(|_| "endpoint,online,seen".into())
            .split(',')
            .map(Frame::parse)
            .collect::<Result<_, _>>()
            .unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(2)
            }),
        Mode::Smoke => vec![Frame::Endpoint, Frame::Online, Frame::Seen, Frame::Cap],
    };

    check_lock_enforced().await;

    let mut rigs = Vec::new();
    for &n in &sizes {
        let fx = fixture(n);
        for lock in [Lock::None, Lock::Direct, Lock::Rot10] {
            rigs.push(Rig::new(&fx, lock).await);
        }
    }
    for rig in &mut rigs {
        for &kind in &kinds {
            for _ in 0..3 {
                rig.frame(kind).await;
            }
        }
    }

    let start = Instant::now();
    // Per rig and frame kind, each run's mean ns per frame: [total, fold, install].
    let mut samples = vec![vec![Vec::<[u64; 3]>::new(); kinds.len()]; rigs.len()];
    for run in 0..runs {
        for (r, rig) in rigs.iter_mut().enumerate() {
            for (k, &kind) in kinds.iter().enumerate() {
                let frames = frames_per_run(rig.n);
                let (mut fold, mut install) = (0, 0);
                for _ in 0..frames {
                    let (f, i) = rig.frame(kind).await;
                    fold += f;
                    install += i;
                }
                let fold = fold / frames as u64;
                let install = install / frames as u64;
                let mean = fold + install;
                println!(
                    "sample clock={CLOCK} run={run} peers={} frame={} lock={} frames={frames} \
                     ns_per_frame={mean} fold_ns={fold} install_ns={install}",
                    rig.n,
                    kind.name(),
                    rig.lock.name(),
                );
                samples[r][k].push([mean, fold, install]);
            }
        }
    }

    println!();
    println!(
        "map_frame: {CLOCK} ms per applied frame (fold + projection + tracker install); \
         median and min-max of {runs} run means, and the medians of the fold and the install; \
         {:.0} s",
        start.elapsed().as_secs_f64()
    );
    println!(
        "{:>6}  {:<8}  {:<6}  {:>9}  {:>19}  {:>9}  {:>9}  {:>4}  {:>9}",
        "peers", "frame", "lock", "median", "min-max", "fold", "install", "runs", "first map"
    );
    for (r, rig) in rigs.iter().enumerate() {
        for (k, kind) in kinds.iter().enumerate() {
            let column = |c: usize| samples[r][k].iter().map(|s| s[c]).collect::<Vec<_>>();
            let (median, min, max) = median_min_max(column(0));
            let (fold, ..) = median_min_max(column(1));
            let (install, ..) = median_min_max(column(2));
            println!(
                "{:>6}  {:<8}  {:<6}  {:>9.3}  {:>19}  {:>9.3}  {:>9.3}  {:>4}  {:>9.1}",
                rig.n,
                kind.name(),
                rig.lock.name(),
                ms(median),
                format!("{:.3}-{:.3}", ms(min), ms(max)),
                ms(fold),
                ms(install),
                samples[r][k].len(),
                ms(rig.first_map_ns),
            );
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // A test runner lists a binary's tests before it runs them: answer in libtest's terse format,
    // with no ignored tests.
    if args.iter().any(|a| a == "--list") {
        if !args.iter().any(|a| a == "--ignored") {
            println!("smoke: test");
        }
        return;
    }
    // cargo bench passes `--bench`; cargo test does not.
    let mode = if args.iter().any(|a| a == "--bench") {
        Mode::Bench
    } else {
        Mode::Smoke
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a tokio runtime")
        .block_on(run(mode));
}

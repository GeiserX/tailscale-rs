//! Go's incremental path in the peer tracker (`tryHandleIncrementally`,
//! `control/controlclient/map.go:277-355`): a continuing map that only patched the endpoints, home
//! DERP, online state or last-seen time of peers the tracker holds is installed in place, and
//! every other map is admitted whole. Maps are folded as the client's run loop folds them
//! ([`FoldedMap::with_response`]) and projected as the control runner projects them
//! ([`LegacyProjection`]); the tracker takes each as the control runner's [`Install`].

use std::sync::Arc;

use base64::Engine as _;
use ed25519_dalek::SigningKey;
use kameo::{
    actor::{ActorRef, Spawn as _},
    message::{Context, Message},
};
use tokio::sync::watch;
use ts_capabilityversion::CapabilityVersion;
use ts_control::{ControlTimeSample, ExpiryManager, FoldedMap, Node, SessionOpen};
use ts_tka::{Authority, NodeKeySignature};

use super::{
    AllPeers, ControlRow, ControlTimeChanged, Install, LegacyBits, PeerByControlId, PeerState,
    PeerTracker, TkaAuthorityChanged, local_now,
    node_backend::{AdmitCtx, NodeBackend, plain_hook},
    tka_tests::{authority_trusting, no_logout, test_env},
};
use crate::{compat::LegacyProjection, control_runner::map_messages};

/// How many whole peer sets the tracker has judged.
struct WholeAdmissions;

impl Message<WholeAdmissions> for PeerTracker {
    type Reply = usize;

    async fn handle(&mut self, _: WholeAdmissions, _: &mut Context<Self, usize>) -> usize {
        self.node.verdicts().sets
    }
}

fn hex32(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

/// Peer `id` as control sends it in `Peers` or `PeersChanged`, with node key `[key; 32]`, signed by
/// `signer` if given, and `extra` members appended.
fn peer(id: u8, key: u8, signer: Option<&SigningKey>, extra: &str) -> String {
    let sig = signer
        .map(|signer| {
            let sig = NodeKeySignature::sign_direct(&[key; 32], signer).serialize();
            format!(
                r#", "KeySignature": "{}""#,
                base64::engine::general_purpose::STANDARD.encode(sig)
            )
        })
        .unwrap_or_default();
    format!(
        r#"{{"ID": {id}, "StableID": "p{id}", "Name": "p{id}.ts.example.", "User": 1,
        "Key": "nodekey:{k}", "DiscoKey": "discokey:{d}",
        "Addresses": ["100.64.0.{id}/32"], "AllowedIPs": ["100.64.0.{id}/32"],
        "Endpoints": ["192.0.2.{id}:41641"], "HomeDERP": 1, "Online": true{sig}{extra}}}"#,
        k = hex32(key),
        d = hex32(key.wrapping_add(100)),
    )
}

/// A session's first map: the self node, with `self_extra` members appended, and `peers`.
fn opening(peers: &[String], self_extra: &str) -> FoldedMap {
    let frame = format!(
        r#"{{"Node": {{"ID": 1, "StableID": "self", "Name": "self.ts.example.",
        "Key": "nodekey:{k}", "Addresses": ["100.64.0.1/32"]{self_extra}}},
        "Peers": [{peers}]}}"#,
        k = hex32(1),
        peers = peers.join(","),
    );
    FoldedMap::default()
        .with_response(frame.as_bytes())
        .expect("a MapResponse")
}

fn next(map: &FoldedMap, frame: &str) -> FoldedMap {
    map.with_response(frame.as_bytes()).expect("a MapResponse")
}

/// Every [`PeerState`] the tracker publishes, as the dataplane would receive it.
struct StateTap(Arc<std::sync::Mutex<Vec<Arc<PeerState>>>>);

impl kameo::Actor for StateTap {
    type Args = Arc<std::sync::Mutex<Vec<Arc<PeerState>>>>;
    type Error = crate::Error;
    async fn on_start(seen: Self::Args, _: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self(seen))
    }
}

impl Message<Arc<PeerState>> for StateTap {
    type Reply = ();
    async fn handle(&mut self, state: Arc<PeerState>, _: &mut Context<Self, ()>) {
        self.0.lock().unwrap().push(state);
    }
}

/// A delivery barrier: the bus hands each message to a subscriber in order, so once the tap has
/// seen this it has seen every snapshot published before it.
#[derive(Clone)]
struct StateBarrier(Arc<tokio::sync::Notify>);

impl Message<StateBarrier> for StateTap {
    type Reply = ();
    async fn handle(&mut self, barrier: StateBarrier, _: &mut Context<Self, ()>) {
        barrier.0.notify_one();
    }
}

/// A spawned tracker fed folded maps the way the control runner feeds it.
struct Rig {
    env: crate::Env,
    states: Arc<std::sync::Mutex<Vec<Arc<PeerState>>>>,
    tap: Option<ActorRef<StateTap>>,
    tracker: ActorRef<PeerTracker>,
    shim: LegacyProjection,
    tka: watch::Sender<Option<Arc<Authority>>>,
    /// Control's clock, as the runner's cell holds it.
    time: watch::Sender<Option<ControlTimeSample>>,
}

impl Rig {
    fn spawn(authority: Option<Authority>) -> Self {
        let (tka, tka_rx) = watch::channel(authority.map(Arc::new));
        let (time, time_rx) = watch::channel(None);
        let env = test_env();
        let tracker = PeerTracker::spawn((env.clone(), tka_rx, time_rx, no_logout()));
        Self {
            env,
            states: Arc::default(),
            tap: None,
            tracker,
            shim: LegacyProjection::default(),
            tka,
            time,
        }
    }

    /// Install `map` with the projection bits of a map that patched peers and nothing else, and
    /// `change` applied to them: what the runner's projection says is decided by the frame, so a
    /// test that needs one it does not produce says it here.
    async fn install_as(
        &mut self,
        open: SessionOpen,
        map: &FoldedMap,
        change: impl FnOnce(&mut LegacyBits),
    ) {
        let mut legacy = LegacyBits {
            cached_key_mismatch: false,
            peers: true,
            node: false,
            whole_netmap: false,
            rebuild_without_removal: true,
            control_time: None,
        };
        change(&mut legacy);
        self.tracker
            .ask(Install {
                epoch: ts_control::Epoch::initial(),
                open,
                blocked: false,
                map: Arc::new(map.clone()),
                cache_ack: None,
                legacy,
                update: None,
            })
            .await
            .expect("tracker");
    }

    /// Record every snapshot the tracker publishes from now on.
    async fn record_states(&mut self) {
        let tap = StateTap::spawn(self.states.clone());
        self.env
            .subscribe::<Arc<PeerState>>(&tap)
            .await
            .expect("subscribe the tap");
        self.env
            .subscribe::<StateBarrier>(&tap)
            .await
            .expect("subscribe the tap to the barrier");
        self.tap = Some(tap);
    }

    /// The last snapshot published, once the bus has delivered everything published before.
    async fn last_state(&self) -> Arc<PeerState> {
        assert!(self.tap.is_some(), "record_states first");
        let delivered = Arc::new(tokio::sync::Notify::new());
        self.env
            .publish(StateBarrier(delivered.clone()))
            .await
            .expect("publish the barrier");
        tokio::time::timeout(std::time::Duration::from_secs(10), delivered.notified())
            .await
            .expect("the tap sees the barrier");
        self.states
            .lock()
            .unwrap()
            .drain(..)
            .next_back()
            .expect("a new snapshot")
    }

    /// Control's clock reads `ahead` seconds more than ours now, as the runner's cell says, and the
    /// tracker is told.
    async fn control_clock(&self, ahead: i64) {
        let now = local_now();
        self.time.send_replace(Some(ControlTimeSample {
            epoch: ts_control::Epoch::initial(),
            control: now + chrono::TimeDelta::seconds(ahead),
            local_at_receive: now,
        }));
        self.tracker.ask(ControlTimeChanged).await.expect("tracker");
    }

    async fn install(&mut self, open: SessionOpen, map: &FoldedMap) {
        let (_update, install) = map_messages(
            &mut self.shim,
            open,
            Arc::new(map.clone()),
            None,
            ts_control::Epoch::initial(),
        );
        self.tracker.ask(install).await.expect("tracker");
    }

    async fn whole_admissions(&self) -> usize {
        self.tracker.ask(WholeAdmissions).await.expect("tracker")
    }

    async fn peers(&self) -> Vec<Node> {
        let mut peers = self.tracker.ask(AllPeers).await.expect("tracker");
        peers.sort_by_key(|peer| peer.id);
        peers
    }

    async fn peer(&self, id: ts_control::NodeId) -> Option<Node> {
        self.tracker
            .ask(PeerByControlId { id })
            .await
            .expect("tracker")
    }
}

/// The three peers most tests start from, opened and then continued once, so the tracker holds
/// the fold's own set: a session's first map reaches it as rows, which the next map is admitted
/// against whole.
async fn warmed_up(rig: &mut Rig) -> FoldedMap {
    let first = opening(
        &[
            peer(2, 2, None, ""),
            peer(3, 3, None, ""),
            peer(4, 4, None, ""),
        ],
        "",
    );
    rig.install(SessionOpen::Fresh, &first).await;
    let map = next(&first, r#"{"OnlineChange": {"4": false}}"#);
    rig.install(SessionOpen::Continuing, &map).await;
    map
}

/// The issue: since every map became a whole set, a frame that only moved one peer's endpoint
/// ran the whole admission over every peer. A continuing map that patches the endpoints, home
/// DERP, online state or last-seen time of known peers (as `PeersChangedPatch`,
/// `OnlineChange`, `PeerSeenChange`, or a `PeersChanged` row Go patchifies) is installed in
/// place: the change lands and no whole set is judged.
#[tokio::test]
async fn a_map_that_only_patches_known_peers_is_installed_in_place() {
    let mut rig = Rig::spawn(None);
    let mut map = warmed_up(&mut rig).await;
    let judged = rig.whole_admissions().await;

    map = next(
        &map,
        r#"{"PeersChangedPatch": [{"NodeID": 2, "Endpoints": ["198.51.100.2:5000"]}]}"#,
    );
    rig.install(SessionOpen::Continuing, &map).await;
    let two = rig.peer(2).await.expect("peer 2");
    assert_eq!(
        two.underlay_addresses,
        ["198.51.100.2:5000".parse().unwrap()]
    );

    map = next(&map, r#"{"OnlineChange": {"3": false}}"#);
    rig.install(SessionOpen::Continuing, &map).await;
    assert_eq!(rig.peer(3).await.expect("peer 3").online, Some(false));

    map = next(&map, r#"{"PeerSeenChange": {"4": true}}"#);
    rig.install(SessionOpen::Continuing, &map).await;
    assert!(rig.peer(4).await.expect("peer 4").last_seen.is_some());

    map = next(
        &map,
        r#"{"PeersChangedPatch": [{"NodeID": 2, "DERPRegion": 7}]}"#,
    );
    rig.install(SessionOpen::Continuing, &map).await;
    assert_eq!(
        rig.peer(2)
            .await
            .expect("peer 2")
            .derp_region
            .map(|r| r.0.get()),
        Some(7)
    );

    // Go turns a restated row that only moved into a patch (`patchifyPeer`, `map.go:741-976`).
    map = next(
        &map,
        &format!(
            r#"{{"PeersChanged": [{}]}}"#,
            peer(3, 3, None, "").replace("192.0.2.3:41641", "198.51.100.3:6000")
        ),
    );
    rig.install(SessionOpen::Continuing, &map).await;
    let three = rig.peer(3).await.expect("peer 3");
    assert_eq!(
        three.underlay_addresses,
        ["198.51.100.3:6000".parse().unwrap()]
    );
    assert_eq!(
        three.online,
        Some(true),
        "the restated row's online state too"
    );

    assert_eq!(
        rig.whole_admissions().await,
        judged,
        "no whole set was judged for maps that only patched known peers"
    );
}

/// Every other map is admitted whole: a row change no node mutation carries (the capability
/// version or map, the key expiry, the disco key, the name), a peer added or removed, and a map
/// with a field Go builds a whole netmap for (`nodemut.go:200-216`). A packet filter or user
/// profiles beside a patch do not count, as Go hands them over on their own (`map.go:284-347`).
#[tokio::test]
async fn a_map_beyond_the_node_mutations_is_admitted_whole() {
    let mut rig = Rig::spawn(None);
    let mut map = warmed_up(&mut rig).await;

    let whole = [
        r#"{"PeersChangedPatch": [{"NodeID": 2, "Cap": 130}]}"#.to_string(),
        r#"{"PeersChangedPatch": [{"NodeID": 2, "KeyExpiry": "2099-01-01T00:00:00Z"}]}"#.into(),
        format!(
            r#"{{"PeersChangedPatch": [{{"NodeID": 2, "DiscoKey": "discokey:{}"}}]}}"#,
            hex32(77)
        ),
        r#"{"PeersChangedPatch": [{"NodeID": 2, "CapMap": {"some-cap": null}}]}"#.into(),
        format!(
            r#"{{"PeersChanged": [{}]}}"#,
            peer(3, 3, None, "").replace("p3.ts.example.", "renamed.ts.example.")
        ),
        format!(r#"{{"PeersChanged": [{}]}}"#, peer(5, 5, None, "")),
        r#"{"PeersRemoved": [5]}"#.into(),
        r#"{"DNSConfig": {"Domains": ["example.com"]},
            "PeersChangedPatch": [{"NodeID": 2, "Endpoints": ["198.51.100.2:1"]}]}"#
            .into(),
        r#"{"DERPMap": {"Regions": {"7": {"RegionID": 7, "RegionCode": "r7",
            "RegionName": "Seven", "Nodes": []}}}, "OnlineChange": {"2": false}}"#
            .into(),
        r#"{"SSHPolicy": {"Rules": []}, "OnlineChange": {"2": true}}"#.into(),
        r#"{"TKAInfo": {"Head": "h"}, "OnlineChange": {"2": false}}"#.into(),
        format!(
            r#"{{"Node": {{"ID": 1, "StableID": "self", "Name": "self.ts.example.",
            "Key": "nodekey:{}", "Addresses": ["100.64.0.1/32"], "Cap": 130}},
            "OnlineChange": {{"2": true}}}}"#,
            hex32(1)
        ),
        // A map that leaves the peers as they are still judges them whole when Go would build a
        // netmap for it (review 88 R2-H2).
        r#"{"DNSConfig": {"Domains": ["example.org"]}}"#.into(),
    ];
    for frame in &whole {
        let before = rig.whole_admissions().await;
        map = next(&map, frame);
        rig.install(SessionOpen::Continuing, &map).await;
        assert_eq!(
            rig.whole_admissions().await,
            before + 1,
            "admitted whole: {frame}"
        );
    }

    let in_place = [
        r#"{"PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*",
            "Ports": {"First": 22, "Last": 22}}]}],
            "PeersChangedPatch": [{"NodeID": 2, "Endpoints": ["198.51.100.2:2"]}]}"#,
        r#"{"UserProfiles": [{"ID": 1, "LoginName": "user@example.com"}],
            "OnlineChange": {"2": false}}"#,
    ];
    for frame in in_place {
        let before = rig.whole_admissions().await;
        map = next(&map, frame);
        rig.install(SessionOpen::Continuing, &map).await;
        assert_eq!(rig.whole_admissions().await, before, "in place: {frame}");
    }
}

/// Control's `disable-delta-updates` attribute sends every map down the whole path, as Go's
/// `tryHandleIncrementally` declines at once (`map.go:278-280`).
#[tokio::test]
async fn disable_delta_updates_admits_every_map_whole() {
    let mut rig = Rig::spawn(None);
    let first = opening(
        &[peer(2, 2, None, ""), peer(3, 3, None, "")],
        r#", "CapMap": {"disable-delta-updates": null}"#,
    );
    rig.install(SessionOpen::Fresh, &first).await;
    let mut map = first;
    for frame in [
        r#"{"OnlineChange": {"2": false}}"#,
        r#"{"PeersChangedPatch": [{"NodeID": 3, "Endpoints": ["198.51.100.3:1"]}]}"#,
        r#"{"PeerSeenChange": {"2": true}}"#,
    ] {
        let before = rig.whole_admissions().await;
        map = next(&map, frame);
        rig.install(SessionOpen::Continuing, &map).await;
        assert_eq!(rig.whole_admissions().await, before + 1, "{frame}");
    }
    assert_eq!(
        rig.peer(3).await.expect("peer 3").underlay_addresses,
        ["198.51.100.3:1".parse().unwrap()]
    );
}

/// What the incremental path installs is what the whole admission installs, frame for frame, with
/// Tailnet Lock off and on. The oracle is a second tracker whose self node carries
/// `disable-delta-updates`, so it admits every map whole. The peers include one whose key expired
/// (flagged without a lock, kept out under one) and, under the lock, one signed by a key the lock
/// does not trust; control keeps patching both. Now and then a map changes a peer's capability
/// version, which is admitted whole by both.
#[tokio::test]
async fn the_incremental_path_installs_what_the_whole_admission_installs() {
    for locked in [false, true] {
        let trusted = SigningKey::from_bytes(&[42; 32]);
        let untrusted = SigningKey::from_bytes(&[43; 32]);
        let signer = locked.then_some(&trusted);
        let expired = r#", "KeyExpiry": "2020-01-02T00:00:00Z""#;
        let rows = |endpoint: Option<(u8, &str)>| {
            (2..=7)
                .map(|id| {
                    let (signer, extra) = match id {
                        6 => (signer, expired),
                        7 => (locked.then_some(&untrusted), ""),
                        _ => (signer, ""),
                    };
                    let row = peer(id, id, signer, extra);
                    match endpoint {
                        Some((at, to)) if at == id => {
                            row.replace(&format!("192.0.2.{id}:41641"), to)
                        }
                        _ => row,
                    }
                })
                .collect::<Vec<_>>()
        };
        let authority = || locked.then(|| authority_trusting(&trusted));
        let mut fast = Rig::spawn(authority());
        let mut oracle = Rig::spawn(authority());

        let first = opening(&rows(None), "");
        let oracle_self = opening(&[], r#", "CapMap": {"disable-delta-updates": null}"#).self_node;
        let as_oracle = |map: &FoldedMap| FoldedMap {
            self_node: oracle_self.clone(),
            ..map.clone()
        };
        fast.install(SessionOpen::Fresh, &first).await;
        oracle.install(SessionOpen::Fresh, &as_oracle(&first)).await;

        let mut rng = 0x6d61_705f_7061_7463_u64;
        let mut draw = |n: u64| {
            rng = rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) % n
        };
        let mut map = first;
        let mut cap = 100;
        for step in 0..200 {
            let id = 2 + draw(6);
            let other = 2 + draw(6);
            let frame = match draw(8) {
                0 => format!(
                    r#"{{"PeersChangedPatch": [{{"NodeID": {id},
                    "Endpoints": ["198.51.100.{}:{}"]}}]}}"#,
                    1 + draw(254),
                    1000 + step
                ),
                1 => format!(
                    r#"{{"PeersChangedPatch": [{{"NodeID": {id}, "DERPRegion": {}}}]}}"#,
                    1 + draw(9)
                ),
                2 => format!(r#"{{"OnlineChange": {{"{id}": {}}}}}"#, draw(2) == 0),
                3 => format!(r#"{{"PeerSeenChange": {{"{id}": {}}}}}"#, draw(2) == 0),
                4 => format!(
                    r#"{{"PeersChanged": [{}]}}"#,
                    rows(Some((
                        id as u8,
                        &format!("203.0.113.{}:{}", id, 2000 + step)
                    )))[(id - 2) as usize]
                ),
                5 => format!(
                    r#"{{"PeersChangedPatch": [{{"NodeID": {id},
                    "Endpoints": ["198.51.100.{id}:{}"]}}], "OnlineChange": {{"{other}": {}}}}}"#,
                    3000 + step,
                    draw(2) == 0
                ),
                6 => {
                    cap += 1;
                    format!(r#"{{"PeersChangedPatch": [{{"NodeID": {id}, "Cap": {cap}}}]}}"#)
                }
                _ => r#"{"PeersChangedPatch": [{"NodeID": 99, "DERPRegion": 3}]}"#.to_string(),
            };
            map = next(&map, &frame);
            fast.install(SessionOpen::Continuing, &map).await;
            oracle
                .install(SessionOpen::Continuing, &as_oracle(&map))
                .await;
            assert_eq!(
                fast.peers().await,
                oracle.peers().await,
                "locked: {locked}, step {step}: {frame}"
            );
        }

        let installed = fast.peers().await;
        assert_eq!(
            installed.iter().map(|peer| peer.id).collect::<Vec<_>>(),
            if locked {
                vec![2, 3, 4, 5]
            } else {
                vec![2, 3, 4, 5, 6, 7]
            },
            "the lock keeps out the expired peer and the one it does not trust"
        );
        if let Some(six) = installed.iter().find(|peer| peer.id == 6) {
            assert!(
                six.expired && six.underlay_addresses.is_empty() && six.derp_region.is_none(),
                "the expired peer stays flagged through the patches: {six:?}"
            );
        }
        let (fast_judged, oracle_judged) = (
            fast.whole_admissions().await,
            oracle.whole_admissions().await,
        );
        assert!(
            fast_judged * 3 < oracle_judged,
            "most maps went in place: {fast_judged} whole sets against {oracle_judged}"
        );
    }
}

/// A peer the lock keeps out stays out however control patches it (Go skips a mutation for a
/// peer its lock filtered, `node_backend.go:1203-1214`). The patches still reach the retained set:
/// once an authority that trusts the peer is installed, the re-admission installs it with the
/// endpoint control patched in last.
#[tokio::test]
async fn a_peer_the_lock_keeps_out_is_patched_in_the_retained_set_only() {
    let (k1, k2) = (
        SigningKey::from_bytes(&[42; 32]),
        SigningKey::from_bytes(&[43; 32]),
    );
    let mut rig = Rig::spawn(Some(authority_trusting(&k1)));
    let first = opening(&[peer(2, 2, Some(&k1), ""), peer(3, 3, Some(&k2), "")], "");
    rig.install(SessionOpen::Fresh, &first).await;
    let mut map = next(&first, r#"{"OnlineChange": {"2": false}}"#);
    rig.install(SessionOpen::Continuing, &map).await;
    assert!(rig.peer(3).await.is_none(), "the lock keeps 3 out");
    let judged = rig.whole_admissions().await;

    map = next(
        &map,
        r#"{"PeersChangedPatch": [{"NodeID": 3, "Endpoints": ["198.51.100.3:7000"]}],
        "OnlineChange": {"3": false}}"#,
    );
    rig.install(SessionOpen::Continuing, &map).await;
    assert!(rig.peer(3).await.is_none(), "a patch does not let 3 in");
    assert_eq!(rig.whole_admissions().await, judged, "and went in place");

    rig.tka
        .send_replace(Some(Arc::new(authority_trusting(&k2))));
    rig.tracker.ask(TkaAuthorityChanged).await.expect("tracker");
    let three = rig.peer(3).await.expect("the new authority admits 3");
    let endpoint: std::net::SocketAddr = "198.51.100.3:7000".parse().unwrap();
    assert_eq!(
        (three.underlay_addresses, three.online),
        (vec![endpoint], Some(false)),
        "with the rows control patched last"
    );
    assert!(rig.peer(2).await.is_none(), "and the old key's peer leaves");
}

/// The backend's delta entry on a hand-built backend: maps installed whole at a time, under an
/// authority, by the one clock.
struct Backend {
    nb: NodeBackend,
    clock: ExpiryManager,
}

impl Backend {
    fn new() -> Self {
        Self {
            nb: NodeBackend::default(),
            clock: ExpiryManager::new(),
        }
    }

    fn whole(
        &mut self,
        map: &FoldedMap,
        authority: Option<&Arc<Authority>>,
        now: chrono::DateTime<chrono::Utc>,
    ) {
        let ctx = AdmitCtx {
            authority,
            clock: &self.clock,
            local_now: now,
        };
        let installed = self
            .nb
            .install_with(Arc::new(map.clone()), &ctx, &mut plain_hook);
        installed.expect("a self node");
    }

    fn refilter(
        &mut self,
        authority: Option<&Arc<Authority>>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> super::Admission {
        let ctx = AdmitCtx {
            authority,
            clock: &self.clock,
            local_now: now,
        };
        self.nb.refilter_expiry_with(&ctx, &mut plain_hook)
    }

    fn readmit(
        &mut self,
        authority: Option<&Arc<Authority>>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> super::Admission {
        let ctx = AdmitCtx {
            authority,
            clock: &self.clock,
            local_now: now,
        };
        self.nb.readmit_with(&ctx, &mut plain_hook)
    }

    /// Control's clock reads `ahead` seconds more than `now`, as of `now`.
    fn control_clock(&mut self, now: chrono::DateTime<chrono::Utc>, ahead: i64) {
        self.clock
            .on_control_time(now + chrono::TimeDelta::seconds(ahead), now);
    }

    /// The installed rows and the map held, as a test compares a backend with itself.
    fn state(&self) -> (Vec<(ts_transport::PeerId, Node)>, Option<*const FoldedMap>) {
        let mut rows = self
            .nb
            .peers()
            .peers()
            .iter()
            .map(|(id, node)| (*id, node.clone()))
            .collect::<Vec<_>>();
        rows.sort_by_key(|(id, _)| *id);
        (rows, self.nb.map().map(Arc::as_ptr))
    }

    fn delta(
        &mut self,
        map: &FoldedMap,
        authority: Option<&Arc<Authority>>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<super::Admission> {
        let ctx = AdmitCtx {
            authority,
            clock: &self.clock,
            local_now: now,
        };
        self.nb
            .update_delta(Arc::new(map.clone()), &ctx, &mut plain_hook)
    }
}

fn endpoint_patch(id: u8, to: &str) -> String {
    format!(r#"{{"PeersChangedPatch": [{{"NodeID": {id}, "Endpoints": ["{to}"]}}]}}"#)
}

/// A backend that admitted a session's first two maps at `now` under `authority`, with the second
/// map, and a map that only moves 2's endpoint.
fn admitted_twice(
    peers: &[String],
    authority: Option<&Arc<Authority>>,
    now: chrono::DateTime<chrono::Utc>,
) -> (Backend, FoldedMap, FoldedMap) {
    let mut backend = Backend::new();
    let first = opening(peers, "");
    backend.whole(&first, authority, now);
    let map = next(&first, r#"{"OnlineChange": {"2": false}}"#);
    backend.whole(&map, authority, now);
    let moved = next(&map, &endpoint_patch(2, "198.51.100.2:1"));
    (backend, map, moved)
}

/// The delta entry declines whenever the rows it did not touch could be judged differently: the
/// lock authority is not the one the installed set was judged under, or a key in the set expired
/// since then. Each of those maps is admitted whole.
#[test]
fn the_delta_entry_declines_when_untouched_verdicts_could_change() {
    let trusted = SigningKey::from_bytes(&[42; 32]);
    let authority = Arc::new(authority_trusting(&trusted));
    let now = local_now();
    // 2099-01-01T00:00:00Z.
    let expiry = chrono::DateTime::from_timestamp(4_070_908_800, 0).expect("a time");
    // 3's key expires first: the set is good only until the soonest expiry in it.
    let peers = [
        peer(
            2,
            2,
            Some(&trusted),
            r#", "KeyExpiry": "2100-01-01T00:00:00Z""#,
        ),
        peer(
            3,
            3,
            Some(&trusted),
            r#", "KeyExpiry": "2099-01-01T00:00:00Z""#,
        ),
    ];
    let (mut backend, _map, moved) = admitted_twice(&peers, Some(&authority), now);

    assert!(
        backend
            .delta(
                &moved,
                Some(&authority),
                expiry + chrono::TimeDelta::seconds(1)
            )
            .is_none(),
        "3's key expired since the set was judged"
    );
    let other = Arc::new(authority_trusting(&trusted));
    assert!(
        backend.delta(&moved, Some(&other), now).is_none(),
        "the authority is not the one the set was judged under"
    );

    // Judged whole under the new authority, the same map goes in place.
    backend.whole(&moved, Some(&other), now);
    let again = next(&moved, &endpoint_patch(2, "198.51.100.2:2"));
    let admission = backend
        .delta(&again, Some(&other), now)
        .expect("in place under the authority the set was judged under");
    assert_eq!((admission.upserts.len(), admission.deletions.len()), (1, 0));
}

/// A lock turned on or off changes the verdicts on rows the map did not touch, so the map is
/// admitted whole, as for a new authority.
#[test]
fn the_delta_entry_declines_when_the_lock_turns_on_or_off() {
    let trusted = SigningKey::from_bytes(&[42; 32]);
    let authority = Arc::new(authority_trusting(&trusted));
    let now = local_now();

    let (mut backend, _map, moved) =
        admitted_twice(&[peer(2, 2, None, ""), peer(3, 3, None, "")], None, now);
    assert!(
        backend.delta(&moved, Some(&authority), now).is_none(),
        "the lock turned on"
    );

    let signed = [
        peer(2, 2, Some(&trusted), ""),
        peer(3, 3, Some(&trusted), ""),
    ];
    let (mut backend, _map, moved) = admitted_twice(&signed, Some(&authority), now);
    assert!(
        backend.delta(&moved, None, now).is_none(),
        "the lock turned off"
    );
}

/// A set whose node ids are not the retained set's, or whose row carries a node key the installed
/// row does not have, is left to the whole admission.
#[test]
fn the_delta_entry_declines_what_it_does_not_patch() {
    let peers = [peer(2, 2, None, ""), peer(3, 3, None, "")];
    let now = local_now();
    let (mut backend, map, moved) = admitted_twice(&peers, None, now);

    // The same rows under other node ids.
    let mut renumbered = (*map.peers).clone();
    let three = renumbered.remove(&3).expect("peer 3");
    renumbered.insert(9, three);
    let renumbered = FoldedMap {
        peers: Arc::new(renumbered),
        ..map.clone()
    };
    assert!(backend.delta(&renumbered, None, now).is_none());

    // The installed row for 2 has another key than the retained set says.
    let rekeyed = next(
        &map,
        &format!(r#"{{"PeersChanged": [{}]}}"#, peer(2, 9, None, "")),
    );
    let seeded = ControlRow::wire(&rekeyed.peers[&2]);
    backend.nb.peers_mut().upsert_admitted(&seeded);
    assert!(
        backend.delta(&moved, None, now).is_none(),
        "a held row with another key"
    );

    // The positive control: the same map without any of those goes in place.
    let (mut backend, _map, moved) = admitted_twice(&peers, None, now);
    assert!(backend.delta(&moved, None, now).is_some());
}

/// A patch that leaves the installed row as it was is not an upsert for the dataplane: an expired
/// peer's endpoints are cleared on the way in, so moving them changes nothing installed.
#[test]
fn a_patch_that_changes_no_installed_row_is_no_upsert() {
    let peers = [
        peer(2, 2, None, r#", "KeyExpiry": "2020-01-02T00:00:00Z""#),
        peer(3, 3, None, ""),
    ];
    let now = local_now();
    let (mut backend, _map, moved) = admitted_twice(&peers, None, now);
    let admission = backend.delta(&moved, None, now).expect("in place");
    assert_eq!((admission.upserts.len(), admission.deletions.len()), (0, 0));
}

/// Our clock stepped back before the last whole admission: a key that admission found expired is
/// not expired any more, and the whole admission would restore it, so the map is admitted whole.
#[test]
fn the_delta_entry_declines_when_the_clock_steps_back() {
    let peers = [
        peer(2, 2, None, ""),
        peer(3, 3, None, r#", "KeyExpiry": "2020-01-02T00:00:00Z""#),
    ];
    let now = local_now();
    let (mut backend, _map, moved) = admitted_twice(&peers, None, now);
    // 2020-01-01T00:00:00Z, before 3's key expiry.
    let before = chrono::DateTime::from_timestamp(1_577_836_800, 0).expect("a time");
    assert!(
        backend.delta(&moved, None, before).is_none(),
        "the clock stepped back"
    );
    assert!(
        backend.delta(&moved, None, now).is_some(),
        "the same map goes in place at the time it was judged"
    );
}

/// Below the expiry clock floor ([`ts_control::flag_expired_peers_epoch`]) the expiry pass skips
/// every peer, so a whole admission there flags no expired key. Once the clock reaches the floor,
/// the next map is admitted whole, which flags it; it is not installed in place on the strength of
/// an admission that judged no expiry.
#[test]
fn the_delta_entry_declines_after_an_admission_below_the_expiry_clock_floor() {
    let floor = ts_control::flag_expired_peers_epoch();
    // 3's key expired two seconds below the floor (1_673_373_066), and the set is judged one
    // second below it.
    let peers = [
        peer(2, 2, None, ""),
        peer(3, 3, None, r#", "KeyExpiry": "2023-01-10T17:51:04Z""#),
    ];
    assert_eq!(floor.timestamp(), 1_673_373_066, "2023-01-10T17:51:06Z");
    let below = floor - chrono::TimeDelta::seconds(1);
    let (mut backend, _map, moved) = admitted_twice(&peers, None, below);
    assert!(
        backend.delta(&moved, None, floor).is_none(),
        "the clock reached the floor: 3's expiry was never judged"
    );

    // Judged whole with a usable clock, the same map goes in place.
    let (mut backend, _map, moved) = admitted_twice(&peers, None, floor);
    assert!(
        backend.delta(&moved, None, floor).is_some(),
        "in place after an admission that judged expiry"
    );
}

// ---- one test per gate of the delta entry, and per rule that ends its record ---------------------

fn at(secs: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(secs, 0).expect("a time")
}

/// A `KeyExpiry` member for a peer row.
fn expiring_at(when: chrono::DateTime<chrono::Utc>) -> String {
    use chrono::{Datelike as _, Timelike as _};
    format!(
        r#", "KeyExpiry": "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z""#,
        when.year(),
        when.month(),
        when.day(),
        when.hour(),
        when.minute(),
        when.second()
    )
}

/// 2027-01-15, well past the expiry clock floor.
const T0: i64 = 1_800_000_000;

/// A backend that admitted a session's two peers at `T0`, and a map that only moves 2's endpoint.
fn settled() -> (Backend, FoldedMap) {
    let (backend, _map, moved) =
        admitted_twice(&[peer(2, 2, None, ""), peer(3, 3, None, "")], None, at(T0));
    (backend, moved)
}

/// No whole admission, no delta: a backend that holds nothing declines and changes nothing.
#[test]
fn the_delta_entry_declines_with_no_record_of_a_whole_admission() {
    let first = opening(&[peer(2, 2, None, "")], "");
    let moved = next(&first, &endpoint_patch(2, "198.51.100.2:1"));
    let mut backend = Backend::new();
    assert!(backend.delta(&moved, None, at(T0)).is_none());
    assert_eq!(backend.state(), (vec![], None));
}

/// A reset drops the map and the record: the next map is admitted whole.
#[test]
fn a_reset_ends_the_record() {
    let (mut backend, moved) = settled();
    assert!(backend.nb.reset().deletions.len() == 2);
    assert!(backend.delta(&moved, None, at(T0)).is_none());
}

/// The authority changed, so the map is judged again whatever the record says, and a delta after
/// that judges whole first.
#[test]
fn a_readmission_ends_the_record() {
    let (mut backend, moved) = settled();
    backend.readmit(None, at(T0));
    assert!(backend.delta(&moved, None, at(T0)).is_none());
    // Judged whole again, the map goes in place once more.
    backend.whole(&moved, None, at(T0));
    let again = next(&moved, &endpoint_patch(2, "198.51.100.2:2"));
    assert!(backend.delta(&again, None, at(T0)).is_some());
}

/// A pass over the installed rows that changed one (the clock moved and a key expired) ends the
/// record; one that changed none keeps it, and so does a delta.
#[test]
fn only_a_refilter_that_changed_rows_ends_the_record() {
    let peers = [
        peer(2, 2, None, ""),
        peer(3, 3, None, &expiring_at(at(T0 + 3600))),
    ];
    let (mut backend, _map, moved) = admitted_twice(&peers, None, at(T0));

    let quiet = backend.refilter(None, at(T0));
    assert!((quiet.upserts.len(), quiet.deletions.len()) == (0, 0));
    let admission = backend
        .delta(&moved, None, at(T0))
        .expect("the record holds");
    assert_eq!(admission.upserts.len(), 1);
    let again = next(&moved, &endpoint_patch(2, "198.51.100.2:2"));
    assert!(
        backend.delta(&again, None, at(T0)).is_some(),
        "a delta keeps the record"
    );

    // Control's clock reads two hours on: 3's key expired, so the pass flags it.
    backend.control_clock(at(T0), 7200);
    let flagged = backend.refilter(None, at(T0));
    assert_eq!(flagged.upserts.len(), 1, "3 was flagged");
    let third = next(&again, &endpoint_patch(2, "198.51.100.2:3"));
    assert!(
        backend.delta(&third, None, at(T0)).is_none(),
        "the pass changed a row, so the record ended"
    );
}

/// The clock offset is the same throughout: a pass at a later time flags a row (a changed row ends
/// the record by itself, not through the clock or the deadline), and a delta back at the first
/// time, which the other gates would admit, is declined.
#[test]
fn a_pass_that_changed_a_row_ends_the_record_on_an_unchanged_clock() {
    let peers = [
        peer(2, 2, None, ""),
        peer(3, 3, None, &expiring_at(at(T0 + 3600))),
    ];
    let (mut backend, _map, moved) = admitted_twice(&peers, None, at(T0));
    let flagged = backend.refilter(None, at(T0 + 7200));
    assert_eq!(flagged.upserts.len(), 1, "3 was flagged");
    assert!(
        backend.delta(&moved, None, at(T0)).is_none(),
        "the pass changed a row, so the record ended"
    );
}

/// A pass under another authority than the record's ends it, even when it changed no row; going
/// back to the first authority does not bring it back (A, B, A).
#[test]
fn a_refilter_under_another_authority_ends_the_record() {
    let trusted = SigningKey::from_bytes(&[42; 32]);
    let a = Arc::new(authority_trusting(&trusted));
    let b = Arc::new(authority_trusting(&trusted));
    let signed = [
        peer(2, 2, Some(&trusted), ""),
        peer(3, 3, Some(&trusted), ""),
    ];
    let (mut backend, _map, moved) = admitted_twice(&signed, Some(&a), at(T0));
    let quiet = backend.refilter(Some(&b), at(T0));
    assert_eq!((quiet.upserts.len(), quiet.deletions.len()), (0, 0));
    assert!(
        backend.delta(&moved, Some(&b), at(T0)).is_none(),
        "not the authority the set was judged under"
    );
    assert!(
        backend.delta(&moved, Some(&a), at(T0)).is_none(),
        "the pass under B ended the record: A again does not revive it"
    );
}

/// A whole admission below the expiry clock floor records nothing a delta may lean on.
#[test]
fn a_whole_admission_below_the_clock_floor_leaves_no_record() {
    let floor = ts_control::flag_expired_peers_epoch();
    let (mut backend, _map, moved) = admitted_twice(
        &[peer(2, 2, None, ""), peer(3, 3, None, "")],
        None,
        floor - chrono::TimeDelta::seconds(1),
    );
    assert!(
        backend
            .delta(&moved, None, floor - chrono::TimeDelta::seconds(1))
            .is_none()
    );
}

/// Control's clock offset is part of the record: a delta under another offset is admitted whole,
/// though control's time is still inside the window the pass judged.
#[test]
fn the_delta_entry_declines_when_controls_clock_offset_changed() {
    let (mut backend, moved) = settled();
    backend.control_clock(at(T0), 3600);
    assert!(backend.delta(&moved, None, at(T0)).is_none());
    // The offset back to the one the pass ran under.
    backend.control_clock(at(T0), 0);
    assert!(backend.delta(&moved, None, at(T0)).is_some());
}

/// The window of control's time the pass judged is `[judged_at, judged_until)`: its start is in,
/// before it is out; the soonest expiry in the set is out, one second before it is in.
#[test]
fn the_delta_entry_holds_between_the_pass_and_the_soonest_expiry_and_not_past_it() {
    let expiry = at(T0 + 600);
    let peers = [peer(2, 2, None, ""), peer(3, 3, None, &expiring_at(expiry))];
    let (mut backend, _map, moved) = admitted_twice(&peers, None, at(T0));
    assert!(
        backend.delta(&moved, None, at(T0)).is_some(),
        "control's time equals the pass's"
    );
    assert!(
        backend.delta(&moved, None, at(T0 - 1)).is_none(),
        "control's time before the pass's"
    );
    assert!(
        backend
            .delta(&moved, None, expiry - chrono::TimeDelta::seconds(1))
            .is_some(),
        "one second before the soonest expiry"
    );
    assert!(
        backend.delta(&moved, None, expiry).is_none(),
        "control's time equals the soonest expiry: the pass would flag it"
    );
}

/// The deadline a delta carries on is the pass's own, so it must still lie ahead of both clocks
/// (its own key's expiry holds no row of the map, so nothing else bounds it).
#[test]
fn the_delta_entry_declines_once_the_deadline_passed_on_either_clock() {
    let first = opening(
        &[peer(2, 2, None, ""), peer(3, 3, None, "")],
        &expiring_at(at(T0 + 200)),
    );
    let map = next(&first, r#"{"OnlineChange": {"2": false}}"#);
    let moved = next(&map, &endpoint_patch(2, "198.51.100.2:1"));
    let admit = |ahead: i64| {
        let mut backend = Backend::new();
        backend.control_clock(at(T0), ahead);
        backend.whole(&first, None, at(T0));
        backend.whole(&map, None, at(T0));
        backend
    };

    // Our clock ahead of the deadline, control's behind it.
    let mut backend = admit(-3600);
    assert!(
        backend.delta(&moved, None, at(T0 + 50)).is_some(),
        "both clocks are before the deadline"
    );
    assert!(
        backend.delta(&moved, None, at(T0 + 201)).is_none(),
        "our clock passed the deadline, control's did not"
    );

    // Control's clock ahead of the deadline, ours behind it.
    let mut backend = admit(120);
    assert!(
        backend.delta(&moved, None, at(T0 + 10)).is_some(),
        "control's time is before the deadline"
    );
    assert!(
        backend.delta(&moved, None, at(T0 + 100)).is_none(),
        "control's clock passed the deadline, ours did not"
    );
}

/// A deadline raised to the skew floor stands for no expiry of any row, so a pass that found one
/// is not reused: a delta is admitted whole, and so finds the real one.
#[test]
fn the_delta_entry_declines_a_floored_deadline() {
    // Control's clock reads an hour behind ours, and 3's key expires half an hour before ours: by
    // control's clock it has not expired, and its expiry is already past on ours.
    let peers = [
        peer(2, 2, None, ""),
        peer(3, 3, None, &expiring_at(at(T0 - 1800))),
    ];
    let first = opening(&peers, "");
    let map = next(&first, r#"{"OnlineChange": {"2": false}}"#);
    let moved = next(&map, &endpoint_patch(2, "198.51.100.2:1"));
    let mut backend = Backend::new();
    backend.control_clock(at(T0), -3600);
    backend.whole(&first, None, at(T0));
    backend.whole(&map, None, at(T0));
    let admission = backend.delta(&moved, None, at(T0));
    assert!(admission.is_none(), "{admission:?}");
}

/// A declined delta changes nothing: the rows and the map are the ones it found.
#[test]
fn a_declined_delta_leaves_the_backend_as_it_was() {
    let (mut backend, moved) = settled();
    backend.control_clock(at(T0), 3600);
    let before = backend.state();
    assert!(backend.delta(&moved, None, at(T0)).is_none());
    assert_eq!(backend.state(), before);

    let trusted = SigningKey::from_bytes(&[42; 32]);
    let (mut backend, _map, moved) =
        admitted_twice(&[peer(2, 2, None, ""), peer(3, 3, None, "")], None, at(T0));
    let other = Arc::new(authority_trusting(&trusted));
    let before = backend.state();
    assert!(backend.delta(&moved, Some(&other), at(T0)).is_none());
    assert_eq!(backend.state(), before);
}

/// A map that restates the same peers with another key expiry for the self node is not the one the
/// last whole admission judged: its deadline included the self node's expiry. It goes whole and
/// finds the new deadline, where the delta entry would have returned the old one (here none).
#[test]
fn the_delta_entry_declines_when_the_self_nodes_expiry_changed() {
    let (mut backend, moved) = settled();
    let expiry = at(T0 + 7200);
    let restated = next(
        &moved,
        &format!(
            r#"{{"Node": {{"ID": 1, "StableID": "self", "Name": "self.ts.example.",
            "Key": "nodekey:{}", "Addresses": ["100.64.0.1/32"]{}}}}}"#,
            hex32(1),
            expiring_at(expiry)
        ),
    );
    let before = backend.state();
    assert!(
        backend.delta(&restated, None, at(T0)).is_none(),
        "the self node's expiry moved"
    );
    assert_eq!(backend.state(), before);

    let ctx = AdmitCtx {
        authority: None,
        clock: &backend.clock,
        local_now: at(T0),
    };
    let whole = backend
        .nb
        .install_with(Arc::new(restated), &ctx, &mut plain_hook)
        .expect("a self node");
    assert_eq!(whole.next_expiry, Some(expiry), "the whole pass finds it");
}

/// A map with no self node is refused by the whole install, so the delta entry does not take it
/// either.
#[test]
fn the_delta_entry_declines_a_map_with_no_self_node() {
    let (mut backend, moved) = settled();
    let headless = FoldedMap {
        self_node: None,
        ..moved
    };
    let before = backend.state();
    assert!(backend.delta(&headless, None, at(T0)).is_none());
    assert_eq!(backend.state(), before);
    let ctx = AdmitCtx {
        authority: None,
        clock: &backend.clock,
        local_now: at(T0),
    };
    assert!(
        backend
            .nb
            .install_with(Arc::new(headless), &ctx, &mut plain_hook)
            .is_err(),
        "the whole install refuses it too"
    );
}

/// A real key expiry at exactly `local_now + 30 s` is indistinguishable from the skew floor by
/// value, so the delta entry takes it for the floor and declines: conservative, and only slower.
#[test]
fn a_deadline_at_the_floors_instant_counts_as_the_floor() {
    let at_floor = [
        peer(2, 2, None, ""),
        peer(3, 3, None, &expiring_at(at(T0 + 30))),
    ];
    let (mut backend, _map, moved) = admitted_twice(&at_floor, None, at(T0));
    assert!(backend.delta(&moved, None, at(T0)).is_none());

    let past_floor = [
        peer(2, 2, None, ""),
        peer(3, 3, None, &expiring_at(at(T0 + 31))),
    ];
    let (mut backend, _map, moved) = admitted_twice(&past_floor, None, at(T0));
    assert!(backend.delta(&moved, None, at(T0)).is_some());
}

/// A patch of two rows whose second has an installed key the map does not: the first row is only
/// scanned, so the decline happens before any row is written. The hook never ran, and the rows, the
/// map, the memo and the record are as they were (the record: a delta against the held map is
/// still accepted).
#[test]
fn a_delta_refused_at_its_second_row_has_written_nothing() {
    let peers = [peer(2, 2, None, ""), peer(3, 3, None, "")];
    let (mut backend, map, _moved) = admitted_twice(&peers, None, at(T0));
    let rekeyed = next(
        &map,
        &format!(r#"{{"PeersChanged": [{}]}}"#, peer(3, 9, None, "")),
    );
    backend
        .nb
        .peers_mut()
        .upsert_admitted(&ControlRow::wire(&rekeyed.peers[&3]));

    let both = next(
        &next(&map, &endpoint_patch(2, "198.51.100.2:1")),
        &endpoint_patch(3, "198.51.100.3:1"),
    );
    let before = backend.state();
    let memo = (backend.nb.verdicts().sets, backend.nb.verdicts().computed);
    let mut calls = 0;
    let ctx = AdmitCtx {
        authority: None,
        clock: &backend.clock,
        local_now: at(T0),
    };
    let declined =
        backend
            .nb
            .update_delta(Arc::new(both), &ctx, &mut |db: &mut _, row, wire: &Node| {
                calls += 1;
                plain_hook(db, row, wire)
            });
    assert!(declined.is_none());
    assert_eq!(calls, 0, "no row was written through the hook");
    assert_eq!(backend.state(), before);
    assert_eq!(
        (backend.nb.verdicts().sets, backend.nb.verdicts().computed),
        memo
    );
    let only_two = next(&map, &endpoint_patch(2, "198.51.100.2:2"));
    assert!(
        backend.delta(&only_two, None, at(T0)).is_some(),
        "the record is still there"
    );
}

/// An accepted delta keeps the map it installed, so the next delta is a diff against it.
#[test]
fn an_accepted_delta_keeps_the_map_it_installed() {
    let (mut backend, moved) = settled();
    backend.delta(&moved, None, at(T0)).expect("in place");
    assert!(
        backend
            .nb
            .map()
            .is_some_and(|held| held.peers == moved.peers),
        "the held map is the delta's"
    );
    let again = next(&moved, &endpoint_patch(3, "198.51.100.3:9"));
    let admission = backend.delta(&again, None, at(T0)).expect("in place again");
    assert_eq!(admission.upserts.len(), 1);
}

/// A row the last admission kept out stays out: its patch lands in the held map only, and no
/// upsert or install follows.
#[test]
fn a_delta_skips_the_rows_the_lock_kept_out() {
    let (k1, k2) = (
        SigningKey::from_bytes(&[42; 32]),
        SigningKey::from_bytes(&[43; 32]),
    );
    let authority = Arc::new(authority_trusting(&k1));
    let (mut backend, _map, _moved) = admitted_twice(
        &[peer(2, 2, Some(&k1), ""), peer(3, 3, Some(&k2), "")],
        Some(&authority),
        at(T0),
    );
    let map = backend.nb.map().expect("a map").clone();
    let patched = next(&map, &endpoint_patch(3, "198.51.100.3:1"));
    let before = backend.state().0;
    let admission = backend
        .delta(&patched, Some(&authority), at(T0))
        .expect("in place");
    assert_eq!((admission.upserts.len(), admission.deletions.len()), (0, 0));
    assert_eq!(backend.state().0, before, "no row was installed or changed");
    assert!(
        backend.nb.map().is_some_and(
            |held| held.peers[&3].underlay_addresses == patched.peers[&3].underlay_addresses
        ),
        "the retained map carries the patch"
    );
}

/// The delta writes a held row through the install hook, as the whole admission does.
#[test]
fn a_delta_writes_each_patched_held_row_through_the_hook() {
    let (mut backend, moved) = settled();
    let mut seen = Vec::new();
    let ctx = AdmitCtx {
        authority: None,
        clock: &backend.clock,
        local_now: at(T0),
    };
    let mut hook = |db: &mut super::PeerDb, row: ControlRow<'_>, wire: &Node| {
        seen.push(wire.id);
        db.upsert_admitted(&row)
    };
    backend
        .nb
        .update_delta(Arc::new(moved), &ctx, &mut hook)
        .expect("in place");
    assert_eq!(seen, [2]);
}

// ---- the host's gates in front of the delta entry --------------------------------------------

/// A map that opens a session is a whole set: the host does not offer it to the delta entry, even
/// when every bit of its projection says the peers were only patched.
#[tokio::test]
async fn an_opening_map_is_admitted_whole_whatever_its_projection_says() {
    let mut rig = Rig::spawn(None);
    let mut map = warmed_up(&mut rig).await;
    map = next(&map, &endpoint_patch(2, "198.51.100.2:1"));
    for open in [SessionOpen::Fresh, SessionOpen::Resumed] {
        let before = rig.whole_admissions().await;
        rig.install_as(open, &map, |_| {}).await;
        assert_eq!(rig.whole_admissions().await, before + 1, "{open:?}");
    }
    // The same bits on a continuing map go in place.
    map = next(&map, &endpoint_patch(2, "198.51.100.2:2"));
    let before = rig.whole_admissions().await;
    rig.install_as(SessionOpen::Continuing, &map, |_| {}).await;
    assert_eq!(rig.whole_admissions().await, before, "continuing: in place");
}

/// A map whose projection restated more than patches (a whole netmap) or removed a peer is
/// admitted whole, and so is one whose self node asks for it.
#[tokio::test]
async fn a_map_the_projection_says_restated_or_removed_something_is_admitted_whole() {
    let mut rig = Rig::spawn(None);
    let mut map = warmed_up(&mut rig).await;
    for (what, change) in [
        (
            "a whole netmap",
            (|bits: &mut LegacyBits| bits.whole_netmap = true) as fn(&mut LegacyBits),
        ),
        ("a removal", |bits: &mut LegacyBits| {
            bits.rebuild_without_removal = false;
        }),
    ] {
        map = next(
            &map,
            &endpoint_patch(3, &format!("198.51.100.3:{}", what.len())),
        );
        let before = rig.whole_admissions().await;
        rig.install_as(SessionOpen::Continuing, &map, change).await;
        assert_eq!(rig.whole_admissions().await, before + 1, "{what}");
    }
}

/// A frame that moves control's clock is admitted whole, though its rows would go in place: the
/// clock went from A to B by a sample that changed no row (so the record taken under A stands),
/// and the frame brings it back to A. The record agrees with the clock the frame leaves, so only
/// the host's own comparison with the clock it found sees the move.
#[tokio::test]
async fn a_frame_that_moves_controls_clock_is_admitted_whole() {
    let mut rig = Rig::spawn(None);
    let mut map = warmed_up(&mut rig).await;

    // B: control's clock two hours on. No peer expires, no row changes.
    rig.control_clock(7200).await;

    // The frame carries the sample that puts it back to A.
    let before = rig.whole_admissions().await;
    let now = local_now();
    rig.time.send_replace(Some(ControlTimeSample {
        epoch: ts_control::Epoch::initial(),
        control: now,
        local_at_receive: now,
    }));
    map = next(&map, &endpoint_patch(2, "198.51.100.2:1"));
    rig.install_as(SessionOpen::Continuing, &map, |_| {}).await;
    assert_eq!(
        rig.whole_admissions().await,
        before + 1,
        "the frame moved the clock"
    );
    assert_eq!(
        rig.peer(2).await.expect("peer 2").underlay_addresses,
        ["198.51.100.2:1".parse().unwrap()]
    );

    // The next one finds the clock where it left it.
    let before = rig.whole_admissions().await;
    map = next(&map, &endpoint_patch(2, "198.51.100.2:2"));
    rig.install_as(SessionOpen::Continuing, &map, |_| {}).await;
    assert_eq!(rig.whole_admissions().await, before, "in place again");
}

/// The handshake kind a tunnel gets toward the row of control node `id` in `state`, the snapshot
/// as published to the dataplane: fed to `apply_peer_state` with `self_cap`, as the actor does,
/// and read off the first initiation on the wire (1348 bytes hybrid, 148 classic).
fn handshake_toward(
    state: &PeerState,
    id: ts_control::NodeId,
    self_cap: CapabilityVersion,
) -> usize {
    let peer = state.peers.has(&id).expect("the row is in the snapshot");
    assert!(!state.withdrawn);
    assert!(state.upserts.contains(&peer), "the row reaches the tunnel");
    let mut wg = ts_tunnel::Endpoint::new(ts_tunnel::NodeKeyPair::new());
    crate::dataplane::apply_peer_state(
        &mut wg,
        state,
        crate::dataplane::contested_rows(&state.peers),
        self_cap,
        None,
        &mut Default::default(),
        &local_now,
    );
    let tunnel_id = ts_tunnel::PeerId(peer.0);
    let mut sent = wg
        .send([(tunnel_id, vec![ts_packet::PacketMut::from(&b"x"[..])])])
        .to_peers;
    sent.remove(&tunnel_id).expect("an initiation")[0]
        .as_ref()
        .len()
}

const HYBRID: usize = 1348;
const CLASSIC: usize = 148;
// Wire spelling independent of the constant used by the predicate.
const SWITCH_URL: &str = "https://tailscale.com/cap/disable-hybrid-handshakes";

/// Full maps and both delta forms change the handshake without changing a key or route. Apply
/// each published snapshot directly, so an update that missed the tunnel upsert fails here.
#[tokio::test]
async fn cap_and_switch_updates_move_the_handshake_kind() {
    for field in ["Peers", "PeersChanged", "PeersChangedPatch"] {
        let mut rig = Rig::spawn(None);
        rig.record_states().await;
        let mut map = opening(&[peer(2, 2, None, r#", "Cap": 151"#)], "");
        rig.install(SessionOpen::Fresh, &map).await;
        let first = rig.last_state().await;
        assert_eq!(
            handshake_toward(&first, 2, CapabilityVersion::CURRENT),
            CLASSIC
        );

        let disable = format!(r#", "CapMap": {{"{SWITCH_URL}": null}}"#);
        for (cap, switch, expected) in [
            (152, None, HYBRID),
            (152, Some(disable.as_str()), CLASSIC),
            (152, Some(r#", "CapMap": {}"#), HYBRID),
            (151, None, CLASSIC),
        ] {
            let row = if field == "PeersChangedPatch" {
                let change = switch
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!(r#", "Cap": {cap}"#));
                format!(r#"{{"NodeID": 2{change}}}"#)
            } else {
                peer(
                    2,
                    2,
                    None,
                    &format!(r#", "Cap": {cap}{}"#, switch.unwrap_or_default()),
                )
            };
            let frame = format!(r#"{{"{field}": [{row}]}}"#);
            map = next(&map, &frame);
            rig.install(SessionOpen::Continuing, &map).await;
            let state = rig.last_state().await;
            assert_eq!(state.peers.has(&2), first.peers.has(&2), "{frame}");
            assert_eq!(
                handshake_toward(&state, 2, CapabilityVersion::CURRENT),
                expected,
                "{frame}"
            );
        }
    }
}

/// Go reads the disable switch on the peer's row (`peer.HasCap`, `node_backend.go:299-301`) and
/// never on our own node. A self node that carries it does not turn the handshake with a 152 peer
/// classic, and a 152 peer that carries it does, whatever our own node says.
#[tokio::test]
async fn the_disable_switch_is_read_on_the_peers_row() {
    let on_self = format!(r#", "CapMap": {{"{SWITCH_URL}": null}}"#);
    let on_peer = format!(r#", "Cap": 152, "CapMap": {{"{SWITCH_URL}": null}}"#);
    for (self_extra, peer_extra, expected) in [
        (on_self.as_str(), r#", "Cap": 152"#, HYBRID),
        ("", on_peer.as_str(), CLASSIC),
        (on_self.as_str(), on_peer.as_str(), CLASSIC),
        ("", r#", "Cap": 152"#, HYBRID),
    ] {
        let mut rig = Rig::spawn(None);
        rig.record_states().await;
        let map = opening(&[peer(2, 2, None, peer_extra)], self_extra);
        rig.install(SessionOpen::Fresh, &map).await;
        let state = rig.last_state().await;
        assert_eq!(
            handshake_toward(&state, 2, CapabilityVersion::CURRENT),
            expected,
            "self{self_extra} peer{peer_extra}"
        );
    }
}

/// Go's `HasCap` looks at `CapMap` only. A peer whose wire row names the switch in the legacy
/// `Capabilities` list alone is still hybrid.
#[tokio::test]
async fn the_legacy_capabilities_list_does_not_carry_the_switch() {
    let mut rig = Rig::spawn(None);
    rig.record_states().await;
    let extra = format!(r#", "Cap": 152, "Capabilities": ["{SWITCH_URL}"]"#);
    rig.install(
        SessionOpen::Fresh,
        &opening(&[peer(2, 2, None, &extra)], ""),
    )
    .await;
    let state = rig.last_state().await;
    assert_eq!(
        handshake_toward(&state, 2, CapabilityVersion::CURRENT),
        HYBRID
    );
}

/// Clearing the disable switch without repeating the version only restores hybrid
/// for a patchable row. A full peer list or a replacement must supply its own Cap.
#[tokio::test]
async fn restating_a_peer_without_cap_selects_the_right_handshake() {
    for cap in ["", r#", "Cap": 0"#, r#", "Cap": null"#] {
        for (field, rename, expected) in [
            ("PeersChanged", false, HYBRID),
            ("PeersChanged", true, CLASSIC),
            ("Peers", false, CLASSIC),
        ] {
            let mut rig = Rig::spawn(None);
            rig.record_states().await;
            let disable = format!(r#", "Cap": 152, "CapMap": {{"{SWITCH_URL}": null}}"#);
            let map = opening(&[peer(2, 2, None, &disable)], "");
            rig.install(SessionOpen::Fresh, &map).await;
            let state = rig.last_state().await;
            assert_eq!(
                handshake_toward(&state, 2, CapabilityVersion::CURRENT),
                CLASSIC
            );

            let mut row = peer(2, 2, None, &format!(r#"{cap}, "CapMap": {{}}"#));
            if rename {
                row = row.replace("p2.ts.example.", "other.ts.example.");
            }
            let frame = format!(r#"{{"{field}": [{row}]}}"#);
            let map = next(&map, &frame);
            rig.install(SessionOpen::Continuing, &map).await;
            let state = rig.last_state().await;
            assert_eq!(
                handshake_toward(&state, 2, CapabilityVersion::CURRENT),
                expected,
                "{frame}"
            );
        }
    }
}

/// A no-op restatement need not publish a new snapshot. Check the actual peer
/// retained by the tracker, then force a fresh upsert by changing its endpoint.
#[tokio::test]
async fn restating_a_peer_without_cap_keeps_the_hybrid_version() {
    let mut rig = Rig::spawn(None);
    rig.record_states().await;
    let first = opening(&[peer(2, 2, None, r#", "Cap": 152"#)], "");
    rig.install(SessionOpen::Fresh, &first).await;
    let initial = rig.last_state().await;
    assert_eq!(
        handshake_toward(&initial, 2, CapabilityVersion::CURRENT),
        HYBRID
    );

    let restatement = format!(r#"{{"PeersChanged": [{}]}}"#, peer(2, 2, None, ""));
    let same = next(&first, &restatement);
    rig.install(SessionOpen::Continuing, &same).await;
    assert_eq!(rig.peer(2).await.unwrap().cap, CapabilityVersion::V152);

    let moved = next(
        &same,
        &restatement.replace("192.0.2.2:41641", "192.0.2.2:41642"),
    );
    rig.install(SessionOpen::Continuing, &moved).await;
    let updated = rig.last_state().await;
    assert_eq!(updated.peers.has(&2), initial.peers.has(&2));
    assert_eq!(
        handshake_toward(&updated, 2, CapabilityVersion::CURRENT),
        HYBRID
    );
}

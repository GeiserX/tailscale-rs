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
use ts_control::{ExpiryManager, FoldedMap, Node, SessionOpen};
use ts_tka::{Authority, NodeKeySignature};

use super::{
    AllPeers, ControlRow, PeerByControlId, PeerTracker, TkaAuthorityChanged, local_now,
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

/// A spawned tracker fed folded maps the way the control runner feeds it.
struct Rig {
    tracker: ActorRef<PeerTracker>,
    shim: LegacyProjection,
    tka: watch::Sender<Option<Arc<Authority>>>,
}

impl Rig {
    fn spawn(authority: Option<Authority>) -> Self {
        let (tka, tka_rx) = watch::channel(authority.map(Arc::new));
        let tracker = PeerTracker::spawn((test_env(), tka_rx, watch::channel(None).1, no_logout()));
        Self {
            tracker,
            shim: LegacyProjection::default(),
            tka,
        }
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
